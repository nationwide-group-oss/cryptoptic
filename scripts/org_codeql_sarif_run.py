"""Scan repositories with CodeQL and write one SARIF file per repository.

Configured entirely through environment variables (set by entrypoint.sh).
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

EMPTY_SARIF = {"version": "2.1.0", "runs": []}
DEFAULT_NUGET_SOURCE = "https://api.nuget.org/v3/index.json"


def run(cmd, cwd=None, timeout=None):
    print("+", " ".join(cmd))
    proc = subprocess.Popen(cmd, cwd=cwd, start_new_session=True)
    try:
        return proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        # Kill the whole process group so grandchildren don't survive as orphans.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=15)
        except (subprocess.TimeoutExpired, OSError):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
        print(f"  TIMEOUT after {timeout}s - killed process tree")
        return -1


def run_text(cmd, cwd=None):
    print("+", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            proc.stderr.strip() or proc.stdout.strip() or "command failed"
        )
    return proc.stdout


def write_empty_sarif(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(EMPTY_SARIF) + "\n", encoding="utf-8")


def write_nuget_config(path: Path, source_url: str, user: str, token: str):
    """Write a NuGet.Config using a single source, with credentials if given."""
    lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<configuration>",
        "  <packageSources>",
        "    <clear />",
        f'    <add key="cryptoptic" value="{source_url}" />',
        "  </packageSources>",
    ]
    if token:
        lines += [
            "  <packageSourceCredentials>",
            "    <cryptoptic>",
            f'      <add key="Username" value="{user or "cryptoptic"}" />',
            f'      <add key="ClearTextPassword" value="{token}" />',
            "    </cryptoptic>",
            "  </packageSourceCredentials>",
        ]
    lines.append("</configuration>")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_cbom_helper(
    shared_dir: Path, nuget_url: str, nuget_user: str, nuget_token: str
) -> Path | None:
    """Restore and build the fixed crypto helper project once per runner.

    Its package DLLs are copied into each scanned repo so CodeQL's
    --build-mode=none extractor can resolve real third-party types.
    Returns the directory containing the DLLs, or None on failure.
    """
    os.environ["MSBUILDDISABLENODEREUSE"] = "1"
    shared_dir.mkdir(parents=True, exist_ok=True)
    # Block Directory.Build.props/targets inheritance from any parent path.
    (shared_dir / "Directory.Build.props").write_text("<Project />\n", encoding="utf-8")
    (shared_dir / "Directory.Build.targets").write_text(
        "<Project />\n", encoding="utf-8"
    )
    helper = shared_dir / "_cbom_helper.csproj"
    helper.write_text(
        '<Project Sdk="Microsoft.NET.Sdk">\n'
        "  <PropertyGroup>\n"
        "    <TargetFramework>net8.0</TargetFramework>\n"
        "    <CopyLocalLockFileAssemblies>true</CopyLocalLockFileAssemblies>\n"
        "    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>\n"
        "  </PropertyGroup>\n"
        "  <ItemGroup>\n"
        '    <FrameworkReference Include="Microsoft.AspNetCore.App" />\n'
        '    <PackageReference Include="BouncyCastle.Cryptography" Version="2.6.2" />\n'
        '    <PackageReference Include="Azure.Identity" Version="1.13.2" />\n'
        '    <PackageReference Include="Azure.Security.KeyVault.Keys" Version="4.9.0" />\n'
        '    <PackageReference Include="Azure.Security.KeyVault.Secrets" Version="4.10.0" />\n'
        '    <PackageReference Include="jose-jwt" Version="5.1.1" />\n'
        '    <PackageReference Include="Microsoft.IdentityModel.JsonWebTokens" Version="8.9.0" />\n'
        '    <PackageReference Include="System.IdentityModel.Tokens.Jwt" Version="8.9.0" />\n'
        '    <PackageReference Include="PgpCore" Version="8.0.0" />\n'
        "  </ItemGroup>\n"
        "</Project>\n",
        encoding="utf-8",
    )
    nuget_cfg = shared_dir / "NuGet.Config"
    write_nuget_config(nuget_cfg, nuget_url, nuget_user, nuget_token)

    dotnet_flags = ["/m:1", "--disable-build-servers", "/p:EnableWindowsTargeting=true"]
    restore_rc = run(
        ["dotnet", "restore", str(helper), "--configfile", str(nuget_cfg)]
        + dotnet_flags,
        cwd=str(shared_dir),
        timeout=300,
    )
    if restore_rc != 0 or not (shared_dir / "obj" / "project.assets.json").exists():
        print(
            f"WARNING: helper restore failed (rc={restore_rc}); "
            "build will attempt an implicit restore"
        )
    build_rc = run(
        ["dotnet", "build", str(helper), "--nologo", "-c", "Release"]
        + ["--verbosity", "quiet"]
        + dotnet_flags,
        cwd=str(shared_dir),
        timeout=300,
    )
    bin_dir = shared_dir / "bin" / "Release" / "net8.0"
    if build_rc != 0 or not any(bin_dir.glob("*.dll")):
        print("WARNING: helper build produced no DLLs - falling back to type stubs only")
        return None
    return bin_dir


def main():
    gh_token = os.environ.get("GH_TOKEN", "").strip()
    target_lang = os.environ.get("TARGET_LANG", "").strip().lower()
    org = os.environ.get("ORG", "").strip()
    repo_override = os.environ.get("REPO", "").strip()  # owner/name
    repo_list_json = os.environ.get("REPO_LIST", "").strip()  # JSON array of names

    if not gh_token:
        print("Missing GH_TOKEN", file=sys.stderr)
        return 2
    if target_lang not in ("python", "java", "javascript", "csharp"):
        print("TARGET_LANG must be python|java|javascript|csharp", file=sys.stderr)
        return 2
    if not repo_list_json and not repo_override and not org:
        print("Set REPO_LIST, ORG, or REPO=owner/name", file=sys.stderr)
        return 2

    start_at = int(os.environ.get("START_AT", "0"))
    max_repos = int(os.environ.get("MAX_REPOS", "0"))
    budget = int(os.environ.get("BUDGET_SECONDS", "19800"))
    codeql_ram_mb = os.environ.get("CODEQL_RAM_MB", "4096")
    codeql_threads = os.environ.get("CODEQL_THREADS", "2")
    repo_timeout = int(os.environ.get("REPO_TIMEOUT_SECONDS", "1800"))

    base = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    work_dir = base / "work"
    out_dir = base / "org-sarif" / target_lang
    comp_cache = base / ".codeql-compilation-cache"
    search_path = os.environ.get(
        "SEARCH_PATH", str(Path.home() / ".codeql" / "packages")
    )
    comp_cache.mkdir(parents=True, exist_ok=True)

    if target_lang in ("javascript", "python", "csharp"):
        query_pack = base / "codeql-queries" / target_lang
        if not (query_pack / "qlpack.yml").exists():
            print(f"Missing query pack: {query_pack}/qlpack.yml", file=sys.stderr)
            return 2
        queries = [query_pack]
    else:
        queries = [
            base / "codeql-queries" / target_lang / "crypto_inventory.ql",
            base / "codeql-queries" / target_lang / "crypto_inventory2.ql",
        ]
        for q in queries:
            if not q.exists():
                print(f"Missing query file: {q}", file=sys.stderr)
                return 2

    work_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    if target_lang == "python":
        lang_check, codeql_lang = 'has("Python")', "python"
    elif target_lang == "java":
        lang_check, codeql_lang = 'has("Java") or has("Kotlin")', "java-kotlin"
    elif target_lang == "csharp":
        lang_check, codeql_lang = 'has("C#")', "csharp"
    else:
        lang_check, codeql_lang = 'has("JavaScript") or has("TypeScript")', "javascript"

    # Pre-compile once so each analyze call is faster.
    print("\nPre-compiling CodeQL queries...")
    compile_rc = run(
        [
            "codeql",
            "query",
            "compile",
            "--compilation-cache",
            str(comp_cache),
            "--search-path",
            search_path,
        ]
        + [str(q) for q in queries],
        timeout=600,
    )
    if compile_rc != 0:
        print("Warning: query pre-compilation failed; analyses will compile on the fly")

    skip_lang_check = False
    if repo_list_json:
        # Pre-partitioned list - language already verified.
        targets = [(org, n) for n in json.loads(repo_list_json)]
        skip_lang_check = True
    elif repo_override:
        if "/" not in repo_override:
            print("REPO must be owner/name", file=sys.stderr)
            return 2
        owner, name = repo_override.split("/", 1)
        targets = [(owner, name)]
    else:
        txt = run_text(
            [
                "gh",
                "api",
                f"orgs/{org}/repos",
                "--paginate",
                "-q",
                ".[] | select(.archived==false) | .name",
            ]
        )
        names = [x.strip() for x in txt.splitlines() if x.strip()][start_at:]
        if max_repos > 0:
            names = names[:max_repos]
        targets = [(org, n) for n in names]

    print(f"Target language: {target_lang}")
    print(f"Repos to consider: {len(targets)}")
    started = time.time()

    helper_bin = None
    if target_lang == "csharp":
        # Defaults to public nuget.org; override for a private mirror.
        nuget_url = os.environ.get("NUGET_SOURCE_URL", "").strip() or DEFAULT_NUGET_SOURCE
        nuget_user = os.environ.get("NUGET_USER", "").strip()
        nuget_token = os.environ.get("NUGET_TOKEN", "").strip()
        print("\nBuilding crypto helper project (once per runner)...")
        helper_bin = build_cbom_helper(
            work_dir / "_cbom_helper_shared", nuget_url, nuget_user, nuget_token
        )

    for idx, (owner, name) in enumerate(targets, start=1):
        print(f"\n[{idx}/{len(targets)}] {owner}/{name}")

        if budget - int(time.time() - started) <= 600:
            print("Stopping early (time budget).")
            break

        out_name = f"{owner}__{name}.sarif" if repo_override else f"{name}.sarif"
        out_sarif = out_dir / out_name
        write_empty_sarif(out_sarif)

        if not skip_lang_check:
            try:
                has_lang = run_text(
                    ["gh", "api", f"repos/{owner}/{name}/languages", "-q", lang_check]
                ).strip()
            except Exception:
                has_lang = "false"
            if has_lang != "true":
                print("Skip (language not detected)")
                continue

        repo_dir = work_dir / f"{owner}__{name}"
        shutil.rmtree(repo_dir, ignore_errors=True)

        clone_url = f"https://x-access-token:{gh_token}@github.com/{owner}/{name}.git"
        clone_rc = run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--filter=blob:none",
                "--single-branch",
                "--no-tags",
                clone_url,
                str(repo_dir),
            ],
            timeout=300,
        )
        if clone_rc != 0:
            print("Clone failed or timed out")
            shutil.rmtree(repo_dir, ignore_errors=True)
            continue

        db_dir = repo_dir / "codeql-db"
        sarif_tmp = repo_dir / "codeql-crypto.sarif"

        if target_lang == "csharp":
            # Prebuilt helper DLLs let --build-mode=none resolve third-party types.
            if helper_bin is not None:
                dest = repo_dir / "_cbom_helper" / "bin"
                dest.mkdir(parents=True, exist_ok=True)
                for dll in helper_bin.glob("*.dll"):
                    shutil.copy2(dll, dest / dll.name)

            # Empty feed list so no per-repo restore is attempted.
            (repo_dir / "NuGet.Config").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                "<configuration>\n"
                "  <packageSources>\n"
                "    <clear />\n"
                "  </packageSources>\n"
                "</configuration>\n",
                encoding="utf-8",
            )

            # Stubs cover types not provided by the helper packages.
            stubs_src = base / "cbom-test-suite" / "csharp" / "type-stubs.cs"
            if stubs_src.exists():
                shutil.copy2(stubs_src, repo_dir / "_cbom_type_stubs.cs")

        create_cmd = [
            "codeql",
            "database",
            "create",
            str(db_dir),
            f"--language={codeql_lang}",
            "--source-root",
            ".",
        ]
        if target_lang in ("java", "csharp"):
            create_cmd.append("--build-mode=none")

        if run(create_cmd, cwd=str(repo_dir), timeout=repo_timeout) != 0:
            print("DB create failed or timed out")
            shutil.rmtree(repo_dir, ignore_errors=True)
            continue

        analyze_cmd = (
            ["codeql", "database", "analyze", str(db_dir)]
            + [str(q) for q in queries]
            + [
                "--format=sarifv2.1.0",
                f"--output={sarif_tmp}",
                "--search-path",
                search_path,
                f"--threads={codeql_threads}",
                f"--ram={codeql_ram_mb}",
                "--compilation-cache",
                str(comp_cache),
            ]
        )

        rc = run(analyze_cmd, cwd=str(repo_dir), timeout=repo_timeout)
        if rc == 0 and sarif_tmp.exists():
            shutil.copy2(sarif_tmp, out_sarif)
            print("Wrote SARIF")
        else:
            print("Analyze failed (empty SARIF kept)")

        shutil.rmtree(repo_dir, ignore_errors=True)

    print(f"\nOutput folder: {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
