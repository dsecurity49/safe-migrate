#!/usr/bin/env python3
"""Helper routines for the safe-migrate GitHub Action.

Handles NUL-delimited git diff scoping (`changed-only`), bounded durable
artifact restore on cache miss, and SLSA build-provenance attestation checks.
"""

import base64
import io
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024  # 64 MiB uncompressed/download cap
EXPECTED_REPO_ID = "1258583294"  # dsecurity49/safe-migrate
EXPECTED_CACHE_FILENAME = "baseline-v15.cache"
GITHUB_API_VERSION = "2026-03-10"
MAX_ARTIFACT_PAGES = 5
LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')
SMENC_MAGIC = b"SMENC001"


FLYWAY_NON_FORWARD_RE = re.compile(r"^[UB][0-9]+(?:[._][0-9]+)*__.+\.sql$", re.IGNORECASE)


def _is_repeatable_migration(path: str) -> bool:
    """Flyway-style repeatable migrations (`R__*.sql`) may be edited in place."""
    name = os.path.basename(path)
    return name.startswith("R__") and name.lower().endswith(".sql")


def _is_rollback_or_baseline_migration(path: str) -> bool:
    """Rollback (`*.down.sql`, Diesel `down.sql`) and Flyway undo/baseline scripts are not forward migrations."""
    name = os.path.basename(path)
    lower = name.lower()
    if lower == "down.sql" or lower.endswith(".down.sql"):
        return True
    return bool(FLYWAY_NON_FORWARD_RE.match(name))


def _write_synthetic_report(
    json_path: str,
    md_path: str,
    verdict: str,
    rules: dict,
    violations: list,
    markdown_body: str,
    baseline_status: str = "available",
) -> None:
    tier1 = sum(1 for v in violations if v.get("tier") == "Tier1")
    tier2 = sum(1 for v in violations if v.get("tier") == "Tier2")
    tier3 = sum(1 for v in violations if v.get("tier") == "Tier3")
    report = {
        "schema_version": 3,
        "confidence": "Exact",
        "verdict": verdict,
        "summary": {
            "total": tier1 + tier2 + tier3,
            "tier1": tier1,
            "tier2": tier2,
            "tier3": tier3,
        },
        "evidence": [],
        "not_evaluated": [],
        "rules": rules,
        "violations": violations,
        "baseline": {
            "status": baseline_status,
            "auto_sync": "bypassed",
        },
    }
    with open(json_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    with open(md_path, "w", encoding="utf-8") as handle:
        handle.write(markdown_body)


def _commit_exists(sha: str) -> bool:
    return (
        subprocess.run(
            ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def _git_fetch_env() -> dict:
    """Build child environment for git fetch, supplying GITHUB_TOKEN in-memory when needed."""
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    token = env.get("GITHUB_TOKEN", "")
    if not token:
        return env
    server_url = env.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    header_key = f"http.{server_url}/.extraheader"
    existing = subprocess.run(
        ["git", "config", "--get", header_key],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if existing.returncode == 0 and existing.stdout.strip():
        return env
    basic = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = header_key
    env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {basic}"
    return env


def _ensure_merge_base(base_sha: str, head_sha: str) -> bool:
    """Ensure git can compute merge-base between base_sha and head_sha."""
    if (
        subprocess.run(
            ["git", "merge-base", base_sha, head_sha],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    ):
        return True

    # Shallow checkout (fetch-depth: 1): fetch missing base/head commits and deepen both.
    fetch_env = _git_fetch_env()
    for sha in (base_sha, head_sha):
        if not _commit_exists(sha):
            subprocess.run(
                ["git", "fetch", "--no-tags", "--depth=1", "origin", sha],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=fetch_env,
                check=False,
            )

    for deepen in (1, 16, 64):
        if (
            subprocess.run(
                ["git", "merge-base", base_sha, head_sha],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        ):
            return True
        for sha in (head_sha, base_sha):
            subprocess.run(
                ["git", "fetch", "--no-tags", f"--deepen={deepen}", "origin", sha],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=fetch_env,
                check=False,
            )
    return (
        subprocess.run(
            ["git", "merge-base", base_sha, head_sha],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )


def cmd_resolve_diff(argv: list) -> int:
    """Resolve changed SQL migrations for PR / merge_group diffs.

    Exit codes:
      0 -> wrote NUL-delimited file list to <out_nul> (at least 1 SQL file)
      1 -> operational / security failure (e.g. symlink/gitlink in diff)
      2 -> blocking finding (IMMUTABLE_MIGRATION_MODIFIED / MIGRATION_DELETED)
      3 -> zero SQL files changed (wrote clean 0-finding JSON & Markdown reports)
      4 -> merge-base unavailable; caller should fail closed to full-chain lint
    """
    if len(argv) not in (7, 8):
        print(
            "usage: action-helpers.py resolve-diff <base-sha> <head-sha> <input-path> <out-nul> <json-report> <md-report> [baseline-status]",
            file=sys.stderr,
        )
        return 1

    base_sha, head_sha, input_path, out_nul, json_report, md_report = argv[1:7]
    baseline_status = argv[7] if len(argv) == 8 else "available"
    if not SHA40_RE.match(base_sha) or not SHA40_RE.match(head_sha):
        print(
            f"changed-only requires 40-character hexadecimal base/head SHAs; got base={base_sha!r}, head={head_sha!r}",
            file=sys.stderr,
        )
        return 4

    if not _ensure_merge_base(base_sha, head_sha):
        print(
            "Could not resolve git merge-base for changed-only diff; falling back to full-chain analysis.",
            file=sys.stderr,
        )
        return 4

    diff = subprocess.run(
        [
            "git",
            "-c",
            "core.quotepath=false",
            "diff",
            "--raw",
            "-z",
            "--no-renames",
            f"{base_sha}...{head_sha}",
            "--",
            input_path,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if diff.returncode != 0:
        err = diff.stderr.decode("utf-8", errors="replace").strip()
        print(f"git diff failed for changed-only: {err}", file=sys.stderr)
        return 4

    tokens = diff.stdout.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()

    if len(tokens) % 2 != 0:
        print("Unexpected NUL-delimited git diff --raw output", file=sys.stderr)
        return 1

    lint_files = []
    violations = []
    rules = {}

    for index in range(0, len(tokens), 2):
        meta = tokens[index].decode("utf-8", errors="strict")
        raw_path = tokens[index + 1]
        try:
            rel_path = raw_path.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            print("Non-UTF-8 migration path in git diff is not supported", file=sys.stderr)
            return 1

        # Format: :<old_mode> <new_mode> <old_oid> <new_oid> <status>
        if not meta.startswith(":"):
            print(f"Malformed git diff --raw metadata: {meta!r}", file=sys.stderr)
            return 1
        parts = meta[1:].split()
        if len(parts) < 5:
            print(f"Malformed git diff --raw entry: {meta!r}", file=sys.stderr)
            return 1
        new_mode, old_oid, new_oid, status = parts[1], parts[2], parts[3], parts[4]

        if new_mode in ("120000", "160000"):
            print(
                f"Refusing to analyze symlink or gitlink entry ({new_mode}) under {input_path}: {rel_path}",
                file=sys.stderr,
            )
            return 1

        if not rel_path.lower().endswith(".sql"):
            continue
        if _is_rollback_or_baseline_migration(rel_path):
            continue

        status_code = status[0]
        if status_code == "A":
            lint_files.append(rel_path)
        elif status_code == "M":
            if old_oid == new_oid and new_mode in ("100644", "100755"):
                # Mode-only change (e.g. chmod +x); SQL bytes are unchanged.
                continue
            if _is_repeatable_migration(rel_path):
                lint_files.append(rel_path)
            else:
                rules["IMMUTABLE_MIGRATION_MODIFIED"] = "Immutable migration file modified"
                violations.append(
                    {
                        "rule_id": "IMMUTABLE_MIGRATION_MODIFIED",
                        "object_kind": "Opaque",
                        "object_name": rel_path,
                        "tier": "Tier1",
                        "reason": (
                            f"Existing versioned migration '{rel_path}' was modified in place. "
                            "Already-applied migrations are not re-executed by migration runners."
                        ),
                        "recipe": (
                            "Revert the edit to the historical migration and add a new forward "
                            "migration file instead (or use a repeatable R__*.sql migration)."
                        ),
                        "location": {"file": rel_path, "line": 1, "column": 1},
                    }
                )
        elif status_code == "D":
            if not _is_repeatable_migration(rel_path):
                rules["MIGRATION_DELETED"] = "Historical migration file deleted"
                violations.append(
                    {
                        "rule_id": "MIGRATION_DELETED",
                        "object_kind": "Opaque",
                        "object_name": rel_path,
                        "tier": "Tier1",
                        "reason": (
                            f"Historical migration '{rel_path}' was deleted, breaking migration "
                            "history and checksum verification."
                        ),
                        "recipe": (
                            "Restore the historical migration file and revert schema changes "
                            "using a new forward migration."
                        ),
                        "location": {"file": rel_path, "line": 1, "column": 1},
                    }
                )
        else:
            # Unexpected status (e.g. T type change to regular file)
            lint_files.append(rel_path)

    if violations:
        lines = [
            "# safe-migrate",
            "",
            "**Verdict:** HALT",
            "",
            "Historical migration integrity violations were detected in this diff:",
            "",
        ]
        for v in violations:
            lines.append(f"- **{v['rule_id']}** (`{v['object_name']}`): {v['reason']}")
        lines.append("")
        _write_synthetic_report(
            json_report,
            md_report,
            verdict="HALT",
            rules=rules,
            violations=violations,
            markdown_body="\n".join(lines),
            baseline_status=baseline_status,
        )
        return 2

    if not lint_files:
        md = (
            "# safe-migrate\n\n"
            "**Verdict:** SAFE\n\n"
            f"No SQL migration files changed under `{input_path}` in `{base_sha[:12]}...{head_sha[:12]}`.\n"
        )
        _write_synthetic_report(
            json_report,
            md_report,
            verdict="SAFE",
            rules={},
            violations=[],
            markdown_body=md,
            baseline_status=baseline_status,
        )
        return 3

    lint_files.sort()
    with open(out_nul, "wb") as handle:
        for path in lint_files:
            handle.write(path.encode("utf-8"))
            handle.write(b"\x00")
    return 0


class _StripAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization header when GitHub redirects artifact downloads to blob storage."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            for key in list(redirected.headers.keys()):
                if key.lower() == "authorization":
                    del redirected.headers[key]
            for key in list(redirected.unredirected_hdrs.keys()):
                if key.lower() == "authorization":
                    del redirected.unredirected_hdrs[key]
        return redirected


def extract_bounded_baseline_zip(zip_bytes: bytes, dest_path: str) -> None:
    """Validate and extract baseline-v15.cache from a GitHub Actions artifact zip."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        entries = archive.infolist()
        if len(entries) != 1:
            raise ValueError(
                f"Expected exactly 1 entry in baseline artifact zip, found {len(entries)}"
            )
        entry = entries[0]
        if entry.filename != EXPECTED_CACHE_FILENAME:
            raise ValueError(
                f"Unexpected entry name in baseline artifact zip: {entry.filename!r}"
            )
        if entry.is_dir():
            raise ValueError("Baseline artifact entry must be a regular file, not a directory")
        # Reject Unix symlinks encoded in external_attr.
        unix_mode = (entry.external_attr >> 16) & 0o170000
        if unix_mode == 0o120000:
            raise ValueError("Baseline artifact entry must not be a symbolic link")
        if entry.file_size > MAX_ARTIFACT_BYTES:
            raise ValueError(
                f"Baseline artifact uncompressed size ({entry.file_size}) exceeds 64 MiB cap"
            )

        chunks = []
        total = 0
        with archive.open(entry, "r") as stream:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARTIFACT_BYTES:
                    raise ValueError("Baseline artifact exceeded 64 MiB streaming decompression cap")
                chunks.append(chunk)

    payload = b"".join(chunks)
    if not payload.startswith(SMENC_MAGIC):
        raise ValueError(
            "Baseline artifact is not an encrypted SMENC001 cache; refusing to restore plaintext artifact"
        )

    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)
    with open(dest_path, "wb") as out:
        out.write(payload)


def cmd_restore_artifact(argv: list) -> int:
    """Restore an encrypted baseline from GitHub Actions Artifacts on cache miss.

    Exit codes:
      0 -> restored encrypted baseline to <dest-path>
      1 -> not found or unavailable (diagnostic written to stderr)
    """
    if len(argv) != 6:
        print(
            "usage: action-helpers.py restore-artifact <repo> <repo-id> <default-branch> <artifact-name> <dest-path>",
            file=sys.stderr,
        )
        return 1

    repo, repo_id, default_branch, artifact_name, dest_path = argv[1:6]
    token = os.environ.get("GITHUB_TOKEN", "")
    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    if not token:
        print(
            "GITHUB_TOKEN is unavailable; skipping durable baseline artifact fallback.",
            file=sys.stderr,
        )
        return 1

    api_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": "safe-migrate-action",
    }

    if not default_branch:
        repo_req = urllib.request.Request(f"{api_url}/repos/{repo}", headers=api_headers)
        try:
            with urllib.request.urlopen(repo_req, timeout=30) as resp:
                repo_meta = json.loads(resp.read().decode("utf-8"))
            default_branch = repo_meta.get("default_branch") or ""
        except Exception as err:
            print(f"Failed to resolve repository default branch: {err}", file=sys.stderr)
            return 1
        if not default_branch:
            return 1

    query = urllib.parse.urlencode({"name": artifact_name, "per_page": "100"})
    api_origin = urllib.parse.urlparse(api_url)
    next_url = f"{api_url}/repos/{repo}/actions/artifacts?{query}"
    candidates = []
    for _ in range(MAX_ARTIFACT_PAGES):
        if not next_url:
            break
        req = urllib.request.Request(next_url, headers=api_headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
                link_header = resp.headers.get("Link", "") if resp.headers else ""
        except urllib.error.HTTPError as err:
            if err.code == 403:
                print(
                    "GitHub API returned HTTP 403 while querying durable baseline artifacts. "
                    "Add 'actions: read' to your workflow permissions to enable artifact fallback.",
                    file=sys.stderr,
                )
                if candidates:
                    break
                return 1
            print(
                f"GitHub API returned HTTP {err.code} while querying baseline artifacts.",
                file=sys.stderr,
            )
            if candidates:
                break
            return 1
        except Exception as err:
            print(f"Failed to query durable baseline artifacts: {err}", file=sys.stderr)
            if candidates:
                break
            return 1

        for artifact in payload.get("artifacts", []):
            if artifact.get("expired"):
                continue
            if artifact.get("name") != artifact_name:
                continue
            wf = artifact.get("workflow_run") or {}
            if wf.get("head_branch") != default_branch:
                continue
            if str(wf.get("repository_id", "")) != str(repo_id):
                continue
            if str(wf.get("head_repository_id", "")) != str(repo_id):
                continue
            candidates.append(artifact)

        match = LINK_NEXT_RE.search(link_header)
        if not match:
            break
        candidate_next = match.group(1)
        parsed_next = urllib.parse.urlparse(candidate_next)
        if (parsed_next.scheme, parsed_next.netloc) != (api_origin.scheme, api_origin.netloc):
            break
        next_url = candidate_next

    if not candidates:
        return 1

    candidates.sort(key=lambda a: a.get("created_at") or "", reverse=True)
    download_url = candidates[0].get("archive_download_url")
    if not download_url:
        return 1
    parsed_dl = urllib.parse.urlparse(download_url)
    if (parsed_dl.scheme, parsed_dl.netloc) != (api_origin.scheme, api_origin.netloc):
        print(
            f"Refusing artifact download URL from unexpected origin: {parsed_dl.scheme}://{parsed_dl.netloc}",
            file=sys.stderr,
        )
        return 1

    opener = urllib.request.build_opener(_StripAuthRedirectHandler())
    dl_req = urllib.request.Request(
        download_url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "safe-migrate-action",
        },
    )
    try:
        with opener.open(dl_req, timeout=60) as resp:
            chunks = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_ARTIFACT_BYTES:
                    print(
                        "Downloaded baseline artifact archive exceeded 64 MiB limit.",
                        file=sys.stderr,
                    )
                    return 1
                chunks.append(chunk)
        extract_bounded_baseline_zip(b"".join(chunks), dest_path)
        return 0
    except urllib.error.HTTPError as err:
        if err.code == 403:
            print(
                "GitHub API returned HTTP 403 while downloading baseline artifact. "
                "Add 'actions: read' to your workflow permissions to enable artifact fallback.",
                file=sys.stderr,
            )
            return 1
        print(
            f"GitHub API returned HTTP {err.code} while downloading baseline artifact.",
            file=sys.stderr,
        )
        return 1
    except Exception as err:
        print(f"Failed to restore baseline artifact: {err}", file=sys.stderr)
        return 1


def cmd_verify_attestation(argv: list) -> int:
    """Verify gh attestation verify --format json output matches expected SHA and repo ID."""
    if len(argv) not in (3, 4):
        print(
            "usage: action-helpers.py verify-attestation <expected-sha> <json-file> [expected-repo-id]",
            file=sys.stderr,
        )
        return 1

    expected_sha = argv[1]
    json_file = argv[2]
    expected_repo_id = argv[3] if len(argv) == 4 else EXPECTED_REPO_ID

    if not SHA40_RE.match(expected_sha):
        print(f"Invalid expected commit SHA: {expected_sha!r}", file=sys.stderr)
        return 1

    try:
        with open(json_file, "r", encoding="utf-8") as handle:
            entries = json.load(handle)
    except Exception as err:
        print(f"Could not parse attestation JSON: {err}", file=sys.stderr)
        return 1

    if not isinstance(entries, list) or not entries:
        print("Attestation verification returned no entries", file=sys.stderr)
        return 1

    for entry in entries:
        cert = (
            entry.get("verificationResult", {})
            .get("signature", {})
            .get("certificate", {})
        )
        digest = cert.get("sourceRepositoryDigest")
        repo_id = str(cert.get("sourceRepositoryIdentifier", ""))
        if digest == expected_sha and repo_id == expected_repo_id:
            return 0

    print(
        f"No SLSA attestation matched commit {expected_sha} and repository ID {expected_repo_id}",
        file=sys.stderr,
    )
    return 1


def main(argv: list) -> int:
    if len(argv) < 2:
        print(
            "usage: action-helpers.py <resolve-diff|restore-artifact|verify-attestation> ...",
            file=sys.stderr,
        )
        return 2
    cmd = argv[1]
    sub_argv = [argv[0]] + argv[2:]
    if cmd == "resolve-diff":
        return cmd_resolve_diff(sub_argv)
    if cmd == "restore-artifact":
        return cmd_restore_artifact(sub_argv)
    if cmd == "verify-attestation":
        return cmd_verify_attestation(sub_argv)
    print(f"Unknown command: {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
