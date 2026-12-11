"""Shared GitHub API, semver, registry, and OSV helpers for advisory-toolkit."""

from __future__ import annotations

import json
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
REPO_ADVISORY_RE = re.compile(
    r"^https://github\.com/([^/]+/[^/]+)/security/advisories/"
    r"(GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$"
)


def gh_api(path: str) -> Any:
    """Call `gh api` and parse JSON output, returning None on non-fatal errors."""
    proc = subprocess.run(
        ["gh", "api", path],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError:
        return None


def gh_api_with_next(path: str) -> tuple[Any, str | None]:
    """Call `gh api -i` and return parsed JSON plus the RFC5988 `next` cursor path."""
    proc = subprocess.run(
        ["gh", "api", "-i", path],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None, None
    sep = "\r\n\r\n" if "\r\n\r\n" in proc.stdout else "\n\n"
    if sep not in proc.stdout:
        return None, None

    headers_raw, body = proc.stdout.split(sep, 1)
    next_path: str | None = None
    for line in headers_raw.splitlines():
        if line.lower().startswith("link:"):
            m = re.search(r'<https://api\.github\.com/([^>]+)>;\s*rel="next"', line)
            if m:
                next_path = m.group(1)
            break

    try:
        return json.loads(body), next_path
    except json.JSONDecodeError:
        return None, None


def http_get_json(url: str, timeout: int = 10) -> Any:
    """Fetch JSON over HTTPS with a clean User-Agent, returning None on error."""
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "sumitroajiprabowo-advisory-toolkit/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None


def parse_semver(tag: str) -> tuple[int, int, int, str] | None:
    """Parse X.Y.Z (optional v-prefix and prerelease) into a sortable tuple."""
    m = SEMVER_RE.match(tag.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4) or ""


def extract_github_repo(adv: dict[str, Any], pkg_name: str) -> str | None:
    """Extract canonical owner/repo from package name or advisory references."""
    if pkg_name.startswith("github.com/"):
        parts = pkg_name.split("/")
        if len(parts) >= 3:
            return f"{parts[1]}/{parts[2]}"

    for ref in adv.get("references", []):
        url = ref.get("url") if isinstance(ref, dict) else ref
        if not isinstance(url, str):
            continue
        m = re.match(r"^https://github\.com/([^/]+)/([^/]+?)(?:\.git|/|$)", url)
        if m and m.group(1) not in {"advisories", "github", "topics"}:
            return f"{m.group(1)}/{m.group(2)}"
    return None


def has_open_pr(ghsa_id: str) -> bool:
    """Return True if github/advisory-database already has an open PR for ghsa_id."""
    data = gh_api(
        f"search/issues?q=repo:github/advisory-database+is:pr+is:open+{ghsa_id}"
    )
    return bool(data and data.get("total_count", 0) > 0)


def fetch_repo_security_advisory(repo: str, ghsa_id: str) -> dict[str, Any] | None:
    """Fetch repository-level published security advisory metadata if accessible."""
    return gh_api(f"repos/{repo}/security-advisories/{ghsa_id}")


def get_matching_tags(repo: str, major: int) -> list[str]:
    """Fetch repository tags matching v<major>.* or <major>.* without 50-tag cutoff."""
    names: list[str] = []
    for prefix in (f"v{major}.", f"{major}."):
        refs = gh_api(
            f"repos/{repo}/git/matching-refs/tags/{urllib.parse.quote(prefix)}"
        )
        if isinstance(refs, list):
            for r in refs:
                ref_name = r.get("ref", "")
                if ref_name.startswith("refs/tags/"):
                    names.append(ref_name[len("refs/tags/") :])
    return names


def get_registry_versions(ecosystem: str, pkg_name: str) -> set[str] | None:
    """Return published versions from npm/pypi/crates.io to avoid non-published tags."""
    if ecosystem == "npm":
        encoded = urllib.parse.quote(pkg_name, safe="@/")
        data = http_get_json(f"https://registry.npmjs.org/{encoded}")
        if isinstance(data, dict) and isinstance(data.get("versions"), dict):
            return set(data["versions"].keys())
    elif ecosystem == "pip":
        encoded = urllib.parse.quote(pkg_name)
        data = http_get_json(f"https://pypi.org/pypi/{encoded}/json")
        if isinstance(data, dict) and isinstance(data.get("releases"), dict):
            return set(data["releases"].keys())
    elif ecosystem == "rust":
        encoded = urllib.parse.quote(pkg_name)
        data = http_get_json(f"https://crates.io/api/v1/crates/{encoded}")
        if isinstance(data, dict) and isinstance(data.get("versions"), list):
            return {
                v["num"]
                for v in data["versions"]
                if isinstance(v, dict) and not v.get("yanked", False) and "num" in v
            }
    return None


def find_newer_tags_same_major(
    tags: list[str],
    last_ver: str,
    published_versions: set[str] | None = None,
) -> tuple[str | None, list[str]]:
    """Return matched tag for last_ver and stable tags > last_ver in the same major."""
    target = parse_semver(last_ver)
    if not target:
        return None, []
    t_maj, t_min, t_pat, _ = target

    matched_tag: str | None = None
    newer: list[tuple[tuple[int, int, int], str]] = []
    for name in tags:
        parsed = parse_semver(name)
        if not parsed:
            continue
        maj, min_, pat, pre = parsed
        normalized = f"{maj}.{min_}.{pat}"
        if (maj, min_, pat) == (t_maj, t_min, t_pat) and not pre:
            matched_tag = name
        elif not pre and maj == t_maj and (maj, min_, pat) > (t_maj, t_min, t_pat):
            if published_versions is not None and normalized not in published_versions:
                continue
            newer.append(((maj, min_, pat), name))

    newer.sort(key=lambda item: item[0])
    return matched_tag, [name for _, name in newer]
