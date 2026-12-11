#!/usr/bin/env python3
"""Multi-pattern, multi-ecosystem advisory improvement finder for github/advisory-database."""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from typing import Any

from osv_utils import (
    REPO_ADVISORY_RE,
    extract_github_repo,
    fetch_repo_security_advisory,
    find_newer_tags_same_major,
    get_matching_tags,
    get_registry_versions,
    gh_api,
    gh_api_with_next,
    has_open_pr,
    parse_semver,
)


DEFAULT_ECOSYSTEMS = ["go", "npm", "pip", "rust", "composer", "maven", "rubygems"]
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
TRAILING_RANGE_RE = re.compile(r"<=\s*([0-9]+\.[0-9]+\.[0-9]+)$")
UNREVIEWED_RANGE_RE = re.compile(
    r"(?:from\s+([0-9][0-9A-Za-z._-]*)\s+)?before\s+([0-9][0-9A-Za-z._-]*)",
    re.IGNORECASE,
)


def detect_unreviewed_missing_affected(
    adv: dict[str, Any],
) -> dict[str, Any] | None:
    """Pattern 5: Detect unreviewed advisories with empty vulnerabilities and fix/repo refs."""
    if adv.get("vulnerabilities"):
        return None
    ghsa_id = adv.get("ghsa_id", "")
    refs = adv.get("references") or []
    repo = extract_github_repo(adv, "")
    if not repo:
        return None
    has_evidence = any(
        "/commit/" in r
        or "/pull/" in r
        or "/releases/tag/" in r
        or "/security/advisories/GHSA-" in r
        for r in refs
        if isinstance(r, str)
    )
    if not has_evidence or has_open_pr(ghsa_id):
        return None

    details = " ".join(filter(None, [adv.get("summary") or "", adv.get("description") or ""]))
    range_match = UNREVIEWED_RANGE_RE.search(details)

    repo_adv_vulns: list[dict[str, Any]] = []
    for ref in refs:
        if not isinstance(ref, str):
            continue
        m = REPO_ADVISORY_RE.match(ref)
        if not m:
            continue
        repo_adv = fetch_repo_security_advisory(m.group(1), m.group(2))
        if not isinstance(repo_adv, dict):
            continue
        for v in repo_adv.get("vulnerabilities") or []:
            pkg = v.get("package") or {}
            repo_adv_vulns.append(
                {
                    "source_ghsa": m.group(2),
                    "ecosystem": pkg.get("ecosystem"),
                    "package": pkg.get("name"),
                    "vulnerable_version_range": v.get("vulnerable_version_range"),
                    "patched_versions": v.get("patched_versions"),
                }
            )

    result: dict[str, Any] = {
        "pattern": "unreviewed_missing_affected",
        "ghsa_id": ghsa_id,
        "cve_id": adv.get("cve_id"),
        "severity": (adv.get("severity") or "").lower(),
        "published_at": adv.get("published_at"),
        "summary": adv.get("summary"),
        "repo": repo,
        "inferred_introduced": range_match.group(1) if range_match else None,
        "inferred_fixed": range_match.group(2) if range_match else None,
        "references": refs,
        "advisory_url": adv.get("html_url"),
    }
    if repo_adv_vulns:
        result["repo_advisory_vulnerabilities"] = repo_adv_vulns
    return result


def detect_trailing_last_affected(
    adv: dict[str, Any],
    ecosystem: str,
    repo_tag_cache: dict[tuple[str, int], list[str]],
    registry_cache: dict[tuple[str, str], set[str] | None],
) -> dict[str, Any] | None:
    """Pattern 1: Detect advisories with `last_affected` trailing newer published tags."""
    ghsa_id = adv["ghsa_id"]
    for vuln in adv.get("vulnerabilities", []):
        if vuln.get("first_patched_version") is not None:
            continue
        vrange = (vuln.get("vulnerable_version_range") or "").strip()
        m = TRAILING_RANGE_RE.search(vrange)
        if not m:
            continue

        last_ver = m.group(1)
        parsed = parse_semver(last_ver)
        if not parsed:
            continue

        pkg = (vuln.get("package") or {}).get("name", "")
        repo = extract_github_repo(adv, pkg)
        if not repo:
            continue

        cache_key = (repo, parsed[0])
        if cache_key not in repo_tag_cache:
            repo_tag_cache[cache_key] = get_matching_tags(repo, parsed[0])

        reg_key = (ecosystem, pkg)
        if reg_key not in registry_cache:
            registry_cache[reg_key] = get_registry_versions(ecosystem, pkg)

        matched_tag, newer_tags = find_newer_tags_same_major(
            repo_tag_cache[cache_key], last_ver, registry_cache[reg_key]
        )
        if not matched_tag or not newer_tags:
            continue
        if has_open_pr(ghsa_id):
            continue

        latest_tag = newer_tags[-1]
        cmp = gh_api(f"repos/{repo}/compare/{matched_tag}...{latest_tag}")
        files = [f.get("filename") for f in (cmp or {}).get("files", [])]
        return {
            "pattern": "trailing_last_affected",
            "ecosystem": ecosystem,
            "ghsa_id": ghsa_id,
            "cve_id": adv.get("cve_id"),
            "published_at": adv.get("published_at"),
            "summary": adv.get("summary"),
            "package": pkg,
            "repo": repo,
            "current_range": vrange,
            "matched_tag": matched_tag,
            "newer_tags_same_major": newer_tags,
            "latest_tag": latest_tag,
            "changed_files_count": len(files),
            "advisory_url": adv.get("html_url"),
        }
    return None


def detect_metadata_gaps(adv: dict[str, Any], ecosystem: str) -> list[dict[str, Any]]:
    """Patterns 3 & 4: Detect missing CWEs or missing fix references on patched advisories."""
    ghsa_id = adv["ghsa_id"]
    findings: list[dict[str, Any]] = []
    cwes = adv.get("cwes") or []
    refs = adv.get("references") or []

    if not cwes and adv.get("cve_id"):
        if not has_open_pr(ghsa_id):
            findings.append(
                {
                    "pattern": "missing_cwe",
                    "ecosystem": ecosystem,
                    "ghsa_id": ghsa_id,
                    "cve_id": adv.get("cve_id"),
                    "summary": adv.get("summary"),
                    "advisory_url": adv.get("html_url"),
                }
            )

    has_patch = any(
        v.get("first_patched_version") is not None for v in adv.get("vulnerabilities", [])
    )
    has_commit_or_pr_ref = any(
        "/commit/" in r or "/pull/" in r or "/releases/tag/" in r for r in refs
    )
    if has_patch and not has_commit_or_pr_ref and not has_open_pr(ghsa_id):
        findings.append(
            {
                "pattern": "missing_fix_ref",
                "ecosystem": ecosystem,
                "ghsa_id": ghsa_id,
                "cve_id": adv.get("cve_id"),
                "summary": adv.get("summary"),
                "references": refs,
                "advisory_url": adv.get("html_url"),
            }
        )
    return findings


def scan_ecosystem(
    ecosystem: str,
    patterns: set[str],
    pages: int,
    published: str,
    max_candidates: int,
) -> list[dict[str, Any]]:
    """Scan reviewed advisories in an ecosystem across enabled improvement patterns."""
    results: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    repo_tag_cache: dict[tuple[str, int], list[str]] = {}
    registry_cache: dict[tuple[str, str], set[str] | None] = {}

    next_path: str | None = (
        f"advisories?ecosystem={ecosystem}&type=reviewed"
        f"&published={urllib.parse.quote(published)}&per_page=100"
    )

    for _ in range(pages):
        if not next_path or len(results) >= max_candidates:
            break
        advisories, next_path = gh_api_with_next(next_path)
        if not isinstance(advisories, list) or not advisories:
            break

        for adv in advisories:
            ghsa_id = adv.get("ghsa_id", "")
            if not ghsa_id or adv.get("withdrawn_at"):
                continue
            if (adv.get("summary") or "").startswith("Duplicate Advisory"):
                continue

            if "trailing_last_affected" in patterns and (ghsa_id, "trailing_last_affected") not in seen_keys:
                hit = detect_trailing_last_affected(
                    adv, ecosystem, repo_tag_cache, registry_cache
                )
                if hit:
                    seen_keys.add((ghsa_id, "trailing_last_affected"))
                    results.append(hit)

            if patterns & {"missing_cwe", "missing_fix_ref"}:
                for gap in detect_metadata_gaps(adv, ecosystem):
                    pat = gap["pattern"]
                    if pat in patterns and (ghsa_id, pat) not in seen_keys:
                        seen_keys.add((ghsa_id, pat))
                        results.append(gap)

            if len(results) >= max_candidates:
                break

    return results


def scan_unreviewed(
    pages: int,
    published: str,
    max_candidates: int,
) -> list[dict[str, Any]]:
    """Scan unreviewed advisories missing Dependabot affected package metadata."""
    results: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    next_path: str | None = (
        f"advisories?type=unreviewed&published={urllib.parse.quote(published)}&per_page=100"
    )
    for _ in range(pages):
        if not next_path or len(results) >= max_candidates:
            break
        advisories, next_path = gh_api_with_next(next_path)
        if not isinstance(advisories, list) or not advisories:
            break
        for adv in advisories:
            ghsa_id = adv.get("ghsa_id", "")
            if not ghsa_id or ghsa_id in seen_ids or adv.get("withdrawn_at"):
                continue
            hit = detect_unreviewed_missing_affected(adv)
            if hit:
                seen_ids.add(ghsa_id)
                results.append(hit)
                if len(results) >= max_candidates:
                    break
    results.sort(key=lambda item: SEVERITY_RANK.get(item.get("severity") or "", 9))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ecosystems", nargs="+", default=DEFAULT_ECOSYSTEMS)
    parser.add_argument(
        "--patterns",
        nargs="+",
        default=["trailing_last_affected", "missing_cwe", "missing_fix_ref"],
        choices=[
            "trailing_last_affected",
            "missing_cwe",
            "missing_fix_ref",
            "unreviewed_missing_affected",
        ],
    )
    parser.add_argument("--pages", type=int, default=2)
    parser.add_argument("--published", default="2026-01-01..2026-08-01")
    parser.add_argument("--max-per-eco", type=int, default=5)
    parser.add_argument("--out", help="Optional path to write JSON output")
    args = parser.parse_args()

    all_results: list[dict[str, Any]] = []
    patterns = set(args.patterns)
    reviewed_patterns = patterns - {"unreviewed_missing_affected"}
    if reviewed_patterns:
        for eco in args.ecosystems:
            print(
                f"Scanning {eco} ({args.published}, patterns={sorted(reviewed_patterns)}, up to {args.pages} pages)...",
                file=sys.stderr,
            )
            all_results.extend(
                scan_ecosystem(eco, reviewed_patterns, args.pages, args.published, args.max_per_eco)
            )
    if "unreviewed_missing_affected" in patterns:
        print(
            f"Scanning unreviewed ({args.published}, up to {args.pages} pages)...",
            file=sys.stderr,
        )
        all_results.extend(
            scan_unreviewed(args.pages, args.published, args.max_per_eco * len(args.ecosystems))
        )

    payload = json.dumps(all_results, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
    else:
        print(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
