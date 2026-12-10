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
    extract_github_repo,
    find_newer_tags_same_major,
    get_matching_tags,
    get_registry_versions,
    gh_api,
    gh_api_with_next,
    has_open_pr,
    parse_semver,
)


DEFAULT_ECOSYSTEMS = ["go", "npm", "pip", "rust", "composer", "maven", "rubygems"]
TRAILING_RANGE_RE = re.compile(r"<=\s*([0-9]+\.[0-9]+\.[0-9]+)$")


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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ecosystems", nargs="+", default=DEFAULT_ECOSYSTEMS)
    parser.add_argument(
        "--patterns",
        nargs="+",
        default=["trailing_last_affected", "missing_cwe", "missing_fix_ref"],
        choices=["trailing_last_affected", "missing_cwe", "missing_fix_ref"],
    )
    parser.add_argument("--pages", type=int, default=2)
    parser.add_argument("--published", default="2026-01-01..2026-08-01")
    parser.add_argument("--max-per-eco", type=int, default=5)
    parser.add_argument("--out", help="Optional path to write JSON output")
    args = parser.parse_args()

    all_results: list[dict[str, Any]] = []
    patterns = set(args.patterns)
    for eco in args.ecosystems:
        print(
            f"Scanning {eco} ({args.published}, patterns={sorted(patterns)}, up to {args.pages} pages)...",
            file=sys.stderr,
        )
        all_results.extend(
            scan_ecosystem(eco, patterns, args.pages, args.published, args.max_per_eco)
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
