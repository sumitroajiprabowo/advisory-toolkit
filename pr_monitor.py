#!/usr/bin/env python3
"""Monitor sumitroajiprabowo PRs in github/advisory-database, CI, reviews, stale age, and credits."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import urllib.request
from typing import Any


STALE_WARNING_DAYS = 18  # stale.yaml marks stale at 21 days


def fetch_user_prs(author: str, limit: int = 30) -> list[dict[str, Any]]:
    """Fetch PRs created by author in github/advisory-database."""
    raw = subprocess.check_output(
        [
            "gh",
            "pr",
            "list",
            "-R",
            "github/advisory-database",
            "--author",
            author,
            "--state",
            "all",
            "--limit",
            str(limit),
            "--json",
            "number,title,state,createdAt,updatedAt,mergedAt,url,statusCheckRollup,reviews",
        ],
        text=True,
    )
    return json.loads(raw)


def check_advisory_analyst_credit(ghsa_id: str, username: str) -> bool:
    """Return True if username appears in the published advisory Credits HTML."""
    url = f"https://github.com/advisories/{ghsa_id}"
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    html = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="ignore")
    return username.lower() in html.lower() and "Analyst" in html


def summarize_checks(rollup: list[dict[str, Any]] | None) -> str:
    """Summarize check runs into a compact status string."""
    if not rollup:
        return "none"
    passed = sum(1 for c in rollup if c.get("conclusion") == "SUCCESS")
    failed = sum(
        1
        for c in rollup
        if c.get("conclusion") in {"FAILURE", "CANCELLED", "TIMED_OUT"}
    )
    pending = len(rollup) - passed - failed
    return f"{passed}/{len(rollup)} ok" + (f", {failed} fail" if failed else "") + (
        f", {pending} pending" if pending else ""
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--author", default="sumitroajiprabowo")
    parser.add_argument("--check-credits", action="store_true")
    args = parser.parse_args()

    now = dt.datetime.now(dt.timezone.utc)
    prs = fetch_user_prs(args.author)

    print(f"Found {len(prs)} PR(s) for {args.author} in github/advisory-database:\n")
    for pr in prs:
        num = pr["number"]
        state = pr["state"]
        updated = dt.datetime.fromisoformat(pr["updatedAt"].replace("Z", "+00:00"))
        age_days = (now - updated).days
        stale_flag = " [STALE SOON!]" if state == "OPEN" and age_days >= STALE_WARNING_DAYS else ""

        checks = summarize_checks(pr.get("statusCheckRollup"))
        revs = [
            f"{(r.get('author') or {}).get('login')}:{r.get('state')}"
            for r in (pr.get("reviews") or [])
        ]
        m = re.search(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", pr["title"])
        ghsa = m.group(0) if m else ""

        credit_note = ""
        if args.check_credits and state == "MERGED" and ghsa:
            credited = check_advisory_analyst_credit(ghsa, args.author)
            credit_note = f" | analyst_credit={credited}"

        print(
            f"#{num} [{state}] age={age_days}d{stale_flag} | CI={checks} | "
            f"reviews={revs}{credit_note}\n  {pr['title']}\n  {pr['url']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
