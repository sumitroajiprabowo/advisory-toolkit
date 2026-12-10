#!/usr/bin/env python3
"""Validate OSV JSON advisory records before submitting PRs to github/advisory-database."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from osv_utils import has_open_pr


GHSA_RE = re.compile(r"^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$")
CWE_RE = re.compile(r"^CWE-\d+$")


def validate_osv_record(
    data: dict[str, Any], baseline: dict[str, Any] | None = None
) -> list[str]:
    """Return a list of schema/policy validation error strings (empty if valid)."""
    errors: list[str] = []

    for req in ("schema_version", "id", "affected", "references"):
        if req not in data:
            errors.append(f"Missing required field: {req}")

    ghsa_id = data.get("id", "")
    if not isinstance(ghsa_id, str) or not GHSA_RE.match(ghsa_id):
        errors.append(f"Invalid GHSA id: {ghsa_id!r}")

    affected = data.get("affected")
    if not isinstance(affected, list) or not affected:
        errors.append("Field 'affected' must be a non-empty list")
    else:
        for idx, item in enumerate(affected):
            pkg = item.get("package") or {}
            if not pkg.get("ecosystem") or not pkg.get("name"):
                errors.append(f"affected[{idx}] missing package ecosystem or name")
            for r_idx, rng in enumerate(item.get("ranges") or []):
                events = rng.get("events") or []
                if not events or "introduced" not in events[0]:
                    errors.append(
                        f"affected[{idx}].ranges[{r_idx}] must start with 'introduced'"
                    )
                for ev in events:
                    if len(ev) != 1 or not any(
                        k in ev for k in ("introduced", "fixed", "last_affected", "limit")
                    ):
                        errors.append(
                            f"affected[{idx}].ranges[{r_idx}] invalid event: {ev}"
                        )

    db_spec = data.get("database_specific") or {}
    for cwe in db_spec.get("cwe_ids") or []:
        if not isinstance(cwe, str) or not CWE_RE.match(cwe):
            errors.append(f"Invalid CWE ID: {cwe!r}")

    if baseline is not None:
        if data.get("modified") != baseline.get("modified"):
            errors.append("Do not manually modify the 'modified' timestamp")
        if data.get("credits") != baseline.get("credits"):
            errors.append("Do not manually edit 'credits' (GitHub assigns Analyst on merge)")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="Path to OSV advisory JSON file")
    parser.add_argument("--baseline", type=Path, help="Original JSON to compare against")
    parser.add_argument(
        "--check-open-pr",
        action="store_true",
        help="Warn if github/advisory-database already has an open PR for this GHSA",
    )
    args = parser.parse_args()

    data = json.loads(args.file.read_text(encoding="utf-8"))
    baseline = (
        json.loads(args.baseline.read_text(encoding="utf-8"))
        if args.baseline
        else None
    )

    errors = validate_osv_record(data, baseline=baseline)
    if args.check_open_pr and data.get("id") and has_open_pr(data["id"]):
        errors.append(f"Open PR already exists in github/advisory-database for {data['id']}")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"OK: {data.get('id')} passed OSV validation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
