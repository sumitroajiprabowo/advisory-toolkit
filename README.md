# advisory-toolkit

[![CI](https://github.com/sumitroajiprabowo/advisory-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/sumitroajiprabowo/advisory-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

CLI toolkit for discovering, validating, and monitoring high-quality contributions to [`github/advisory-database`](https://github.com/github/advisory-database).

## Components

- `osv_utils.py` — Shared GitHub REST/pagination helpers, semver parser, package registry lookups (`npm`, `pypi`, `crates.io`), and GitHub tag matchers.
- `advisory_finder.py` — Multi-pattern (`trailing_last_affected`, `missing_cwe`, `missing_fix_ref`, `unreviewed_missing_affected`) advisory scanner across `go`, `npm`, `pip`, `rust`, `composer`, `maven`, and `rubygems` plus recent unreviewed Dependabot records.
- `validate_osv.py` — Local OSV schema validator with guardrails against unintended `modified` / `credits` edits and duplicate open PR checks.
- `pr_monitor.py` — Tracks open/merged PRs, CI status, Copilot/maintainer reviews, stale age (`stale.yaml` 21-day threshold), and post-merge `Analyst` credit verification.
- `test_toolkit.py` — Standard-library `unittest` suite.

## Requirements

- Python 3.11+
- Authenticated [GitHub CLI (`gh`)](https://cli.github.com/)

## Usage

```bash
# Run unit tests
python3 -m unittest discover -v

# Monitor PRs, CI checks, reviews, stale age, Analyst credits, and profile Highlights
python3 pr_monitor.py --check-credits --check-profile

# Scan ecosystems for trailing last_affected or metadata gaps
python3 advisory_finder.py --ecosystems go npm pip rust --pages 2 --max-per-eco 5

# Scan recent unreviewed advisories missing affected package metadata
python3 advisory_finder.py --patterns unreviewed_missing_affected --published 2026-12-11..2026-12-12 --pages 1 --max-per-eco 5

# Validate an OSV JSON record against its baseline before opening a PR
python3 validate_osv.py path/to/GHSA-xxxx-xxxx-xxxx.json --baseline path/to/orig.json --check-open-pr
```

## License

[MIT](LICENSE)
