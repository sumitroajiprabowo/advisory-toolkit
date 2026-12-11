"""Unit tests for advisory-toolkit."""

from __future__ import annotations

import unittest

from advisory_finder import detect_unreviewed_missing_affected
from osv_utils import (
    extract_github_repo,
    find_newer_tags_same_major,
    parse_semver,
)
from pr_monitor import (
    parse_profile_highlights,
    summarize_checks,
    summarize_copilot_review,
)
from validate_osv import validate_osv_record


class TestAdvisoryToolkit(unittest.TestCase):
    def test_detect_unreviewed_missing_affected(self) -> None:
        adv = {
            "ghsa_id": "GHSA-w76r-grxx-q5xx",
            "cve_id": "CVE-2026-150443",
            "severity": "critical",
            "published_at": "2026-12-11T21:32:55Z",
            "summary": "tedious from 1.3.0 before 20.4.2 contains an SQL injection",
            "vulnerabilities": [],
            "references": [
                "https://github.com/tediousjs/tedious/commit/5eac2cb12cb63bea4cbca5d9ec9c6cfc6cccf8d9"
            ],
            "html_url": "https://github.com/advisories/GHSA-w76r-grxx-q5xx",
        }
        import advisory_finder

        orig = advisory_finder.has_open_pr
        advisory_finder.has_open_pr = lambda _: False
        try:
            hit = detect_unreviewed_missing_affected(adv)
        finally:
            advisory_finder.has_open_pr = orig
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["repo"], "tediousjs/tedious")
        self.assertEqual(hit["inferred_introduced"], "1.3.0")
        self.assertEqual(hit["inferred_fixed"], "20.4.2")
        self.assertIsNone(
            detect_unreviewed_missing_affected({**adv, "vulnerabilities": [{}]})
        )
    def test_parse_semver(self) -> None:
        self.assertEqual(parse_semver("v1.4.8"), (1, 4, 8, ""))
        self.assertEqual(parse_semver("2.0.1-rc1"), (2, 0, 1, "rc1"))
        self.assertIsNone(parse_semver("not-a-version"))

    def test_find_newer_tags_respects_registry(self) -> None:
        tags = ["3.38.1", "v3.39.0", "v3.40.0"]
        matched, newer = find_newer_tags_same_major(
            tags, "3.38.1", published_versions={"3.38.1"}
        )
        self.assertEqual(matched, "3.38.1")
        self.assertEqual(newer, [])

        matched2, newer2 = find_newer_tags_same_major(
            ["v2.0.0", "v2.0.1", "v3.0.0"], "2.0.0"
        )
        self.assertEqual(matched2, "v2.0.0")
        self.assertEqual(newer2, ["v2.0.1"])

    def test_extract_github_repo(self) -> None:
        self.assertEqual(
            extract_github_repo({}, "github.com/pion/stun/v2"),
            "pion/stun",
        )
        self.assertEqual(
            extract_github_repo(
                {"references": ["https://github.com/open-webui/open-webui"]},
                "open-webui",
            ),
            "open-webui/open-webui",
        )

    def test_validate_osv_record_guards_modified_and_credits(self) -> None:
        base = {
            "schema_version": "1.4.0",
            "id": "GHSA-34rh-wp3j-6cxc",
            "modified": "2026-07-01T00:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "Go", "name": "github.com/pion/stun/v2"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"last_affected": "2.0.0"}],
                        }
                    ],
                }
            ],
            "references": [],
        }
        valid = json_clone(base)
        valid["affected"][0]["ranges"][0]["events"][1] = {"last_affected": "2.0.1"}
        self.assertEqual(validate_osv_record(valid, baseline=base), [])

        bad = json_clone(valid)
        bad["modified"] = "2026-07-02T00:00:00Z"
        bad["credits"] = [{"name": "someone", "type": "ANALYST"}]
        errs = validate_osv_record(bad, baseline=base)
        self.assertEqual(len(errs), 2)

    def test_summarize_checks(self) -> None:
        rollup = [
            {"conclusion": "SUCCESS"},
            {"conclusion": "SUCCESS"},
        ]
        self.assertEqual(summarize_checks(rollup), "2/2 ok")

    def test_summarize_copilot_review(self) -> None:
        self.assertEqual(summarize_copilot_review([]), "none")
        self.assertEqual(
            summarize_copilot_review(
                [{"author": {"login": "copilot-pull-request-reviewer"}, "body": "### 🟢 Approval recommended"}]
            ),
            "approval_recommended",
        )
        self.assertEqual(
            summarize_copilot_review(
                [{"author": {"login": "copilot-pull-request-reviewer"}, "body": "### 🟡 Changes recommended"}]
            ),
            "changes_recommended",
        )
        self.assertEqual(
            summarize_copilot_review(
                [{"author": {"login": "copilot-pull-request-reviewer"}, "body": "### 🔵 Needs a closer look"}]
            ),
            "needs_closer_look",
        )

    def test_parse_profile_highlights(self) -> None:
        html = (
            '<h2 class="h4 mb-2">Highlights</h2><ul class="list-style-none">'
            '<li><a href="#">Developer Program Member</a></li>'
            '<li><span>Pro</span></li>'
            '<li><span>GitHub Security Advisory contributor</span></li>'
            "</ul>"
            '<img src="https://github.githubassets.com/assets/galaxy-brain-gold-abc.png" />'
            '<span class="Label achievement-tier-label">x4</span>'
        )
        parsed = parse_profile_highlights(html)
        self.assertTrue(parsed["has_advisory_highlight"])
        self.assertEqual(parsed["galaxy_brain"], "gold (x4)")
        self.assertEqual(len(parsed["highlights"]), 3)

    def test_detect_unreviewed_enriches_repo_advisory(self) -> None:
        import advisory_finder

        adv = {
            "ghsa_id": "GHSA-rj7v-7prw-7x7r",
            "cve_id": "CVE-2026-150350",
            "severity": "critical",
            "published_at": "2026-12-11T21:32:49Z",
            "summary": "Incus before 7.7.0 contains an authorization bypass",
            "vulnerabilities": [],
            "references": ["https://github.com/lxc/incus/security/advisories/GHSA-hm9p-jjr8-3jp8"],
            "html_url": "https://github.com/advisories/GHSA-rj7v-7prw-7x7r",
        }
        orig_pr = advisory_finder.has_open_pr
        orig_fetch = advisory_finder.fetch_repo_security_advisory
        advisory_finder.has_open_pr = lambda _: False
        advisory_finder.fetch_repo_security_advisory = lambda repo, gid: {
            "vulnerabilities": [
                {
                    "package": {"ecosystem": "go", "name": "github.com/lxc/incus/v7/cmd/incusd"},
                    "vulnerable_version_range": "< v7.7.0",
                    "patched_versions": ">= v7.7.0",
                }
            ]
        }
        try:
            hit = detect_unreviewed_missing_affected(adv)
        finally:
            advisory_finder.has_open_pr = orig_pr
            advisory_finder.fetch_repo_security_advisory = orig_fetch
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(len(hit["repo_advisory_vulnerabilities"]), 1)
        self.assertEqual(
            hit["repo_advisory_vulnerabilities"][0]["package"],
            "github.com/lxc/incus/v7/cmd/incusd",
        )


def json_clone(obj: dict) -> dict:
    import json

    return json.loads(json.dumps(obj))


if __name__ == "__main__":
    unittest.main()
