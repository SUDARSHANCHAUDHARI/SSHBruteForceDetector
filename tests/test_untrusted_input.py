"""Attacker-controlled usernames must not forge events or break Markdown reports."""

from __future__ import annotations

import unittest

from dashboard.app import build_markdown, build_triage_markdown, md_escape
from detector.alert import format_alerts
from detector.parser import parse_auth_log
from detector.rules import build_ip_timeline, build_summary, detect_bruteforce


class UntrustedInputTests(unittest.TestCase):
    def test_username_cannot_spoof_source_ip(self) -> None:
        line = (
            "May 17 10:00:01 host sshd[1]: Failed password for invalid user x from 192.0.2.9 port 1 ssh2"
            " from 198.51.100.22 port 50122 ssh2"
        )

        (event,) = parse_auth_log(line, year=2026)

        self.assertEqual(event["ip"], "198.51.100.22")
        self.assertEqual(event["port"], 50122)

    def test_invalid_user_line_cannot_forge_failed_login(self) -> None:
        line = (
            "May 17 10:00:01 host sshd[1]: Invalid user sshd[2]: Failed password for x"
            " from 192.0.2.9 port 1 from 198.51.100.22 port 50122"
        )

        self.assertEqual(parse_auth_log(line, year=2026), [])

    def test_md_escape(self) -> None:
        self.assertEqual(md_escape("a|b[c]`d<e>&f\\g\nh"), "a\\|b\\[c\\]\\`d&lt;e&gt;&amp;f\\\\g h")

    def test_reports_escape_usernames(self) -> None:
        user = "<img src=x>`|[x](http://evil)"
        log = "\n".join(
            f"May 17 10:00:0{i} host sshd[{i}]: Failed password for invalid user {user} from 203.0.113.5 port 22{i} ssh2"
            for i in range(3)
        )
        events = parse_auth_log(log, year=2026)
        findings = detect_bruteforce(events, threshold=3)
        summary = build_summary(events, findings)
        report = build_markdown(summary, findings, format_alerts(findings))
        triage = build_triage_markdown(summary, build_ip_timeline(events), findings)

        self.assertEqual(len(events), 3)
        for text in (report, triage):
            self.assertNotIn("<img", text)
            self.assertNotIn("[x](http", text)
            self.assertIn("&lt;img src=x&gt;", text)


if __name__ == "__main__":
    unittest.main()
