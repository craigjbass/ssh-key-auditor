"""End-to-end tests: run the CLI against a local fake GitHub (tests/fake_github.py)
replaying the fixtures in tests/fixtures/acme. No network access."""

import contextlib
import csv
import io
import json
import unittest

import ssh_key_auditor
from tests.fake_github import FakeGitHub

EXPECTED = {
    # Default --fail-below 20: BROKEN and ASSUMED-BROKEN keys fail.
    # user:    (rating,            score, status)
    "alice":   ("CLASSICAL",  70,    "ok"),       # ed25519
    "bob":     ("ASSUMED-BROKEN", 10, "FAIL"),     # rsa-4096 + ed25519: RSA assumed broken at any size
    "carol":   ("ASSUMED-BROKEN", 10, "FAIL"),     # rsa-2048
    "dave":    ("BROKEN",     0,     "FAIL"),     # dsa-1024
    "erin":    ("CLASSICAL",  60,    "ok"),       # ecdsa-256 + ecdsa-384
    "frank":   ("CLASSICAL",  80,    "ok"),       # sk-ed25519
    "grace":   ("CLASSICAL",  70,    "ok"),       # sk-ecdsa (70) + ed25519 (70)
    "heidi":   (None,         None,  "no keys"),
    "ivan":    ("UNKNOWN",    None,  "REVIEW"),   # unrecognised type + passing ed25519
    "judy":    (None,         None,  "ERROR"),    # .keys 404s
    "mallory": ("CLASSICAL",  60,    "ok"),       # ecdsa-521, served after one 429
    "oscar":   ("PQC",        95,    "ok"),       # ssh-mldsa-65
    "peggy":   ("PQC",        100,   "ok"),       # ssh-mldsa87 (early-draft spelling)
    "trent":   ("PQC",        90,    "ok"),       # hybrid mldsa44-ed25519 from ssh-keygen
}


class CliAgainstFakeGitHub(unittest.TestCase):
    def setUp(self):
        self.gh = FakeGitHub().start()
        self.addCleanup(self.gh.stop)

    def run_cli(self, *args, org="acme"):
        out, err = io.StringIO(), io.StringIO()
        argv = [org, "--api-url", self.gh.url, "--keys-url", self.gh.url,
                "--token", "test-token", *args]
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ssh_key_auditor.main(argv)
        return code, out.getvalue(), err.getvalue()

    def run_json(self, *args):
        code, out, err = self.run_cli("--format", "json", *args)
        return code, {r["user"]: r for r in json.loads(out)}, err

    # --- scoring --------------------------------------------------------- #

    def test_every_member_scored(self):
        code, rows, err = self.run_json()
        self.assertEqual(code, 1)  # broken keys present
        got = {u: (r["rating"], r["score"], r["status"]) for u, r in rows.items()}
        self.assertEqual(got, EXPECTED)

    def test_key_details(self):
        _, rows, _ = self.run_json()
        self.assertEqual(rows["bob"]["keys"], ["rsa-4096", "ed25519-256"])
        self.assertEqual(rows["erin"]["keys"], ["ecdsa-256", "ecdsa-384"])
        self.assertEqual(rows["dave"]["keys"], ["dsa-1024"])
        self.assertEqual(rows["grace"]["keys"], ["sk-ecdsa-256", "ed25519-256"])
        self.assertEqual(rows["ivan"]["key_details"][0]["type"], "ssh-futuresig@example.com")
        self.assertEqual(rows["judy"]["error"], "HTTP 404")
        self.assertEqual(rows["oscar"]["keys"], ["mldsa-65"])
        self.assertEqual(rows["peggy"]["keys"], ["mldsa-87"])
        self.assertEqual(rows["peggy"]["key_details"][0]["type"], "ssh-mldsa87")
        self.assertEqual(rows["trent"]["keys"], ["mldsa44-ed25519"])

    def test_progress_on_stderr(self):
        _, out, err = self.run_cli()
        self.assertIn("retrying mallory in 0s (HTTP 429)", err)
        self.assertRegex(err, r"\[14/14\] 100%")
        self.assertIn("Fetched keys for 14 member(s) in 0s, 1 retry, 1 error(s).", err)
        self.assertNotIn("\r", err)       # captured stderr is not a TTY
        self.assertNotIn("retrying", out)  # progress never pollutes stdout

    def test_quiet_hides_progress(self):
        _, _, err = self.run_cli("--quiet")
        self.assertNotIn("retrying", err)
        self.assertNotIn("Fetched keys", err)
        self.assertNotRegex(err, r"\[\s*\d+/14\]")
        self.assertIn("Auditing 14 members of 'acme'", err)
        self.assertIn("3 member(s) failing", err)

    def test_results_keep_member_order(self):
        _, out, _ = self.run_cli("--format", "csv")
        users = [line.split(",")[0] for line in out.splitlines()[1:]]
        self.assertEqual(users, sorted(EXPECTED))

    def test_summary_on_stderr(self):
        _, _, err = self.run_cli()
        self.assertIn("Auditing 14 members of 'acme'", err)
        self.assertRegex(err, r"\n  BROKEN\s+1\n")
        self.assertRegex(err, r"ASSUMED-BROKEN\s+2\n")
        self.assertRegex(err, r"CLASSICAL\s+5\n")
        self.assertRegex(err, r"PQC\s+3\n")
        self.assertRegex(err, r"no keys\s+1\n")
        self.assertIn("3 member(s) failing: a key scores below 20.", err)
        self.assertIn("PQC-ready: 3 of 12 member(s) with keys.", err)
        self.assertIn("1 error(s).", err)

    # --- HTTP behaviour -------------------------------------------------- #

    def test_follows_member_pagination(self):
        self.run_cli()
        pages = self.gh.requests_to(r"^/orgs/acme/members")
        self.assertEqual([p for p, _ in pages], [
            "/orgs/acme/members?per_page=100",
            "/orgs/acme/members?per_page=100&page=2",
        ])

    def test_token_only_sent_to_api(self):
        self.run_cli()
        for _, headers in self.gh.requests_to(r"^/orgs/"):
            self.assertEqual(headers.get("Authorization"), "Bearer test-token")
        key_requests = self.gh.requests_to(r"\.keys$")
        self.assertEqual(len({p for p, _ in key_requests}), 14)
        for _, headers in key_requests:
            self.assertNotIn("Authorization", headers)

    def test_retries_after_429(self):
        self.run_cli()
        self.assertEqual(len(self.gh.requests_to(r"^/mallory\.keys$")), 2)

    def test_unknown_org(self):
        code, out, err = self.run_cli(org="no-such-org")
        self.assertEqual(code, 2)
        self.assertIn("could not list members of 'no-such-org': HTTP 404", err)

    # --- exit codes ------------------------------------------------------ #

    def test_incomplete_audit_is_not_a_pass(self):
        # Nothing fails the threshold, but judy couldn't be checked.
        code, _, err = self.run_cli("--fail-below", "0")
        self.assertEqual(code, 2)
        self.assertIn("audit incomplete; 1 member(s) could not be checked", err)

    def test_default_fails_only_broken(self):
        code, rows, _ = self.run_json("--matches-only")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(rows), ["bob", "carol", "dave"])

    def test_known_broken_only_threshold(self):
        code, rows, _ = self.run_json("--fail-below", "1", "--matches-only")
        self.assertEqual(code, 1)
        self.assertEqual(sorted(rows), ["dave"])

    def test_pqc_readiness_threshold(self):
        code, rows, _ = self.run_json("--fail-below", "90")
        self.assertEqual(code, 1)
        failing = sorted(u for u, r in rows.items() if r["status"] == "FAIL")
        self.assertEqual(failing, ["alice", "bob", "carol", "dave", "erin", "frank",
                                   "grace", "ivan", "mallory"])

    # --- type rules ------------------------------------------------------ #

    def test_type_rule_matches_only(self):
        _, rows, _ = self.run_json("-t", "ecdsa", "--matches-only")
        self.assertEqual(sorted(rows), ["erin", "mallory"])  # sk-ecdsa is a separate family
        self.assertEqual(rows["erin"]["matched"], ["ecdsa-256", "ecdsa-384"])

    def test_type_rule_with_min_bits(self):
        _, rows, _ = self.run_json("-t", "rsa:4096", "--matches-only")
        self.assertEqual(sorted(rows), ["carol"])

    # --- output formats -------------------------------------------------- #

    def test_table_sorted_by_score(self):
        _, out, _ = self.run_cli("--sort", "score")
        users = [line.split()[0] for line in out.splitlines()[2:]]
        self.assertEqual(users, ["dave", "bob", "carol", "ivan", "erin", "mallory",
                                 "alice", "grace", "frank", "trent", "oscar",
                                 "peggy", "heidi", "judy"])
        self.assertIn("ERROR (HTTP 404)", out)

    def test_csv(self):
        _, out, _ = self.run_cli("--format", "csv")
        rows = {r["user"]: r for r in csv.DictReader(io.StringIO(out))}
        self.assertEqual(len(rows), 14)
        self.assertEqual((rows["bob"]["score"], rows["bob"]["rating"]), ("10", "ASSUMED-BROKEN"))
        self.assertEqual(rows["bob"]["keys"], "rsa-4096;ed25519-256")


if __name__ == "__main__":
    unittest.main()
