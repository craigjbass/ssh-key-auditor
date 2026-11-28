import base64
import io
import struct
import unittest

import ssh_key_auditor as kf

RSA_2048 = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDKSokmxbFx6shdazNcJOyoDvhLUAZchJYwdFDhZywPvUEEE+ZxK/8yTUA4ozpSDDDV4XXIQ6oYUeJWZyWWHJF7cP3c4ZYhse3Cyh4+GOLJgXEjPZKLqHf/AOqZv7JfnspOPsrtvodiKh1vRvU9+y0iinjrFeAxL6Pm2Mo2O5HYiboPbdmncs+PLaehFFp6gqG/yXz9GDvs4AAixfGU+tPJyorO6WHDnQD7Rjh62pMjY4NjpracdqRyyFtaGdY8zHb7xHs1wHtxYR63SBFDz813sZMhIvN/8TwLNlKEIgg9luUyXSNBHgoMCmMwuqR9eHN6PrXiXjvIHKUeQV/+Ia21"
ED25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGXcUWGDslAm5diLTpm2OMEkYY39IfEHknYlMMciPrnz"
ECDSA_384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBBfRJmnLwkSnYz7lz3PiNbiYn5XeLmB86fFKXtAn/S846FWIppz0BddngJZcXvOFeMRQ8yNWmhIVxnFLY+gXg/v4VyMmU0WgLnvAwQQWBPkqqeyLhzROVeLLxfihC7jEig=="


def _ssh_string(b):
    return struct.pack(">I", len(b)) + b


def _dsa_line(p_bits=1024):
    # ssh-keygen can no longer generate DSA keys, so build a blob by hand.
    p = (1 << (p_bits - 1)) | 1
    as_bytes = lambda n: n.to_bytes((n.bit_length() + 8) // 8, "big")
    blob = _ssh_string(b"ssh-dss") + b"".join(
        _ssh_string(as_bytes(n)) for n in (p, 3, 5, 7))
    return "ssh-dss " + base64.b64encode(blob).decode()


DSA_1024 = _dsa_line()


def _rsa_line(n_bits):
    n = (1 << (n_bits - 1)) | 1
    blob = _ssh_string(b"ssh-rsa") + _ssh_string(b"\x01\x00\x01") + _ssh_string(
        n.to_bytes(n_bits // 8 + 1, "big"))
    return "ssh-rsa " + base64.b64encode(blob).decode()


class ParseKeysTest(unittest.TestCase):
    def one(self, line):
        keys = kf.parse_keys(line)
        self.assertEqual(len(keys), 1)
        return keys[0]

    def test_rsa(self):
        k = self.one(RSA_2048)
        self.assertEqual((k["family"], k["bits"]), ("rsa", 2048))

    def test_ed25519(self):
        k = self.one(ED25519)
        self.assertEqual((k["family"], k["bits"]), ("ed25519", 256))

    def test_ecdsa(self):
        k = self.one(ECDSA_384)
        self.assertEqual((k["type"], k["family"], k["bits"]),
                         ("ecdsa-sha2-nistp384", "ecdsa", 384))

    def test_dsa(self):
        k = self.one(DSA_1024)
        self.assertEqual((k["family"], k["bits"]), ("dsa", 1024))

    def test_security_key_types(self):
        k = self.one("sk-ssh-ed25519@openssh.com AAAA")
        self.assertEqual((k["family"], k["bits"]), ("sk-ed25519", 256))

    def test_hybrid_mldsa(self):
        k = self.one("ssh-mldsa44-ed25519@openssh.com AAAA")
        self.assertEqual((k["family"], k["bits"]), ("mldsa44-ed25519", None))

    def test_mldsa_both_spellings(self):
        for wire, family in [("ssh-mldsa-65", "mldsa-65"), ("ssh-mldsa65", "mldsa-65"),
                             ("ssh-mldsa-87", "mldsa-87"), ("ssh-mldsa87", "mldsa-87")]:
            k = self.one(wire + " AAAA")
            self.assertEqual((k["family"], k["bits"]), (family, None))
            self.assertEqual(kf.key_label(k), family)

    def test_unknown_type_passthrough(self):
        k = self.one("ssh-future-thing AAAA")
        self.assertEqual((k["family"], k["bits"]), ("ssh-future-thing", None))

    def test_garbage_blob(self):
        self.assertIsNone(self.one("ssh-rsa notbase64!!")["bits"])
        self.assertIsNone(self.one("ssh-rsa AAAA")["bits"])

    def test_mixed_and_blank_lines(self):
        keys = kf.parse_keys("\n".join([ED25519, "", RSA_2048, "  ", ECDSA_384]))
        self.assertEqual([k["family"] for k in keys], ["ed25519", "rsa", "ecdsa"])

    def test_empty(self):
        self.assertEqual(kf.parse_keys(""), [])


class RuleTest(unittest.TestCase):
    def matches(self, line, *specs):
        return kf.key_matches(kf.parse_keys(line)[0], [kf.parse_rule(s) for s in specs])

    def test_parse_rule(self):
        self.assertEqual(kf.parse_rule("rsa:3072"), ("rsa", 3072))
        self.assertEqual(kf.parse_rule("DSA"), ("dsa", None))
        self.assertEqual(kf.parse_rule("sk-ssh-ed25519@openssh.com"),
                         ("sk-ssh-ed25519@openssh.com", None))

    def test_family_and_wire_type(self):
        self.assertTrue(self.matches(RSA_2048, "rsa"))
        self.assertTrue(self.matches(RSA_2048, "ssh-rsa"))
        self.assertTrue(self.matches(ECDSA_384, "ecdsa-sha2-nistp384"))
        self.assertFalse(self.matches(ECDSA_384, "ecdsa-sha2-nistp256"))
        self.assertFalse(self.matches(ED25519, "rsa", "dsa"))

    def test_min_bits(self):
        self.assertTrue(self.matches(RSA_2048, "rsa:3072"))
        self.assertFalse(self.matches(RSA_2048, "rsa:2048"))

    def test_no_rules_matches_nothing(self):
        self.assertFalse(self.matches(RSA_2048))


class SummaryTest(unittest.TestCase):
    def row(self, text, specs=(), error=None):
        rules = [kf.parse_rule(s) for s in specs]
        return kf.summarise({"user": "u", "keys": kf.parse_keys(text), "error": error}, rules)

    def test_status(self):
        both = RSA_2048 + "\n" + ED25519
        self.assertEqual(self.row(both, ["rsa"])["status"], "MATCH")
        self.assertEqual(self.row(both, ["rsa"])["matched"], ["rsa-2048"])
        self.assertEqual(self.row(both, ["dsa"])["status"], "ok")
        self.assertEqual(self.row(both)["status"], "ok")
        self.assertEqual(self.row("", ["rsa"])["status"], "no keys")
        self.assertEqual(self.row("", ["rsa"], "HTTP 404")["status"], "ERROR")

    def test_table_renders(self):
        out = io.StringIO()
        kf.print_table([self.row(RSA_2048, ["rsa"]), self.row(ED25519, ["rsa"])], out=out)
        self.assertIn("rsa-2048", out.getvalue())
        self.assertIn("ed25519-256", out.getvalue())


class ScoringTest(unittest.TestCase):
    def key(self, line):
        return kf.parse_keys(line)[0]

    def row(self, *lines):
        return kf.summarise({"user": "u", "keys": kf.parse_keys("\n".join(lines)),
                             "error": None}, [])

    def test_every_rsa_size_is_assumed_broken(self):
        self.assertEqual((self.key(RSA_2048)["rating"], self.key(RSA_2048)["score"]),
                         ("ASSUMED-BROKEN", 10))
        # Large RSA is still assumed broken.
        big = self.key(_rsa_line(8192))
        self.assertEqual((big["bits"], big["rating"], big["score"]),
                         (8192, "ASSUMED-BROKEN", 10))
        self.assertEqual(self.rs(_rsa_line(1024)), ("ASSUMED-BROKEN", 10))

    def test_small_rsa_is_known_broken(self):
        # Under 1024 bits: OpenSSH refuses it, and 829-bit RSA is publicly factored.
        for bits in (512, 768, 1023):
            k = self.key(_rsa_line(bits))
            self.assertEqual((k["bits"], k["rating"], k["score"]), (bits, "BROKEN", 0))

    def test_rsa_of_unknown_size_is_assumed_broken(self):
        self.assertEqual(self.rs("ssh-rsa AAAA"), ("ASSUMED-BROKEN", 10))

    def test_known_broken_scores_worse_than_assumed_broken(self):
        self.assertLess(self.key(DSA_1024)["score"], self.key(RSA_2048)["score"])
        self.assertLess(self.key(_rsa_line(768))["score"], self.key(RSA_2048)["score"])

    def test_known_broken_outranks_assumed_broken(self):
        r = self.row(RSA_2048, DSA_1024)
        self.assertEqual((r["rating"], r["score"]), ("BROKEN", 0))

    def rs(self, line):
        k = self.key(line)
        return k["rating"], k["score"]

    def test_key_scores(self):
        self.assertEqual(self.rs(DSA_1024), ("BROKEN", 0))
        self.assertEqual(self.rs(ECDSA_384), ("CLASSICAL", 60))
        self.assertEqual(self.rs(ED25519), ("CLASSICAL", 70))
        self.assertEqual(self.rs("sk-ssh-ed25519@openssh.com AAAA"), ("CLASSICAL", 80))
        self.assertEqual(self.rs("ssh-mldsa44-ed25519@openssh.com AAAA"), ("PQC", 90))
        self.assertEqual(self.rs("ssh-mldsa-65 AAAA"), ("PQC", 95))
        self.assertEqual(self.rs("ssh-mldsa-87 AAAA"), ("PQC", 100))
        unknown = self.key("ssh-future-thing AAAA")
        self.assertEqual((unknown["rating"], unknown["score"]), ("UNKNOWN", None))

    def test_threat_model(self):
        for family, (rating, score, _) in kf.KEY_SCORES.items():
            # Factoring broken: RSA (and weak DSA) never pass.
            self.assertEqual(score < kf.PASS_SCORE, family in ("rsa", "dsa"), family)
            # Curves pass but never reach PQC; every ML-DSA key does.
            is_pqc = family.startswith("mldsa")
            self.assertEqual(rating == "PQC", is_pqc, family)
            self.assertEqual(score >= kf.PQC_MIN_SCORE, is_pqc, family)

    def test_member_scored_by_weakest_key(self):
        r = self.row(ED25519, RSA_2048, "sk-ssh-ed25519@openssh.com AAAA")
        self.assertEqual((r["rating"], r["score"]), ("ASSUMED-BROKEN", 10))
        r = self.row(ED25519, ECDSA_384)
        self.assertEqual((r["rating"], r["score"]), ("CLASSICAL", 60))
        r = self.row("ssh-mldsa-87 AAAA", ED25519)  # a classical key drags PQC down
        self.assertEqual((r["rating"], r["score"]), ("CLASSICAL", 70))

    def test_unknown_outranks_good_but_not_broken(self):
        self.assertEqual(self.row(ED25519, "ssh-future-thing AAAA")["rating"], "UNKNOWN")
        self.assertEqual(self.row(RSA_2048, "ssh-future-thing AAAA")["rating"],
                         "ASSUMED-BROKEN")
        self.assertEqual(self.row(DSA_1024, "ssh-future-thing AAAA")["rating"], "BROKEN")

    def test_no_keys(self):
        r = self.row()
        self.assertEqual((r["rating"], r["score"]), (None, None))
        self.assertFalse(kf.is_failing(r, 1))

    def test_fail_below(self):
        pqc = kf.PQC_MIN_SCORE
        self.assertTrue(kf.is_failing(self.row(RSA_2048), kf.PASS_SCORE))
        self.assertFalse(kf.is_failing(self.row(ECDSA_384), kf.PASS_SCORE))
        self.assertTrue(kf.is_failing(self.row(ECDSA_384), pqc))
        self.assertTrue(kf.is_failing(self.row("sk-ssh-ed25519@openssh.com AAAA"), pqc))
        self.assertFalse(kf.is_failing(self.row("ssh-mldsa44-ed25519@openssh.com AAAA"), pqc))
        self.assertFalse(kf.is_failing(self.row(RSA_2048), 0))
        # A threshold between the two broken scores fails only known-broken keys.
        self.assertTrue(kf.is_failing(self.row(DSA_1024), 1))
        self.assertFalse(kf.is_failing(self.row(RSA_2048), 1))

    def test_unknown_key_cannot_hide_failing_key(self):
        r = self.row(ED25519, "ssh-future-thing AAAA")
        self.assertEqual((r["rating"], r["score"]), ("UNKNOWN", None))
        self.assertTrue(kf.is_failing(r, kf.PQC_MIN_SCORE))
        self.assertFalse(kf.is_failing(self.row("ssh-future-thing AAAA"), kf.PQC_MIN_SCORE))

    def test_sort_by_score_worst_first(self):
        rows = [dict(self.row(ED25519), user="a"), dict(self.row(), user="b"),
                dict(self.row(RSA_2048), user="c"), dict(self.row(ECDSA_384), user="d")]
        self.assertEqual([r["user"] for r in kf.sort_rows(rows, "score")],
                         ["c", "d", "a", "b"])


class RetryTest(unittest.TestCase):
    def setUp(self):
        self.real_get = kf.http_get

    def tearDown(self):
        kf.http_get = self.real_get

    def fake_get(self, codes):
        calls = []

        def get(url, *a, **kw):
            calls.append(url)
            code = codes.pop(0)
            if code == 200:
                return ED25519, {}
            raise kf.urllib.error.HTTPError(url, code, "x", {}, None)
        kf.http_get = get
        return calls

    def test_retries_429_then_succeeds(self):
        calls, sleeps = self.fake_get([429, 503, 200]), []
        r = kf.fetch_user_keys("u", sleep=sleeps.append)
        self.assertIsNone(r["error"])
        self.assertEqual(len(r["keys"]), 1)
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [1, 2])

    def test_gives_up_after_max_attempts(self):
        self.fake_get([429] * kf.MAX_ATTEMPTS)
        r = kf.fetch_user_keys("u", sleep=lambda s: None)
        self.assertEqual(r["error"], "HTTP 429")

    def test_connection_reset_retried(self):
        calls, sleeps = [], []

        def get(url, *a, **kw):
            calls.append(url)
            if len(calls) == 1:
                raise kf.urllib.error.URLError(ConnectionResetError(54, "reset"))
            return ED25519, {}
        kf.http_get = get
        r = kf.fetch_user_keys("u", sleep=sleeps.append)
        self.assertIsNone(r["error"])
        self.assertEqual((len(calls), sleeps), (2, [1]))

    def test_on_retry_callback(self):
        self.fake_get([429, 200])
        seen = []
        kf.fetch_user_keys("u", sleep=lambda s: None,
                           on_retry=lambda *a: seen.append(a))
        self.assertEqual(seen, [("u", "HTTP 429", 1)])

    def test_404_not_retried(self):
        calls = self.fake_get([404])
        self.assertEqual(kf.fetch_user_keys("u", sleep=lambda s: None)["error"], "HTTP 404")
        self.assertEqual(len(calls), 1)


class FakeStream(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self._tty = tty

    def isatty(self):
        return self._tty


class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class ProgressTest(unittest.TestCase):
    def make(self, tty, enabled=True):
        stream, clock = FakeStream(tty), FakeClock()
        return kf.Progress(stream, enabled=enabled, clock=clock), stream, clock

    def test_tty_redraws_one_line_with_eta(self):
        p, out, clock = self.make(tty=True)
        p.start(4)
        clock.now += 2
        p.advance("alice")
        self.assertTrue(out.getvalue().endswith("\r\033[K[1/4]  25%  ETA 6s  alice"))
        self.assertNotIn("\n", out.getvalue())

    def test_tty_note_keeps_status_line(self):
        p, out, _ = self.make(tty=True)
        p.start(2)
        p.advance("alice")
        p.retry("bob", "HTTP 429", 3)
        text = out.getvalue()
        self.assertIn("\r\033[K  retrying bob in 3s (HTTP 429)\n", text)
        self.assertTrue(text.endswith("[1/2]  50%  ETA 0s"))  # redrawn after the note

    def test_tty_finish_clears_line(self):
        p, out, clock = self.make(tty=True)
        p.start(1)
        p.advance("alice", error="HTTP 404")
        clock.now += 75
        p.finish()
        self.assertTrue(out.getvalue().endswith(
            "\r\033[KFetched keys for 1 member(s) in 1m15s, 1 error(s).\n"))

    def test_non_tty_logs_every_ten_percent(self):
        p, out, _ = self.make(tty=False)
        p.start(25)
        for i in range(25):
            p.advance("u%d" % i)
        lines = out.getvalue().splitlines()
        self.assertNotIn("\r", out.getvalue())
        self.assertEqual(len(lines), 10)
        self.assertTrue(lines[0].startswith("  [ 3/25]  12%"), lines[0])
        self.assertTrue(lines[-1].startswith("  [25/25] 100%"), lines[-1])

    def test_non_tty_small_total_logs_each(self):
        p, out, _ = self.make(tty=False)
        p.start(3)
        for u in "abc":
            p.advance(u)
        self.assertEqual(len(out.getvalue().splitlines()), 3)

    def test_disabled_prints_only_messages(self):
        for tty in (True, False):
            p, out, _ = self.make(tty=tty, enabled=False)
            p.members_page(100)
            p.message("Auditing 1 members")
            p.start(1)
            p.retry("bob", "HTTP 429", 1)
            p.advance("bob")
            p.finish()
            self.assertEqual(out.getvalue(), "Auditing 1 members\n")

    def test_retry_count_in_summary(self):
        p, out, _ = self.make(tty=False)
        p.start(1)
        p.retry("bob", "HTTP 429", 0)
        p.advance("bob")
        p.finish()
        self.assertIn("Fetched keys for 1 member(s) in 0s, 1 retry.", out.getvalue())

    def test_fmt_secs(self):
        self.assertEqual([kf._fmt_secs(x) for x in (0, 59.4, 60, 3599)],
                         ["0s", "59s", "1m00s", "59m59s"])


class CompactTest(unittest.TestCase):
    def test_compact(self):
        self.assertEqual(kf.compact(["a", "b", "a"]), "a x2,b")
        self.assertEqual(kf.compact([]), "-")


class LinkHeaderTest(unittest.TestCase):
    def test_next(self):
        h = {"Link": '<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"'}
        self.assertEqual(kf._next_link(h), "https://api.github.com/x?page=2")

    def test_none(self):
        self.assertIsNone(kf._next_link({}))


if __name__ == "__main__":
    unittest.main()
