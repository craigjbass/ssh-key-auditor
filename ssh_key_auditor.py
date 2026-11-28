#!/usr/bin/env python3
"""Audit a GitHub organisation's members' public SSH keys by key type.

Lists members of an org via the GitHub API, then fetches each member's public
SSH keys from https://github.com/{username}.keys, identifies each key's type
and size, and flags members holding any of the key types you ask about.

Auth: uses --token, $GITHUB_TOKEN, $GH_TOKEN, or `gh auth token` if the gh CLI
is installed. Without a token only *public* org members are visible and the
API rate limit is 60 requests/hour.
"""

import argparse
import base64
import csv
import functools
import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

API_URL = "https://api.github.com"
KEYS_URL = "https://github.com"
USER_AGENT = "ssh-key-auditor"

# Short family name for each SSH wire-format key type.
KEY_FAMILIES = {
    "ssh-rsa": "rsa",
    "ssh-dss": "dsa",
    "ssh-ed25519": "ed25519",
    "ssh-ed448": "ed448",
    "ecdsa-sha2-nistp256": "ecdsa",
    "ecdsa-sha2-nistp384": "ecdsa",
    "ecdsa-sha2-nistp521": "ecdsa",
    "sk-ssh-ed25519@openssh.com": "sk-ed25519",
    "sk-ecdsa-sha2-nistp256@openssh.com": "sk-ecdsa",
    # ML-DSA (FIPS 204), per draft-sfluhrer-ssh-mldsa. Early drafts omitted the hyphen.
    "ssh-mldsa-65": "mldsa-65",
    "ssh-mldsa65": "mldsa-65",
    "ssh-mldsa-87": "mldsa-87",
    "ssh-mldsa87": "mldsa-87",
    # Hybrid ML-DSA-44 + Ed25519, as shipped in OpenSSH.
    "ssh-mldsa44-ed25519@openssh.com": "mldsa44-ed25519",
}

FIXED_BITS = {"ed25519": 256, "sk-ed25519": 256, "ed448": 448}
CURVE_BITS = {b"nistp256": 256, b"nistp384": 384, b"nistp521": 521}

# Safety score (0-100) per key family. A member's score is their weakest key,
# since any one of their keys grants access.
# Threat model this tool scores against:
#   * Integer factoring is assumed broken, so RSA is ASSUMED-BROKEN at any key
#     size. No public attack breaks RSA of 1024 bits or more today; that rating
#     is the premise, not a demonstrated break.
#   * BROKEN is for keys known to be broken or refused by OpenSSH: DSA, and RSA
#     under 1024 bits (829-bit RSA has been factored publicly).
#   * Elliptic curves are not broken: curve keys are sound today.
#   * Post-quantum (PQC) signatures are the destination. Every classical key,
#     curves included, would fall to Shor's algorithm on a large enough
#     quantum computer, so only ML-DSA (FIPS 204) keys reach the top tier.
# Known-broken keys score below assumed-broken ones; both fail by default.
# Curve keys pass by default; --fail-below 1 fails only known-broken keys;
# --fail-below PQC_MIN_SCORE checks PQC readiness.
PASS_SCORE = 20
PQC_MIN_SCORE = 90

KEY_SCORES = {
    # Known broken.
    "dsa": ("BROKEN", 0, "1024-bit finite-field DSA; weak and removed from OpenSSH"),
    # Assumed broken by the threat model, no public break.
    "rsa": ("ASSUMED-BROKEN", 10, "integer factoring assumed broken; no public break at 1024+ bits"),
    # Classical curves: sound today, not the destination.
    "ecdsa": ("CLASSICAL", 60, "sound curve; NIST curve, leaks the key if nonces are reused"),
    "sk-ecdsa": ("CLASSICAL", 70, "sound curve; hardware-backed ECDSA"),
    "ed25519": ("CLASSICAL", 70, "sound curve; misuse-resistant Ed25519"),
    "ed448": ("CLASSICAL", 75, "sound curve; higher security level than Ed25519"),
    "sk-ed25519": ("CLASSICAL", 80, "sound curve; hardware-backed Ed25519, best key GitHub accepts"),
    # Post-quantum: the destination.
    "mldsa44-ed25519": ("PQC", 90, "hybrid ML-DSA-44 + Ed25519; safe while either half holds"),
    "mldsa-65": ("PQC", 95, "ML-DSA-65, NIST security category 3"),
    "mldsa-87": ("PQC", 100, "ML-DSA-87, NIST security category 5"),
}
UNKNOWN_SCORE = ("UNKNOWN", None, "unrecognised key type; review manually")

# RSA below this size is known broken, not only assumed broken.
RSA_MIN_BITS = 1024
SMALL_RSA_SCORE = ("BROKEN", 0, "RSA under {} bits; OpenSSH refuses it, "
                                "829-bit RSA factored publicly".format(RSA_MIN_BITS))

# Worst first. UNKNOWN sits just above the broken ratings: it can't be vouched for.
RATING_ORDER = ["BROKEN", "ASSUMED-BROKEN", "UNKNOWN", "CLASSICAL", "PQC"]


# --------------------------------------------------------------------------- #
# Key parsing
# --------------------------------------------------------------------------- #

def family_of(key_type):
    """Short family name for a wire key type; unknown types are returned as-is."""
    return KEY_FAMILIES.get(key_type, key_type)


def _read_string(blob, offset):
    if offset + 4 > len(blob):
        raise ValueError("truncated key blob")
    (length,) = struct.unpack(">I", blob[offset:offset + 4])
    start = offset + 4
    if start + length > len(blob):
        raise ValueError("truncated key blob")
    return blob[start:start + length], start + length


def key_bits(key_type, b64_blob):
    """Return the key size in bits, or None if unknown/unparseable."""
    family = family_of(key_type)
    if family in FIXED_BITS:
        return FIXED_BITS[family]
    try:
        blob = base64.b64decode(b64_blob, validate=True)
        wire_type, off = _read_string(blob, 0)
        if wire_type.decode("ascii", "replace") != key_type:
            return None
        if family in ("rsa", "dsa"):
            # rsa: e, n   dsa: p, q, g, y  -> size is n (rsa) or p (dsa)
            first, off = _read_string(blob, off)
            if family == "dsa":
                return int.from_bytes(first, "big").bit_length()
            modulus, _ = _read_string(blob, off)
            return int.from_bytes(modulus, "big").bit_length()
        if family in ("ecdsa", "sk-ecdsa"):
            curve, _ = _read_string(blob, off)
            return CURVE_BITS.get(curve)
    except Exception:
        return None
    return None


def score_key(family, bits):
    """(rating, score, reason) for a key family and size in bits (None if unknown)."""
    if family == "rsa" and bits is not None and bits < RSA_MIN_BITS:
        return SMALL_RSA_SCORE
    return KEY_SCORES.get(family, UNKNOWN_SCORE)


def parse_keys(text):
    """Parse a .keys response into a list of key dicts with type, size and safety score."""
    keys = []
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        key_type, blob = parts[0], parts[1]
        family = family_of(key_type)
        bits = key_bits(key_type, blob)
        rating, score, reason = score_key(family, bits)
        keys.append({
            "type": key_type,
            "family": family,
            "bits": bits,
            "rating": rating,
            "score": score,
            "reason": reason,
            "key_tail": blob[-12:],
        })
    return keys


def weakest(keys):
    """(rating, score) of a member's weakest key; (None, None) if they have no keys."""
    if not keys:
        return None, None
    worst = min(keys, key=lambda k: (RATING_ORDER.index(k["rating"]),
                                     k["score"] if k["score"] is not None else 0))
    return worst["rating"], worst["score"]


# --------------------------------------------------------------------------- #
# Match rules:  "rsa", "rsa:3072", "ssh-dss", "ecdsa-sha2-nistp256", ...
# --------------------------------------------------------------------------- #

def parse_rule(spec):
    """'rsa:3072' -> ('rsa', 3072); 'dsa' -> ('dsa', None)."""
    name, sep, bits = spec.rpartition(":")
    if sep and bits.isdigit():
        return name.lower(), int(bits)
    return spec.lower(), None


def key_matches(key, rules):
    """Return True if a key is flagged by any rule.

    A rule matches by family ('rsa') or exact wire type ('ssh-rsa'). With a
    minimum size ('rsa:3072') only keys smaller than that (or of unknown size)
    are flagged.
    """
    for name, min_bits in rules:
        if name in (key["family"], key["type"].lower()):
            if min_bits is None or key["bits"] is None or key["bits"] < min_bits:
                return True
    return False


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #

def resolve_token(explicit=None):
    if explicit:
        return explicit
    for var in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(var):
            return os.environ[var]
    if shutil.which("gh"):
        try:
            out = subprocess.run(
                ["gh", "auth", "token"], capture_output=True, text=True, timeout=10
            )
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        except Exception:
            pass
    return None


def http_get(url, token=None, accept=None):
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read().decode("utf-8"), resp.headers


def _next_link(headers):
    link = headers.get("Link") or ""
    for part in link.split(","):
        segs = part.split(";")
        if len(segs) >= 2 and 'rel="next"' in segs[1]:
            return segs[0].strip().strip("<>")
    return None


def list_org_members(org, token=None, api_url=API_URL, on_page=None):
    url = "{}/orgs/{}/members?per_page=100".format(api_url.rstrip("/"), org)
    members = []
    while url:
        body, headers = http_get(url, token, accept="application/vnd.github+json")
        members.extend(m["login"] for m in json.loads(body))
        url = _next_link(headers)
        if on_page:
            on_page(len(members))
    return sorted(members, key=str.lower)


RETRY_STATUSES = {429, 500, 502, 503, 504}
MAX_ATTEMPTS = 5


def _retry_delay(error, attempt):
    retry_after = error.headers.get("Retry-After") if error.headers else None
    if retry_after and retry_after.isdigit():
        return min(int(retry_after), 60)
    return min(2 ** attempt, 30)


def fetch_user_keys(username, keys_url=KEYS_URL, sleep=time.sleep, on_retry=None):
    """on_retry(username, reason, delay_seconds) is called before each retry."""
    # Deliberately unauthenticated: this is the public endpoint.
    url = "{}/{}.keys".format(keys_url.rstrip("/"), username)

    def retry(reason, delay):
        if on_retry:
            on_retry(username, reason, delay)
        sleep(delay)

    for attempt in range(MAX_ATTEMPTS):
        try:
            body, _ = http_get(url)
            return {"user": username, "keys": parse_keys(body), "error": None}
        except urllib.error.HTTPError as e:
            if e.code in RETRY_STATUSES and attempt < MAX_ATTEMPTS - 1:
                retry("HTTP {}".format(e.code), _retry_delay(e, attempt))
                continue
            return {"user": username, "keys": [], "error": "HTTP {}".format(e.code)}
        except (urllib.error.URLError, ConnectionError, TimeoutError) as e:
            # Transient network failures (resets, timeouts): back off and retry.
            if attempt < MAX_ATTEMPTS - 1:
                retry(str(getattr(e, "reason", e)), min(2 ** attempt, 30))
                continue
            return {"user": username, "keys": [], "error": str(e)}
        except Exception as e:
            return {"user": username, "keys": [], "error": str(e)}


# --------------------------------------------------------------------------- #
# Progress (stderr)
# --------------------------------------------------------------------------- #

class Progress:
    """Progress for the key-fetch phase, written to stderr.

    On a terminal: one status line redrawn in place. Otherwise (CI, redirected
    to a file): a plain line every ~10%, so logs stay readable. Notes such as
    retries are always printed on their own line. Thread-safe.
    """

    def __init__(self, stream=None, enabled=True, clock=time.monotonic):
        self.stream = stream or sys.stderr
        self.enabled = enabled
        self.tty = enabled and hasattr(self.stream, "isatty") and self.stream.isatty()
        self.clock = clock
        self.lock = threading.Lock()
        self.total = self.done = self.errors = self.retries = 0
        self.start_time = None
        self._next_log_pct = 10
        self._line_open = False

    # -- low level ----------------------------------------------------------

    def _clear_line(self):
        if self._line_open:
            self.stream.write("\r\033[K")
            self._line_open = False

    def _write_line(self, text):
        self._clear_line()
        self.stream.write(text + "\n")
        self.stream.flush()

    def _draw(self, text):
        self.stream.write("\r\033[K" + text)
        self.stream.flush()
        self._line_open = True

    # -- API ----------------------------------------------------------------

    def message(self, text):
        """Print a line now, even when progress is disabled (used for status)."""
        with self.lock:
            self._write_line(text)

    def note(self, text):
        if not self.enabled:
            return
        with self.lock:
            self._write_line(text)
            if self.tty and self.start_time is not None and self.done < self.total:
                self._draw(self._status())

    def members_page(self, count):
        if not self.enabled:
            return
        with self.lock:
            if self.tty:
                self._draw("Listing members... {}".format(count))
            # Non-TTY: single summary line comes from the caller afterwards.

    def start(self, total):
        with self.lock:
            self._clear_line()
            self.total, self.start_time = total, self.clock()

    def retry(self, user, reason, delay):
        with self.lock:
            self.retries += 1
        self.note("  retrying {} in {} ({})".format(user, _fmt_secs(delay), reason))

    def advance(self, user, error=None):
        with self.lock:
            self.done += 1
            if error:
                self.errors += 1
            if not self.enabled:
                return
            if self.tty:
                self._draw(self._status(user))
                return
            pct = 100 * self.done // self.total if self.total else 100
            if pct >= self._next_log_pct or self.done == self.total:
                self._write_line("  " + self._status())
                while self._next_log_pct <= pct:
                    self._next_log_pct += 10

    def finish(self):
        with self.lock:
            if not self.enabled or self.start_time is None:
                return
            self._clear_line()
            self._write_line("Fetched keys for {} member(s) in {}{}{}.".format(
                self.done, _fmt_secs(self.clock() - self.start_time),
                ", {} retr{}".format(self.retries, "y" if self.retries == 1 else "ies")
                if self.retries else "",
                ", {} error(s)".format(self.errors) if self.errors else ""))

    def _status(self, user=None):
        width = len(str(self.total))
        pct = 100 * self.done // self.total if self.total else 100
        parts = ["[{:>{w}}/{}] {:>3}%".format(self.done, self.total, pct, w=width)]
        elapsed = self.clock() - self.start_time
        if 0 < self.done < self.total:
            eta = elapsed / self.done * (self.total - self.done)
            parts.append("ETA " + _fmt_secs(eta))
        else:
            parts.append(_fmt_secs(elapsed))
        if self.errors:
            parts.append("{} error(s)".format(self.errors))
        if user:
            parts.append(user)
        return "  ".join(parts)


def _fmt_secs(seconds):
    seconds = max(0, int(round(seconds)))
    if seconds < 60:
        return "{}s".format(seconds)
    return "{}m{:02d}s".format(seconds // 60, seconds % 60)


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def key_label(key):
    return "{}-{}".format(key["family"], key["bits"]) if key["bits"] else key["family"]


def summarise(result, rules):
    keys = result["keys"]
    matched = [k for k in keys if key_matches(k, rules)]
    rating, score = weakest(keys)
    if result["error"]:
        status = "ERROR"
    elif matched:
        status = "MATCH"
    elif not keys:
        status = "no keys"
    else:
        status = "ok"
    return {
        "user": result["user"],
        "total_keys": len(keys),
        "score": score,
        "rating": rating,
        "keys": [key_label(k) for k in keys],
        "matched": [key_label(k) for k in matched],
        "key_details": [
            {"type": k["type"], "bits": k["bits"], "rating": k["rating"],
             "score": k["score"], "reason": k["reason"], "key_tail": k["key_tail"]}
            for k in keys
        ],
        "status": status,
        "error": result["error"],
    }


def is_failing(row, fail_below):
    """True if any of the member's scorable keys scores below the threshold.

    Checks every key rather than row["score"], which is None when the weakest
    key is UNKNOWN, so an unknown key can't hide a failing classical one.
    """
    return any(k["score"] is not None and k["score"] < fail_below
               for k in row["key_details"])


def sort_rows(rows, by):
    if by == "score":
        # Worst first; members with no scorable keys last.
        return sorted(rows, key=lambda r: (
            r["rating"] is None,
            RATING_ORDER.index(r["rating"]) if r["rating"] else 0,
            r["score"] if r["score"] is not None else 0,
            r["user"].lower(),
        ))
    return rows


def compact(labels):
    """['ed25519-256', 'rsa-2048', 'ed25519-256'] -> 'ed25519-256 x2,rsa-2048'"""
    counts = {}
    for label in labels:
        counts[label] = counts.get(label, 0) + 1
    return ",".join(l if n == 1 else "{} x{}".format(l, n) for l, n in counts.items()) or "-"


def fmt_score(score):
    return "-" if score is None else str(score)


def print_table(rows, show_matched=True, out=None):
    out = out or sys.stdout
    headers = ["USER", "KEYS", "SCORE", "RATING", "KEY TYPES"]
    if show_matched:
        headers.append("MATCHED")
    headers.append("STATUS")
    table = []
    for r in rows:
        row = [r["user"], str(r["total_keys"]), fmt_score(r["score"]),
               r["rating"] or "-", compact(r["keys"])]
        if show_matched:
            row.append(compact(r["matched"]))
        row.append(r["status"] + (" ({})".format(r["error"]) if r["error"] else ""))
        table.append(row)
    widths = [max([len(h)] + [len(row[i]) for row in table]) for i, h in enumerate(headers)]
    fmt = "  ".join("{:<%d}" % w for w in widths)
    print(fmt.format(*headers).rstrip(), file=out)
    print(fmt.format(*("-" * w for w in widths)), file=out)
    for row in table:
        print(fmt.format(*row).rstrip(), file=out)


def print_csv(rows, out=None):
    out = out or sys.stdout
    w = csv.writer(out)
    w.writerow(["user", "total_keys", "score", "rating", "keys", "matched", "status", "error"])
    for r in rows:
        w.writerow([r["user"], r["total_keys"], fmt_score(r["score"]), r["rating"] or "",
                    ";".join(r["keys"]), ";".join(r["matched"]), r["status"], r["error"] or ""])


def print_summary(rows, out=None):
    """Org-wide counts: key types with their rating, and members by weakest rating."""
    out = out or sys.stderr
    type_counts, type_rating = {}, {}
    for r in rows:
        for label, detail in zip(r["keys"], r["key_details"]):
            type_counts[label] = type_counts.get(label, 0) + 1
            type_rating[label] = "{} ({})".format(detail["rating"], fmt_score(detail["score"]))
    if type_counts:
        width = max(16, *(len(label) for label in type_counts))
        print("\nKey types across org:", file=out)
        for label, n in sorted(type_counts.items(),
                               key=lambda kv: (-kv[1], kv[0])):
            print("  {:<{w}} {:>5}  {}".format(label, n, type_rating[label], w=width), file=out)

    member_counts = {}
    for r in rows:
        if r["rating"]:
            member_counts[r["rating"]] = member_counts.get(r["rating"], 0) + 1
    if member_counts:
        print("\nMembers by weakest key:", file=out)
        for rating in RATING_ORDER:
            if rating in member_counts:
                print("  {:<16} {:>5}".format(rating, member_counts[rating]), file=out)
        no_keys = sum(1 for r in rows if r["rating"] is None and not r["error"])
        if no_keys:
            print("  {:<16} {:>5}".format("no keys", no_keys), file=out)
        print("\nPQC-ready: {} of {} member(s) with keys.".format(
            member_counts.get("PQC", 0), sum(member_counts.values())), file=out)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def scoring_help():
    lines = ["Safety scores, assuming factoring (RSA) is broken, elliptic curves are not,",
             "and post-quantum (PQC) keys are the destination",
             "(a member scores as their weakest key):"]
    rows = [("rsa <{}".format(RSA_MIN_BITS),) + SMALL_RSA_SCORE]
    rows += [(family,) + entry for family, entry in KEY_SCORES.items()]
    rows.sort(key=lambda r: (r[2], RATING_ORDER.index(r[1])))
    rows.append(("other",) + UNKNOWN_SCORE)
    for family, rating, score, reason in rows:
        lines.append("  {:<16} {:>3}  {:<14}  {}".format(
            family, fmt_score(score), rating, reason))
    return "\n".join(lines)


def build_parser():
    p = argparse.ArgumentParser(
        description="Audit a GitHub organisation's members' public SSH keys by type "
                    "and safety (via https://github.com/{username}.keys).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=scoring_help() + "\n\n"
               "-t accepts a family above or any full wire type (e.g. ssh-rsa, "
               "ecdsa-sha2-nistp256).\nAdd :BITS to only flag keys smaller than BITS, "
               "e.g. -t rsa:3072.",
    )
    p.add_argument("org", help="GitHub organisation name, e.g. 'my-org'")
    p.add_argument("-t", "--type", dest="types", action="append", default=[],
                   metavar="TYPE[:MINBITS]",
                   help="key type to flag; repeatable")
    p.add_argument("--fail-below", type=int, default=PASS_SCORE, metavar="SCORE",
                   help="exit 1 if any member has a key scoring below SCORE "
                        "(default %(default)s: BROKEN and ASSUMED-BROKEN keys fail; "
                        "1: only BROKEN keys fail; "
                        "{}: anything not PQC fails; 0 disables)".format(PQC_MIN_SCORE))
    p.add_argument("--sort", choices=["user", "score"], default="user",
                   help="sort output by username or by score, worst first (default user)")
    p.add_argument("--token", help="GitHub token (default: $GITHUB_TOKEN, $GH_TOKEN, or `gh auth token`)")
    p.add_argument("--format", choices=["table", "json", "csv"], default="table")
    p.add_argument("--matches-only", action="store_true",
                   help="only show members with -t matches, or failing --fail-below if no -t")
    p.add_argument("--api-url", default=API_URL,
                   help="GitHub API base URL (default %(default)s; GHES: https://HOST/api/v3)")
    p.add_argument("--keys-url", default=KEYS_URL,
                   help="base URL serving /{username}.keys (default %(default)s)")
    p.add_argument("-q", "--quiet", action="store_true",
                   help="no progress output on stderr (summary and errors still shown)")
    p.add_argument("--workers", type=int, default=8, help="concurrent key fetches (default 8)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    rules = [parse_rule(t) for t in args.types]

    token = resolve_token(args.token)
    if not token:
        print("warning: no GitHub token found; only public org members will be listed "
              "(60 req/hour limit).", file=sys.stderr)

    progress = Progress(enabled=not args.quiet)
    try:
        members = list_org_members(args.org, token, args.api_url,
                                   on_page=progress.members_page)
    except urllib.error.HTTPError as e:
        progress.message("error: could not list members of '{}': HTTP {} {}".format(
            args.org, e.code, e.reason))
        return 2

    progress.message("Auditing {} members of '{}'...".format(len(members), args.org))
    progress.start(len(members))

    results = [None] * len(members)
    fetch = functools.partial(fetch_user_keys, keys_url=args.keys_url,
                              on_retry=progress.retry)
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(fetch, m): i for i, m in enumerate(members)}
        for future in as_completed(futures):
            result = future.result()
            results[futures[future]] = result
            progress.advance(result["user"], result["error"])
    progress.finish()
    rows = [summarise(r, rules) for r in results]
    for r in rows:
        if r["status"] == "ok" and is_failing(r, args.fail_below):
            r["status"] = "FAIL"
        elif r["status"] == "ok" and r["rating"] == "UNKNOWN":
            r["status"] = "REVIEW"

    if args.matches_only:
        if rules:
            shown = [r for r in rows if r["status"] == "MATCH"]
        else:
            shown = [r for r in rows if is_failing(r, args.fail_below)]
    else:
        shown = rows
    shown = sort_rows(shown, args.sort)

    if args.format == "json":
        json.dump(shown, sys.stdout, indent=2)
        print()
    elif args.format == "csv":
        print_csv(shown)
    else:
        print_table(shown, show_matched=bool(rules))

    print_summary(rows)
    matched = sum(r["status"] == "MATCH" for r in rows)
    failing = sum(is_failing(r, args.fail_below) for r in rows)
    errors = sum(r["status"] == "ERROR" for r in rows)
    print("", file=sys.stderr)
    if rules:
        print("{} member(s) with matching keys.".format(matched), file=sys.stderr)
    if args.fail_below > 0:
        print("{} member(s) failing: a key scores below {}.".format(
            failing, args.fail_below), file=sys.stderr)
    print("{} error(s).".format(errors), file=sys.stderr)
    if matched or failing:
        return 1
    if errors:
        print("warning: audit incomplete; {} member(s) could not be checked.".format(errors),
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
