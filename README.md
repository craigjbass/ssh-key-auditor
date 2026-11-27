# ssh-key-auditor

Audit the public SSH keys of every member of a GitHub organisation, scoring each
key's safety. Keys come from the public `https://github.com/{username}.keys`
endpoint. Python 3 stdlib only, no installs.

> [!NOTE]
> **Threat model.** Scores rest on three assumptions:
>
> 1. **Integer factoring is broken.** RSA is treated as broken at any key size.
> 2. **Elliptic curves are not broken.** ECDSA, Ed25519, Ed448 and the
>    hardware-backed `sk-` keys are sound today, so they pass.
> 3. **Post-quantum (PQC) is the destination.** On a large enough quantum
>    computer, every classical signature, curves included, falls to Shor's
>    algorithm, which recovers the private key from the public one. Only ML-DSA
>    (FIPS 204) keys, pure or hybrid, reach the top tier.
>
> No such quantum computer exists yet. SSH keys only authenticate, so a future
> break wouldn't expose past sessions, and OpenSSH 10 already protects sessions
> with a post-quantum key exchange. The reason to plan the move now is that
> rotating a whole org's keys takes years.

```sh
./ssh_key_auditor.py my-org                          # every member, scored; exit 1 if any key is BROKEN
./ssh_key_auditor.py my-org --sort score             # worst first
./ssh_key_auditor.py my-org --matches-only           # only failing members
./ssh_key_auditor.py my-org --fail-below 90          # PQC readiness: fail anything not PQC
./ssh_key_auditor.py my-org -t dsa -t rsa:3072       # flag specific types (see below)
./ssh_key_auditor.py my-org --format csv > audit.csv # also: --format json (includes per-key detail)
```

## Safety scores

Each key gets a score from 0 to 100. A member's score is the score of their
**weakest** key, because any one of their keys grants access.

| family            | score | rating    | GitHub | why                                                         |
|-------------------|------:|-----------|--------|-------------------------------------------------------------|
| `rsa`             |     0 | BROKEN    | yes¹   | integer factoring assumed broken; any RSA size              |
| `dsa`             |     0 | BROKEN    | no²    | 1024-bit finite-field DSA; weak and removed from OpenSSH    |
| `ecdsa`           |    60 | CLASSICAL | yes    | sound curve; NIST curve, leaks the key if nonces repeat     |
| `sk-ecdsa`        |    70 | CLASSICAL | yes    | sound curve; hardware-backed ECDSA                          |
| `ed25519`         |    70 | CLASSICAL | yes³   | sound curve; misuse-resistant Ed25519                       |
| `ed448`           |    75 | CLASSICAL | no     | sound curve; higher security level than Ed25519             |
| `sk-ed25519`      |    80 | CLASSICAL | yes    | sound curve; hardware-backed, best key GitHub accepts today |
| `mldsa44-ed25519` |    90 | PQC       | no     | hybrid ML-DSA-44 + Ed25519; safe while either half holds    |
| `mldsa-65`        |    95 | PQC       | no     | ML-DSA-65, NIST security category 3                         |
| `mldsa-87`        |   100 | PQC       | no     | ML-DSA-87, NIST security category 5                         |
| other             |     - | UNKNOWN   | -      | unrecognised type: status `REVIEW`, check by hand           |

**GitHub column**: whether github.com accepts the key type for login, as of
November 2026.

1. New RSA keys uploaded after 14 October 2026 must be at least 3072 bits. The
   SHA-1 `ssh-rsa` signature type is removed on 13 January 2027. RSA keys
   signing with SHA-2 keep working.
2. DSA keys haven't been accepted since 15 March 2022.
3. GitHub recommends Ed25519 for new keys.

GitHub's docs don't say which ECDSA curves are accepted. OpenSSH itself has no
Ed448 support. GitHub's post-quantum support covers only the key exchange, so it
accepts no PQC key type yet.

Sources: [GitHub docs: checking for existing SSH keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/checking-for-existing-ssh-keys),
[SSH changes, 2026](https://github.blog/changelog/2026-09-22-security-improvements-for-ssh),
[Git protocol security, 2021](https://github.blog/security/application-security/improving-git-protocol-security-github/),
[security keys for SSH](https://github.blog/engineering/platform-security/security-keys-supported-ssh-git-operations/).

DSA isn't factoring-based. It's marked BROKEN on its own merits.

**Two thresholds:**
- **`--fail-below 1`** (default): the gate for today. Only BROKEN keys fail.
  Any curve key passes.
- **`--fail-below 90`**: the PQC readiness check. Anything not PQC fails.
  The summary always reports progress towards it, e.g.
  `PQC-ready: 3 of 12 member(s) with keys.`

**PQC key types:**
- **Hybrid** (`ssh-mldsa44-ed25519@openssh.com`): the one OpenSSH ships today.
  Create one with `ssh-keygen -t mldsa44-ed25519`.
- **Pure ML-DSA:** recognised by the names in the IETF draft `draft-sfluhrer-ssh-mldsa`
  (`ssh-mldsa-65`, `ssh-mldsa-87`), and by the names without a hyphen from that
  draft's early revisions (`ssh-mldsa65`, `ssh-mldsa87`).
- **Labels:** ML-DSA has no key size in bits, so the label shows the parameter
  set instead (`mldsa-65`).

> [!WARNING]
> **GitHub doesn't accept PQC user keys yet.** As of November 2026, GitHub's
> post-quantum SSH support covers only the key exchange (`mlkem768x25519-sha256`),
> which protects session confidentiality, not login. Until GitHub adds ML-DSA
> keys, nobody on GitHub can be PQC-ready. The best key available is
> `sk-ssh-ed25519` (score 80).

The table is `KEY_SCORES` in `ssh_key_auditor.py`, and the thresholds are
`PASS_SCORE` and `PQC_MIN_SCORE`. Edit them to match your policy.

Each member also gets a status:

| status    | meaning                                                                       |
|-----------|-------------------------------------------------------------------------------|
| `FAIL`    | has a key scoring below `--fail-below` (default 1: BROKEN keys)               |
| `MATCH`   | has a key matching a `-t` rule                                                |
| `REVIEW`  | has a key of an unrecognised type and nothing failing                         |
| `ok`      | none of the above                                                             |
| `no keys` | no public SSH keys                                                            |
| `ERROR`   | keys couldn't be fetched (e.g. HTTP 404)                                      |

## Type rules (`-t`)

`-t` takes a family name from the table above or an exact SSH wire type
(e.g. `ssh-rsa`, `ecdsa-sha2-nistp256`), and you can repeat it. Adding
`:BITS` flags only keys smaller than BITS, e.g. `rsa:3072`. `ecdsa` does not
match the hardware-backed `sk-ecdsa`; add `-t sk-ecdsa` for those.

## Auth

Listing members uses the GitHub API. The token comes from `--token`,
`$GITHUB_TOKEN`, `$GH_TOKEN`, or `gh auth token`. It is sent only to the API,
never to the `.keys` endpoint. Without a token, or if you're not a member of
the org, only **public** members are listed.

For GitHub Enterprise Server, use `--api-url https://HOST/api/v3 --keys-url https://HOST`.

Requests that get HTTP 429 or 5xx, or a connection reset or timeout, are
retried with backoff. `Retry-After` is honoured.

## Progress

Progress goes to stderr, so it never mixes with table/CSV/JSON on stdout.

- **Terminal:** one live line, redrawn in place:
  `[ 37/222]  16%  ETA 12s  some-user`
- **Pipe or file (CI logs):** a plain line about every 10%.
- **Retries** (rate limits, resets) are always printed on their own line, e.g.
  `retrying bob in 4s (HTTP 429)`.
- **End of fetching:** one summary line, e.g.
  `Fetched keys for 222 member(s) in 41s, 3 retries.`

`-q/--quiet` turns progress off. The final summary and errors still print.

## Exit code

| code | meaning                                                                  |
|------|--------------------------------------------------------------------------|
| `0`  | all members pass                                                         |
| `1`  | a member has a key below `--fail-below` (default: any BROKEN key) or matched a `-t` rule |
| `2`  | audit incomplete: couldn't list members, or some members' keys couldn't be fetched |

## Tests

```sh
python3 -m unittest discover -v
```

The tests never touch github.com. `tests/fake_github.py` is a local HTTP server
that replays the fixtures in `tests/fixtures/acme/`: org member pages in the
GitHub API's response format (with `Link` pagination), and one `.keys` file per
user. The fixtures cover every key type, a member with no keys, a missing user
(404), an unrecognised key type, and a user whose first request gets HTTP 429.

To try the CLI against the fake server by hand:

```sh
python3 tests/fake_github.py   # prints the URL and the command to run
```
