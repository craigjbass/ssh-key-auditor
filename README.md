# ssh-key-auditor

Audit the public SSH keys of every member of a GitHub organisation, scoring each
key's safety. Keys come from the public `https://github.com/{username}.keys`
endpoint. Python 3 stdlib only, no installs.

```sh
./ssh_key_auditor.py my-org                          # every member, scored; exit 1 if any BROKEN key
./ssh_key_auditor.py my-org --sort score             # worst first
./ssh_key_auditor.py my-org --matches-only           # only failing members
./ssh_key_auditor.py my-org --fail-below 70          # also fail ECDSA
./ssh_key_auditor.py my-org -t dsa -t rsa:3072       # flag specific types (see below)
./ssh_key_auditor.py my-org --format csv > audit.csv # also: --format json (includes per-key detail)
```

## Safety scores

Each key gets a score from 0 to 100. A member's score is the score of their
**weakest** key, because any one of their keys grants access.

| family       | score | rating     | why                                                      |
|--------------|------:|------------|----------------------------------------------------------|
| `rsa`        |     0 | BROKEN     | RSA is treated as broken at any size                     |
| `dsa`        |     0 | BROKEN     | limited to 1024 bits, removed from OpenSSH               |
| `ecdsa`      |    60 | ACCEPTABLE | NIST curve; signatures leak the key if nonces are reused |
| `ed25519`    |    80 | STRONG     | modern, misuse-resistant                                 |
| `ed448`      |    85 | STRONG     | modern, higher security level than Ed25519               |
| `sk-ecdsa`   |    85 | STRONG     | hardware-backed; private key never leaves the device     |
| `mldsa-65`   |    90 | STRONG     | post-quantum ML-DSA (FIPS 204), NIST category 3          |
| `mldsa-87`   |    95 | STRONG     | post-quantum ML-DSA (FIPS 204), NIST category 5          |
| `sk-ed25519` |   100 | BEST       | hardware-backed Ed25519                                  |

ML-DSA keys are recognised by the names in the IETF draft
`draft-sfluhrer-ssh-mldsa` (`ssh-mldsa-65`, `ssh-mldsa-87`), and by the
unhyphenated names from early revisions of that draft (`ssh-mldsa65`, `ssh-mldsa87`).
ML-DSA has no key size in bits, so the label shows the parameter set instead (`mldsa-65`).
| other        |     - | UNKNOWN    | unrecognised type: status `REVIEW`, check by hand        |

The table is `KEY_SCORES` in `ssh_key_auditor.py`. Edit it to match your policy.

Each member also gets a status:

| status    | meaning                                                         |
|-----------|-----------------------------------------------------------------|
| `FAIL`    | weakest key scores below `--fail-below` (default 1, i.e. BROKEN) |
| `MATCH`   | has a key matching a `-t` rule                                  |
| `REVIEW`  | has a key of an unrecognised type                               |
| `ok`      | none of the above                                               |
| `no keys` | no public SSH keys                                              |
| `ERROR`   | keys couldn't be fetched (e.g. HTTP 404)                        |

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
| `1`  | a member failed `--fail-below` or matched a `-t` rule                    |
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
