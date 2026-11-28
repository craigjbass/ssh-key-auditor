# ssh-key-auditor

This tool checks the public SSH keys of all members of a GitHub organisation.
It gives each key a safety score. The tool gets the keys from the public
endpoint `https://github.com/{username}.keys`. The tool uses only the Python 3
standard library. You do not need to install other software.

> [!NOTE]
> The scores use these three conditions:
>
> 1. **Integer factoring is broken.** Thus, RSA keys of all sizes are not safe.
>    This is an assumption. Thus, these RSA keys get the rating ASSUMED-BROKEN.
> 2. **Elliptic curves are not broken.** ECDSA, Ed25519, Ed448 and the hardware
>    `sk-` keys are safe now. These keys pass.
> 3. **Post-quantum (PQC) keys are the final step.** A large quantum computer
>    can break all classical signature keys. This is also true for elliptic
>    curve keys. Only ML-DSA (FIPS 204) keys get the highest scores.
>
> A quantum computer of this size does not exist now. SSH keys are only for
> authentication. Thus, a break in the future does not show the data of past
> sessions. OpenSSH 10 uses a post-quantum key exchange to keep sessions safe.
> But it takes many years to replace all the keys of an organisation. Thus,
> start the change now.

```sh
./ssh_key_auditor.py my-org                          # Score all members. Exit code 1 if a key is BROKEN or ASSUMED-BROKEN.
./ssh_key_auditor.py my-org --sort score             # Show the worst members first.
./ssh_key_auditor.py my-org --matches-only           # Show only the members that fail.
./ssh_key_auditor.py my-org --fail-below 90          # PQC readiness: all keys that are not PQC fail.
./ssh_key_auditor.py my-org -t dsa -t rsa:3072       # Find keys of specified types (refer to "Type rules").
./ssh_key_auditor.py my-org --format csv > audit.csv # Write CSV. Use --format json to get the data for each key.
```

## Safety scores

Each key gets a score from 0 to 100. The score of a member is the score of
their weakest key. This is because each key of a member gives access.

| family            | score | rating         | GitHub | reason                                                        |
|-------------------|------:|----------------|--------|---------------------------------------------------------------|
| `rsa` < 1024 bits |     0 | BROKEN         | no     | OpenSSH does not accept it. 829-bit RSA was factored.         |
| `dsa`             |     0 | BROKEN         | no²    | 1024-bit DSA is weak. OpenSSH removed it.                     |
| `rsa`             |    10 | ASSUMED-BROKEN | yes¹   | Factoring is assumed broken. No public break at 1024+ bits.   |
| `ecdsa`           |    60 | CLASSICAL      | yes    | Safe curve. A repeated nonce shows the private key.           |
| `sk-ecdsa`        |    70 | CLASSICAL      | yes    | Safe curve. The private key stays in hardware.                |
| `ed25519`         |    70 | CLASSICAL      | yes³   | Safe curve. Ed25519 has protection against incorrect use.     |
| `ed448`           |    75 | CLASSICAL      | no     | Safe curve. The security level is higher than Ed25519.        |
| `sk-ed25519`      |    80 | CLASSICAL      | yes    | Safe curve in hardware. The best key that GitHub accepts now. |
| `mldsa44-ed25519` |    90 | PQC            | no     | ML-DSA-44 and Ed25519 together. Safe if one of the two holds. |
| `mldsa-65`        |    95 | PQC            | no     | ML-DSA-65. NIST security category 3.                          |
| `mldsa-87`        |   100 | PQC            | no     | ML-DSA-87. NIST security category 5.                          |
| other             |     - | UNKNOWN        | -      | Unknown key type. The status is `REVIEW`. Do a manual check.  |

The GitHub column shows if github.com accepts the key type for login. This
information is correct at November 2026.

1. New RSA keys must have a minimum of 3072 bits. This rule started on
   14 October 2026. On 13 January 2027, GitHub will remove the SHA-1 `ssh-rsa`
   signature type. RSA keys with SHA-2 signatures will continue to operate.
2. GitHub stopped DSA keys on 15 March 2022.
3. GitHub tells users to use Ed25519 for new keys.

The GitHub documents do not tell which ECDSA curves GitHub accepts. OpenSSH
does not accept Ed448. The post-quantum function of GitHub is only for the key
exchange. Thus, GitHub does not accept PQC keys now.

Sources: [GitHub docs: checking for existing SSH keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/checking-for-existing-ssh-keys),
[SSH changes, 2026](https://github.blog/changelog/2026-09-22-security-improvements-for-ssh),
[Git protocol security, 2021](https://github.blog/security/application-security/improving-git-protocol-security-github/),
[security keys for SSH](https://github.blog/engineering/platform-security/security-keys-supported-ssh-git-operations/).

There are two broken ratings:

- **BROKEN:** The key is known to be weak, or OpenSSH does not accept it. This
  is true for DSA and for RSA keys that are smaller than 1024 bits.
- **ASSUMED-BROKEN:** There is no public attack on the key. The tool gives
  this rating because of the threat model. This is true for RSA keys of 1024
  bits or more.

BROKEN keys have a score of 0. ASSUMED-BROKEN keys have a score of 10. Thus,
BROKEN keys are worse. The two ratings fail the default check.

> [!NOTE]
> ECDSA keys in a Secure Enclave are as safe as Ed25519 keys. An example is a
> key from [Secretive](https://github.com/maxgoedjen/secretive) on a Mac. The
> Secure Enclave makes the nonce for each signature in hardware. Software ECDSA
> keys with bad nonce generation are not safe. A repeated or weak nonce shows
> the private key. The public key does not show where the private key is. Thus,
> the tool gives all ECDSA keys a score of 60.

**Thresholds:**

- **`--fail-below 20`** (default): Use this check now. BROKEN and
  ASSUMED-BROKEN keys fail. All curve keys pass.
- **`--fail-below 1`**: Only BROKEN keys fail. RSA keys of 1024 bits or more
  pass.
- **`--fail-below 90`**: Use this check for PQC readiness. All keys that are
  not PQC fail.

The summary always shows the PQC progress. Example:
`PQC-ready: 3 of 12 member(s) with keys.`

**PQC key types:**

- **Hybrid** (`ssh-mldsa44-ed25519@openssh.com`): OpenSSH has this key type
  now. To make a key, use `ssh-keygen -t mldsa44-ed25519`.
- **Pure ML-DSA:** The tool knows the names from the IETF draft
  `draft-sfluhrer-ssh-mldsa` (`ssh-mldsa-65`, `ssh-mldsa-87`). The tool also
  knows the older names without a hyphen (`ssh-mldsa65`, `ssh-mldsa87`).
- **Labels:** ML-DSA keys do not have a size in bits. Thus, the label shows
  the parameter set. Example: `mldsa-65`.

> [!WARNING]
> Do not plan to use PQC keys on GitHub now. GitHub does not accept PQC keys
> for login. The post-quantum function of GitHub is only for the key exchange
> (`mlkem768x25519-sha256`). This keeps the session data safe, but not the
> login. Thus, no GitHub member can be PQC-ready now. The best key that GitHub
> accepts is `sk-ssh-ed25519` (score 80).

To change the scores, edit `KEY_SCORES` in `ssh_key_auditor.py`. To change the
thresholds, edit `PASS_SCORE` and `PQC_MIN_SCORE`.

Each member also gets a status:

| status    | meaning                                                          |
|-----------|------------------------------------------------------------------|
| `FAIL`    | A key has a score less than `--fail-below` (default 20).         |
| `MATCH`   | A key has a type from a `-t` rule.                               |
| `REVIEW`  | A key has an unknown type, and no key fails.                     |
| `ok`      | None of the above conditions.                                    |
| `no keys` | The member has no public SSH keys.                               |
| `ERROR`   | The tool cannot get the keys. Example: HTTP 404.                 |

## Type rules (`-t`)

Use `-t` to find keys of a type. Give a family name from the table, or a full
SSH key type. Example: `ssh-rsa`. You can use `-t` more than one time.

To find only keys that are smaller than a size, add `:BITS`. Example:
`rsa:3072`.

The `ecdsa` rule does not find the hardware `sk-ecdsa` keys. To find these
keys, add `-t sk-ecdsa`.

## Authentication

The tool uses the GitHub API to get the list of members. The tool gets the
token from the first of these sources that has a value:

1. `--token`
2. `$GITHUB_TOKEN`
3. `$GH_TOKEN`
4. `gh auth token`

The tool sends the token only to the API. The tool does not send the token to
the `.keys` endpoint.

If you do not have a token, the tool shows only the **public** members. This is
also true if you are not a member of the organisation.

For GitHub Enterprise Server, use
`--api-url https://HOST/api/v3 --keys-url https://HOST`.

If a request gets HTTP 429, HTTP 5xx, a connection reset or a timeout, the tool
tries again. The time between tries increases each time. If the server sends a
`Retry-After` header, the tool uses that time.

## Progress

The tool writes progress to stderr. Thus, progress does not mix with the table,
CSV or JSON on stdout.

- **Terminal:** The tool shows one line and updates it. Example:
  `[ 37/222]  16%  ETA 12s  some-user`
- **Pipe or file (for example, CI logs):** The tool writes one line at
  approximately each 10%.
- **Retries:** The tool always writes each retry on a new line. Example:
  `retrying bob in 4s (HTTP 429)`
- **End:** The tool writes one summary line. Example:
  `Fetched keys for 222 member(s) in 41s, 3 retries.`

To stop the progress output, use `-q` or `--quiet`. The tool continues to show
the final summary and the errors.

## Exit code

| code | meaning                                                                    |
|------|----------------------------------------------------------------------------|
| `0`  | All members pass.                                                          |
| `1`  | A key has a score less than `--fail-below`, or a key has a `-t` type.      |
| `2`  | The audit is not complete. The tool cannot get the members or some keys.   |

## Tests

To run the tests, use this command:

```sh
python3 -m unittest discover -v
```

The tests do not connect to github.com. `tests/fake_github.py` is a local HTTP
server. It sends the data in `tests/fixtures/acme/`:

- Pages of organisation members in the GitHub API format, with `Link` pagination.
- One `.keys` file for each user.

The data contains:

- All key types.
- A member with no keys.
- A user that does not exist (HTTP 404).
- A key of an unknown type.
- A user whose first request gets HTTP 429.

To use the tool with the fake server, start the server:

```sh
python3 tests/fake_github.py   # Shows the URL and the command to use.
```
