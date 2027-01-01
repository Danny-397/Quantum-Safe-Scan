# Scan results on five well-known projects

QuantumSafe 0.4.11 was run on five open-source projects on 1 January 2027, and
openssh-portable of its HIGH findings were checked by reading the code. **78 were correct,
4 were false positives and 3 were unclear.**

A finding here is not a vulnerability report. These projects use RSA and elliptic
curves because today's standards require them. Nothing in the findings we
checked looked exploitable today. This was a check of the scanner, not a security audit of
the projects.

| Project | Commit | Score | All findings | HIGH, outside tests | Checked | Correct | False positive | Unclear |
|---|---|--:|--:|--:|--:|--:|--:|--:|
| [requests](https://github.com/psf/requests) | [`c184a0a`](https://github.com/psf/requests/tree/c184a0aa7339f34552864ca8adcd1b9b5191e9ea) | 91 | 7 | 5 | 5 | 4 | 0 | 1 |
| [paramiko](https://github.com/paramiko/paramiko) | [`e930732`](https://github.com/paramiko/paramiko/tree/e93073265bd7d3347ccf9f04fc1d37708edf5ea2) | 100 | 506 | 174 | 20 | 18 | 1 | 1 |
| [golang-jwt](https://github.com/golang-jwt/jwt) | [`fbcecfe`](https://github.com/golang-jwt/jwt/tree/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201) | 100 | 155 | 89 | 20 | 20 | 0 | 0 |
| [forge](https://github.com/digitalbazaar/forge) | [`54bc271`](https://github.com/digitalbazaar/forge/tree/54bc271171cfc54909fe9305f6115721bbb160b9) | 100 | 669 | 173 | 20 | 18 | 1 | 1 |
| [OpenSSH](https://github.com/openssh/openssh-portable) | [`af99465`](https://github.com/openssh/openssh-portable/tree/af9946577240b05808a4b0da27a791525c003b5e) | 100 | 1,172 | 999 | 20 | 18 | 2 | 0 |

The tables and project notes describe version 0.4.11. All the points below except the
second have been
changed since; see [After the fixes](#after-the-fixes).

## What we learned about the scanner

1. **The score stops being useful for projects like these.** Seven HIGH findings
   reach 100, so a library with 89 and one with 999 get the same score.
2. **HIGH does not always mean a quantum risk.** All of the HIGH findings in
   requests are MD5 or SHA-1, which are old weaknesses, not quantum ones.
3. **It flags the fix.** Post-quantum hybrids pair a new algorithm with a
   classical one on purpose. The scanner skips a line that names ML-KEM, but not
   nearby lines, and it does not know ML-DSA or sntrup761 hybrids. About 228 of
   OpenSSH's 1,172 findings (19%) and 15 of paramiko's 506 come from hybrids.
   Those counts come from matching file names and code, not reading each one.
4. **It reads `ES384` as 3DES.** The pattern for `DES3` matches the middle of
   `SigningMethodES384`. All four 3DES findings in golang-jwt are wrong.
5. **It misses lists of algorithms.** OpenSSH sets its default algorithms in
   [`myproposal.h`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/myproposal.h).
   The scanner reports nothing in that file, because each string ends with a
   comma and no longer matches the exact name.
6. **It does not know that `regress/` holds tests.** 103 HIGH findings in
   OpenSSH's test folder are counted as shipped code.

## After the fixes

The same commits, scanned with the corrected code:

| Project | Score before | Score after | Findings before | Findings after | HIGH, outside tests, before | After |
|---|--:|--:|--:|--:|--:|--:|
| requests | 91 | 81 | 7 | 7 | 5 | 5 |
| paramiko | 100 | 97 | 506 | 495 | 174 | 161 |
| golang-jwt | 100 | 93 | 155 | 151 | 89 | 89 |
| forge | 100 | 97 | 669 | 666 | 173 | 169 |
| OpenSSH | 100 | 100 | 1,172 | 1,068 | 999 | 799 |

- All four false positives in the checked sample are gone, and the other 81
  findings are still reported.
- OpenSSH lost 228 findings from hybrids and gained 124 that were missed before,
  including 44 in `myproposal.h`. It still scores 100, with more than 1,000 HIGH
  findings once tests are counted.
- Scores up to 80 are unchanged. Above that the score now rises slowly, so four
  projects that all showed 100 now show 93 to 100.
- HIGH still covers both quantum risks and old weaknesses such as MD5. That is a
  deliberate choice, explained in the
  [README](../README.md#what-the-score-means).

## requests (Python HTTP library)

Commit `c184a0aa7339f34552864ca8adcd1b9b5191e9ea`. Score **91**.

**Main findings:** all in HTTP Digest login, in `src/requests/auth.py`. The server
picks the hash, and MD5 is the default when it names none. The library also
supports SHA-256 and SHA-512, so the change has to come from servers.

**False positives:** none. One finding is unclear: SHA-1 is used only to turn
random bytes into a nonce.

## paramiko (Python SSH library)

Commit `e93073265bd7d3347ccf9f04fc1d37708edf5ea2`. Score **100**.

**Main findings:** RSA, ECDSA and Ed25519 keys, and elliptic-curve and
Diffie-Hellman key exchange, mostly in `paramiko/transport.py`, `rsakey.py` and
`pkey.py`. HMAC-SHA1, HMAC-MD5 and 3DES are still in the default lists, below
stronger choices. This version already prefers the `mlkem768x25519-sha256`
post-quantum key exchange when the installed `cryptography` package supports it.

**False positives:** the X25519 half of that hybrid, in `paramiko/kex_mlkem.py`.

## golang-jwt (Go library for JSON Web Tokens)

Commit `fbcecfe98dc2c57aade2cf21eea0ff1e757ae201`. Score **100**.

**Main findings:** RSA (RS and PS), ECDSA (ES) and Ed25519 token signatures. These
are the library's purpose. Applications choose which to use, and tokens usually
expire quickly, so replacing signatures here is less urgent than replacing key
exchange.

**False positives:** none in the HIGH sample. Outside it, all four 3DES findings
(rated MEDIUM) in `ecdsa.go` are wrong, as described above.

## forge (JavaScript cryptography library)

Commit `54bc271171cfc54909fe9305f6115721bbb160b9`. Score **100**.

**Main findings:** its own implementations of RSA, Ed25519, MD5 and SHA-1. SHA-1
is the default for PBKDF2, RSA-OAEP, PKCS#12 and PKCS#7 when the caller names no
hash. Its TLS code supports only TLS 1.0 and 1.1.

**False positives:** `lib/rsa.js:2062`, where "RSA" appears only in an error
message. Two more error messages, at `lib/pbe.js:696` and `lib/pbe.js:989`, were
flagged the same way for SHA-1 and MD5.

## OpenSSH (C)

Commit `af9946577240b05808a4b0da27a791525c003b5e`. Score **100**.

**Main findings:** Ed25519, ECDSA and RSA keys, and Diffie-Hellman key exchange.
OpenSSH is further along than the score suggests: its first choice for key
exchange is the post-quantum `mlkem768x25519-sha256`, and this commit's first
choices for signatures are ML-DSA hybrids.

**False positives:** the classical half of those hybrids, mostly in
`ssh-mldsa-eddsa.c`, which has 102 findings, more than any other file.

**Missed:** the default algorithm lists in `myproposal.h`.

## How the findings were chosen and judged

- **Scan:** `quantumsafe scan --path <project> --output report.json` with default
  settings, on a fresh clone.
- **Choice:** HIGH findings in source code, leaving out those the scanner marked
  as tests or examples. We grouped them by file and algorithm, put the largest
  groups first, and picked one at random from each (seed 2027) until we had 20.
  requests had only five, so all five were checked.
- **Correct:** the line really uses, selects or implements that algorithm.
- **False positive:** it does not, or it is the classical half of a post-quantum
  hybrid.
- **Unclear:** the algorithm is used, but not for security, so the rating and the
  suggested replacement may not apply.
- **Limits:** one reviewer, an AI assistant (Claude), read each finding with its
  surrounding code. Nobody has repeated the check. Because the sample favours
  variety over chance, 78 of openssh-portable is **not** an accuracy rate. For that, see the
  [random-sample benchmark](../benchmark/RESULTS-precision-v04.md).
- **Projects:** PyJWT was also scanned, then dropped for requests, because it
  overlaps with golang-jwt and we wanted one project that is not a cryptography
  library.

## Every finding we checked

<details>
<summary>requests: 5 findings</summary>

| Finding | Algorithm | Verdict | Why |
|---|---|---|---|
| [`src/requests/auth.py:170`](https://github.com/psf/requests/blob/c184a0aa7339f34552864ca8adcd1b9b5191e9ea/src/requests/auth.py#L170) | MD5 | Correct | Default hash for HTTP Digest login when the server names none |
| [`src/requests/auth.py:187`](https://github.com/psf/requests/blob/c184a0aa7339f34552864ca8adcd1b9b5191e9ea/src/requests/auth.py#L187) | SHA-1 | Correct | SHA-1 option for HTTP Digest |
| [`src/requests/auth.py:174`](https://github.com/psf/requests/blob/c184a0aa7339f34552864ca8adcd1b9b5191e9ea/src/requests/auth.py#L174) | MD5 | Correct | Selects MD5 for HTTP Digest |
| [`src/requests/auth.py:237`](https://github.com/psf/requests/blob/c184a0aa7339f34552864ca8adcd1b9b5191e9ea/src/requests/auth.py#L237) | SHA-1 | Unclear | SHA-1 only turns random bytes into a client nonce, so its weaknesses do not matter here |
| [`src/requests/auth.py:179`](https://github.com/psf/requests/blob/c184a0aa7339f34552864ca8adcd1b9b5191e9ea/src/requests/auth.py#L179) | MD5 | Correct | MD5 option for HTTP Digest |

</details>

<details>
<summary>paramiko: 20 findings</summary>

| Finding | Algorithm | Verdict | Why |
|---|---|---|---|
| [`paramiko/transport.py:200`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L200) | ECC | Correct | Host key type offered by default |
| [`paramiko/rsakey.py:45`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/rsakey.py#L45) | RSA | Correct | Maps an RSA certificate type to its hash |
| [`paramiko/kex_mlkem.py:84`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_mlkem.py#L84) | ECC | **False positive** | X25519 half of the ML-KEM-768 + X25519 hybrid |
| [`paramiko/transport.py:212`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L212) | RSA | Correct | Public-key login type offered by default |
| [`paramiko/ecdsakey.py:227`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ecdsakey.py#L227) | ECDSA | Correct | Signs with ECDSA |
| [`paramiko/kex_ecdh_nist.py:143`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_ecdh_nist.py#L143) | ECC | Correct | NIST P-384 key exchange |
| [`paramiko/pkey.py:197`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/pkey.py#L197) | ECDSA | Correct | Imports and uses the ECDSA key class |
| [`paramiko/kex_curve25519.py:7`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/kex_curve25519.py#L7) | ECC | Correct | X25519 key exchange without ML-KEM |
| [`paramiko/transport.py:327`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L327) | Diffie-Hellman | Correct | Registers Diffie-Hellman key exchange |
| [`paramiko/transport.py:194`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L194) | SHA-1 | Correct | HMAC-SHA1-96 offered by default. HMAC-SHA1 is not broken, so HIGH overstates it |
| [`paramiko/client.py:429`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/client.py#L429) | RSA | Correct | Chooses an RSA signature type |
| [`paramiko/pkey.py:103`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/pkey.py#L103) | RSA | Correct | RSA in the private key type |
| [`paramiko/transport.py:193`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/transport.py#L193) | MD5 | Correct | HMAC-MD5 offered by default. Outdated, but no practical break of HMAC-MD5 is known |
| [`paramiko/ed25519key.py:42`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/ed25519key.py#L42) | ECC | Correct | Ed25519 key type |
| [`paramiko/hostkeys.py:294`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/hostkeys.py#L294) | SHA-1 | Correct | Salt size for the HMAC-SHA1 used to hash known_hosts names |
| [`paramiko/pkey.py:414`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/pkey.py#L414) | MD5 | Correct | MD5 key fingerprint |
| [`paramiko/__init__.py:71`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/__init__.py#L71) | ECC | Correct | Imports the Ed25519 key class |
| [`paramiko/agent.py:53`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/agent.py#L53) | RSA | Correct | RSA signature flag for the SSH agent |
| [`paramiko/auth_handler.py:270`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/auth_handler.py#L270) | RSA | Correct | Picks out RSA keys to choose their signature type |
| [`paramiko/config.py:31`](https://github.com/paramiko/paramiko/blob/e93073265bd7d3347ccf9f04fc1d37708edf5ea2/paramiko/config.py#L31) | SHA-1 | Unclear | SHA-1 builds the `%C` file name token that OpenSSH defines, not a security check |

</details>

<details>
<summary>golang-jwt: 20 findings</summary>

| Finding | Algorithm | Verdict | Why |
|---|---|---|---|
| [`rsa_pss.go:31`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_pss.go#L31) | RSA | Correct | Defines the PS256 signing method |
| [`ecdsa.go:34`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ecdsa.go#L34) | ECDSA | Correct | Defines the ES256 signing method |
| [`ed25519.go:44`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ed25519.go#L44) | ECC | Correct | Ed25519 verification |
| [`rsa.go:25`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa.go#L25) | RSA | Correct | Defines the RS256 signing method |
| [`rsa_utils.go:47`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_utils.go#L47) | RSA | Correct | Loads RSA private keys |
| [`ecdsa_utils.go:33`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ecdsa_utils.go#L33) | ECDSA | Correct | Loads ECDSA private keys |
| [`ed25519_utils.go:34`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ed25519_utils.go#L34) | ECC | Correct | Loads Ed25519 private keys |
| [`cmd/jwt/main.go:307`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/cmd/jwt/main.go#L307) | ECC | Correct | Command-line tool handles EdDSA |
| [`rsa_pss.go:68`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_pss.go#L68) | RSA | Correct | Options for PS512 signing |
| [`ecdsa.go:60`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ecdsa.go#L60) | ECDSA | Correct | ECDSA verification |
| [`ed25519.go:59`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ed25519.go#L59) | ECC | Correct | Ed25519 signing |
| [`rsa.go:75`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa.go#L75) | RSA | Correct | RSA signing |
| [`rsa_utils.go:100`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_utils.go#L100) | RSA | Correct | Loads RSA public keys |
| [`ecdsa_utils.go:35`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ecdsa_utils.go#L35) | ECDSA | Correct | Loads ECDSA private keys |
| [`ed25519_utils.go:59`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ed25519_utils.go#L59) | ECC | Correct | Loads Ed25519 public keys |
| [`rsa_pss.go:17`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_pss.go#L17) | RSA | Correct | RSA-PSS verification options |
| [`ecdsa.go:62`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ecdsa.go#L62) | ECDSA | Correct | ECDSA verification |
| [`ed25519.go:66`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/ed25519.go#L66) | ECC | Correct | Ed25519 signing |
| [`rsa.go:65`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa.go#L65) | RSA | Correct | RSA signature verification |
| [`rsa_utils.go:17`](https://github.com/golang-jwt/jwt/blob/fbcecfe98dc2c57aade2cf21eea0ff1e757ae201/rsa_utils.go#L17) | RSA | Correct | Loads RSA private keys |

</details>

<details>
<summary>forge: 20 findings</summary>

| Finding | Algorithm | Verdict | Why |
|---|---|---|---|
| [`lib/ed25519.js:39`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/ed25519.js#L39) | ECC | Correct | Part of the Ed25519 implementation |
| [`lib/rsa.js:2062`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/rsa.js#L2062) | RSA | **False positive** | The word "RSA" inside an error message |
| [`lib/tls.js:1964`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/tls.js#L1964) | SHA-1 | Correct | SHA-1 in the TLS handshake hash |
| [`lib/tls.js:3446`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/tls.js#L3446) | MD5 | Correct | MD5 in the TLS handshake hash |
| [`lib/x509.js:954`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/x509.js#L954) | SHA-1 | Correct | Default hash for public key fingerprints |
| [`lib/pkcs12.js:854`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pkcs12.js#L854) | SHA-1 | Unclear | SHA-1 makes an ID that pairs a key with its certificate in a PKCS#12 file |
| [`lib/ssh.js:229`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/ssh.js#L229) | SHA-1 | Correct | SHA-1 derives keys for PuTTY key files |
| [`lib/md5.js:20`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/md5.js#L20) | MD5 | Correct | MD5 implementation |
| [`lib/pbe.js:698`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pbe.js#L698) | SHA-1 | Correct | Default hash for PKCS#12 key derivation |
| [`lib/sha1.js:13`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/sha1.js#L13) | SHA-1 | Correct | SHA-1 implementation |
| [`lib/aesCipherSuites.js:277`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/aesCipherSuites.js#L277) | SHA-1 | Correct | HMAC-SHA1 in TLS |
| [`lib/pbe.js:988`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pbe.js#L988) | MD5 | Correct | Default hash for OpenSSL-style key derivation |
| [`lib/pbe.js:502`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pbe.js#L502) | RSA | Correct | Encrypts an RSA private key |
| [`lib/pbkdf2.js:49`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pbkdf2.js#L49) | SHA-1 | Correct | Default hash for PBKDF2 |
| [`lib/pkcs1.js:194`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pkcs1.js#L194) | SHA-1 | Correct | Default hash for RSA-OAEP |
| [`lib/ssh.js:172`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/ssh.js#L172) | RSA | Correct | RSA public key in SSH format |
| [`lib/kem.js:38`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/kem.js#L38) | RSA | Correct | RSA key encapsulation |
| [`lib/pkcs12.js:460`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pkcs12.js#L460) | MD5 | Correct | Accepts PKCS#12 files that use an MD5 MAC |
| [`lib/pkcs7.js:278`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/pkcs7.js#L278) | SHA-1 | Correct | PKCS#7 signing accepts SHA-1, and it is the default |
| [`lib/rsa.js:1267`](https://github.com/digitalbazaar/forge/blob/54bc271171cfc54909fe9305f6115721bbb160b9/lib/rsa.js#L1267) | MD5 | Correct | RSA verification accepts MD5 digests |

</details>

<details>
<summary>OpenSSH: 20 findings</summary>

| Finding | Algorithm | Verdict | Why |
|---|---|---|---|
| [`ssh-mldsa-eddsa.c:78`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-mldsa-eddsa.c#L78) | ECC | **False positive** | Ed25519 half of the ML-DSA-44 + Ed25519 signature |
| [`sshkey.c:3683`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/sshkey.c#L3683) | ECC | Correct | Loads Ed25519 private keys |
| [`ssh-ed25519.c:124`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-ed25519.c#L124) | ECC | Correct | Ed25519 private key format |
| [`ssh-rsa.c:229`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-rsa.c#L229) | RSA | Correct | RSA key handling |
| [`ssh-pkcs11.c:2313`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-pkcs11.c#L2313) | ECDSA | Correct | ECDSA keys on hardware tokens |
| [`ssh-ed25519-sk.c:239`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-ed25519-sk.c#L239) | ECC | Correct | Ed25519 security keys |
| [`ed25519.c:4612`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ed25519.c#L4612) | ECC | Correct | Ed25519 implementation |
| [`ssh-keygen.c:280`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-keygen.c#L280) | ECC | **False positive** | File name for an ML-DSA-44 + Ed25519 key |
| [`dh.c:39`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/dh.c#L39) | Diffie-Hellman | Correct | Diffie-Hellman key exchange |
| [`ed25519-openssl.c:72`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ed25519-openssl.c#L72) | ECC | Correct | Ed25519 through OpenSSL |
| [`ssh-sk.c:291`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-sk.c#L291) | ECC | Correct | Ed25519 security keys |
| [`regress/misc/sk-dummy/sk-dummy.c:545`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/regress/misc/sk-dummy/sk-dummy.c#L545) | ECDSA | Correct | ECDSA, but in a test helper the scanner did not recognise as test code |
| [`crypto_api.h:64`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/crypto_api.h#L64) | ECC | Correct | Ed25519 function declaration |
| [`ssh-keyscan.c:1106`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-keyscan.c#L1106) | ECC | Correct | Scans hosts for Ed25519 security keys |
| [`regress/misc/fuzz-harness/kex_fuzz.cc:308`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/regress/misc/fuzz-harness/kex_fuzz.cc#L308) | ECC | Correct | Ed25519, but in fuzzing code the scanner did not recognise as test code |
| [`ssh-ecdsa.c:511`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-ecdsa.c#L511) | ECC | Correct | ECDSA P-256 host key type |
| [`kexdh.c:196`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/kexdh.c#L196) | Diffie-Hellman | Correct | Diffie-Hellman key exchange |
| [`sk-usbhid.c:1122`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/sk-usbhid.c#L1122) | ECC | Correct | Ed25519 security keys over USB |
| [`regress/misc/ssh-verify-attestation/ssh-verify-attestation.c:340`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/regress/misc/ssh-verify-attestation/ssh-verify-attestation.c#L340) | ECC | Correct | Ed25519, but in a tool under `regress/` the scanner did not recognise as test code |
| [`ssh-keygen.c:756`](https://github.com/openssh/openssh-portable/blob/af9946577240b05808a4b0da27a791525c003b5e/ssh-keygen.c#L756) | RSA | Correct | Converts RSA keys |

</details>
