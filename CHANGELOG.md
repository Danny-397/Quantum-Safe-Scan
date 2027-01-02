# Changelog

All notable changes to QuantumSafe are documented here. This project follows
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.5.2] — 2027-01-01

The scanner is unchanged from 0.5.1.

### Fixed
- **Pictures and file links in the README work on PyPI.** They used paths that
  only GitHub could follow, so the project page showed broken images.

### Changed
- **The README's dashboard pictures and architecture diagram are current.**

## [0.5.1] — 2027-01-01

### Fixed
- **A repository too large to clone in 3 minutes gets a clear message** pointing to
  the command line tool. The website answered "Internal server error" and the
  command line printed a traceback. The website also stops git's download
  helpers, which used to keep running and filling the disk after the timeout.
- **Scanning a GitHub link on Windows no longer leaves the clone behind** in the
  temp folder. Clones left by older versions are in `%TEMP%`, in folders starting
  with `quantumsafe_`, and can be deleted.
- **The Docker image runs four server threads**, as the hosted API does. With one,
  a scan longer than 120 seconds was killed and left its files behind.

## [0.5.0] — 2027-01-01

### Fixed
- **The API starts with a blank `DATABASE_URL`.** `.env.example` ships it blank,
  so following the local setup steps crashed on start with "Could not parse
  SQLAlchemy URL". Blank now means the SQLite default, as documented.
- **A local dashboard talks to the local API.** `frontend/config.js` always
  pointed at the hosted API, including under `docker compose up`. On localhost it
  now uses `http://localhost:5000`.
- **Post-quantum hybrids are recognised in more places.** ML-DSA and sntrup761
  hybrids (`MLDSA44_ED25519`, `sntrup761x25519`) are no longer flagged as ECC,
  nor is the classical half in a file that implements a hybrid
  (`kex_mlkem.py`). A classical algorithm named on its own, such as
  `"ssh-ed25519"`, is still reported.
- **`ES384` is no longer read as 3DES**, and neither is `nodes3`.
- **Comma-separated algorithm lists are read.** `"ssh-ed25519,rsa-sha2-512"` and
  C strings ending in a comma used to be missed, as did a string alone on its
  line. This covers OpenSSH's `myproposal.h`. FIDO key types (`sk-ssh-ed25519@openssh.com`)
  and `-etm` HMAC names are recognised too.
- **A quoted word inside an error message is no longer a finding** in languages
  other than Python (`'Key algorithm must be "RSA".'`).
- **More folders count as test code** in the ranking: `regress/`, `testdata/`,
  `bench/`, `fuzz/`, folders ending in `-test` or `-bench`, `tests.rs` files and Rust `#[cfg(test)]` modules.
- **Hybrids written as a struct are recognised.** The classical half of a
  `Hybrid { ... }` block that names ML-KEM, as rustls writes it, is no longer flagged.
- **A hash kept in a variable is reported once** in Python, where it is created, not
  again at every `.update()` and `.digest()`.
- **Labels in Java, Kotlin and C# text** (`sb.append("RSA")`) are no longer flagged.

### Added
- **Python 3.14 is supported**, and the automatic tests now cover Python 3.9 to
  3.14. Python 3.9 runs the scanner only, because the web backend needs 3.10.

### Changed
- **Scores above 80 rise slowly instead of stopping at 100.** Seven HIGH findings
  and 1,000 used to score the same. Scores up to 80 and all risk bands are
  unchanged; 100 now takes about 1,000 HIGH findings. A project that scored
  82 to 100 will show a lower number with the same findings, so a comparison with an
  older report shows a drop that is not an improvement.
- **Save a new baseline if you use `--fail-on-new`.** Algorithm lists that older
  versions missed count as new findings against an older baseline and can fail
  the build, even though your code has not changed.
- **The README banner is animated.** It shows a short scan, with a still version
  for people who have reduced motion switched on. `tools/build_banner.py` builds both.
- **The website and GitHub share images use one design** that matches the
  homepage. `tools/build_social_card.cjs` builds both from `assets/social-card.html`.

## [0.4.11] — 2026-12-29

### Security
- **Reports are no longer written through a link in the scanned folder.** A
  repository can contain a symbolic link with the same name as the report, or
  as a folder on the way to it. Writing the report then overwrote whatever the
  link pointed to. `--output` now stops with an error (exit code 2) when a link
  inside the scanned folder, or inside the checkout in GitHub Actions, leads
  the report elsewhere. Your own links outside those folders still work.
  One case is not covered: outside GitHub Actions, if you scan only a subfolder
  or a single file of a repository you do not trust and write the report
  somewhere else in that same repository, links there are not checked. Scan the whole repository or
  write the report outside it. Upgrade if you scan repositories you do not
  trust. If your workflow pins the GitHub Action's `version` input to an older
  release, change it to `0.4.11`; without a pin the Action installs the latest.

### Fixed
- **Oversized dependency files show up in the coverage section.** A manifest
  or lockfile skipped for being over 10 MB was left out without a word; it is
  now counted as `manifest_too_large`.

### Changed
- The package metadata names its license as the SPDX expression `MIT`, which
  replaces a form setuptools is removing. Building from source needs
  setuptools 77 or newer.

## [0.4.10] — 2026-12-29

### Security
- **Links that lead out of the scanned folder are no longer followed.** A
  repository can contain a symbolic link that points anywhere on the computer
  running the scan. Up to 0.4.9 the scanner opened the target of such a file
  link: a source file or dependency list elsewhere on the machine was scanned
  as if it belonged to the repository, and any line it flagged appeared in the
  report. A link to an endless device such as `/dev/zero` could make the scan
  hang or run out of memory. These links are now skipped in the source,
  `--taint` and dependency passes; links to files inside the scanned folder
  still work. Upgrade if you scan repositories you do not trust.

### Changed
- **Size limits on two more passes.** Dependency manifests and lockfiles over
  10 MB are skipped, and `--taint`'s cross-file pass now skips Python files over
  2 MB, the limit the main scan already had.

### Fixed
- **Each CBOM location listed once.** A library that provides several
  algorithms (`cryptography` provides RSA, ECC, DSA and DH) repeated its
  manifest or lockfile line once per algorithm in `evidence.occurrences`.

## [0.4.9] — 2026-12-21

### Fixed
- **Exact npm versions in the CBOM.** A `package.json` range such as `^2.2.0`
  was recorded as version 2.2.0 even when the lockfile installs 2.2.3. A
  version now comes from `package.json` only when it is exact; when a lockfile
  lists the package, its installed version is used and the package stays
  `direct`. A range with no lockfile gives a purl without a version instead of
  a guess.
- **Local links are not dependencies.** A package that links itself
  (`"bitcoinjs-lib": "."` in its own `package.json`) or a local folder (`file:`, `link:`, `workspace:`) produced
  purls like `pkg:npm/bitcoinjs-lib@.`. Those specs, and `package-lock.json`
  link entries, are now skipped.
- **Clear error for a private or missing repo.** `--repo` on a URL GitHub
  will not serve now says the repository was not found, instead of printing
  git's login prompt error.

## [0.4.8] — 2026-12-10

### Fixed
- **No more wallet false positives on database code.** `Account.create(...)`
  and `account.sign_in(...)`, which is how Rails, Sequelize and Django save a
  user account, were reported as HIGH-risk secp256k1 wallet keys. The rule now
  matches only eth_account's own names (`Account.from_key`,
  `Account.sign_transaction` / `sign_message` / `sign_typed_data`); files that
  use eth_account are still caught by their import.
- **Malformed reports get a 400, not a 500.** A report with a text `summary` or
  an `Infinity` risk score crashed `/export`, `/migration` and `/scan/import`.

## [0.4.7] — 2026-12-08

### Changed
- **`--urls` checks 8 hosts at once** instead of one at a time, still one
  connection per host, so a 200-host file takes minutes rather than half an
  hour. The report keeps the file's order.
- **README opens with "Start here"**: the four things QuantumSafe checks (code,
  websites, SSH servers, wallets), one command or link each.

## [0.4.6] — 2026-12-08

### Fixed
- **A slow server can no longer stall a live scan.** The TLS key-exchange probe
  and the SSH check timed out only when a server went silent; one dripping a
  byte at a time could hold the scan (or a backend worker on the website) for
  hours. Both now give up after the timeout for the whole exchange. The full
  TLS handshake was already bounded by Python's ssl module; a test now guards it.

### Added
- **`--ssh` flags algorithms that are weak today**, not only against a quantum
  computer: DSA host keys, SHA-1 RSA signatures, SHA-1 and 1024-bit DH key
  exchange, 3DES, Blowfish, CAST-128 and RC4. One MEDIUM finding lists what the
  server offers, with the sshd fix.

## [0.4.5] — 2026-12-08

### Added
- **Server fixes for live checks.** A classical TLS key exchange now comes with
  the config line that enables X25519MLKEM768 (nginx, Apache; Caddy, Go and
  Cloudflare need only an upgrade), and a classical SSH key exchange with the
  `KexAlgorithms` line for sshd. Shown in the terminal, plain text, HTML and
  SARIF, and on the website's scan-a-website result.
- **"What this checked" on every live result.** Website, SSH and Crypto-page
  results now say what was and was not looked at, so a clean result is not
  read as "quantum-safe" for everything behind it.
- **Crypto page: address-reuse warning.** A checked address or wallet that was
  paid more than once gets a warning: one spend exposes the key for every
  payment to that address. Uses the counts the explorer already returns.
- **Crypto page: "Today's threats" checklist.** Hardware wallet, offline seed
  phrase, check the address on the device screen, ignore fake support and
  airdrops, send a test amount first.

## [0.4.4] — 2026-12-08

### Added
- **`--urls` accepts SSH hosts**: `ssh://host[:port]` lines get the `--ssh`
  check, so one file and one report cover websites and SSH servers together.
- **GitHub Action `ssh` input**: checks a live SSH server instead of scanning
  `path`; with `fail-on-high` the job fails while the server offers only
  classical key exchange or host keys. Works with quantumsafe-scan 0.4.3+.

## [0.4.3] — 2026-12-06

### Added
- **`--ssh HOST`**: check a live SSH server's quantum readiness. Reads the
  algorithm lists the server announces before login (one connection, like
  `ssh-keyscan`; no login, no keys sent). Classical-only key exchange is HIGH;
  an offered ML-KEM or sntrup761 hybrid is LOW. Each classical host-key family
  is HIGH (impersonation, not retroactive). Public addresses only, ports 22 and
  2222. SARIF locations use `ssh://`.

## [0.4.2] — 2026-12-06

### Added
- **`--urls FILE`**: check many HTTPS hosts in one run (one per line, `#` comments,
  up to 200, one handshake each). One combined report (terminal, JSON, HTML)
  gains a per-host table: key exchange, post-quantum or classical-only, protocol.
  A host that fails is listed with its error, and the run carries on.
- **Dashboard: coverage and CNSA 2.0** on saved scans. Website scans and CLI
  uploads keep their coverage section (new `scans.coverage_json` column, added
  automatically on startup). Every saved scan, old ones included, gets a CNSA 2.0
  count worked out from its findings. Both appear as cards on the scan page and in
  HTML exports.

## [0.4.1] — 2026-12-06

### Added
- **`--fail-on-cnsa2`** (CLI) and **`fail-on-cnsa2`** (GitHub Action): exit non-zero
  when any finding uses an algorithm outside NSA's CNSA 2.0 suite, a CI gate for
  the 1 January 2027 procurement rule. Post-quantum findings that only need their
  parameter set checked don't fail it.
- **Testnet mode** (Crypto page): tpub / upub / vpub keys and `tb1…` / `m…` / `n…` /
  `2…` addresses switch the checker and Move to safety to testnet4 (coin type 1'),
  so the flow can be practised with coins of no value.
- **Animated QR** for the move transaction (BC-UR `crypto-psbt`), for air-gapped
  wallets such as Keystone, Passport and SeedSigner. Bundled separately
  (`vendor/ur.js`) and loaded only when asked for.
- **Move to safety** (Crypto page): after a wallet check, build an *unsigned*
  transaction (PSBT) that moves every confirmed coin on the wallet's exposed
  addresses to its next unused receive address (or an address you give). It
  carries the derivation paths and previous transactions that Sparrow, Electrum
  and hardware wallets need to sign. It checks the explorer's data against the
  previous transactions, refuses Taproot and exposed destinations, and refuses
  fees over 10%. It never touches a private key. Tests sign the PSBT for all four
  address types the way a wallet does; a separate cross-check with bitcoinjs-lib
  also passed.
- **Destination check:** a single-address check now says whether it is a safe
  place to move coins to.

## [0.4.0] — 2026-12-06

### Added
- **CNSA 2.0 line** in every scan report (JSON `cnsa2`, terminal, HTML): how many
  findings use algorithms outside NSA's CNSA 2.0 suite, which ones, and that new US
  national security system purchases must use it from 1 January 2027.
- **Crypto page:** a "Who is moving" table (Bitcoin, Ethereum, NSA, NIST, Coinbase,
  sourced, dated 6 December 2026), a "What to do now" checklist for holders and
  for exchanges, custodians and treasuries, and a **Check many** box that checks
  up to 50 addresses or xpubs and totals the exposed share per coin.
- **Coverage section** in path and repo scan reports (JSON, terminal, HTML):
  files scanned per language, files skipped and why, which optional passes ran,
  what static scanning cannot see, and a note that no findings does not mean
  quantum-safe.
- **Crypto section** (`crypto.html`): check whether a Bitcoin or Ethereum address
  has already revealed its public key (runs in the browser against mempool.space
  and PublicNode; no backend), how much bitcoin is exposed by address type
  (Bitview data via Bitcoin Years, cited), and where BIP-360 stands.
- **Whole-wallet check:** paste an xpub / ypub / zpub (legacy or Taproot for xpub)
  and the Crypto page derives the wallet's receive and change addresses in the
  browser (bundled @scure/bip32 + @scure/btc-signer, checked against the BIP84 and
  BIP86 test vectors), looks each up one at a time, and totals the balance behind
  exposed keys. The xpub never leaves the browser.
- **Break timeline:** each result shows the expert-estimated chance of a
  cryptographically relevant quantum computer by 2030 / 2035 / 2040 / 2045
  (Quantum Threat Timeline Report 2025: 28–49% by 2035, 51–70% by 2040) and
  Google Quantum AI's 2026 secp256k1 resource estimate, including the risk to
  hidden keys while a spend waits to confirm.
- **Wallet code detection:** new `wallet` family flags secp256k1 key handling
  through coincurve, eth_account, bitcoinlib, python-bitcoinlib, bitcoinjs ECPair,
  ethers / web3 accounts, noble and btcec, plus those libraries in dependency
  files. Its fix explains that the protocol fixes the signature scheme, so the
  wallet-side protection is not reusing addresses.

## [0.3.3] — 2026-11-21

### Changed
- **A HIGH finding is never "Low".** The score adds 15 per HIGH finding and 0–30
  was the Low band ("Good quantum hygiene"), so one or two Shor-breakable
  primitives, such as RSA key generation, were reported as good hygiene. Any HIGH
  finding now makes the band at least Medium (`risk_band(score, high)`). Scores are
  unchanged.

### Added
- **Precision re-measured for 0.3.2** (`precision_sample.py --current`): a fresh
  random sample of 100 findings (seed 2028) from the same pinned packages, labeled
  by hand: 95% (95% CI 89–98%), against 93% for 0.3.1. Three true positives are the
  classical half of a post-quantum hybrid; counted as false positives, 92%.

## [0.3.2] — 2026-11-15

### Added
- **Recall on real code** (`benchmark/recall_sample.py`): random files from the 37
  pinned PyPI packages, every quantum-vulnerable usage labeled by hand before the
  scanner runs. 0.3.1 found 68% (95% CI 49–82%) of the first sample's usages; a
  held-out sample drawn and labeled after the fixes below finds 88% (71–96%).

### Fixed
- **Key classes and Curve25519 / Curve448 are detected.** `RSAKey`, `ECDSAKey`,
  `Ed25519Key`, `RSAPrivateKey`, `X25519PrivateKey`, `import_x25519_private_key`
  and other names that embed the algorithm were invisible to the word-bounded
  rules, and X25519 / Ed25519 / X448 / Ed448 had no rule at all.
- **Algorithm wire names in string literals are detected.** A literal whose whole
  content is an identifier such as `"ssh-rsa"`, `"rsa-sha2-256"`, `"RS256"`,
  `"P-256"` or `"diffie-hellman-group14-sha1"` counts as selecting the algorithm;
  prose that mentions one still does not.
- **Post-quantum hybrids are not flagged.** ECC on a line naming ML-KEM or Kyber
  (`MLKEM768_X25519`, `X25519MLKEM768`) is the migration target, not exposure.
- **Fewer false positives:** algorithm names in `disabled_algorithms` lists and in
  Python test function / class names are no longer reported.

## [0.3.1] — 2026-10-28

### Fixed
- **TLS 1.0/1.1 no longer flags the flags that turn them off.** The rule matched
  `SSLv3` / `TLSv1` inside disable flags (`OP_NO_SSLv3`, `OP_NO_TLSv1`,
  `_OP_NO_SSLv2_OR_SSLv3`), which are the mitigation, not exposure; in a random
  sample of real-world findings every TLS 1.0 hit was one of these. The protocol
  name must now start its own token. Explicit selectors (`PROTOCOL_TLSv1`,
  `SSLv3_METHOD`, `TLSVersion.TLSv1`) still fire, and `TLSVersion.TLSv1_1`, which
  was missed before, is now caught.

### Added
- **Precision on real code** (`benchmark/precision_sample.py`): 100 findings drawn
  at random from 37 pinned PyPI packages and labeled by hand — 93% (95% CI
  86–97%), measured before the TLS fix. A measured Semgrep row in the comparison.

### Security
- **Rate limits are per visitor.** The limiter keyed on the socket address, and
  behind Render's proxy that is the same for everyone, so every limit was
  site-wide: 20 logins and 5 password resets per hour for all users together, and
  one person retrying could lock everyone out. Keyed on `CF-Connecting-IP`
  (Render serves through Cloudflare, which overwrites it), falling back to the
  socket address locally.
- **Password-reset links are single-use.** A link carried only the user id and
  stayed valid for its whole hour, including after it had been used. It now
  carries a fingerprint of the password hash it was issued against, so it stops
  verifying once the password changes.
- **Zip bombs are refused before extraction.** The 25 MB limit was on the
  compressed upload; an archive declaring more than 250 MB uncompressed or more
  than 20,000 files is now rejected before anything is written.
- **Oversized uploads are refused at the door** (`MAX_CONTENT_LENGTH`, JSON 413)
  instead of being written to disk before the size check.
- **The API refuses to start on Render with the public default secret**, which
  would let anyone forge sign-in and reset tokens. (Production was checked and
  is not affected; this guards future deploys.)

## [0.3.0] — 2026-10-26

### Added
- **Migration horizon — Mosca's inequality (`horizon.py`).** The risk score says
  *how much* vulnerable cryptography exists; it cannot say whether the migration
  finishes in time. `--secrecy-years X` (and optionally `--crqc-years Z`) applies
  `X + Y > Z`, where Y is estimated from the findings. Deliberately refuses to
  invent Z: there is no default, omitting it yields `no_verdict` rather than a
  guess, and the always-computable **break-even year** needs no estimate of Z at
  all. Y is a range, counted per cryptographic *family* rather than per finding
  (the design decision is paid once; call sites scale sub-linearly at
  `1 + log2(n)/2`, capped at 4×), and all six coefficients are emitted under
  `horizon.assumptions`.
- **Live TLS endpoint scanning (`tlsscan.py`, `--url`, `POST /api/v1/scan-url`).**
  Reports the negotiated key exchange, protocol and cipher for an HTTPS host.
  TLS 1.3 removed the key exchange from the cipher suite name and Python's `ssl`
  cannot read the `key_share` group (`set_groups`/`group_used` need OpenSSL 3.5+
  and Python 3.14), so the ClientHello is built by hand: offer the hybrid groups
  but a `key_share` for X25519 only, and a server preferring a hybrid must answer
  with a HelloRetryRequest naming it (RFC 8446 §4.1.3). No new dependencies;
  89–257 ms. Behind an SSRF guard — https only, ports 443/8443, every resolved
  address must be public (including the IPv4-mapped IPv6 forms of loopback,
  RFC 1918, link-local/cloud-metadata and CGNAT), rejecting on *any* private
  answer and connecting to the address that was checked rather than re-resolving.
  Rate-limited to 10/hour. Scope is one handshake — what a browser does on every
  visit — not port or vulnerability scanning.
- **Certificate chain analysis (`certchain.py`).** Every signature in the chain,
  not just the leaf: cloudflare.com's leaf is ECDSA P-256 while an intermediate
  above it is signed SHA-256 with RSA, which a leaf-only check misses. Includes a
  minimal DER/ASN.1 reader, since the signature algorithm and public key are the
  two fields `ssl.getpeercert()` omits and the package takes no `cryptography`
  dependency. Certificate findings state that the risk is *forgery of future
  certificates*, not retroactive like the key exchange; a root's self-signature
  is shown but not scored, because a root is trusted via the client's trust store.
- **Scan diffing (`diff.py`, `--baseline`, `--fail-on-new`,
  `GET /api/v1/scans/{id}/diff`).** Lets CI ratchet — tolerate an existing
  backlog, fail only when it grows, which `--fail-on-high` cannot do without
  failing every build from day one. Findings are identified *without* their line
  number, so a reformat is not reported as a fix plus a regression, with counts
  tracked per key. The verdict is driven by new findings, never the score delta:
  the score caps at 100, so a codebase already at the cap can acquire new HIGH
  findings with the number unmoved.
- **`baseline` / `fail-on-new` inputs on the GitHub Action.** A missing baseline
  file warns and skips the comparison instead of failing, so a first run works.
- **Migration horizon on the dashboard** (`POST /api/v1/horizon`, scan results page).
  Two controls -- how long the data must stay confidential, and a slider for the
  quantum year -- with the verdict flipping live between ALREADY TOO LATE / AT RISK /
  ON TRACK. Y is estimated server-side from the findings and fetched **once**, so the
  effort model stays single-sourced with the CLI; the sliders then recompute
  `X + Y > Z` locally, because a round trip per drag would make the control unusable.
  Only each finding's `family` crosses the wire -- file paths and snippets are
  irrelevant to the estimate. The card carries a "What this refuses to claim" panel
  listing all six coefficients, and degrades to hidden if the backend is cold, since
  the findings table is the point of that page.
- **"Scan a live website" on the dashboard.** The home page exposes the TLS scan
  with the key exchange, protocol, cipher and full certificate chain rendered,
  and shows the server's own refusal reason for a rejected target.
- **Third-party origin sweep (`origins.py`, `--origins`).** A site can negotiate a
  hybrid on its own domain and still pull scripts, fonts and analytics from a dozen
  other origins over classical key exchange. Measured on `github.com`: 2 of 5
  third-party origins post-quantum, 3 classical. Produces one aggregate finding rather
  than one per origin, at MEDIUM when the page's own key exchange is fine, because a
  third-party server is not the author's to fix. A page is attacker-controlled input,
  so the SSRF guard runs on every *discovered* origin, not once on the entry URL;
  markup pointing at `169.254.169.254` is refused and recorded, never followed. Page
  size, origin count and each handshake are all bounded. No HTML dependency —
  `html.parser` is in the standard library.
- **`pqc_hybrid` and `pqc_signature` families**, with `NO_ACTION_FAMILIES`
  marking families that are reported but need no migration — so an endpoint that
  has already migrated is not billed migration effort, and a post-quantum key
  exchange is not told to consider SHA-384.

- **A CI check that the documented test counts are true**
  (`tools/check_test_count.py`). Every "N tests" in the README and the technical
  report is a claim a reader can check by cloning and running pytest, so a stale
  one is a published inaccuracy. Keeping them current by hand did not work -- they
  drifted five times in a day of feature work, and the figure that stayed wrong
  longest was a shields badge, because the badge spells the number differently
  from the prose and searching for one does not find the other. The check
  collects the count from pytest, compares it against every documented figure,
  fails the build on a mismatch, and also fails if a pattern stops matching --
  which is what would otherwise happen silently when the wording is reworded.
  `--fix` rewrites the counts in place.

### Fixed
- **SARIF no longer invents a file and a line for endpoint findings.** They were
  emitted with `artifactLocation.uri` set to a bare host plus a bracketed suffix
  and a fabricated `startLine: 1` — schema-valid, but it would make GitHub code
  scanning annotate a file that does not exist. Endpoint findings now carry the
  real `https://host` URI, no region, and the certificate position as a
  `logicalLocation`.
- `api()` in the dashboard now attaches the HTTP status to the errors it throws,
  so a deliberate 400 refusal is shown immediately rather than sitting through a
  retry intended for a cold backend.

## [0.2.0] — 2026-07-18

### Added
- **Cross-language usage-awareness.** String/comment masking now spans all
  supported languages (previously Python-only): a lexer-style state machine
  blanks comment and string content for JS/TS, Java, C#, C/C++, Rust, Kotlin,
  Swift, PHP, and Ruby, with **import-aware** handling for Go. A
  **string-argument recovery** pass preserves genuine usages named inside a
  string (e.g. `MessageDigest.getInstance("SHA-1")`). Removes 27 labeled false
  positives (was 14, Python-only).
- **Dependency + lockfile scanning (`dependencies.py`).** Parses manifests and
  lockfiles across pip/npm/go/maven/gem (`requirements.txt`, `pyproject.toml`,
  `package.json`, `go.mod`, `pom.xml`, `Gemfile`, `package-lock.json`,
  `yarn.lock`, `poetry.lock`, `Pipfile.lock`, `Gemfile.lock`, `go.sum`) and flags
  known quantum-vulnerable crypto libraries with **purl** and **direct/transitive
  scope**. On by default (`--no-deps` to disable).
- **Richer CBOM.** CycloneDX output now emits dependency `library` components
  (with purl + scope) alongside algorithm crypto-assets, linked by a
  `dependencies` graph.
- **Reachability ranking (`reachability.py`).** Labels each source finding
  `reachable` / `test-example` / `unreferenced` via a conservative Python call
  graph, sorting exploitable findings above dead/example code. On by default
  (`--no-rank` to disable).
- **Call-site remediation (`remediation.py`).** Every finding carries a concrete
  before/after for drop-ins (MD5/SHA-1 → SHA-256, 3DES/RC4 → AES-256-GCM, TLS →
  1.3) or a PQC migration pointer with a language-appropriate library for
  asymmetric families; surfaced in JSON, HTML, and SARIF help text.
- **Cross-file (whole-program) taint analysis (`callgraph.py`).** The `--taint`
  pass is no longer intra-module: it builds a program-wide Python call graph by
  resolving imports (absolute, relative, unique-suffix) to qualified symbols and
  propagates crypto taint to a fixpoint across files, so a wrapper defined in one
  module and called from another (no crypto keyword at the call site) is flagged,
  with provenance naming the resolving module. Edges are only created on a
  resolved import, so same-named functions can't create phantom taint.
- **Seeded recall benchmark (`benchmark/seeded.py`).** A mutation benchmark with
  ground truth by construction — 50 real quantum-vulnerable API calls across 7
  languages that must be detected, plus 50 comment/string decoys that must not
  be. Latest run: 100% recall, 100% mutation precision.

### Changed
- Labeled benchmark expanded to 18 files (added Java/JS/Go decoys); usage-aware
  engine holds 100% precision/recall while the naive baseline drops to 49.1%.
- Test suite grows to 97 tests.

## [0.1.0]

### Added
- **Quantum module (`quantum/`):** real Qiskit implementations of Shor's
  algorithm (quantum order-finding factors N and recovers an RSA key) and
  Grover's algorithm (key-search speedup), run on a quantum simulator.
- **Post-quantum module (`pqc/`):** a from-scratch lattice-based (LWE) key
  encapsulation mechanism — the foundation of NIST ML-KEM/Kyber — implementing
  the quantum-safe replacement the scanner recommends.
- **Evaluation (`benchmark/`):** labeled precision/recall benchmark (100% on 24
  findings across 9 languages, with comment/word-boundary decoys), enforced by
  tests; scanner now skips comment-only lines to cut false positives.
- **Detection engine:** AST (Python) + regex scanning across Python, JavaScript/
  TypeScript, Java, Go, Ruby, C#, PHP, Rust, C/C++, Kotlin, and Swift.
- **Output formats:** terminal, JSON, standalone HTML, **SARIF 2.1.0**,
  **CycloneDX CBOM**, and an embeddable **SVG risk badge**.
- **False-positive controls:** inline `# quantumsafe: ignore` suppression and
  `--exclude` glob patterns.
- **Backend:** Flask REST API (auth, scans, history, overview, migration plan,
  exports), JWT + bcrypt, hashed API keys, email alerts, rate limiting,
  CORS lockdown. Free, no paywall.
- **Dashboard:** dark Bloomberg-style UI; landing page with an in-browser live
  scanner; auth, overview, scans, findings, migration, settings.
- **Ecosystem:** reusable GitHub Action + code-scanning workflow, pre-commit hook.
- **Ops:** Docker + docker-compose, Render blueprint, Vercel config.
- **Legal/compliance:** Privacy Policy, Terms of Service, signup consent,
  security disclosure policy (SECURITY.md + security.txt).
- **Quality:** 45-test pytest suite, GitHub Actions CI, demo seed script.

[Unreleased]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.11...v0.5.0
[0.4.11]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.10...v0.4.11
[0.4.10]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.9...v0.4.10
[0.4.9]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.8...v0.4.9
[0.4.8]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.7...v0.4.8
[0.4.7]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.6...v0.4.7
[0.4.6]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Danny-397/Quantum-Safe-Scan/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Danny-397/Quantum-Safe-Scan/releases/tag/v0.3.0
[0.2.0]: https://github.com/Danny-397/Quantum-Safe-Scan/releases/tag/v0.2.0
[0.1.0]: https://github.com/Danny-397/Quantum-Safe-Scan/releases/tag/v0.1.0
