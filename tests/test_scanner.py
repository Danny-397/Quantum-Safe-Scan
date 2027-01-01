"""Tests for the core detection engine."""

import pytest

from quantumsafe.scanner import (
    RISK_HIGH,
    RISK_LOW,
    _validate_repo_url,
    scan_path,
)


def _write(tmp_path, name, content):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


def test_detects_rsa_md5_sha1_in_python(tmp_path):
    _write(tmp_path, "crypto.py",
           "import hashlib\n"
           "from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
           "h = hashlib.md5(b'x')\n"
           "g = hashlib.sha1(b'y')\n")
    findings = scan_path(str(tmp_path))
    algos = {f.algorithm for f in findings}
    assert any("RSA" in a for a in algos)
    assert "MD5" in algos
    assert "SHA-1" in algos
    assert all(f.risk_level == RISK_HIGH for f in findings if f.algorithm in ("MD5", "SHA-1"))


def test_detects_across_languages(tmp_path):
    _write(tmp_path, "app.js", "const k = crypto.generateKeyPairSync('rsa', {});\n")
    _write(tmp_path, "Main.java", 'MessageDigest.getInstance("SHA-1");\n')
    _write(tmp_path, "main.go", 'import "crypto/ecdsa"\n')
    _write(tmp_path, "x.rb", "Digest::MD5.hexdigest('a')\n")
    families = {f.family for f in scan_path(str(tmp_path))}
    assert {"rsa", "sha1", "ecc", "md5"} <= families


def test_detects_extended_languages(tmp_path):
    _write(tmp_path, "a.cs", "var rsa = new RSACryptoServiceProvider(2048);\nvar md5 = MD5.Create();\n")
    _write(tmp_path, "b.php", "<?php $k = openssl_pkey_new(); $h = md5($data); ?>\n")
    _write(tmp_path, "c.rs", "use rsa::RsaPrivateKey;\nlet d = Sha1::new();\n")
    _write(tmp_path, "d.swift", "let digest = Insecure.MD5.hash(data: data)\n")
    families = {f.family for f in scan_path(str(tmp_path))}
    assert "rsa" in families
    assert "md5" in families
    assert "sha1" in families


def test_deduplicates_per_line_and_family(tmp_path):
    # This line matches the generic RSA rule, the RSA-2048 rule, AND the AST rule.
    _write(tmp_path, "c.py",
           "from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "k = rsa.generate_private_key(public_exponent=3, key_size=2048)\n")
    findings = scan_path(str(tmp_path))
    line2 = [f for f in findings if f.line_number == 2 and f.family == "rsa"]
    assert len(line2) == 1, f"expected 1 deduped rsa finding, got {len(line2)}"


def test_clean_code_has_no_findings(tmp_path):
    _write(tmp_path, "ok.py", "def add(a, b):\n    return a + b\n")
    assert scan_path(str(tmp_path)) == []


def test_minified_files_are_skipped(tmp_path):
    # Same matching content: the normal file is flagged, the minified ones are not
    # (machine-generated bundles are skipped to avoid false positives).
    snippet = "const k = crypto.createCipheriv('rc4', key, iv);\n"
    _write(tmp_path, "net.js", snippet)              # detected
    _write(tmp_path, "net.min.js", snippet)          # skipped by name
    _write(tmp_path, "vendor-min.js", snippet)       # skipped by name
    _write(tmp_path, "app.bundle.js", snippet)       # skipped by name
    _write(tmp_path, "packed.js", "x();" + "a" * 2100 + snippet)  # skipped: huge line
    files = {f.file_path for f in scan_path(str(tmp_path))}
    assert files == {"net.js"}, f"expected only net.js, got {files}"


def test_python_string_and_comment_matches_are_ignored(tmp_path):
    # Crypto keywords inside docstrings, log messages, and exception strings are
    # documentation, not usage, and must not be flagged. Real usage in the same
    # file is still detected by the AST engine.
    _write(tmp_path, "svc.py",
           "import hashlib\n"
           "def rotate():\n"
           '    """This service no longer uses MD5 or RSA or ECDSA."""\n'
           '    logger.info("Disabling RSA and DSA fallback")\n'
           '    raise ValueError("SHA-1 is not allowed")\n'
           '    return hashlib.md5(b"x")   # real usage, still caught\n')
    algos = {f.algorithm for f in scan_path(str(tmp_path))}
    assert algos == {"MD5"}, f"expected only the real MD5 usage, got {algos}"


def test_string_masking_is_what_removes_false_positives(tmp_path):
    # Without masking (naive line regex) the same decoy yields false positives;
    # masking is what removes them. This guards the precision improvement.
    _write(tmp_path, "d.py",
           "def f():\n"
           '    """uses RSA and MD5"""\n'
           '    log("ECDSA here")\n')
    assert scan_path(str(tmp_path)) == []
    naive = {f.algorithm for f in scan_path(str(tmp_path), mask_strings=False)}
    assert {"RSA", "MD5", "ECDSA"} <= naive


def test_cross_language_string_and_comment_awareness(tmp_path):
    # Non-Python usage-awareness: crypto names in trailing/block comments and in
    # prose string literals must be ignored, while genuine usages whose algorithm
    # is named *inside* a string argument (getInstance("SHA-1")) are still caught.
    _write(tmp_path, "Legacy.java",
           "public class L {\n"
           "  int n = 2048; // was an RSA-2048 key\n"
           "  /* dropped MD5 and ECDSA long ago */\n"
           '  void run() throws Exception {\n'
           '    String note = "migrated off 3DES and RC4";\n'
           '    MessageDigest d = MessageDigest.getInstance("SHA-1");\n'
           '    Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");\n'
           "  }\n"
           "}\n")
    families = {f.family for f in scan_path(str(tmp_path))}
    # Real usages recovered from string arguments:
    assert "sha1" in families
    assert "3des" in families
    # Prose/comment mentions NOT flagged:
    assert "rsa" not in families
    assert "ecc" not in families
    assert "rc4" not in families  # only appeared inside a prose string
    assert "md5" not in families


def test_js_string_argument_usage_survives_masking(tmp_path):
    _write(tmp_path, "net.js",
           'const k = crypto.generateKeyPairSync("rsa", {});\n'
           'const ctx = tls.createSecureContext({ secureProtocol: "TLSv1_method" });\n'
           'const c = crypto.createCipheriv("aes-128-gcm", key, iv);\n'
           'console.log("never use MD5 or ECDSA");\n')
    families = {f.family for f in scan_path(str(tmp_path))}
    assert {"rsa", "tls_old", "aes128"} <= families
    assert "md5" not in families and "ecc" not in families


def test_go_import_strings_are_preserved_but_comments_masked(tmp_path):
    # Go's detection relies on import *strings*, so those must survive, while a
    # crypto name in a trailing comment must not be flagged.
    _write(tmp_path, "main.go",
           'package main\n'
           'import "crypto/ecdsa"\n'
           'var x = 1 // migrated off RSA\n')
    families = {f.family for f in scan_path(str(tmp_path))}
    assert "ecc" in families
    assert "rsa" not in families


def test_dependency_scanning_flags_known_crypto_packages(tmp_path):
    _write(tmp_path, "requirements.txt",
           "cryptography==42.0.5\nrsa==4.9\nrequests>=2.0\n# a comment\n")
    _write(tmp_path, "package.json",
           '{"dependencies": {"node-forge": "^1.3.1", "left-pad": "1.0.0"}}')

    findings = scan_path(str(tmp_path), scan_deps=True)
    deps = [f for f in findings if f.origin == "dependency"]
    assert deps, "expected dependency findings"

    components = {f.component for f in deps}
    assert {"cryptography", "rsa", "node-forge"} <= components
    # Non-crypto packages are never flagged.
    assert "requests" not in components and "left-pad" not in components

    # Findings carry a purl and a pinned version where available.
    crypto = next(f for f in deps if f.component == "cryptography")
    assert crypto.purl == "pkg:pypi/cryptography@42.0.5"
    assert crypto.version == "42.0.5"
    assert crypto.confidence == "medium"


def test_dependency_scanning_is_opt_in(tmp_path):
    _write(tmp_path, "requirements.txt", "cryptography==42.0.5\n")
    # Default (scan_deps=False) must not read manifests, so behavior is unchanged.
    assert all(f.origin == "source" for f in scan_path(str(tmp_path)))


def test_findings_carry_callsite_fix(tmp_path):
    # Drop-in families get a concrete before/after; asymmetric families get a
    # migration pointer instead of a false "just swap it" promise.
    _write(tmp_path, "h.py", "import hashlib\nh = hashlib.md5(b'x')\n")
    md5 = next(f for f in scan_path(str(tmp_path)) if f.family == "md5")
    assert md5.fix["drop_in"] is True
    assert md5.fix["before"] and md5.fix["after"]
    assert "sha256" in md5.fix["after"].lower()

    _write(tmp_path, "k.py", "from x import rsa\nk = rsa.generate_private_key()\n")
    rsa_f = next(f for f in scan_path(str(tmp_path)) if f.family == "rsa")
    assert rsa_f.fix["drop_in"] is False
    assert "ML-KEM" in rsa_f.fix["action"] or "ML-DSA" in rsa_f.fix["action"]
    assert rsa_f.fix["library"]


def test_reachability_ranking(tmp_path):
    _write(tmp_path, "live.py",
           "import hashlib\n"
           "top = hashlib.md5(b'x')\n"          # module-level -> reachable
           "def used():\n    return hashlib.sha1(b'y')\n"  # referenced below
           "def dead():\n    return hashlib.md5(b'z')\n"   # never referenced
           "print(used())\n")
    _write(tmp_path, "tests/test_it.py", "import hashlib\ndef t():\n    return hashlib.md5(b'x')\n")

    by_loc = {(f.file_path, f.line_number): f.reachability
              for f in scan_path(str(tmp_path), reachability=True)}
    assert by_loc[("live.py", 2)] == "reachable"       # module level
    assert by_loc[("live.py", 4)] == "reachable"       # used() is referenced
    assert by_loc[("live.py", 6)] == "unreferenced"    # dead()
    assert by_loc[("tests/test_it.py", 3)] == "test/example"


def test_reachability_is_opt_in(tmp_path):
    _write(tmp_path, "a.py", "import hashlib\nh = hashlib.md5(b'x')\n")
    assert all(f.reachability == "" for f in scan_path(str(tmp_path)))


def test_transitive_lockfile_dependencies(tmp_path):
    # A package pinned only in a lockfile is flagged as transitive; one also in a
    # manifest keeps its direct record (direct beats transitive on dedup).
    _write(tmp_path, "requirements.txt", "cryptography==42.0.5\n")
    _write(tmp_path, "poetry.lock",
           '[[package]]\nname = "cryptography"\nversion = "42.0.5"\n\n'
           '[[package]]\nname = "ecdsa"\nversion = "0.18.0"\n')

    deps = {f.component: f for f in scan_path(str(tmp_path), scan_deps=True)
            if f.origin == "dependency"}
    assert deps["cryptography"].scope == "direct"      # manifest wins
    assert deps["cryptography"].file_path == "requirements.txt"
    assert deps["ecdsa"].scope == "transitive"         # lockfile-only
    assert deps["ecdsa"].purl == "pkg:pypi/ecdsa@0.18.0"


def test_npm_package_lock_is_transitive(tmp_path):
    _write(tmp_path, "package-lock.json",
           '{"packages": {"node_modules/node-forge": {"version": "1.3.1"},'
           ' "node_modules/left-pad": {"version": "1.0.0"}}}')
    deps = {f.component for f in scan_path(str(tmp_path), scan_deps=True)
            if f.origin == "dependency"}
    assert "node-forge" in deps and "left-pad" not in deps


def _npm_deps(tmp_path):
    return {f.component: f for f in scan_path(str(tmp_path), scan_deps=True)
            if f.origin == "dependency"}


def test_npm_local_links_are_not_dependencies(tmp_path):
    # A package that links itself (bitcoinjs-lib's own package.json does) or a
    # local folder is not a registry dependency; "." must never become a version.
    _write(tmp_path, "package.json",
           '{"name": "bitcoinjs-lib", "devDependencies": {\n"bitcoinjs-lib": ".",\n'
           '"node-forge": "file:../forge",\n"elliptic": "6.6.1"\n}}')
    _write(tmp_path, "package-lock.json",
           '{"packages": {"": {"name": "bitcoinjs-lib", "version": "7.0.5"},'
           ' "node_modules/bitcoinjs-lib": {"resolved": "", "link": true},'
           ' "node_modules/elliptic": {"version": "6.6.1"}}}')
    deps = _npm_deps(tmp_path)
    assert set(deps) == {"elliptic"}
    assert deps["elliptic"].purl == "pkg:npm/elliptic@6.6.1"


def test_npm_range_takes_the_lockfile_version(tmp_path):
    # "^2.2.0" names no single version: the lockfile's exact 2.2.3 is what is
    # installed, and the package stays direct because the manifest lists it.
    _write(tmp_path, "package.json", '{"devDependencies": {"tiny-secp256k1": "^2.2.0"}}')
    _write(tmp_path, "package-lock.json",
           '{"packages": {"node_modules/tiny-secp256k1": {"version": "2.2.3"}}}')
    dep = _npm_deps(tmp_path)["tiny-secp256k1"]
    assert dep.scope == "direct"
    assert dep.file_path == "package.json"
    assert dep.version == "2.2.3"
    assert dep.purl == "pkg:npm/tiny-secp256k1@2.2.3"


def test_npm_versions_without_a_lockfile(tmp_path):
    # Exact pins keep their version; a range alone records none rather than a
    # guess, so the purl carries no version.
    _write(tmp_path, "package.json",
           '{"dependencies": {\n"node-forge": "=1.3.1",\n"elliptic": "^6.5.0",\n'
           '"jsonwebtoken": "latest"\n}}')
    deps = _npm_deps(tmp_path)
    assert deps["node-forge"].purl == "pkg:npm/node-forge@1.3.1"
    assert deps["elliptic"].version == "" and deps["elliptic"].purl == "pkg:npm/elliptic"
    assert deps["jsonwebtoken"].purl == "pkg:npm/jsonwebtoken"


def test_findings_carry_confidence(tmp_path):
    _write(tmp_path, "c.py", "from x import rsa\nk = rsa.generate_private_key()\n")
    findings = scan_path(str(tmp_path))
    assert findings
    assert all(f.confidence in ("high", "medium") for f in findings)
    assert any(f.confidence == "high" for f in findings)


def test_low_risk_classification(tmp_path):
    _write(tmp_path, "s.py", "import hashlib\nh = hashlib.sha256(b'x')\n")
    findings = scan_path(str(tmp_path))
    assert any(f.algorithm == "SHA-256" and f.risk_level == RISK_LOW for f in findings)


def test_findings_are_enriched_with_recommendations(tmp_path):
    _write(tmp_path, "c.py", "from x import rsa\nrsa.generate_private_key()\n")
    findings = scan_path(str(tmp_path))
    assert findings
    f = findings[0]
    assert f.recommendation and f.nist_reference and f.complexity


@pytest.mark.parametrize("bad_url", [
    "https://evil.com/a/b",
    "http://github.com/a/b",
    "https://github.com/a/b/../../c",
    "git@github.com:a/b.git",
    "ftp://github.com/a/b",
])
def test_repo_url_validation_rejects_bad_urls(bad_url):
    with pytest.raises(ValueError):
        _validate_repo_url(bad_url)


def test_repo_url_validation_accepts_good_url():
    assert _validate_repo_url("https://github.com/org/app") == "https://github.com/org/app"


# ---- TLS: disable flags are the mitigation, not exposure -------------------
# Every tls_old finding in a random sample of real-world findings was one of
# these (benchmark/RESULTS-precision.md): OP_NO_* flags that turn the old
# protocol off. They must stay silent, and real selections must still fire.

@pytest.mark.parametrize("line", [
    "ctx.options |= ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1\n",
    'OP_NO_SSLv3 = getattr(_ssl, "OP_NO_SSLv3", 0)\n',
    "    ssl.TLSVersion.TLSv1_2: _OP_NO_SSLv2_OR_SSLv3 | _OP_NO_TLSv1_3,\n",
])
def test_tls_disable_flags_are_not_findings(tmp_path, line):
    _write(tmp_path, "tls.py", "import ssl\n" + line)
    assert not [f for f in scan_path(str(tmp_path)) if f.family == "tls_old"]


@pytest.mark.parametrize("line, label", [
    ("ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", "TLS 1.0"),
    ("ctx = SSL.Context(SSL.SSLv3_METHOD)\n", "TLS 1.0"),
    ("ctx.minimum_version = ssl.TLSVersion.TLSv1\n", "TLS 1.0"),
    ("ctx.minimum_version = ssl.TLSVersion.TLSv1_1\n", "TLS 1.1"),
])
def test_tls_old_selections_are_still_found(tmp_path, line, label):
    _write(tmp_path, "tls.py", "import ssl\n" + line)
    algos = {f.algorithm for f in scan_path(str(tmp_path)) if f.family == "tls_old"}
    assert label in algos


# ---- Recall fixes from the real-code recall sample (benchmark/RESULTS-recall*.md) ----

def _families_by_line(tmp_path, name, content):
    _write(tmp_path, name, content)
    out = {}
    for f in scan_path(str(tmp_path)):
        out.setdefault(f.line_number, set()).add(f.family)
    return out


@pytest.mark.parametrize("line, family", [
    ("from paramiko.rsakey import RSAKey", "rsa"),
    ("k = RSAKey.from_private_key_file(path)", "rsa"),
    ("def load(k: RSAPrivateKey): ...", "rsa"),
    ("from paramiko.ecdsakey import ECDSAKey", "ecc"),
    ("k = Ed25519Key.from_private_key_file(path)", "ecc"),
    ("from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey", "ecc"),
    ("k = DH.import_x25519_private_key(data)", "ecc"),
    ("k = DSSKey(filename=path)", "dsa"),
])
def test_key_classes_and_curve25519_are_found(tmp_path, line, family):
    assert family in _families_by_line(tmp_path, "k.py", line + "\n").get(1, set())


@pytest.mark.parametrize("line, family", [
    ('if keytype == "ssh-rsa":', "rsa"),
    ('opts.key_types = ("rsa-sha2-512",)', "rsa"),
    ('jwk = {"kty": "RSA", "n": n}', "rsa"),
    ('token = jwt.encode(payload, key, algorithm="ES256")', "ecc"),
    ('key = ECC.generate(curve="P-256")', "ecc"),
    ('kex = "diffie-hellman-group14-sha1"', "dh"),
    ('opts.digests = ("hmac-md5-96",)', "md5"),
])
def test_identifier_literals_are_found(tmp_path, line, family):
    assert family in _families_by_line(tmp_path, "s.py", line + "\n").get(1, set())


@pytest.mark.parametrize("line", [
    'log.info("falling back to RSA for this host")',   # prose: not a bare identifier
    'raise ValueError("ECDSA keys are not supported")',
    'name = "rsa.key"',                                # a filename, not the algorithm
])
def test_prose_strings_stay_out(tmp_path, line):
    assert not _families_by_line(tmp_path, "p.py", line + "\n")


def test_identifier_literals_in_other_languages(tmp_path):
    lines = _families_by_line(tmp_path, "a.js",
                              'const alg = "RS256";\n// const old = "ssh-rsa";\n')
    assert "rsa" in lines.get(1, set())
    assert 2 not in lines


@pytest.mark.parametrize("line", [
    "suite = HPKE(KEM.MLKEM768_X25519)",
    "sk = MLKEM768X25519PrivateKey(mlkem_sk, x25519_sk)",
    'group = "X25519MLKEM768"',
])
def test_pq_hybrids_are_not_flagged_as_ecc(tmp_path, line):
    assert "ecc" not in _families_by_line(tmp_path, "h.py", line + "\n").get(1, set())


def test_disabled_algorithm_lists_are_not_findings(tmp_path):
    lines = _families_by_line(
        tmp_path, "t.py",
        'Transport(sock, disabled_algorithms={"keys": ["rsa-sha2-512"], "macs": ["hmac-md5"]})\n')
    assert not lines


def test_test_names_are_not_findings(tmp_path):
    lines = _families_by_line(tmp_path, "test_x.py",
                              "def test_sign_ed25519_key():\n    pass\n"
                              "class TestMD5Digest:\n    pass\n")
    assert not lines


def test_coverage_counts_scanned_and_skipped(tmp_path):
    from cli.reporter import build_report, to_html
    from cli.scanner import scan_path
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n")
    (tmp_path / "b.js").write_text("const x = 1;\n")
    (tmp_path / "notes.txt").write_text("RSA\n")
    (tmp_path / "skip.py").write_text("import hashlib\n")
    cov = {}
    findings = scan_path(str(tmp_path), exclude=["skip.py"], coverage=cov)
    c = build_report(findings, "t", coverage=cov)["coverage"]
    assert c["files_scanned"] == 2
    assert c["languages"] == {"python": 1, "javascript": 1}
    assert c["skipped"] == {"unsupported_type": 1, "excluded": 1}
    assert any("Dependencies" in i for i in c["not_inspected"])  # deps off by default
    assert "does not mean quantum-safe" in c["note"]
    assert "Coverage" in to_html(build_report(findings, "t", coverage=cov))
    assert "coverage" not in build_report(findings, "t")  # opt-in, API unchanged


def test_cnsa2_section_counts_disallowed_algorithms(tmp_path):
    from cli.reporter import build_report, to_html
    from cli.scanner import scan_path
    (tmp_path / "a.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                   "import hashlib; hashlib.md5(b'')\n")
    findings = scan_path(str(tmp_path))
    n = build_report(findings, "t")["cnsa2"]
    assert n["not_allowed"] == len(findings) > 0
    assert any("RSA" in a for a in n["algorithms"]) and "MD5" in n["algorithms"]
    assert n["check_parameters"] == 0
    assert "ML-KEM-1024" in n["note"]
    assert "CNSA 2.0:" in to_html(build_report(findings, "t"))
    assert build_report([], "t")["cnsa2"]["not_allowed"] == 0


def test_wallet_libraries_are_flagged(tmp_path):
    from cli.scanner import scan_path
    (tmp_path / "w.py").write_text("from coincurve import PrivateKey\nfrom eth_account import Account\nacct = Account.from_key(key)\n")
    (tmp_path / "w.js").write_text("const { ECPairFactory } = require('ecpair');\nconst w = ethers.Wallet.createRandom();\n")
    (tmp_path / "plain.py").write_text("wallet = {'balance': 0}\naccount = load()\n")
    # Ordinary ORM code, not wallet keys (Rails, Sequelize).
    (tmp_path / "orm.js").write_text("const user = await Account.create({ name: 'a' });\n")
    (tmp_path / "orm.rb").write_text("@account = Account.create(params)\naccount.sign_in(user)\n")
    found = {(f.file_path, f.line_number) for f in scan_path(str(tmp_path)) if f.family == "wallet"}
    assert found == {("w.py", 1), ("w.py", 2), ("w.py", 3), ("w.js", 1), ("w.js", 2)}


def test_wallet_dependencies_are_flagged(tmp_path):
    from cli.scanner import scan_path
    (tmp_path / "package.json").write_text('{"dependencies": {"bitcoinjs-lib": "^6.1.0", "left-pad": "1.0.0"}}')
    deps = [f for f in scan_path(str(tmp_path), scan_deps=True) if f.origin == "dependency"]
    assert [(f.component, f.family) for f in deps] == [("bitcoinjs-lib", "wallet")]


def test_fail_on_cnsa2_sets_the_exit_code(tmp_path):
    from cli.cli import main
    bad = tmp_path / "bad"; bad.mkdir()
    (bad / "a.py").write_text("import hashlib\nhashlib.sha256(b'')\n")  # LOW, but not CNSA 2.0
    ok = tmp_path / "ok"; ok.mkdir()
    (ok / "a.py").write_text("x = 1\n")
    args = ["scan", "--no-sync", "--no-deps", "--fail-on-cnsa2", "--path"]
    assert main(args + [str(bad)]) == 1
    assert main(args + [str(ok)]) == 0
    assert main(["scan", "--no-sync", "--no-deps", "--path", str(bad)]) == 0


def test_urls_file_scans_each_host_into_one_report(tmp_path, monkeypatch):
    import json
    from cli import tlsscan
    from cli.cli import main
    from cli.scanner import Finding

    def fake(host):
        if host == "down.example":
            raise OSError("timed out")
        pq = host == "pq.example"
        f = Finding(file_path=f"{host} [key exchange]", line_number=0, algorithm="ECDH",
                    risk_level="HIGH", why="classical", family="ecc")
        return ([] if pq else [f]), {"key_exchange": "X25519MLKEM768" if pq else "X25519",
                                     "key_exchange_post_quantum": pq, "protocol": "TLSv1.3"}
    monkeypatch.setattr(tlsscan, "scan_url", fake)
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# ours\npq.example\nold.example  # legacy\n\ndown.example\nold.example\n")
    out = tmp_path / "r.json"
    assert main(["scan", "--no-sync", "--urls", str(hosts), "--output", str(out)]) == 0
    r = json.loads(out.read_text())
    assert [h["host"] for h in r["hosts"]] == ["pq.example", "old.example", "down.example"]
    assert r["hosts"][0]["post_quantum"] and not r["hosts"][1]["post_quantum"]
    assert "timed out" in r["hosts"][2]["error"]
    assert r["summary"]["high"] == 1 and r["target"] == "3 hosts from hosts.txt"
    assert main(["scan", "--no-sync", "--urls", str(hosts), "--fail-on-high"]) == 1
    from cli.reporter import to_html
    assert "1 post-quantum, 1 classical-only, 1 not checked" in to_html(r)
    (tmp_path / "empty.txt").write_text("# nothing\n")
    assert main(["scan", "--no-sync", "--urls", str(tmp_path / "empty.txt")]) == 1


# --------------------------------------------------------------------------- #
# Mistakes found by checking five well-known projects (docs/scan-results.md)
# --------------------------------------------------------------------------- #
def _families(tmp_path, name, code):
    path = tmp_path / name
    path.write_text(code)
    return {(f.line_number, f.family) for f in scan_path(str(tmp_path))}


def test_es384_is_not_3des(tmp_path):
    assert _families(tmp_path, "a.go", "var m = SigningMethodES384\n") == set()


@pytest.mark.parametrize("code", [
    "c = DES3.new(key)", "x = CKM_DES3_CBC", "x = useDES3", "x = EVP_des_ede3_cbc()", "c = TripleDES(key)",
])
def test_real_3des_is_still_found(tmp_path, code):
    assert (1, "3des") in _families(tmp_path, "a.py", code + "\n")


@pytest.mark.parametrize("name", ["myproposal.h", "a.js"])
def test_comma_separated_algorithm_list_is_found(tmp_path, name):
    code = ('x = f("mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha256",\n'
            '  "ecdh-sha2-nistp256",\n'
            '  "hmac-sha1-etm@openssh.com,",\n'
            '  "sk-ssh-ed25519@openssh.com,")\n')
    assert _families(tmp_path, name, code) == {(1, "ecc"), (1, "dh"), (2, "ecc"), (3, "sha1"), (4, "ecc")}


def test_comma_separated_algorithm_list_is_found_in_python(tmp_path):
    assert _families(tmp_path, "a.py", 'KEX = "rsa-sha2-512,ssh-ed25519"\n') == {(1, "rsa"), (1, "ecc")}


def test_prose_and_comments_with_commas_stay_out(tmp_path):
    code = ('/* "ssh-ed25519" */\nx = "Supports RSA, DSA and MD5";\n'
            "throw new Error('Key algorithm must be \"RSA\".');\n")
    assert _families(tmp_path, "a.js", code) == set()


def test_ml_dsa_and_sntrup_hybrids_are_not_flagged(tmp_path):
    code = ("name = _PATH_SSH_CLIENT_ID_MLDSA44_ED25519;\n"
            "k = kex_sntrup761_x25519(a);\n")
    assert _families(tmp_path, "a.c", code) == set()


def test_file_that_implements_a_hybrid_is_not_flagged(tmp_path):
    code = ("from cryptography.hazmat.primitives.asymmetric import mlkem\n"
            'name = "mlkem768x25519-sha256"\n'
            "k = X25519PrivateKey.generate()\n")
    assert _families(tmp_path, "kex_mlkem.py", code) == set()


def test_separate_classical_use_in_a_post_quantum_file_is_still_flagged(tmp_path):
    code = "a = mldsa.generate()\nk = Ed25519PrivateKey.generate()\n"
    assert _families(tmp_path, "mldsa.py", code) == {(2, "ecc")}


def test_importing_ecc_and_ml_dsa_on_one_line_is_still_flagged(tmp_path):
    assert _families(tmp_path, "a.py", "from Crypto.PublicKey import ECC, MLDSA\n") == {(1, "ecc")}


def test_classical_fallback_next_to_a_hybrid_is_still_flagged(tmp_path):
    code = 'KEYS = ["ssh-mldsa44-ed25519", "ssh-ed25519"]\n'
    assert _families(tmp_path, "a.py", code) == {(1, "ecc")}


def test_regress_folder_counts_as_tests(tmp_path):
    (tmp_path / "regress").mkdir()
    (tmp_path / "regress" / "a.c").write_text("RSA_free(rsa);\n")
    (f,) = scan_path(str(tmp_path), reachability=True)
    assert f.reachability == "test/example"



@pytest.mark.parametrize("path, label", [
    ("my-provider-test/src/kx.rs", "test/example"),
    ("connect_tests/kx.rs", "test/example"),
    ("src/hpke/tests.rs", "test/example"),
    ("latest/kx.rs", "reachable"),
    ("contest/kx.rs", "reachable"),
])
def test_rust_style_test_packages_count_as_tests(tmp_path, path, label):
    target = tmp_path / path
    target.parent.mkdir(parents=True)
    target.write_text("let key = Rsa::generate(2048);\n")
    found = scan_path(str(tmp_path), reachability=True)
    found = getattr(found, "findings", found)
    assert found and {f.reachability for f in found} == {label}


HYBRID_STRUCT = """
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid {
    classical: X25519,
    post_quantum: MLKEM768,
    layout: HybridLayout {
        classical_share_len: X25519_LEN,
        post_quantum_share_len: MLKEM768_LEN,
    },
};
"""


def test_classical_half_of_a_hybrid_struct_is_not_flagged(tmp_path):
    """rustls spells a hybrid as a struct with one field per half."""
    assert _families(tmp_path, "kx.rs", HYBRID_STRUCT) == set()


@pytest.mark.parametrize("code", [
    "let groups = Groups {\n    first: X25519,\n    second: MLKEM768,\n};\n",
    "let a = Hybrid {\n    kem: MLKEM768,\n};\nlet b = Plain {\n    kx: X25519,\n};\n",
    "let a = Hybrid {\n    first: X25519,\n    second: P256,\n};\nlet b = MLKEM768;\n",
])
def test_classical_key_exchange_near_ml_kem_is_still_flagged(tmp_path, code):
    assert "ecc" in {family for _, family in _families(tmp_path, "kx.rs", code)}


def test_a_hash_kept_in_a_variable_is_reported_once(tmp_path):
    code = "import hashlib\nsha1 = hashlib.sha1()\nsha1.update(b'x')\nprint(sha1.hexdigest())\n"
    assert _families(tmp_path, "a.py", code) == {(2, "sha1")}


def test_a_hash_passed_in_or_created_later_is_still_reported(tmp_path):
    code = "def f(sha1):\n    sha1.update(b'x')\nmd5.update(b'x')\nmd5 = hashlib.md5()\n"
    assert _families(tmp_path, "a.py", code) == {(1, "sha1"), (2, "sha1"), (3, "md5"), (4, "md5")}


def test_a_second_hash_on_the_same_line_is_still_reported(tmp_path):
    code = "sha1 = hashlib.sha1()\nsha1.update(hashlib.md5(x).digest())\n"
    assert _families(tmp_path, "a.py", code) == {(1, "sha1"), (2, "md5")}


def test_a_label_added_to_java_text_is_not_a_finding(tmp_path):
    code = 'sb.append("RSA");\nlist.append("ssh-rsa");\nKeyPairGenerator.getInstance("RSA");\n'
    assert _families(tmp_path, "A.java", code) == {(2, "rsa"), (3, "rsa")}


def test_an_algorithm_added_to_a_python_list_is_still_reported(tmp_path):
    assert _families(tmp_path, "a.py", 'kinds.append("RSA")\n') == {(1, "rsa")}


def test_inline_rust_test_module_counts_as_tests(tmp_path):
    (tmp_path / "lib.rs").write_text(
        "let a = Rsa::generate(1);\n#[cfg(test)]\nmod tests {\n    fn t() {\n"
        "        let b = Rsa::generate(2);\n    }\n}\nlet c = Rsa::generate(3);\n")
    found = scan_path(str(tmp_path), reachability=True)
    found = getattr(found, "findings", found)
    assert {f.line_number: f.reachability for f in found} == {
        1: "reachable", 5: "test/example", 8: "reachable"}
