"""Live SSH check: KEXINIT parsing, findings, target guard, and the CLI flag."""

import json
import socket
import struct
import threading

import pytest

from cli import sshscan
from cli.tlsscan import UnsafeTarget

OLD = {"kex": ["curve25519-sha256", "diffie-hellman-group14-sha256", "ext-info-s"],
       "host_key": ["rsa-sha2-512", "ssh-ed25519"], "ciphers": ["aes256-gcm@openssh.com"]}
NEW = {"kex": ["mlkem768x25519-sha256", "curve25519-sha256", "kex-strict-s-v00@openssh.com"],
       "host_key": ["ssh-ed25519"], "ciphers": ["chacha20-poly1305@openssh.com"]}


def _kexinit(lists: dict) -> bytes:
    body = bytes([20]) + b"\x00" * 16
    for name in ("kex", "host_key", "ciphers", "ciphers"):
        s = ",".join(lists[name]).encode()
        body += struct.pack(">I", len(s)) + s
    for _ in range(6):  # mac x2, compression x2, languages x2
        body += struct.pack(">I", 0)
    body += b"\x00" + b"\x00" * 4  # first_kex_packet_follows + reserved
    pad = 8 - (len(body) + 5) % 8 + 8
    packet = bytes([pad]) + body + b"\x00" * pad
    return struct.pack(">I", len(packet)) + packet


def test_parse_kexinit_reads_the_lists():
    raw = _kexinit(OLD)
    assert sshscan.parse_kexinit(raw[5:-raw[4]]) == OLD


def test_parse_kexinit_rejects_truncation():
    with pytest.raises(RuntimeError):
        sshscan.parse_kexinit(bytes([20]) + b"\x00" * 16 + struct.pack(">I", 999) + b"abc")


def test_classical_server_is_high_and_pq_server_is_low():
    old = sshscan.findings_for("old.example", OLD)
    kex = old[0]
    assert kex.risk_level == "HIGH" and kex.algorithm == "curve25519-sha256 key exchange"
    assert "ext-info" not in kex.snippet
    assert {f.family for f in old[1:]} == {"rsa", "ecc"}  # one per host-key family

    new = sshscan.findings_for("new.example", NEW)
    assert new[0].risk_level == "LOW" and new[0].family == "pqc_hybrid"
    assert new[0].file_path == "new.example [ssh]"


@pytest.mark.parametrize("bad", ["", "root@example.com", "example.com:2200",
                                 "https://example.com", "ssh://:22"])
def test_ssh_target_guard(bad):
    with pytest.raises(UnsafeTarget):
        sshscan.parse_ssh_target(bad)


def test_ssh_target_accepts_host_and_port():
    assert sshscan.parse_ssh_target("example.com") == ("example.com", 22)
    assert sshscan.parse_ssh_target("ssh://example.com:2222") == ("example.com", 2222)


def test_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **k: [(0, 0, 0, "", ("169.254.169.254", 22))])
    with pytest.raises(UnsafeTarget):
        sshscan.scan_ssh("metadata.example")


def test_server_kexinit_over_a_real_socket():
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    got = {}

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"a pre-banner line\r\nSSH-2.0-OpenSSH_9.9\r\n")
            got["client"] = conn.recv(64)
            conn.sendall(_kexinit(NEW))
    t = threading.Thread(target=serve)
    t.start()
    banner, lists = sshscan.server_kexinit("127.0.0.1", port, timeout=5)
    t.join()
    srv.close()
    assert banner == "SSH-2.0-OpenSSH_9.9"
    assert got["client"].startswith(b"SSH-2.0-")
    assert lists["kex"][0] == "mlkem768x25519-sha256"


def test_cli_ssh_flag_writes_report_and_fails_on_high(tmp_path, monkeypatch):
    from cli.cli import main

    monkeypatch.setattr(sshscan, "scan_ssh",
                        lambda h: (sshscan.findings_for(h, OLD), {"host": h, "kex": OLD["kex"]}))
    out = tmp_path / "r.json"
    assert main(["scan", "--no-sync", "--ssh", "old.example", "--output", str(out)]) == 0
    r = json.loads(out.read_text())
    assert r["ssh"]["host"] == "old.example" and r["summary"]["high"] >= 1
    assert main(["scan", "--no-sync", "--ssh", "old.example", "--fail-on-high"]) == 1
    sarif = tmp_path / "r.sarif"
    main(["scan", "--no-sync", "--ssh", "old.example", "--output", str(sarif)])
    loc = json.loads(sarif.read_text())["runs"][0]["results"][0]["locations"][0]
    assert loc["physicalLocation"]["artifactLocation"]["uri"] == "ssh://old.example"


def test_urls_file_mixes_https_and_ssh_hosts(tmp_path, monkeypatch):
    from cli import tlsscan
    from cli.cli import main

    monkeypatch.setattr(sshscan, "scan_ssh", lambda h: (
        sshscan.findings_for(h, NEW if "new" in h else OLD),
        {"kex": NEW["kex"] if "new" in h else OLD["kex"]}))
    monkeypatch.setattr(tlsscan, "scan_url", lambda h: (
        [], {"key_exchange": "X25519MLKEM768", "key_exchange_post_quantum": True,
             "protocol": "TLSv1.3"}))
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("web.example\nssh://new.example\nSSH://old.example:2222\n")
    out = tmp_path / "r.json"
    main(["scan", "--no-sync", "--urls", str(hosts), "--output", str(out)])
    rows = json.loads(out.read_text())["hosts"]
    assert [(r["protocol"], r["post_quantum"], r["key_exchange"]) for r in rows] == [
        ("TLSv1.3", True, "X25519MLKEM768"),
        ("SSH", True, "mlkem768x25519-sha256"),
        ("SSH", False, "curve25519-sha256"),
    ]


def test_ssh_findings_carry_server_fixes_and_report_scope(tmp_path, monkeypatch):
    from cli.cli import main
    from cli.remediation import ENDPOINT_FIXES
    from cli.reporter import SSH_SCOPE, TLS_SCOPE

    old = sshscan.findings_for("old.example", OLD)
    assert old[0].fix == ENDPOINT_FIXES["ssh_kex"].to_dict()
    assert all(f.fix == ENDPOINT_FIXES["ssh_hostkey"].to_dict() for f in old[1:])
    assert not sshscan.findings_for("new.example", NEW)[0].fix.get("after")  # LOW: nothing to fix

    monkeypatch.setattr(sshscan, "scan_ssh", lambda h: (sshscan.findings_for(h, OLD), {"kex": OLD["kex"]}))
    out = tmp_path / "r.json"
    main(["scan", "--no-sync", "--ssh", "old.example", "--output", str(out)])
    assert json.loads(out.read_text())["scope"] == SSH_SCOPE
    html = tmp_path / "r.html"
    main(["scan", "--no-sync", "--ssh", "old.example", "--output", str(html)])
    assert "Not checked:" in html.read_text(encoding="utf-8")
    hosts = tmp_path / "h.txt"
    hosts.write_text("ssh://old.example\n")
    main(["scan", "--no-sync", "--urls", str(hosts), "--output", str(out)])
    assert json.loads(out.read_text())["scope"] == SSH_SCOPE and TLS_SCOPE not in SSH_SCOPE


def test_legacy_algorithms_are_flagged_as_weak_today():
    lists = {"kex": ["curve25519-sha256", "diffie-hellman-group1-sha1"],
             "host_key": ["ssh-dss", "ssh-ed25519"], "ciphers": ["aes256-ctr", "3des-cbc"]}
    legacy = [f for f in sshscan.findings_for("old.example", lists) if f.algorithm == "Legacy SSH algorithms offered"]
    assert len(legacy) == 1 and legacy[0].risk_level == "MEDIUM"
    assert legacy[0].snippet == "legacy: diffie-hellman-group1-sha1,ssh-dss,3des-cbc"
    assert legacy[0].fix["action"].startswith("Stop offering")
    assert not [f for f in sshscan.findings_for("new.example", NEW) if "Legacy" in f.algorithm]


def test_a_dripping_ssh_server_cannot_stall_the_scan():
    import time
    from tests.test_tlsscan import _drip_server
    srv, port = _drip_server(b"x" * 100 + b"\r\nSSH-2.0-slow\r\n")
    start = time.monotonic()
    # On Python 3.9 socket.timeout is not yet a TimeoutError.
    with pytest.raises((TimeoutError, socket.timeout)):
        sshscan.server_kexinit("127.0.0.1", port, timeout=1.0)
    assert time.monotonic() - start < 3
    srv.close()


def test_urls_checks_hosts_in_parallel_and_keeps_file_order(tmp_path, monkeypatch):
    import time
    from cli import tlsscan
    from cli.cli import main

    def slow(h):
        time.sleep(0.6 if h.startswith("a") else 0.4)  # first host slowest: order must still hold
        if h == "bad.example":
            raise OSError("refused")
        return [], {"key_exchange": "X25519", "key_exchange_post_quantum": False, "protocol": "TLSv1.3"}
    monkeypatch.setattr(tlsscan, "scan_url", slow)
    names = ["a.example", "bad.example"] + [f"h{i}.example" for i in range(6)]
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("\n".join(names))
    out = tmp_path / "r.json"
    start = time.monotonic()
    main(["scan", "--no-sync", "--urls", str(hosts), "--output", str(out)])
    assert time.monotonic() - start < 2  # one at a time would take 3.4 s; in parallel about 0.6 s
    rows = json.loads(out.read_text())["hosts"]
    assert [r["host"] for r in rows] == names
    assert rows[1]["error"] == "refused"
