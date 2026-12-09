"""Scan a live SSH server for quantum-vulnerable key exchange and host keys.

An SSH server announces everything we need before any cryptography runs: after
the version banners each side sends an unencrypted KEXINIT listing the key
exchange and host-key algorithms it supports (RFC 4253 7.1). We read the
server's list and close. That is the same single connection ``ssh-keyscan``
makes: no login, no key exchange, no port scanning.

In SSH the *client's* preference order decides (RFC 4253 7.1), so the fact
that matters is whether the server offers a post-quantum hybrid at all. If it
does, any client that also offers one (OpenSSH 9.0+ for sntrup761, 9.9+ for
ML-KEM) negotiates it.
"""

from __future__ import annotations

import socket
import struct
from urllib.parse import urlsplit

from .remediation import ENDPOINT_FIXES
from .scanner import RISK_HIGH, RISK_LOW, RISK_MEDIUM, Finding
from .tlsscan import DEFAULT_TIMEOUT, UnsafeTarget, resolve_safely

ALLOWED_PORTS = frozenset({22, 2222})
_MAX_BANNER_LINES = 20
_MAX_PACKET = 35000          # RFC 4253 6.1: implementations must handle 35000
_KEXINIT = 20
_CLIENT_ID = b"SSH-2.0-QuantumSafeScan\r\n"


def parse_ssh_target(raw: str) -> tuple[str, int]:
    """``host``, ``host:port`` or ``ssh://host[:port]`` -> ``(host, port)``."""
    raw = (raw or "").strip()
    if not raw:
        raise UnsafeTarget("No target supplied.")
    if "://" not in raw:
        raw = "ssh://" + raw
    parts = urlsplit(raw)
    if parts.scheme != "ssh":
        raise UnsafeTarget(f"Only ssh targets are supported here (got {parts.scheme!r}).")
    if parts.username:
        raise UnsafeTarget("Give the host only; no user name is needed or sent.")
    if not parts.hostname:
        raise UnsafeTarget("Could not find a hostname in that target.")
    port = parts.port or 22
    if port not in ALLOWED_PORTS:
        raise UnsafeTarget(f"Port {port} is not allowed; permitted ports are {sorted(ALLOWED_PORTS)}.")
    return parts.hostname, port


def _read_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("SSH server closed the connection early.")
        buf += chunk
    return buf


def _read_line(sock: socket.socket) -> bytes:
    line = b""
    while not line.endswith(b"\n"):
        if len(line) > 255:   # RFC 4253 4.2: 255 bytes including CR LF
            raise RuntimeError("SSH banner line too long.")
        line += _read_exact(sock, 1)
    return line


def parse_kexinit(payload: bytes) -> dict:
    """The server's name-lists from a KEXINIT payload."""
    if not payload or payload[0] != _KEXINIT:
        raise RuntimeError("Expected the server's KEXINIT message.")
    pos = 17                    # message byte + 16-byte cookie
    lists = []
    for _ in range(4):          # kex, host key, cipher c2s, cipher s2c
        if pos + 4 > len(payload):
            raise RuntimeError("Truncated KEXINIT.")
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        pos += 4
        if pos + n > len(payload):
            raise RuntimeError("Truncated KEXINIT.")
        lists.append([s for s in payload[pos:pos + n].decode("ascii", "replace").split(",") if s])
        pos += n
    return {"kex": lists[0], "host_key": lists[1], "ciphers": lists[2]}


def server_kexinit(ip: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> tuple[str, dict]:
    """Return ``(banner, name_lists)`` read from the server."""
    with socket.create_connection((ip, port), timeout=timeout) as sock:
        for _ in range(_MAX_BANNER_LINES):   # servers may send lines before the version
            line = _read_line(sock)
            if line.startswith(b"SSH-"):
                break
        else:
            raise RuntimeError("No SSH version banner received.")
        banner = line.decode("ascii", "replace").strip()
        if not banner.startswith(("SSH-2.0-", "SSH-1.99-")):
            raise RuntimeError(f"Not an SSH-2 server: {banner!r}")
        sock.sendall(_CLIENT_ID)
        (length,) = struct.unpack(">I", _read_exact(sock, 4))
        if not 5 <= length <= _MAX_PACKET:
            raise RuntimeError("Implausible SSH packet length.")
        packet = _read_exact(sock, length)
        pad = packet[0]
        return banner, parse_kexinit(packet[1:length - pad])


def is_pq(name: str) -> bool:
    return any(t in name for t in ("mlkem", "sntrup", "mldsa", "slhdsa"))


def _host_key_family(name: str) -> str | None:
    if "rsa" in name:
        return "rsa"
    if "ecdsa" in name or "ed25519" in name or "ed448" in name:
        return "ecc"
    if "dss" in name:
        return "dsa"
    return None


#: Weak against ordinary computers today, quantum or not.
LEGACY = {
    "ssh-dss": "DSA host key",
    "ssh-rsa": "RSA signatures with SHA-1",
    "diffie-hellman-group1-sha1": "1024-bit DH with SHA-1",
    "diffie-hellman-group14-sha1": "DH with SHA-1",
    "diffie-hellman-group-exchange-sha1": "DH group exchange with SHA-1",
    "3des-cbc": "3DES cipher",
    "blowfish-cbc": "Blowfish cipher",
    "cast128-cbc": "CAST-128 cipher",
    "arcfour": "RC4 cipher", "arcfour128": "RC4 cipher", "arcfour256": "RC4 cipher",
}


def _finding(where: str, algorithm: str, risk: str, why: str, family: str, snippet: str) -> Finding:
    return Finding(file_path=where, line_number=0, algorithm=algorithm, risk_level=risk,
                   why=why, family=family, snippet=snippet, confidence="high",
                   origin="endpoint").enrich()


def findings_for(host: str, lists: dict) -> list[Finding]:
    where = f"{host} [ssh]"
    # OpenSSH lists pseudo-algorithms (ext-info-s, kex-strict-*) that are not key exchanges.
    kex = [k for k in lists["kex"] if not k.startswith(("ext-info-", "kex-strict-"))]
    out: list[Finding] = []

    pq = [k for k in kex if is_pq(k)]
    if pq:
        out.append(_finding(
            where, f"{pq[0]} key exchange", RISK_LOW,
            "The server offers a post-quantum hybrid key exchange. A client "
            "that also offers it negotiates it, so recorded sessions are not "
            "exposed by Shor's algorithm alone. Check your clients are recent "
            "(OpenSSH 9.0+ for sntrup761, 9.9+ for ML-KEM).",
            "pqc_hybrid", snippet="kex: " + ",".join(kex)))
    elif kex:
        out.append(_finding(
            where, f"{kex[0]} key exchange", RISK_HIGH,
            "The server offers only classical key exchange. Shor's algorithm "
            "recovers the session secret, so SSH sessions recorded today can "
            "be decrypted later. Enable mlkem768x25519-sha256 (OpenSSH 9.9+) "
            "or sntrup761x25519-sha512 (OpenSSH 9.0+).",
            "dh" if kex[0].startswith("diffie-hellman") else "ecc",
            snippet="kex: " + ",".join(kex)))
        out[-1].fix = ENDPOINT_FIXES["ssh_kex"].to_dict()

    by_family: dict[str, list[str]] = {}
    for name in lists["host_key"]:
        fam = "pqc_signature" if is_pq(name) else _host_key_family(name)
        if fam:
            by_family.setdefault(fam, []).append(name)
    for fam, names in by_family.items():
        if fam == "pqc_signature":
            out.append(_finding(where, f"{names[0]} host key", RISK_LOW,
                                "Post-quantum host key signature. Nothing to migrate.",
                                fam, "host keys: " + ",".join(names)))
        else:
            out.append(_finding(
                where, f"{names[0]} host key", RISK_HIGH,
                f"The server proves its identity with {names[0]}, which "
                "Shor's algorithm breaks, allowing impersonation of the "
                "server. Not retroactive: it does not expose recorded "
                "sessions, so fix the key exchange first.",
                fam, "host keys: " + ",".join(names)))
            out[-1].fix = ENDPOINT_FIXES["ssh_hostkey"].to_dict()

    legacy = [n for n in kex + lists["host_key"] + lists["ciphers"] if n in LEGACY]
    if legacy:
        f = _finding(
            where, "Legacy SSH algorithms offered", RISK_MEDIUM,
            "Weak today, not only against a future quantum computer: "
            + "; ".join(f"{n} ({LEGACY[n]})" for n in legacy)
            + ". A modern client won't pick them, but an old or misconfigured one can be "
            "pushed onto them.",
            "sha1", "legacy: " + ",".join(legacy))
        f.recommendation = "Remove the legacy algorithms from the server's configuration"
        f.fix = ENDPOINT_FIXES["ssh_legacy"].to_dict()
        out.append(f)
    return out


def scan_ssh(target: str, timeout: float = DEFAULT_TIMEOUT) -> tuple[list[Finding], dict]:
    """Scan one SSH server. Returns ``(findings, details)``."""
    host, port = parse_ssh_target(target)
    addrs = resolve_safely(host, port)
    banner, lists = server_kexinit(addrs[0], port, timeout)
    return findings_for(host, lists), {
        "host": host, "port": port, "addresses": addrs, "banner": banner,
        "kex": lists["kex"], "host_key": lists["host_key"], "ciphers": lists["ciphers"],
    }
