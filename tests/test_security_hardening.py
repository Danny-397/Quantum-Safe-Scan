"""Regression tests for the 2026-10-26 security review of the backend.

Each test pins one fix:
  * reset links are single-use (they were valid for their full hour, reusable);
  * a zip that would expand past the caps is refused before anything is written;
  * oversized uploads are rejected at the door with a JSON 413;
  * rate limits are per visitor (behind Render's proxy they were site-wide);
  * the app refuses to start on Render with the public default secret;
  * passwords past bcrypt's 72-byte limit still register and log in (bcrypt 5
    raises on them where bcrypt 4 truncated).
"""

import io
import re
import subprocess
import sys
import time
import uuid
import zipfile

import auth
import pytest
import scanner_service
from app import create_app
from config import DEV_SECRET, Config


def _register(client, password="password123"):
    email = f"user-{uuid.uuid4().hex[:8]}@test.com"
    client.post("/api/v1/auth/register",
                json={"email": email, "password": password, "accept_terms": True})
    return email


def _reset_token(client, monkeypatch, email):
    sent = []
    monkeypatch.setattr(auth, "send_email", lambda subject, to, body: sent.append(body))
    client.post("/api/v1/auth/forgot", json={"email": email})
    return re.search(r"reset=(\S+)", sent[0]).group(1)


def test_reset_link_works_once(client, monkeypatch):
    email = _register(client)
    token = _reset_token(client, monkeypatch, email)

    first = client.post("/api/v1/auth/reset", json={"token": token, "password": "new-password-1"})
    assert first.status_code == 200
    again = client.post("/api/v1/auth/reset", json={"token": token, "password": "new-password-2"})
    assert again.status_code == 400

    login = client.post("/api/v1/auth/login", json={"email": email, "password": "new-password-1"})
    assert login.status_code == 200


def test_old_style_reset_token_is_rejected(client, app):
    """A token carrying only the user id (the old format) must not verify."""
    _register(client)
    with app.app_context():
        legacy = auth._serializer().dumps(1, salt=auth.RESET_SALT)
    resp = client.post("/api/v1/auth/reset", json={"token": legacy, "password": "new-password-1"})
    assert resp.status_code == 400


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_zip_that_expands_past_the_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_service, "_MAX_EXTRACTED_BYTES", 1_000)
    path = tmp_path / "bomb.zip"
    path.write_bytes(_zip({"a.py": b"0" * 5_000}))   # compresses to ~30 bytes
    with pytest.raises(ValueError, match="expands past"):
        scanner_service._safe_extract(str(path), str(tmp_path / "out"))
    assert not (tmp_path / "out" / "a.py").exists()


def test_zip_with_too_many_files_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner_service, "_MAX_ARCHIVE_FILES", 2)
    path = tmp_path / "many.zip"
    path.write_bytes(_zip({f"f{i}.py": b"x = 1\n" for i in range(3)}))
    with pytest.raises(ValueError, match="more than"):
        scanner_service._safe_extract(str(path), str(tmp_path / "out"))


def test_oversized_upload_gets_json_413(app):
    app.config["MAX_CONTENT_LENGTH"] = 1_000
    resp = app.test_client().post(
        "/api/v1/scan", data={"file": (io.BytesIO(b"0" * 5_000), "big.zip")},
        content_type="multipart/form-data")
    assert resp.status_code == 413
    assert "25 MB" in resp.get_json()["error"]


def test_rate_limits_are_per_visitor():
    application = create_app(Config)
    application.config["RATELIMIT_ENABLED"] = True
    client = application.test_client()
    a = {"CF-Connecting-IP": f"198.51.100.{uuid.uuid4().int % 250 + 1}"}
    b = {"CF-Connecting-IP": "203.0.113.77"}
    body = {"email": "nobody@test.com", "password": "wrong-password"}

    codes = [client.post("/api/v1/auth/login", json=body, headers=a).status_code
             for _ in range(21)]
    assert codes[-1] == 429, "the 21st login from one visitor should be limited"
    assert client.post("/api/v1/auth/login", json=body, headers=b).status_code == 401, (
        "a different visitor must not inherit the first one's limit")


def test_refuses_to_start_on_render_with_the_default_secret(monkeypatch):
    class Default(Config):
        SECRET_KEY = DEV_SECRET
        JWT_SECRET_KEY = DEV_SECRET

    monkeypatch.setenv("RENDER", "true")
    with pytest.raises(RuntimeError, match="must be set in production"):
        create_app(Default)


def test_password_longer_than_72_bytes_registers_and_logs_in(client):
    password = "é" * 50  # 100 bytes of UTF-8
    email = _register(client, password=password)
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200


def test_verify_link_lands_on_the_sign_in_page(client, monkeypatch):
    sent = []
    monkeypatch.setattr(auth, "send_email", lambda subject, to, body: sent.append(body))
    _register(client)
    path = re.search(r"(/api/v1/auth/verify\?token=\S+)", sent[0]).group(1)

    first = client.get(path)
    assert first.status_code == 302
    assert first.headers["Location"].endswith("/login.html?verified=1")
    again = client.get(path)
    assert again.headers["Location"].endswith("/login.html?verified=0")


def test_registration_does_not_wait_for_the_mail_server(client, app, monkeypatch):
    """A stalled mail server held the request for minutes: the account existed, the page said it failed."""
    import threading
    release, started = threading.Event(), threading.Event()

    def stalled(_msg):
        started.set()
        release.wait(10)
    monkeypatch.setitem(app.config, "MAIL_SERVER", "smtp.example.com")
    monkeypatch.setattr(auth, "_use_reachable_mail_port", lambda _app: None)
    monkeypatch.setattr(auth.mail, "send", stalled)
    timer = threading.Timer(5, release.set)      # an inline send would hold the request this long
    timer.start()
    resp = client.post("/api/v1/auth/register",
                       json={"email": "slow-mail@test.com", "password": "password123", "accept_terms": True})
    answered_first = not release.is_set()
    timer.cancel()
    assert started.wait(5)
    release.set()
    assert resp.status_code == 201 and answered_first


def test_dead_database_connections_are_replaced():
    """Neon closes idle connections; reusing one turned the next sign-in into a 500."""
    assert Config.SQLALCHEMY_ENGINE_OPTIONS["pool_pre_ping"] is True


@pytest.mark.parametrize("blocked, expected", [(True, 2525), (False, 587)])
def test_email_falls_back_to_2525_when_587_is_blocked(app, monkeypatch, blocked, expected):
    """Render's free plan drops outbound 587, so no email ever left the server."""
    import types

    def connect(_address, timeout):
        if blocked:
            raise TimeoutError
        return types.SimpleNamespace(close=lambda: None)
    state = types.SimpleNamespace(server="smtp.example.com", port=587)
    monkeypatch.setitem(app.extensions, "mail", state)
    monkeypatch.setattr(auth.socket, "create_connection", connect)
    auth._use_reachable_mail_port(app)
    assert state.port == expected


def _damaged_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.py", "x = 1\n" * 200)
    raw = bytearray(buf.getvalue())
    raw[36:44] = b"\xff" * 8
    return bytes(raw)


def _encrypted_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.py", "x = 1\n")
    raw = bytearray(buf.getvalue())
    raw[6] |= 1                                   # encrypted flag, local header
    raw[raw.index(b"PK\x01\x02") + 8] |= 1        # and central directory
    return bytes(raw)


@pytest.mark.parametrize("data, words", [(b"not a zip", "valid .zip"), (_damaged_zip(), "valid .zip"),
                                         (_encrypted_zip(), "Password-protected")])
def test_unreadable_zip_gets_a_clear_message(client, data, words):
    """A corrupt upload was an unhandled 500."""
    resp = client.post("/api/v1/scan", data={"file": (io.BytesIO(data), "code.zip")},
                       content_type="multipart/form-data")
    assert resp.status_code == 400 and words in resp.get_json()["error"]


def _fake_git(monkeypatch, tmp_path, script):
    """Run ``script`` in place of git, with any wait cut to 3 seconds and temp
    directories made under ``tmp_path``."""
    from quantumsafe import scanner

    class FakeGit(subprocess.Popen):
        def __init__(self, args, **kwargs):
            if args[0] == "git":
                args = [sys.executable, "-c", script, str(tmp_path / "heartbeat")]
            super().__init__(args, **kwargs)

        def communicate(self, input=None, timeout=None):
            return super().communicate(input, timeout and 3)

    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(scanner.subprocess, "Popen", FakeGit)
    monkeypatch.setattr(scanner.tempfile, "tempdir", str(tmp_path))


def test_missing_or_private_repo_gets_a_clear_message(client, monkeypatch, tmp_path):
    _fake_git(monkeypatch, tmp_path, "import sys; sys.exit("
              "\"fatal: could not read Username for 'https://github.com'\")")
    resp = client.post("/api/v1/scan", json={"repo_url": "https://github.com/a/missing"})
    assert resp.status_code == 400 and "Repository not found" in resp.get_json()["error"]


# Like git, this starts a helper that holds stderr open and outlives its parent.
_SLOW_CLONE = """
import subprocess, sys, time
subprocess.Popen([sys.executable, "-c", '''
import sys, time
for _ in range(100):
    open(sys.argv[1], "a").write(".")
    time.sleep(0.1)
''', sys.argv[1]])
time.sleep(10)
"""


def test_repo_too_large_to_clone_gets_a_clear_message_and_leaves_nothing(client, monkeypatch, tmp_path):
    """A clone that hit the time limit was an unhandled 500, and git's helper
    processes carried on downloading."""
    _fake_git(monkeypatch, tmp_path, _SLOW_CLONE)
    resp = client.post("/api/v1/scan", json={"repo_url": "https://github.com/a/huge"})
    assert resp.status_code == 502
    assert "too large" in resp.get_json()["error"] and "command line" in resp.get_json()["error"]
    assert not list(tmp_path.glob("quantumsafe_*"))
    beats = (tmp_path / "heartbeat").stat().st_size
    time.sleep(0.5)
    assert beats and (tmp_path / "heartbeat").stat().st_size == beats


# Git marks its object files read-only, and Windows won't delete those as they are.
_READ_ONLY_CLONE = """
import os, pathlib, sys
pack = next(pathlib.Path(sys.argv[1]).parent.glob("quantumsafe_*")) / ".git" / "objects" / "pack"
pack.mkdir(parents=True)
(pack / "pack-1.idx").write_text("x")
os.chmod(pack / "pack-1.idx", 0o444)
"""


def test_finished_clone_is_deleted_even_with_read_only_files(client, monkeypatch, tmp_path):
    """On Windows every repo scan left its clone in the temp folder."""
    _fake_git(monkeypatch, tmp_path, _READ_ONLY_CLONE)
    resp = client.post("/api/v1/scan", json={"repo_url": "https://github.com/a/small"})
    assert resp.status_code == 201
    assert not list(tmp_path.glob("quantumsafe_*"))


def _login(client, email, password):
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    return r.get_json()["token"]


def test_password_reset_signs_out_old_sessions_and_verifies_the_address(client, monkeypatch):
    email = _register(client)
    old = _login(client, email, "password123")
    head = {"Authorization": f"Bearer {old}"}
    assert client.get("/api/v1/auth/me", headers=head).status_code == 200
    r = client.post("/api/v1/auth/reset", json={
        "token": _reset_token(client, monkeypatch, email), "password": "newpassword456"})
    assert r.status_code == 200
    assert client.get("/api/v1/auth/me", headers=head).status_code == 401
    new = _login(client, email, "newpassword456")
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new}"})
    assert me.status_code == 200 and me.get_json()["user"]["email_verified"] is True


def test_alert_mail_only_goes_to_verified_addresses(app, monkeypatch):
    import types

    import api
    sent = []
    monkeypatch.setattr(api, "send_email", lambda subject, to, body: sent.append(to))
    report = {"summary": {"high": 3, "medium": 0, "low": 0}, "target": "t",
              "risk_score": 90, "risk_band": "High"}
    with app.app_context():
        for verified in (False, True):
            user = types.SimpleNamespace(alert_on_high=True, email_verified=verified, email=f"{verified}@x.com")
            api._maybe_send_alert(user, types.SimpleNamespace(id=1), report)
    assert sent == ["True@x.com"]


def test_imported_numbers_are_clamped_and_csv_formulas_are_text():
    import api
    assert api._count(10**30) == 2**31 - 1 and api._count(-5) == 0 and api._count(None) == 0
    assert api._csv_cell('=HYPERLINK("http://evil")').startswith("'=")
    assert api._csv_cell("src/app.py") == "src/app.py"


@pytest.mark.parametrize("name", [5, ["a"], "a\x00.py", "x" * 5000 + ".py"])
def test_demo_scan_survives_a_bad_filename(client, name):
    assert client.post("/api/v1/demo-scan", json={"code": "x = 1", "filename": name}).status_code == 200


def test_symlinks_out_of_a_scanned_repo_are_not_followed(tmp_path):
    from cli.callgraph import cross_file_taint
    from cli.dependencies import scan_dependencies
    from cli.scanner import scan_path

    secret = tmp_path / "outside.py"
    secret.write_text("import hashlib\nhashlib.md5(b'x')\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    (repo / "link.py").symlink_to(secret)
    (repo / "endless.py").symlink_to("/dev/zero")
    (repo / "requirements.txt").symlink_to("/dev/zero")
    assert {f.file_path for f in scan_path(str(repo))} == {"ok.py"}
    scan_dependencies(str(repo))
    cross_file_taint(str(repo))


def test_symlink_to_another_windows_drive_is_skipped_not_a_crash(tmp_path, monkeypatch):
    # os.path.commonpath raises ValueError for paths on different drives.
    from cli import scanner

    def different_drives(paths):
        raise ValueError("Paths don't have the same drive")

    (tmp_path / "link.py").write_text("import hashlib\nhashlib.md5(b'x')\n")
    monkeypatch.setattr(scanner.os.path, "commonpath", different_drives)
    coverage = {}
    assert scanner.scan_path(str(tmp_path), coverage=coverage) == []
    assert coverage["skipped"] == {"unreadable": 1}


def _link(link, target):
    """A symlink, or for a folder on Windows a junction (needs no privilege)."""
    if sys.platform == "win32" and target.is_dir():
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("this account cannot create symlinks")


@pytest.mark.parametrize("planted, output", [("report.json", "report.json"), ("reports", "reports/report.json")])
@pytest.mark.parametrize("scanned", ["repo", "repo/src"])
def test_report_is_not_written_through_a_link_in_the_repo(tmp_path, monkeypatch, capsys, planted, output, scanned):
    from cli.cli import main

    (tmp_path / "repo" / "src").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "report.json"
    victim.write_text("original")
    _link(tmp_path / "repo" / planted, victim if planted == output else outside)
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path / "repo"))
    if scanned == "repo":
        monkeypatch.delenv("GITHUB_WORKSPACE")

    args = ["scan", "--no-sync", "--path", str(tmp_path / scanned), "--output"]
    assert main(args + [str(tmp_path / "repo" / output)]) == 2
    assert "link" in capsys.readouterr().err
    assert victim.read_text() == "original"
    # A real file in the repo is still fine.
    assert main(args + [str(tmp_path / "repo" / "plain.json")]) == 0


def test_report_can_use_the_users_own_link(tmp_path, monkeypatch):
    from cli.cli import main

    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    (tmp_path / "repo").mkdir()
    (tmp_path / "store").mkdir()
    _link(tmp_path / "mine", tmp_path / "store")
    _link(tmp_path / "alias", tmp_path / "repo")      # the scanned folder itself, reached by a link
    for out in ("mine/report.json", "alias/report.json"):
        assert main(["scan", "--no-sync", "--path", str(tmp_path / "repo"), "--output", str(tmp_path / out)]) == 0
    assert (tmp_path / "store" / "report.json").exists() and (tmp_path / "repo" / "report.json").exists()


def test_oversized_manifest_is_counted_in_coverage(tmp_path, monkeypatch):
    from cli import dependencies, scanner

    monkeypatch.setattr(dependencies, "_MAX_MANIFEST_BYTES", 20)
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.0\n" * 2)
    coverage = {}
    assert scanner.scan_path(str(tmp_path), scan_deps=True, coverage=coverage) == []
    assert coverage["skipped"]["manifest_too_large"] == 1


def test_blank_database_url_falls_back_to_sqlite(monkeypatch):
    """`cp .env.example .env` sets DATABASE_URL to "", which is not a valid URL."""
    import importlib.util

    import config

    monkeypatch.setenv("DATABASE_URL", "")
    spec = importlib.util.spec_from_file_location("config_blank_db", config.__file__)
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    assert fresh.Config.SQLALCHEMY_DATABASE_URI == "sqlite:///quantumsafe.db"
