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


def test_missing_or_private_repo_gets_a_clear_message(client, monkeypatch):
    import types

    from quantumsafe import scanner
    monkeypatch.setattr(scanner.shutil, "which", lambda _name: "git")
    monkeypatch.setattr(scanner.subprocess, "run", lambda *a, **k: types.SimpleNamespace(
        returncode=128, stderr="fatal: could not read Username for 'https://github.com'"))
    resp = client.post("/api/v1/scan", json={"repo_url": "https://github.com/a/missing"})
    assert resp.status_code == 400 and "Repository not found" in resp.get_json()["error"]
