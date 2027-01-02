"""Retake the README's dashboard pictures: docs/screenshots/*.png and docs/demo.gif.

Starts this repository's own backend and site on your machine with a temporary
database, makes a throwaway account there, scans the public projects listed below
and photographs the result. Nothing touches quantumsafescan.com, and every number
shown comes from a real scan. The GIF types a snippet into the home page's
in-browser scanner, which needs no backend.

    pip install -r backend/requirements.txt playwright pillow
    playwright install chromium
    python tools/capture_dashboard.py            # both; about two minutes
    python tools/capture_dashboard.py gif        # only the GIF
"""
import functools
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from PIL import Image
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE, API = "http://localhost:3000", "http://localhost:5055"
# Scanned in this order; the last one fills the Findings and Migration pages.
REPOS = ["pallets/flask", "psf/requests", "pallets/click", "pallets/jinja", "encode/httpx", "paramiko/paramiko"]
SNIPPET = [
    "import hashlib, ssl\nfrom cryptography.hazmat.primitives.asymmetric import rsa, ec\n",
    "\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    "ec_key = ec.generate_private_key(ec.SECP256R1())\n",
    "\ndef fingerprint(data):\n    return hashlib.md5(data).hexdigest()   # weak hash\n",
    "\ndigest = hashlib.sha256(data).hexdigest()\n",
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)   # old TLS\n",
]


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve_site():
    handler = functools.partial(Quiet, directory=str(ROOT / "frontend"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 3000), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()


def call(path, body, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(API + path, json.dumps(body).encode(), headers)
    with urllib.request.urlopen(req, timeout=300) as res:
        return json.load(res)


def scan_projects():
    """A fresh local account with one real scan of each project; returns its token."""
    for _ in range(60):
        try:
            urllib.request.urlopen(API + "/health", timeout=2)
            break
        except OSError:
            time.sleep(1)
    token = call("/api/v1/auth/register", {"email": "demo@example.com", "password": os.urandom(12).hex(),
                                           "accept_terms": True})["token"]
    for repo in REPOS:
        report = call("/api/v1/scan", {"repo_url": f"https://github.com/{repo}"}, token)["report"]
        print(f"{repo}: {report['risk_score']}/100, {report['summary']}")
    return token


def small(image, path):
    image.convert("RGB").quantize(256, dither=Image.Dither.NONE).save(path, optimize=True)
    print(f"{path.relative_to(ROOT)}: {path.stat().st_size // 1024} KB")


def screenshots(browser, token):
    page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
    page.add_init_script(f"localStorage.setItem('qs_api', '{API}'); localStorage.setItem('qs_token', '{token}');")
    for name, url, ready in (
        ("overview", "dashboard.html#overview", "#view-overview canvas"),
        ("findings", "dashboard.html#findings", "#findings-body tr td:nth-child(5)"),
        ("migration-plan", "migration.html", "text=/Migrate immediately/"),
    ):
        page.goto("about:blank")
        page.goto(f"{SITE}/{url}", wait_until="load")
        page.wait_for_selector(ready, timeout=60000)
        page.wait_for_timeout(2500)
        small(Image.open(io.BytesIO(page.screenshot())), ROOT / "docs" / "screenshots" / f"{name}.png")
    page.close()


def gif(browser):
    page = browser.new_page(viewport={"width": 1280, "height": 1000}, reduced_motion="reduce")
    page.goto(f"{SITE}/index.html#scan-paste", wait_until="load")
    page.click("#scan-tab-paste")
    page.fill("#demo-input", "".join(SNIPPET))      # the full snippet sets the frame size
    page.wait_for_timeout(600)
    page.add_style_tag(content=".demo-upsell { visibility: hidden } .demo-findings { max-height: none !important }")
    page.eval_on_selector(".demo-grid", "el => { el.style.minHeight = el.offsetHeight + 'px';"
                          "scrollTo(0, el.getBoundingClientRect().top + scrollY - 110); }")
    page.wait_for_timeout(400)
    box = page.locator(".demo-grid").bounding_box()
    clip = {"x": box["x"] - 14, "y": box["y"] - 14, "width": box["width"] + 28, "height": box["height"] + 28}
    frames = []
    for n in range(len(SNIPPET) + 1):
        page.fill("#demo-input", "".join(SNIPPET[:n]))
        page.wait_for_timeout(900)
        frames.append(Image.open(io.BytesIO(page.screenshot(clip=clip))).convert("RGB"))
    page.close()
    palette = frames[-1].quantize(255, dither=Image.Dither.NONE)
    frames = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    out = ROOT / "docs" / "demo.gif"
    frames[0].save(out, save_all=True, append_images=frames[1:], loop=0, optimize=True,
                   duration=[900] * len(SNIPPET) + [3200])
    print(f"docs/demo.gif: {frames[0].size}, {out.stat().st_size // 1024} KB")


def main():
    only_gif = sys.argv[1:] == ["gif"]
    serve_site()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        backend = token = None
        try:
            if not only_gif:
                # The API imports this checkout's scanner, not an installed copy.
                start = ("import importlib.util as u, sys; s = u.spec_from_file_location('quantumsafe', "
                         f"{str(ROOT / 'cli' / '__init__.py')!r}, submodule_search_locations=[{str(ROOT / 'cli')!r}]); "
                         "m = u.module_from_spec(s); sys.modules['quantumsafe'] = m; s.loader.exec_module(m); "
                         "from app import create_app; create_app().run(port=5055)")
                env = dict(os.environ, DATABASE_URL="sqlite:///" + pathlib.Path(tmp, "demo.db").as_posix(),
                           MAIL_SERVER="", FRONTEND_ORIGIN=SITE, SECRET_KEY=os.urandom(24).hex())
                backend = subprocess.Popen([sys.executable, "-c", start], cwd=ROOT / "backend", env=env,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                token = scan_projects()
            with sync_playwright() as p:
                browser = p.chromium.launch()
                if token:
                    screenshots(browser, token)
                gif(browser)
                browser.close()
        finally:
            if backend:
                backend.terminate()
                backend.wait()


if __name__ == "__main__":
    main()
