// Render suspends free backends when the month's shared free hours run out, and
// resumes them on the 1st (UTC). Only shown while the backend can't be reached,
// and only as one possible cause: a restarting deploy, a Render outage or the
// reader's own connection look the same from here.
function pausedUntil() {
  const now = new Date()
  const when = now.getUTCDate() === 1 ? 'later today'
    : 'on ' + new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1))
      .toLocaleDateString('en-US', { month: 'long', day: 'numeric', timeZone: 'UTC' })
  return 'It may be restarting, so try again in a few minutes. If this month’s free hosting hours ' +
    'have run out, it comes back on its own ' + when + '.'
}

/* QuantumSafe dashboard front-end.
   One script for every page; it dispatches on the current document. */

(function () {
  "use strict";

  // ----- config -------------------------------------------------------------
  // Override in production via: window.QUANTUMSAFE_API = "https://api.example.com"
  // (set before this script loads) or localStorage.setItem('qs_api', '...').
  const API_BASE =
    (window.QUANTUMSAFE_API ||
      localStorage.getItem("qs_api") ||
      "http://localhost:5000").replace(/\/$/, "");

  const TOKEN_KEY = "qs_token";

  // ----- tiny helpers -------------------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const getToken = () => localStorage.getItem(TOKEN_KEY);
  const setToken = (t) => localStorage.setItem(TOKEN_KEY, t);
  const clearToken = () => localStorage.removeItem(TOKEN_KEY);

  // Anonymous scan results live in the browser only (nothing stored server-side
  // unless the visitor has an account). RESULT_KEY holds the report currently
  // being viewed; PENDING_SAVE holds a report waiting to be saved after login.
  const RESULT_KEY = "qs_result";
  const PENDING_SAVE = "qs_pending_save";
  const getResult = () => { try { return JSON.parse(sessionStorage.getItem(RESULT_KEY)); } catch (_) { return null; } };
  const setResult = (obj) => sessionStorage.setItem(RESULT_KEY, JSON.stringify(obj));
  const clearResult = () => sessionStorage.removeItem(RESULT_KEY);

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function riskClass(level) {
    return { HIGH: "r-high", MEDIUM: "r-medium", LOW: "r-low" }[level] || "";
  }
  function fmtDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    return isNaN(d) ? iso : d.toLocaleString();
  }
  function showMsg(el, text, type) {
    if (!el) return;
    el.className = "msg " + (type || "error");
    el.textContent = text;
    el.style.display = "block";
  }
  function hideMsg(el) { if (el) el.style.display = "none"; }

  // Progress bar with a percentage beside it, shown under a scan's message.
  // A scan is one request and the server reports no progress, so this is an
  // estimate: it eases toward 95% on a time curve (63% at `tau` ms) and only
  // reaches 100% when the result actually arrives. Returns done(ok).
  function scanProgress(afterEl, tau) {
    if (!afterEl) return () => {};
    let bar = afterEl.nextElementSibling;
    if (!bar || !bar.classList.contains("scan-progress")) {
      bar = document.createElement("div");
      bar.className = "scan-progress";
      bar.setAttribute("role", "progressbar");
      bar.setAttribute("aria-label", "Scan progress (estimated)");
      bar.setAttribute("aria-valuemin", "0");
      bar.setAttribute("aria-valuemax", "100");
      bar.innerHTML = '<div class="scan-progress-track"><div class="scan-progress-fill"></div></div>' +
        '<span class="scan-progress-pct">0%</span>';
      afterEl.after(bar);
    }
    const fill = bar.querySelector(".scan-progress-fill");
    const pct = bar.querySelector(".scan-progress-pct");
    const set = (v) => {
      const n = Math.round(v);
      fill.style.width = n + "%";
      pct.textContent = n + "%";
      bar.setAttribute("aria-valuenow", String(n));
    };
    clearTimeout(bar._hide);
    bar.hidden = false;
    set(0);
    const t0 = Date.now();
    const tick = setInterval(() => set(95 * (1 - Math.exp(-(Date.now() - t0) / tau))), 200);
    return (ok) => {
      clearInterval(tick);
      if (ok) { set(100); bar._hide = setTimeout(() => { bar.hidden = true; }, 700); }
      else bar.hidden = true;
    };
  }

  // Fill a table body with shimmering skeleton rows while data loads.
  function skelRows(tbody, rows = 5, cols = 5) {
    if (!tbody) return;
    const cell = '<td><span class="skel w-80"></span></td>';
    tbody.innerHTML = Array.from(
      { length: rows },
      () => `<tr aria-hidden="true">${cell.repeat(cols)}</tr>`
    ).join("");
  }

  // Put a button into a loading state with animated dots, and restore it.
  function setLoading(btn, on, label) {
    if (!btn) return;
    if (on) {
      if (btn.dataset.loading === "1") return;
      btn.dataset.loading = "1";
      btn.dataset.html = btn.innerHTML;
      btn.disabled = true;
      btn.setAttribute("aria-busy", "true");
      btn.innerHTML = (label ? `<span>${label}</span>` : "") +
        `<span class="dots" aria-hidden="true"><i></i><i></i><i></i></span>`;
    } else {
      if (btn.dataset.loading !== "1") return;
      btn.disabled = false;
      btn.removeAttribute("aria-busy");
      btn.innerHTML = btn.dataset.html || btn.innerHTML;
      delete btn.dataset.loading;
      delete btn.dataset.html;
    }
  }

  // ----- API wrapper --------------------------------------------------------
  async function api(path, opts = {}) {
    const headers = opts.headers || {};
    const token = getToken();
    if (token && !opts.noAuth) headers["Authorization"] = "Bearer " + token;
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.json);
      if (!opts.method) opts.method = "POST";  // a JSON body implies POST
    }
    // fetch() has no default timeout, so if the hosted API is asleep, mid-deploy
    // or gone, every caller hangs on a spinner forever with nothing on screen to
    // explain it. Fail after a bounded wait and say what still works instead:
    // the snippet scanner on the home page runs entirely in the browser.
    let res;
    const ac = new AbortController();
    const timer = setTimeout(() => ac.abort(), opts.timeoutMs || 45000);
    try {
      res = await fetch(API_BASE + path, { ...opts, headers, signal: ac.signal });
    } catch (err) {
      throw new Error(
        (err && err.name === "AbortError"
          ? "The hosted scanner didn't respond in time."
          : "Couldn't reach the hosted scanner.") +
        " You can still paste code into the snippet scanner on the home page — that runs" +
        " entirely in your browser — or scan locally with: pip install quantumsafe-scan"
      );
    } finally {
      clearTimeout(timer);
    }
    if (res.status === 401 && !opts.noRedirect) {
      clearToken();
      if (!/login\.html$/.test(location.pathname)) location.href = "login.html";
      throw new Error("Not authenticated");
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* non-JSON */ }
    if (!res.ok) {
      const msg = (data && data.error) || `Request failed (${res.status})`;
      const err = new Error(msg);
      // Carry the status so a caller can tell a deliberate refusal (400 --
      // retrying changes nothing) from a cold backend (worth one retry).
      // Existing callers read only .message and are unaffected.
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function requireAuth() {
    if (!getToken()) { location.href = "login.html"; return false; }
    return true;
  }

  // On public pages, reflect an existing session in the nav so returning users
  // land on their dashboard instead of the sign-in form.
  function reflectAuthInNav() {
    if (!getToken()) return;
    $$('a[href="login.html"], a[href="login.html?mode=register"]').forEach((a) => {
      a.textContent = "Dashboard";
      a.setAttribute("href", "dashboard.html");
    });
  }

  function wireLogout() {
    const b = $("#btn-logout");
    if (b) b.addEventListener("click", () => { clearToken(); location.href = "index.html"; });
  }

  // Inject a hamburger toggle into the top nav so the links collapse into a
  // tap-to-open menu on phones (CSS hides the button above the mobile width).
  function initMobileNav() {
    const nav = $("header.nav");
    if (!nav) return;
    const links = nav.querySelector(".nav-links");
    if (!links || nav.querySelector(".nav-toggle")) return;

    if (!links.id) links.id = "primary-nav";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "nav-toggle";
    btn.setAttribute("aria-label", "Toggle navigation menu");
    btn.setAttribute("aria-expanded", "false");
    btn.setAttribute("aria-controls", links.id);
    btn.innerHTML = "<span></span><span></span><span></span>";
    nav.insertBefore(btn, links);

    const close = () => { nav.classList.remove("nav-open"); btn.setAttribute("aria-expanded", "false"); };
    btn.addEventListener("click", () => {
      const open = nav.classList.toggle("nav-open");
      btn.setAttribute("aria-expanded", open ? "true" : "false");
    });
    // Close after choosing a link, or once the viewport grows back to desktop.
    links.querySelectorAll("a").forEach((a) => a.addEventListener("click", close));
    window.addEventListener("resize", () => { if (window.innerWidth > 720) close(); });
  }

  // Site-wide scroll-reveal: sections fade + rise as they enter the viewport,
  // with grouped items (steps, cards, rows) staggering one after another for a
  // smooth, premium feel. Runs synchronously at parse time (this script is the
  // last element in <body>, so the DOM is fully available) to hide targets
  // before first paint — no flash. Bails out entirely for reduced-motion / no
  // IntersectionObserver so content is always visible.
  function initReveal() {
    if (!("IntersectionObserver" in window)) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    document.documentElement.classList.add("qs-anim");

    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        const el = e.target;
        el.classList.add("in");
        io.unobserve(el);
        // Drop the stagger delay once revealed so it doesn't lag later hover
        // transitions (transition-delay applies to every transition on the node).
        const d = parseFloat(el.style.transitionDelay) || 0;
        if (d) setTimeout(() => { el.style.transitionDelay = ""; }, 500 + d);
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });

    const mark = (el, delay) => {
      if (!el || el.classList.contains("reveal")) return;
      el.classList.add("reveal");
      if (delay) el.style.transitionDelay = delay + "ms";
      io.observe(el);
    };

    // Staggered groups — children rise one after another. The hero copy is
    // deliberately not here: the first screen paints at once, not on a delay.
    document.querySelectorAll(".steps, .detect, .pillars, .grid").forEach((group) => {
      Array.from(group.children).forEach((child, i) => mark(child, Math.min(i, 4) * 50));
    });

    // Individual reveals across the marketing and app pages.
    const singles = ".section-head, .ci-block, .cta-band, .score-cycle," +
      " .card, .auth-card, .mig-item, .save-banner," +
      " .legal h1, .legal h2, .legal p, .legal ul, .page-head";
    document.querySelectorAll(singles).forEach((el) => mark(el));
  }
  initReveal();

  // =========================================================================
  //  LANDING
  // =========================================================================
  function initLanding() {
    // Pre-warm the API to hide cold starts on hosted backends, once the visitor
    // reaches for a server-side scan (the Codebase or Website tab, or their
    // inputs). Not on page load: Render's 750 free instance-hours are shared by
    // every backend on the account, each wake costs at least 15 minutes, and the
    // Snippet scanner runs in the browser. Bounded, because an unreachable host
    // otherwise leaves this request pending for the life of the page — which
    // stalls load indicators and headless renderers.
    let woke = false;
    const wake = (e) => {
      if (woke || !e.target.closest("#scan-repo, #scan-url, #scan-tab-repo, #scan-tab-url")) return;
      woke = true;
      try {
        fetch(API_BASE + "/health", { signal: AbortSignal.timeout(8000) }).catch(() => {});
      } catch (_) { /* AbortSignal.timeout is unsupported on older browsers */ }
    };
    const scanArea = $("#scan");
    if (scanArea && !navigator.webdriver) {
      ["pointerover", "focusin", "touchstart"].forEach((t) =>
        scanArea.addEventListener(t, wake, { passive: true }));
    }

    // Click the install command to copy it.
    const copyBtn = $("#copy-install");
    if (copyBtn) {
      copyBtn.style.cursor = "pointer";
      copyBtn.title = "Click to copy";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText("pip install quantumsafe-scan");
          const orig = copyBtn.textContent;
          copyBtn.textContent = "copied ✓";
          setTimeout(() => (copyBtn.textContent = orig), 1200);
        } catch (_) { /* clipboard may be blocked */ }
      });
    }

    initDemoScanner();
    initScanTabs();
    initHomeScan();
    initUrlScan();
    initScoreCycle();
  }

  // Each sample is a different language — the scanner covers 11, and the demo
  // shows it (JavaScript, Go, Java, Ruby here). scanDemo matches the crypto
  // tokens regardless of syntax, so the live scores are real.
  const CYCLE_SNIPPETS = [
    { file: "session.js", code:
      "// Node.js session crypto\n" +
      "const h = crypto.createHash('sha256')     // SHA-256\n" +
      "const mac = crypto.createHmac('sha256')   // SHA-256\n" +
      "const c = crypto.createCipheriv('aes-128-gcm')  // AES-128\n" },
    { file: "transport.go", code:
      "// legacy transport + ciphers (Go)\n" +
      "cfg := &tls.Config{MinVersion: tls.VersionTLS10}  // TLSv1\n" +
      "blk, _ := des.NewTripleDESCipher(key)  // 3DES\n" +
      "h := sha1.New()   // SHA-1\n" +
      "sum := md5.Sum(payload)   // MD5\n" },
    { file: "Keys.java", code:
      "// key generation (Java)\n" +
      "KeyPairGenerator.getInstance(\"RSA\")   // RSA\n" +
      "KeyPairGenerator.getInstance(\"EC\")    // ECDSA secp256r1\n" +
      "Signature.getInstance(\"SHA1withDSA\")  // DSA\n" +
      "MessageDigest.getInstance(\"MD5\")      // MD5\n" +
      "MessageDigest.getInstance(\"SHA-1\")    // SHA-1\n" },
    { file: "payments.rb", code:
      "# payment tokens — harvest-now, decrypt-later (Ruby)\n" +
      "key = OpenSSL::PKey::RSA.new(2048)        # RSA\n" +
      "ec  = OpenSSL::PKey::EC.new('secp256r1')  # ECC\n" +
      "dh  = OpenSSL::PKey::DH.new(2048)         # Diffie-Hellman\n" +
      "dsa = OpenSSL::PKey::DSA.new(2048)        # DSA\n" +
      "md  = OpenSSL::Digest::MD5.new            # MD5\n" +
      "sh  = OpenSSL::Digest::SHA1.new           # SHA-1\n" },
  ];

  // Cycling "code in → Quantum Risk Score out" demo (mirrors the README's top
  // demo): rotates through the sample files, scoring each with the real engine
  // and flagging every vulnerable line. Auto-cycles, but clicking (or keyboard-
  // activating) any band card jumps straight to that band's sample.
  function initScoreCycle() {
    const codeEl = $("#cyc-code");
    if (!codeEl) return;
    const wrap = $("#score-cycle");
    const scoreEl = $("#cyc-score"), bandEl = $("#cyc-band"), msgEl = $("#cyc-msg"),
      scaleEl = $("#cyc-scale"), fileEl = $("#cyc-file"),
      hi = $("#cyc-high"), me = $("#cyc-med"), lo = $("#cyc-low");
    const reduce = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const BAND_IDX = { low: 0, med: 1, high: 2, crit: 3 };
    let idx = 0, raf = null, timer = null, cur = 0;

    function codeHTML(code, findings) {
      const flag = {};
      findings.forEach((f) => { flag[f.line] = f; });
      return code.replace(/\n$/, "").split("\n").map((line, i) => {
        const n = i + 1, f = flag[n], rc = f ? riskClass(f.risk) : "";
        // Risk marker sits in the left gutter (border + letter) so it's always
        // visible at rest — never pushed off the right by a long line.
        return `<span class="cl ${rc}"><span class="cl-ln">${n}</span>` +
          `<span class="cl-gut ${rc}">${f ? f.risk[0] : ""}</span>` +
          `<span class="cl-txt">${esc(line) || " "}</span></span>`;
      }).join("");
    }

    function render(snip) {
      const res = scanDemo(snip.code);
      // A HIGH finding is never "Low" (cli/scorer.py risk_band).
      const band = res.score <= 30 && !res.counts.HIGH ? "Low" : res.score <= 60 ? "Medium"
        : res.score <= 80 ? "High" : "Critical";
      fileEl.textContent = snip.file;
      codeEl.innerHTML = codeHTML(snip.code, res.findings);
      bandEl.innerHTML = `<span class="band-${band}">${band} risk</span>`;
      bandEl.className = "score-band";
      msgEl.textContent = BAND_MEANING[band] || "";
      scoreEl.className = "score-big mono band-" + band;
      scaleEl.innerHTML = scaleHTML(res.score, band);
      hi.textContent = res.counts.HIGH; me.textContent = res.counts.MEDIUM; lo.textContent = res.counts.LOW;
      // Make the freshly-rendered tier cards keyboard-focusable.
      scaleEl.querySelectorAll(".tier").forEach((t) => {
        t.tabIndex = 0; t.setAttribute("role", "button");
        t.setAttribute("aria-label", "Show the " + (t.querySelector(".tier-name") || {}).textContent + " sample");
      });
      const from = cur, to = res.score, start = performance.now(), dur = reduce ? 0 : 650;
      cur = to;
      if (raf) cancelAnimationFrame(raf);
      (function step(now) {
        const t = dur ? Math.min(1, (now - start) / dur) : 1;
        scoreEl.innerHTML = `${Math.round(from + (to - from) * t)}<span class="score-unit">/100</span>`;
        if (t < 1) raf = requestAnimationFrame(step);
      })(performance.now());
    }

    function show(i, animateSwap) {
      const len = CYCLE_SNIPPETS.length;
      idx = ((i % len) + len) % len;
      const snip = CYCLE_SNIPPETS[idx];
      if (animateSwap && !reduce) {
        wrap.classList.add("is-swapping");
        setTimeout(() => { render(snip); wrap.classList.remove("is-swapping"); }, 260);
      } else {
        render(snip);
      }
    }
    function schedule() {
      clearTimeout(timer);
      timer = setTimeout(() => { show(idx + 1, true); schedule(); }, reduce ? 5200 : 3600);
    }

    // Click / keyboard on a band card → jump to that sample, then keep cycling.
    function jumpToTier(tier) {
      const key = ["low", "med", "high", "crit"].find((k) => tier.classList.contains("t-" + k));
      if (!key) return;
      show(BAND_IDX[key], true);
      schedule();   // reset the timer so the chosen band stays up a full interval
    }
    scaleEl.addEventListener("click", (e) => {
      const tier = e.target.closest(".tier");
      if (tier) jumpToTier(tier);
    });
    scaleEl.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const tier = e.target.closest(".tier");
      if (tier) { e.preventDefault(); jumpToTier(tier); }
    });

    show(0, false);
    schedule();
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) { clearTimeout(timer); if (raf) cancelAnimationFrame(raf); }
      else schedule();
    });
  }

  // Anonymous "scan a whole repo or upload a .zip" launcher on the landing page.
  function initHomeScan() {
    const btn = $("#home-scan-run");
    if (!btn) return;
    btn.addEventListener("click", () => submitScan({
      repo: ($("#home-scan-repo").value || "").trim(),
      file: $("#home-scan-file").files[0],
      msgEl: $("#home-scan-msg"),
      btn,
    }));
    const repo = $("#home-scan-repo");
    if (repo) repo.addEventListener("keydown", (e) => { if (e.key === "Enter") btn.click(); });
    // One-click example repos: fill the input and launch the scan immediately.
    $$(".scan-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        if (repo) repo.value = chip.dataset.repo || "";
        btn.click();
      });
    });
  }

  // ---- In-browser live scanner (client-side, nothing leaves the browser) ----
  const DEMO_SAMPLE =
    "import hashlib\n" +
    "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n\n" +
    "# vulnerable key generation\n" +
    "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n" +
    "ec_key = ec.generate_private_key(ec.SECP256R1())\n\n" +
    "def fingerprint(data):\n" +
    "    return hashlib.md5(data).hexdigest()   # weak hash\n\n" +
    "digest = hashlib.sha256(data).hexdigest()\n" +
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)   # deprecated TLS\n";

  const DEMO_RULES = [
    { re: /\brsa\b|generatekeypair(?:sync)?\(\s*['"]rsa|rsa\.generate/i, family: "rsa", algo: "RSA", risk: "HIGH", rec: "CRYSTALS-Kyber / Dilithium (FIPS 203/204)" },
    { re: /\becdsa\b|\becdh\b|\becc\b|elliptic|secp256|prime256v1|crypto\/ecdsa/i, family: "ecc", algo: "ECC / ECDSA", risk: "HIGH", rec: "Kyber / Dilithium" },
    { re: /\bdsa\b/i, family: "dsa", algo: "DSA", risk: "HIGH", rec: "Dilithium (FIPS 204)" },
    { re: /diffie[\s-]?hellman|\bdh\b/i, family: "dh", algo: "Diffie-Hellman", risk: "HIGH", rec: "Kyber (FIPS 203)" },
    { re: /\bmd5\b/i, family: "md5", algo: "MD5", risk: "HIGH", rec: "SHA-3 / SHA-256" },
    { re: /\bsha-?1\b/i, family: "sha1", algo: "SHA-1", risk: "HIGH", rec: "SHA-3 / SHA-256" },
    { re: /tlsv1(?:\.0|\.1)?(?![\d.])|protocol_tlsv1\b|sslv3/i, family: "tls_old", algo: "TLS 1.0/1.1", risk: "MEDIUM", rec: "TLS 1.3" },
    { re: /3des|triple[\s_-]?des|desede/i, family: "3des", algo: "3DES", risk: "MEDIUM", rec: "AES-256" },
    { re: /\brc4\b/i, family: "rc4", algo: "RC4", risk: "MEDIUM", rec: "AES-256-GCM" },
    { re: /\bsha-?256\b/i, family: "sha256", algo: "SHA-256", risk: "LOW", rec: "OK; SHA-384/512 long-term" },
    { re: /\baes-?128\b/i, family: "aes128", algo: "AES-128", risk: "LOW", rec: "AES-256" },
    { re: /tlsv1\.2\b/i, family: "tls12", algo: "TLS 1.2", risk: "LOW", rec: "TLS 1.3" },
  ];
  const DEMO_POINTS = { HIGH: 15, MEDIUM: 5, LOW: 1 };
  const DEMO_RANK = { HIGH: 3, MEDIUM: 2, LOW: 1 };

  function scanDemo(text) {
    const lines = text.split("\n");
    const best = {}; // key: line|family -> finding
    lines.forEach((line, i) => {
      if (!line.trim()) return;
      DEMO_RULES.forEach((r) => {
        if (r.re.test(line)) {
          const key = i + "|" + r.family;
          if (!best[key] || DEMO_RANK[r.risk] > DEMO_RANK[best[key].risk]) {
            best[key] = { line: i + 1, algo: r.algo, risk: r.risk, rec: r.rec, family: r.family };
          }
        }
      });
    });
    const findings = Object.values(best).sort(
      (a, b) => DEMO_RANK[b.risk] - DEMO_RANK[a.risk] || a.line - b.line);
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    let score = 0;
    findings.forEach((f) => { counts[f.risk]++; score += DEMO_POINTS[f.risk]; });
    return { findings, counts, score: scoreFromPoints(score) };
  }

  // Same curve as score_from_points in cli/scorer.py.
  function scoreFromPoints(points) {
    if (points <= 80) return points;
    return Math.min(100, 81 + Math.floor(19 * Math.log(points / 81) / Math.log(15000 / 81) + 1e-9));
  }

  function demoBand(score, high) {
    if (score === 0) return ["No risk detected", "var(--safe)"];
    if (score <= 30 && !high) return ["Low risk", "var(--safe)"];
    if (score <= 60) return ["Medium risk", "var(--warning)"];
    if (score <= 80) return ["High risk", "var(--high)"];
    return ["Critical risk", "var(--danger)"];
  }

  let demoAnim = null;
  function animateScore(to) {
    const el = $("#demo-score");
    if (!el) return;
    const from = parseInt(el.textContent, 10) || 0;
    const start = performance.now();
    if (demoAnim) cancelAnimationFrame(demoAnim);
    function step(now) {
      const t = Math.min(1, (now - start) / 450);
      el.textContent = Math.round(from + (to - from) * t);
      if (t < 1) demoAnim = requestAnimationFrame(step);
    }
    demoAnim = requestAnimationFrame(step);
  }

  // ---- Score explainer (shared) ----
  const BAND_MEANING = {
    Low: "good quantum hygiene — little to migrate",
    Medium: "plan a migration",
    High: "prioritize migration",
    Critical: "immediate action required",
  };
  const BAND_TIER = { Low: "low", Medium: "med", High: "high", Critical: "crit" };
  function scaleHTML(score, band) {
    const x = Math.max(0, Math.min(100, Number(score) || 0));
    // Light the band actually shown: a HIGH finding lifts a 0-30 score to Medium.
    const active = BAND_TIER[band] || (x <= 30 ? "low" : x <= 60 ? "med" : x <= 80 ? "high" : "crit");
    const tier = (key, range, name) =>
      `<div class="tier t-${key}${active === key ? " on" : ""}">` +
      `<span class="tier-range">${range}</span><span class="tier-name">${name}</span></div>`;
    return `<div class="scale"><div class="scale-bar">
      <div class="scale-track"><span class="seg s-low" style="width:30%"></span><span class="seg s-med" style="width:30%"></span><span class="seg s-high" style="width:20%"></span><span class="seg s-crit" style="width:20%"></span></div>
      <span class="scale-marker" style="left:${x}%"></span></div>
      <div class="tiers">${tier("low", "0–30", "Low")}${tier("med", "31–60", "Medium")}${tier("high", "61–80", "High")}${tier("crit", "81–100", "Critical")}</div></div>`;
  }
  function renderScore(ids, score, band) {
    const s = $(ids.score);
    if (s) { s.innerHTML = `${score}<span class="score-unit">/100</span>`; s.className = "score-big mono band-" + band; }
    const b = $(ids.band);
    if (b) { b.innerHTML = `<span class="band-${band}">${band} risk</span>`; b.className = "score-band"; }
    const m = $(ids.meaning);
    if (m) m.textContent = (BAND_MEANING[band] || "") +
      (band === "Medium" && score <= 30 ? " (any HIGH finding rates at least Medium, whatever the score)" : "");
    const sc = $(ids.scale);
    if (sc) sc.innerHTML = scaleHTML(score, band);
  }

  function paintDemo(findings, counts, score, emptyMsg) {
    const [bandText, color] = demoBand(score, counts.HIGH);
    animateScore(score);
    const scoreEl = $("#demo-score");
    if (scoreEl) scoreEl.style.color = color;
    const bandEl = $("#demo-band");
    if (bandEl) { bandEl.textContent = bandText; bandEl.style.color = color; }
    const bar = $("#demo-bar");
    if (bar) { bar.style.width = score + "%"; bar.style.background = color; }
    $("#demo-high").textContent = counts.HIGH;
    $("#demo-med").textContent = counts.MEDIUM;
    $("#demo-low").textContent = counts.LOW;

    const box = $("#demo-findings");
    if (!box) return;
    if (emptyMsg) {
      box.innerHTML = `<div class="muted" style="padding:14px;">${emptyMsg}</div>`;
      return;
    }
    box.innerHTML = findings.length
      ? findings.map((f) => `
        <div class="demo-finding ${riskClass(f.risk)}">
          <span class="badge ${riskClass(f.risk)}">${f.risk}</span>
          <span class="mono">line ${f.line}</span>
          <b>${esc(f.algo)}</b>
          <span class="arrow">→</span>
          <span class="muted">${esc(f.rec)}</span>
        </div>`).join("")
      : `<div class="low" style="padding:14px;">No quantum-vulnerable cryptography detected.</div>`;
  }

  // Instant, client-side preview (runs in the browser).
  function renderDemo() {
    const input = $("#demo-input");
    if (!input) return;
    if (!input.value.trim()) { paintDemo([], { HIGH: 0, MEDIUM: 0, LOW: 0 }, 0, "Paste code to see findings."); return; }
    const { findings, counts, score } = scanDemo(input.value);
    paintDemo(findings, counts, score);
  }

  // The REAL engine: posts the snippet to the backend scanner (with fallback).
  async function runRealDemo() {
    const input = $("#demo-input");
    if (!input || !input.value.trim()) return;
    const btn = $("#demo-run");
    const engine = $("#demo-engine");
    setLoading(btn, true, "Scanning");
    if (engine) engine.textContent = "Scanning with the QuantumSafe engine…";
    const call = () => api("/api/v1/demo-scan", {
      noAuth: true, noRedirect: true,
      json: { code: input.value, filename: "snippet.py" },
    });
    try {
      let d;
      try {
        d = await call();
      } catch (_) {
        // Likely a cold backend — tell the user and retry once instead of
        // silently dropping to the in-browser preview.
        if (engine) engine.textContent = "Engine waking up — retrying…";
        await new Promise((r) => setTimeout(r, 4000));
        d = await call();
      }
      const r = d.report;
      const findings = r.findings.map((f) => ({
        line: f.line_number, algo: f.algorithm, risk: f.risk_level, rec: f.recommendation,
      }));
      paintDemo(findings, { HIGH: r.summary.high, MEDIUM: r.summary.medium, LOW: r.summary.low }, r.risk_score);
      if (engine) engine.textContent = "✓ Scanned by the real QuantumSafe engine (11 languages, AST + regex).";
    } catch (err) {
      renderDemo();
      if (engine) engine.textContent = "Full engine unavailable right now — showing the in-browser preview.";
    } finally {
      setLoading(btn, false);
    }
  }

  // ---- Live TLS scan (scan a website) ----
  //
  // Posts to /api/v1/scan-url, which performs one TLS handshake and reports
  // the key exchange, protocol, cipher and the whole certificate chain. The
  // SSRF guard lives server-side; a refusal comes back as a 400 with the
  // reason, which is shown verbatim rather than replaced with a generic error.
  function paintTlsResult(report) {
    const box = $("#url-scan-result");
    if (!box) return;
    const e = report.endpoint || {};
    const pq = !!e.key_exchange_post_quantum;
    const kexClass = pq ? "tls-kex-pq" : "tls-kex-classical";
    const kexNote = pq ? "post-quantum hybrid" : "classical";

    const rows = [
      ["Key exchange", `<span class="${kexClass}">${esc(e.key_exchange || "?")}</span>
         <span class="muted">(${kexNote})</span>`],
      ["Protocol", esc(e.protocol || "unknown")],
      ["Cipher", `${esc(e.cipher || "unknown")}
         <span class="muted">(${esc(String(e.symmetric_bits || "?"))}-bit symmetric)</span>`],
    ];
    const cert = e.certificate || {};
    if (cert.issuer) {
      rows.push(["Certificate", `${esc(cert.subject || "(see SAN)")}
        <span class="muted">issued by ${esc(cert.issuer)}, expires
        ${esc(cert.not_after || "unknown")}</span>`]);
    }

    let html = rows.map(([k, v]) =>
      `<div class="tls-row"><span class="k">${k}</span><span>${v}</span></div>`).join("");

    const chain = e.chain || [];
    if (chain.length) {
      html += `<div class="tls-chain">
        <div class="tls-verdict"><b>Certificate chain</b>
          <span class="muted">— a chain is only as strong as its weakest signature</span></div>` +
        chain.map((c) => {
          if (c.error) {
            return `<div class="tls-chain-row"><span class="role">${esc(c.role)}</span>
              <span class="muted">unparseable</span></div>`;
          }
          let key = c.key_algorithm || "?";
          if (c.key_curve) key += " " + c.key_curve;
          else if (c.key_bits) key += "-" + c.key_bits;
          const isRoot = (c.role || "").indexOf("root") === 0;
          const note = isRoot
            ? ' <span class="muted">(trust-store anchored)</span>' : "";
          return `<div class="tls-chain-row${isRoot ? " is-root" : ""}">
            <span class="role">${esc(c.role)}</span>
            <span>sig=${esc(c.signature || "?")}</span>
            <span>key=${esc(key)}</span>${note}</div>`;
        }).join("") + `</div>`;
    }

    const s = report.summary || {};
    html += `<div class="tls-verdict">
      <b>Risk ${report.risk_score}/100 (${esc(report.risk_band || "")})</b>
      <span class="muted">— ${s.high || 0} high, ${s.medium || 0} medium,
      ${s.low || 0} low</span></div>`;

    const fix = !pq && (report.findings || []).map((f) => f.fix || {})
      .find((x) => x.after && x.after.indexOf("X25519MLKEM768") >= 0);
    if (fix) {
      html += `<div class="tls-fix"><b>How to fix:</b> ${esc(fix.action)}
        <pre class="mono">${esc(fix.after)}</pre><p class="muted">${esc(fix.guidance)}</p></div>`;
    }
    if (report.scope) html += `<p class="muted tls-scope">${esc(report.scope)}</p>`;

    box.innerHTML = html;
    box.hidden = false;
  }

  async function runUrlScan() {
    const input = $("#url-scan-input");
    const msg = $("#url-scan-msg");
    const btn = $("#url-scan-run");
    if (!input) return;
    const target = input.value.trim();
    if (!target) {
      if (msg) msg.textContent = "Enter a website, e.g. example.com";
      return;
    }
    setLoading(btn, true, "Scanning");
    if (msg) msg.textContent = "Opening one TLS handshake…";
    const progress = scanProgress(msg, 4000);
    let ok = false;
    const call = () => api("/api/v1/scan-url", {
      noAuth: true, noRedirect: true, json: { url: target },
    });
    try {
      let d;
      try {
        d = await call();
      } catch (err) {
        // A 400 is the server refusing the target on purpose -- show that
        // reason rather than retrying, which would not change the answer.
        if (err && err.status === 400) throw err;
        if (msg) msg.textContent = "Engine waking up — retrying…";
        await new Promise((r) => setTimeout(r, 4000));
        d = await call();
      }
      paintTlsResult(d.report);
      ok = true;
      if (msg) msg.textContent = "";
    } catch (err) {
      const box = $("#url-scan-result");
      if (box) box.hidden = true;
      if (msg) {
        msg.textContent = (err && err.message)
          ? err.message
          : "Could not scan that host right now.";
      }
    } finally {
      progress(ok);
      setLoading(btn, false);
    }
  }

  function initUrlScan() {
    const input = $("#url-scan-input");
    if (!input) return;
    const run = $("#url-scan-run");
    if (run) run.addEventListener("click", runUrlScan);
    input.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); runUrlScan(); }
    });
    $$(".url-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        input.value = chip.dataset.host || "";
        runUrlScan();
      });
    });
  }

  function initDemoScanner() {
    const input = $("#demo-input");
    if (!input) return;
    input.value = DEMO_SAMPLE;
    input.addEventListener("input", renderDemo);
    const sample = $("#demo-sample");
    if (sample) sample.addEventListener("click", () => { input.value = DEMO_SAMPLE; renderDemo(); });
    const run = $("#demo-run");
    if (run) run.addEventListener("click", runRealDemo);
    renderDemo();
  }

  // ---- Scanner tabs: Codebase / Website / Snippet ----
  // ARIA tabs pattern: arrows move between tabs, one tab stop. A link to a
  // panel id (#scan-repo, #scan-url, #scan-paste) opens that tab, and any
  // "Scan free" CTA drops the cursor into the open tab's input.
  function initScanTabs() {
    const tabs = $$(".scan-tab");
    if (!tabs.length) return;
    const FOCUS = { "scan-repo": "#home-scan-repo", "scan-url": "#url-scan-input", "scan-paste": "#demo-input" };

    function select(tab, focusTab) {
      tabs.forEach((t) => {
        const on = t === tab;
        t.setAttribute("aria-selected", String(on));
        t.tabIndex = on ? 0 : -1;
        $("#" + t.getAttribute("aria-controls")).hidden = !on;
      });
      if (focusTab) tab.focus();
    }
    const tabFor = (panelId) => tabs.find((t) => t.getAttribute("aria-controls") === panelId);

    tabs.forEach((t, i) => {
      t.addEventListener("click", () => select(t));
      t.addEventListener("keydown", (e) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (step) { e.preventDefault(); select(tabs[(i + step + tabs.length) % tabs.length], true); }
        else if (e.key === "Home") { e.preventDefault(); select(tabs[0], true); }
        else if (e.key === "End") { e.preventDefault(); select(tabs[tabs.length - 1], true); }
      });
    });

    function openFromHash() {
      const tab = tabFor((location.hash || "").slice(1));
      if (tab) select(tab);
    }
    window.addEventListener("hashchange", openFromHash);
    openFromHash();

    $$('a[href^="#scan"]').forEach((a) => a.addEventListener("click", () => {
      const tab = tabFor(a.getAttribute("href").slice(1));
      if (tab) select(tab);
      const open = tabs.find((t) => t.getAttribute("aria-selected") === "true");
      const field = open && $(FOCUS[open.getAttribute("aria-controls")]);
      if (field) setTimeout(() => field.focus({ preventScroll: true }), 350);
    }));
  }

  // =========================================================================
  //  AUTH (login / register / forgot / reset)
  // =========================================================================
  // After a successful login/register, persist any pending anonymous scan to the
  // new account's history, then land the user on the right page.
  async function afterAuthRedirect() {
    let pending = null;
    try { pending = JSON.parse(sessionStorage.getItem(PENDING_SAVE)); } catch (_) {}
    if (pending) {
      sessionStorage.removeItem(PENDING_SAVE);
      try {
        const r = await api("/api/v1/scan/import", { noRedirect: true, json: { report: pending } });
        clearResult();
        location.href = "scan.html?id=" + r.scan_id;
        return;
      } catch (_) { /* fall through to dashboard if the save fails */ }
    }
    location.href = "dashboard.html";
  }

  function initAuth() {
    const params = new URLSearchParams(location.search);
    const msg = $("#msg");
    const forms = {
      login: $("#form-login"),
      register: $("#form-register"),
      forgot: $("#form-forgot"),
      reset: $("#form-reset"),
    };
    const resetToken = params.get("reset");

    function show(mode) {
      Object.entries(forms).forEach(([k, f]) => f && f.classList.toggle("hidden", k !== mode));
      hideMsg(msg);
    }

    if (resetToken) show("reset");
    else show(params.get("mode") || "login");
    if (params.get("verified") === "1") showMsg(msg, "Email verified. You can sign in now.", "success");
    else if (params.get("verified") === "0") showMsg(msg, "That verification link is invalid or was already used. Sign in to continue.");

    // switch links
    $$("[data-go]").forEach((a) =>
      a.addEventListener("click", (e) => { e.preventDefault(); show(a.dataset.go); }));

    forms.login && forms.login.addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = forms.login.querySelector('button[type="submit"]');
      setLoading(b, true, "Signing in");
      try {
        const d = await api("/api/v1/auth/login", {
          noAuth: true, noRedirect: true,
          json: { email: forms.login.email.value, password: forms.login.password.value },
        });
        setToken(d.token);
        await afterAuthRedirect();
      } catch (err) { setLoading(b, false); showMsg(msg, err.message); }
    });

    forms.register && forms.register.addEventListener("submit", async (e) => {
      e.preventDefault();
      const consent = document.getElementById("reg-consent");
      if (consent && !consent.checked) {
        showMsg(msg, "Please agree to the Terms and Privacy Policy to continue.");
        return;
      }
      const b = forms.register.querySelector('button[type="submit"]');
      setLoading(b, true, "Creating account");
      try {
        const d = await api("/api/v1/auth/register", {
          noAuth: true, noRedirect: true,
          json: {
            email: forms.register.email.value,
            password: forms.register.password.value,
            accept_terms: true,  // user checked the consent box above (enforced)
          },
        });
        setToken(d.token);
        await afterAuthRedirect();
      } catch (err) { setLoading(b, false); showMsg(msg, err.message); }
    });

    forms.forgot && forms.forgot.addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = forms.forgot.querySelector('button[type="submit"]');
      setLoading(b, true, "Sending");
      try {
        const d = await api("/api/v1/auth/forgot", {
          noAuth: true, noRedirect: true, json: { email: forms.forgot.email.value },
        });
        showMsg(msg, d.message, "success");
      } catch (err) { showMsg(msg, err.message); }
      finally { setLoading(b, false); }
    });

    forms.reset && forms.reset.addEventListener("submit", async (e) => {
      e.preventDefault();
      const b = forms.reset.querySelector('button[type="submit"]');
      setLoading(b, true, "Updating");
      try {
        const d = await api("/api/v1/auth/reset", {
          noAuth: true, noRedirect: true,
          json: { token: resetToken, password: forms.reset.password.value },
        });
        showMsg(msg, d.message + " Redirecting…", "success");
        setTimeout(() => (location.href = "login.html"), 1500);
      } catch (err) { setLoading(b, false); showMsg(msg, err.message); }
    });
  }

  // =========================================================================
  //  DASHBOARD
  // =========================================================================
  let trendChart = null;

  function initDashboard() {
    if (!requireAuth()) return;
    wireLogout();

    const views = ["overview", "scans", "findings", "settings"];
    function route() {
      const hash = (location.hash || "#overview").slice(1);
      const view = views.includes(hash) ? hash : "overview";
      views.forEach((v) => $("#view-" + v).classList.toggle("hidden", v !== view));
      $$("#side-nav a[data-view]").forEach((a) =>
        a.classList.toggle("active", a.dataset.view === view));
      loaders[view] && loaders[view]();
    }

    const loaders = {
      overview: loadOverview, scans: () => loadScans(1),
      findings: loadFindings, settings: loadSettings,
    };

    window.addEventListener("hashchange", route);
    route();

    // new scan modal
    const modal = $("#scan-modal");
    const openModal = () => { hideMsg($("#scan-msg")); modal.classList.remove("hidden"); };
    $("#btn-new-scan") && $("#btn-new-scan").addEventListener("click", openModal);
    $("#btn-new-scan-2") && $("#btn-new-scan-2").addEventListener("click", openModal);
    $("#scan-cancel") && $("#scan-cancel").addEventListener("click", (e) => {
      e.preventDefault(); modal.classList.add("hidden");
    });
    $("#btn-run-scan") && $("#btn-run-scan").addEventListener("click", runScan);

    // settings actions
    $("#btn-gen-key") && $("#btn-gen-key").addEventListener("click", genKey);

    const prefBox = $("#pref-alerts");
    if (prefBox) {
      prefBox.addEventListener("change", async () => {
        try {
          await api("/api/v1/user/preferences", {
            method: "PUT", json: { alert_on_high: prefBox.checked },
          });
        } catch (err) { showMsg($("#global-msg"), err.message); }
      });
    }

    // GDPR/CCPA: export my data
    const exportBtn = $("#btn-export-data");
    if (exportBtn) {
      exportBtn.addEventListener("click", async () => {
        try {
          const res = await fetch(API_BASE + "/api/v1/user/data", {
            headers: { Authorization: "Bearer " + getToken() },
          });
          if (!res.ok) throw new Error("Export failed");
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url; a.download = "quantumsafe_my_data.json";
          document.body.appendChild(a); a.click(); a.remove();
          URL.revokeObjectURL(url);
        } catch (err) { showMsg($("#global-msg"), err.message); }
      });
    }

    // GDPR/CCPA: delete my account (with confirmation)
    const deleteBtn = $("#btn-delete-account");
    if (deleteBtn) {
      deleteBtn.addEventListener("click", async () => {
        if (!confirm("Permanently delete your account and ALL your scans? This cannot be undone.")) return;
        try {
          await api("/api/v1/user/account", { method: "DELETE", noRedirect: true });
          clearToken();
          alert("Your account and all data have been deleted.");
          location.href = "index.html";
        } catch (err) { showMsg($("#global-msg"), err.message); }
      });
    }
  }

  async function loadOverview() {
    skelRows($("#ov-recent"), 4, 5);
    try {
      const d = await api("/api/v1/overview");
      renderScore({ score: "#ov-score", band: "#ov-band", meaning: "#ov-meaning", scale: "#ov-scale" },
                  d.latest_score, d.latest_band);
      $("#ov-total").textContent = d.total_scans;
      $("#ov-high").textContent = d.findings.high;
      $("#ov-med").textContent = d.findings.medium;
      $("#ov-low").textContent = d.findings.low;
      $("#ov-month").textContent = d.scans_this_month;

      const body = $("#ov-recent");
      body.innerHTML = d.recent_scans.length
        ? d.recent_scans.map(scanRow).join("")
        : `<tr><td colspan="5" class="empty">No scans yet. Click “+ New Scan”.</td></tr>`;

      drawTrend(d.trend);
    } catch (err) {
      console.error(err);
      const b = $("#ov-recent");
      if (b) b.innerHTML = `<tr><td colspan="5" class="empty">Couldn't load your data. Refresh to retry.</td></tr>`;
    }
  }

  function drawTrend(trend) {
    const canvas = $("#trend-chart");
    if (!canvas || typeof Chart === "undefined") return;
    const labels = trend.map((p) => (p.date ? new Date(p.date).toLocaleDateString() : ""));
    const data = trend.map((p) => p.score);
    if (trendChart) trendChart.destroy();
    trendChart = new Chart(canvas, {
      type: "line",
      data: {
        labels,
        datasets: [{
          data, borderColor: "#5b73e8", backgroundColor: "rgba(91,115,232,.12)",
          fill: true, tension: 0.25, pointRadius: 2, borderWidth: 2,
        }],
      },
      options: {
        plugins: { legend: { display: false } },
        scales: {
          y: { min: 0, max: 100, grid: { color: "#23232f" }, ticks: { color: "#8a8a9c" } },
          x: { grid: { color: "#16161f" }, ticks: { color: "#8a8a9c", maxTicksLimit: 8 } },
        },
      },
    });
  }

  function scanRow(s) {
    return `<tr>
      <td class="mono">${esc(s.repo_url)}</td>
      <td class="mono">${fmtDate(s.created_at)}</td>
      <td class="num band-${esc(s.risk_band)}">${s.risk_score}</td>
      <td class="mono"><span class="high">${s.summary.high}</span>/<span class="medium">${s.summary.medium}</span>/<span class="low">${s.summary.low}</span></td>
      <td><a class="btn btn-sm" href="scan.html?id=${s.id}">View</a></td>
    </tr>`;
  }

  let scansPage = 1;
  async function loadScans(page) {
    scansPage = page || 1;
    skelRows($("#scans-body"), 6, 5);
    try {
      const d = await api(`/api/v1/scans?page=${scansPage}&per_page=20`);
      const body = $("#scans-body");
      body.innerHTML = d.scans.length
        ? d.scans.map(scanRow).join("")
        : `<tr><td colspan="5" class="empty">No scans yet.</td></tr>`;
      $("#scans-page").textContent = `Page ${d.page} of ${Math.max(1, d.pages)} · ${d.total} total`;
      $("#scans-prev").disabled = d.page <= 1;
      $("#scans-next").disabled = d.page >= d.pages;
    } catch (err) {
      console.error(err);
      const b = $("#scans-body");
      if (b) b.innerHTML = `<tr><td colspan="5" class="empty">Couldn't load scans. Refresh to retry.</td></tr>`;
    }
    $("#scans-prev") && ($("#scans-prev").onclick = () => loadScans(scansPage - 1));
    $("#scans-next") && ($("#scans-next").onclick = () => loadScans(scansPage + 1));
  }

  let findingsCache = [];
  async function loadFindings() {
    skelRows($("#findings-body"), 5, 5);
    try {
      const list = await api("/api/v1/scans?per_page=1");
      if (!list.scans.length) {
        $("#findings-body").innerHTML = `<tr><td colspan="5" class="empty">No scans yet.</td></tr>`;
        return;
      }
      const id = list.scans[0].id;
      $("#find-detail-link").href = "scan.html?id=" + id;
      const d = await api("/api/v1/scans/" + id);
      findingsCache = d.scan.findings;
      renderFindings();
      const filter = $("#find-filter");
      filter.onchange = renderFindings;
    } catch (err) {
      console.error(err);
      const b = $("#findings-body");
      if (b) b.innerHTML = `<tr><td colspan="5" class="empty">Couldn't load findings. Refresh to retry.</td></tr>`;
    }
  }
  function renderFindings() {
    const lvl = $("#find-filter").value;
    const rows = findingsCache.filter((f) => lvl === "all" || f.risk_level === lvl);
    const tb = $("#findings-body");
    tb.innerHTML = rows.length
      ? rows.map(findingRow).join("")
      : `<tr><td colspan="5" class="empty">No findings at this level.</td></tr>`;
    wireFindingToggle(tb);
  }
  function findingRow(f, i) {
    const rid = "find-" + i;
    const meta = [f.nist_reference, f.complexity ? "Complexity: " + f.complexity : ""]
      .filter(Boolean).map(esc).join('<span class="sep">·</span>');
    return `<tr class="finding-row" data-target="${rid}" tabindex="0" role="button" aria-expanded="false" aria-controls="${rid}">
      <td class="mono">${esc(f.file_path)}</td>
      <td class="num">${f.line_number}</td>
      <td>${esc(f.algorithm)}</td>
      <td><span class="badge ${riskClass(f.risk_level)}">${esc(f.risk_level)}</span></td>
      <td>${esc(f.recommendation)}<span class="row-caret" aria-hidden="true">▸</span></td>
    </tr>
    <tr class="finding-detail hidden" id="${rid}"><td colspan="5">
      <div class="why-block">
        <div class="why-q"><span class="why-label">Why it matters</span>${esc(f.why) || "No additional detail."}</div>
        ${meta ? `<div class="why-meta mono">${meta}</div>` : ""}
      </div>
    </td></tr>`;
  }

  // Expand/collapse a finding's quantum-impact detail row. Delegated once per
  // table body so it survives filter re-renders.
  function toggleFinding(tr) {
    const detail = document.getElementById(tr.getAttribute("data-target"));
    if (!detail) return;
    const open = detail.classList.toggle("hidden") === false;
    tr.setAttribute("aria-expanded", open ? "true" : "false");
    tr.classList.toggle("open", open);
  }
  function wireFindingToggle(tbody) {
    if (!tbody || tbody.dataset.wired === "1") return;
    tbody.dataset.wired = "1";
    tbody.addEventListener("click", (e) => {
      const tr = e.target.closest("tr.finding-row");
      if (tr) toggleFinding(tr);
    });
    tbody.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const tr = e.target.closest("tr.finding-row");
      if (tr) { e.preventDefault(); toggleFinding(tr); }
    });
  }

  async function loadSettings() {
    try {
      const me = (await api("/api/v1/auth/me")).user;
      $("#acct-email").textContent = me.email;
      const prefBox = $("#pref-alerts");
      if (prefBox) prefBox.checked = me.alert_on_high !== false;
      $("#acct-created").textContent = "Member since " + fmtDate(me.created_at);
      $("#acct-verified").innerHTML = me.email_verified
        ? `<span class="low">✓ Email verified</span>`
        : `<span class="medium">Email not verified</span>`;
      const k = await api("/api/v1/user/apikey");
      $("#apikey-display").textContent = k.has_api_key
        ? `${k.api_key_prefix}••••••••••••••••  (hidden)`
        : "No key generated yet.";
    } catch (err) { console.error(err); }
  }
  async function genKey() {
    try {
      const d = await api("/api/v1/user/apikey", { method: "POST" });
      $("#apikey-display").textContent = d.api_key;
      showMsg($("#global-msg"), "New key generated — copy it now, it won't be shown again.", "success");
    } catch (err) { showMsg($("#global-msg"), err.message); }
  }

  // Shared scan submitter used by both the dashboard modal (signed in) and the
  // landing page (anonymous). Signed-in scans are saved server-side and open by
  // id; anonymous scans are held in the browser and opened from sessionStorage.
  // Cycle reassuring status messages during a long request (cold starts on the
  // free backend can take 30-60s). Returns a cancel fn.
  function stagedProgress(msgEl, stages) {
    const timers = stages.map((s) =>
      setTimeout(() => showMsg(msgEl, s.text, "success"), s.after));
    return () => timers.forEach(clearTimeout);
  }

  async function submitScan({ repo, file, msgEl, btn }) {
    if (!repo && !file) { showMsg(msgEl, "Provide a GitHub URL or a .zip file."); return; }
    setLoading(btn, true, "Scanning");
    showMsg(msgEl, "Waking the scanner…", "success");
    const bar = scanProgress(msgEl, 20000);
    const stopProgress = stagedProgress(msgEl, [
      { after: 2500, text: "Cloning and analyzing your code…" },
      { after: 12000, text: "First scan of the day can take ~40s while the server wakes up — hang tight." },
      { after: 30000, text: "Still going — larger repos take a little longer…" },
      { after: 75000, text: "Taking unusually long. If this doesn't finish, the snippet scanner on the home page runs in your browser and always works." },
    ]);
    // Confirm the host is up before committing to the long scan request. A cold
    // start answers /health within about a minute; a host that is down never
    // answers at all, and without this check the visitor waits out the full
    // scan ceiling below before learning that.
    try {
      await api("/health", { noAuth: true, noRedirect: true, timeoutMs: 70000 });
    } catch (_) {
      stopProgress();
      bar(false);
      showMsg(msgEl,
        "The hosted repo scanner is offline right now. " + pausedUntil() + " The snippet scanner on the home page" +
        " runs entirely in your browser and still works, and the full scanner runs locally:" +
        " pip install quantumsafe-scan");
      setLoading(btn, false);
      return;
    }
    try {
      let res;
      // A real scan is synchronous and can legitimately run for minutes: a cold
      // start on the free tier plus cloning and parsing a large repo. Give it a
      // generous ceiling — the point of the bound is to fail eventually rather
      // than spin forever, not to cut short a scan that is genuinely working.
      const SCAN_TIMEOUT_MS = 240000;
      if (file) {
        const fd = new FormData();
        fd.append("file", file);
        res = await api("/api/v1/scan", { method: "POST", body: fd, noRedirect: true, timeoutMs: SCAN_TIMEOUT_MS });
      } else {
        res = await api("/api/v1/scan", { method: "POST", json: { repo_url: repo }, noRedirect: true, timeoutMs: SCAN_TIMEOUT_MS });
      }
      stopProgress();
      bar(true);
      if (res.scan_id) {
        location.href = "scan.html?id=" + res.scan_id;   // saved to the account
      } else {
        setResult({ report: res.report, target: res.report.target });  // browser-held
        location.href = "scan.html";
      }
    } catch (err) {
      stopProgress();
      bar(false);
      showMsg(msgEl, err.message);
      setLoading(btn, false);
    }
  }

  function runScan() {
    return submitScan({
      repo: $("#scan-repo").value.trim(),
      file: $("#scan-file").files[0],
      msgEl: $("#scan-msg"),
      btn: $("#btn-run-scan"),
    });
  }


  // ---- Migration horizon (Mosca's inequality) ----
  //
  // Y -- how long the migration takes -- is estimated from the findings by the
  // server, so the effort model stays single-sourced with the CLI. It is
  // fetched ONCE. The sliders then recompute the verdict here, because
  // X + Y > Z is arithmetic and a round trip per drag would make the control
  // unusable. The comparison below is deliberately the only logic duplicated.
  let hzY = null;   // { low, high } years, from /api/v1/horizon

  function hzRender() {
    const card = $("#hz-card");
    if (!card || !hzY) return;
    const X = parseFloat($("#hz-secrecy").value);
    const Z = parseFloat($("#hz-crqc").value);
    const label = $("#hz-crqc-label");
    if (label) label.textContent = String(Z);

    const beLow = X + hzY.low;
    const beHigh = X + hzY.high;
    const thisYear = new Date().getFullYear();

    let verdict, cls, message;
    if (hzY.low === 0 && hzY.high === 0) {
      verdict = "NOTHING TO MIGRATE";
      cls = "hz-ok";
      message = "No quantum-vulnerable cryptography was found, so the inequality " +
                "does not apply. This says nothing about cryptography the scanner " +
                "cannot see.";
    } else if (beLow > Z) {
      verdict = "ALREADY TOO LATE";
      cls = "hz-late";
      message = "Even on the optimistic estimate, data sent today that must stay " +
                "confidential this long will still be sensitive when the migration " +
                "finishes.";
    } else if (beHigh > Z) {
      verdict = "AT RISK";
      cls = "hz-risk";
      message = "The optimistic estimate finishes in time; the pessimistic one does " +
                "not. The margin rests on assumptions you should replace with your own.";
    } else {
      verdict = "ON TRACK";
      cls = "hz-ok";
      message = "The migration finishes with room to spare even on the pessimistic " +
                "estimate, for this choice of Z.";
    }

    const v = $("#hz-verdict");
    if (v) {
      v.className = "hz-verdict " + cls;
      v.innerHTML = `<b>${verdict}</b> <span>${esc(message)}</span>`;
    }
    const d = $("#hz-detail");
    if (d) {
      const beYears = beLow.toFixed(1) === beHigh.toFixed(1)
        ? `${beLow.toFixed(1)}`
        : `${beLow.toFixed(1)}\u2013${beHigh.toFixed(1)}`;
      const beYear = Math.floor(beLow) === Math.floor(beHigh)
        ? `${thisYear + Math.floor(beLow)}`
        : `${thisYear + Math.floor(beLow)}\u2013${thisYear + Math.floor(beHigh)}`;
      d.innerHTML =
        `X = ${X}y &nbsp;+&nbsp; Y = ${hzY.low}\u2013${hzY.high}y ` +
        `&nbsp;&rarr;&nbsp; migration must be done within <b>${beYears} years</b> ` +
        `(break-even <b>${beYear}</b>) &nbsp;vs&nbsp; Z = ${Z}y`;
    }
  }

  async function initHorizon(findings) {
    const card = $("#hz-card");
    if (!card || !findings || !findings.length) return;
    try {
      const d = await api("/api/v1/horizon", {
        noAuth: true, noRedirect: true,
        json: {
          // Only the family is needed, and only the family is sent.
          findings: findings.map((f) => ({ family: f.family || "" })),
          secrecy_years: 0,
        },
      });
      const h = d.horizon;
      hzY = h.migration_years;
      const ul = $("#hz-assumptions");
      if (ul) ul.innerHTML = (h.assumptions || [])
        .map((a) => `<li>${esc(a)}</li>`).join("");
      card.hidden = false;
      $("#hz-secrecy").addEventListener("change", hzRender);
      $("#hz-crqc").addEventListener("input", hzRender);
      hzRender();
    } catch (_) {
      // The horizon is additive: if the backend is cold or gone, the findings
      // table is still the point of this page, so the card simply stays hidden.
    }
  }

  // =========================================================================
  //  SCAN DETAIL
  // =========================================================================
  let sdCache = [];
  // With no scan loaded, the export buttons and migration link have nothing
  // to act on; leaving them live made them look broken rather than empty.
  function disableScanActions() {
    $$("[data-export]").forEach((btn) => {
      btn.disabled = true;
      btn.title = "Run or open a scan first";
    });
    const link = $("#sd-migration-link");
    if (link) { link.removeAttribute("href"); link.hidden = true; }
  }
  async function initScanDetail() {
    const id = new URLSearchParams(location.search).get("id");
    const authed = !!getToken();

    // Signed-in view of a saved scan.
    if (id && authed) {
      wireLogout();
      $("#sd-migration-link").href = "migration.html?scan=" + id;
      skelRows($("#sd-body"), 6, 5);
      try {
        const scan = (await api("/api/v1/scans/" + id)).scan;
        renderScanDetail({
          risk_score: scan.risk_score, risk_band: scan.risk_band, target: scan.repo_url,
          created_at: scan.created_at, summary: scan.summary, findings: scan.findings,
          cnsa2: scan.cnsa2, coverage: scan.coverage,
        });
        $$("[data-export]").forEach((b) =>
          b.addEventListener("click", () => downloadExport(b.dataset.export, { id })));
      } catch (err) {
        showMsg($("#global-msg"), err.message);
        const b = $("#sd-body");
        if (b) b.innerHTML = `<tr><td colspan="5" class="empty">Couldn't load this scan.</td></tr>`;
        disableScanActions();
      }
      return;
    }

    // Anonymous view of a browser-held scan.
    applyAnonChrome();
    const held = getResult();
    if (!held || !held.report) {
      const b = $("#sd-body");
      if (b) b.innerHTML = `<tr><td colspan="5" class="empty">No scan to show — <a href="index.html#scan">run one from the home page</a>.</td></tr>`;
      disableScanActions();
      return;
    }
    const report = held.report;
    $("#sd-migration-link").href = "migration.html";
    renderScanDetail({
      risk_score: report.risk_score, risk_band: report.risk_band,
      target: report.target || held.target, created_at: report.generated_at,
      summary: report.summary, findings: report.findings,
      cnsa2: report.cnsa2, coverage: report.coverage,
    });
    $$("[data-export]").forEach((b) =>
      b.addEventListener("click", () => downloadExport(b.dataset.export, { report })));
    wireSaveBanner(report);
  }

  // CNSA 2.0 count and the coverage limits. Text only: coverage can come from a CLI upload.
  function renderAssurance(cnsa2, coverage) {
    const c = $("#sd-cnsa2"), v = $("#sd-coverage");
    if (c) c.hidden = !cnsa2;
    if (c && cnsa2) {
      const n = cnsa2.not_allowed;
      $("#sd-cnsa2-line").textContent = n
        ? `${n} finding${n === 1 ? " uses" : "s use"} algorithms CNSA 2.0 does not allow: ${cnsa2.algorithms.join(", ")}.`
        : "No findings use algorithms outside CNSA 2.0.";
      $("#sd-cnsa2-line").className = n ? "high" : "low";
      $("#sd-cnsa2-note").textContent = cnsa2.note
        + (cnsa2.check_parameters ? ` ${cnsa2.check_parameters} post-quantum finding(s) pass only at ML-KEM-1024 / ML-DSA-87.` : "");
    }
    if (v) v.hidden = !coverage;
    if (v && coverage) {
      const langs = Object.entries(coverage.languages || {}).map(([k, n]) => `${k} ${n}`).join(", ") || "none";
      const skipped = Object.entries(coverage.skipped || {}).map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`).join(", ") || "none";
      $("#sd-coverage-line").textContent = `${coverage.files_scanned} file${coverage.files_scanned === 1 ? "" : "s"} scanned (${langs}). Skipped: ${skipped}.`;
      const ul = $("#sd-coverage-gaps"); ul.innerHTML = "";
      (coverage.not_inspected || []).forEach((t) => { const li = document.createElement("li"); li.textContent = t; ul.append(li); });
      $("#sd-coverage-note").textContent = coverage.note || "";
    }
  }

  function renderScanDetail(scan) {
    renderScore({ score: "#sd-score", band: "#sd-band", meaning: "#sd-meaning", scale: "#sd-scale" },
                scan.risk_score, scan.risk_band);
    $("#sd-target").textContent = scan.target;
    $("#sd-date").textContent = fmtDate(scan.created_at);
    $("#sd-high").textContent = scan.summary.high;
    $("#sd-med").textContent = scan.summary.medium;
    $("#sd-low").textContent = scan.summary.low;
    renderAssurance(scan.cnsa2, scan.coverage);
    sdCache = scan.findings || [];
    sdAlgo = null;
    initHorizon(sdCache);
    renderFixFirst(sdCache);
    renderSd();
    $("#sd-filter").onchange = renderSd;
  }

  // "Fix these first": the findings table lists every call site, but the
  // work is per algorithm. Group by algorithm, rank by risk then by how many
  // places use it, and show the top three with their replacement. Clicking
  // one narrows the table to that algorithm.
  const RISK_RANK = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  let sdAlgo = null;

  function renderFixFirst(findings) {
    const card = $("#fix-first"), list = $("#fix-list");
    if (!card || !list) return;
    const groups = new Map();
    for (const f of findings) {
      if (f.risk_level === "LOW") continue;
      const g = groups.get(f.algorithm) ||
        { algo: f.algorithm, risk: f.risk_level, rec: f.recommendation, ref: f.nist_reference, n: 0, files: new Set() };
      if (RISK_RANK[f.risk_level] < RISK_RANK[g.risk]) g.risk = f.risk_level;
      g.n += 1;
      g.files.add(f.file_path);
      groups.set(f.algorithm, g);
    }
    const top = [...groups.values()]
      .sort((a, b) => RISK_RANK[a.risk] - RISK_RANK[b.risk] || b.n - a.n || a.algo.localeCompare(b.algo))
      .slice(0, 3);
    card.hidden = false;
    if (!top.length) {
      list.innerHTML = `<li class="fix-none">Nothing urgent: no high- or medium-risk cryptography was found.</li>`;
      return;
    }
    const places = (g) => `${g.n} place${g.n === 1 ? "" : "s"} in ${g.files.size} file${g.files.size === 1 ? "" : "s"}`;
    list.innerHTML = top.map((g) => `
      <li><button type="button" class="fix-item" data-algo="${esc(g.algo)}">
        <span class="badge ${riskClass(g.risk)}">${esc(g.risk)}</span>
        <span class="fix-main">
          <span class="fix-title">Replace ${esc(g.algo)}</span>
          <span class="fix-rec">${esc(g.rec)}${g.ref ? ` <span class="fix-ref">${esc(g.ref)}</span>` : ""}</span>
        </span>
        <span class="fix-count">${places(g)}</span>
      </button></li>`).join("");
    list.querySelectorAll(".fix-item").forEach((b) => b.addEventListener("click", () => {
      sdAlgo = b.dataset.algo;
      $("#sd-filter").value = "all";
      renderSd();
      $("#sd-findings").scrollIntoView({ behavior: "smooth", block: "start" });
    }));
  }

  function renderSd() {
    const lvl = $("#sd-filter").value;
    const rows = sdCache.filter((f) => (lvl === "all" || f.risk_level === lvl) &&
                                       (!sdAlgo || f.algorithm === sdAlgo));
    const chip = $("#sd-algo-filter");
    if (chip) {
      chip.hidden = !sdAlgo;
      chip.innerHTML = sdAlgo ? `Showing ${esc(sdAlgo)} <button type="button" aria-label="Show all algorithms">&times;</button>` : "";
      const x = chip.querySelector("button");
      if (x) x.addEventListener("click", () => { sdAlgo = null; renderSd(); });
    }
    const tb = $("#sd-body");
    tb.innerHTML = rows.length
      ? rows.map(findingRow).join("")
      : `<tr><td colspan="5" class="empty">No findings at this level.</td></tr>`;
    wireFindingToggle(tb);
  }

  // Hide account-only chrome (log out, back-to-scans, dashboard nav) for
  // anonymous viewers of scan.html / migration.html.
  function applyAnonChrome() {
    $$(".acct-only").forEach((el) => el.classList.add("hidden"));
    $$(".anon-only").forEach((el) => el.classList.remove("hidden"));
  }

  // Wire the "sign in to save this scan" banner: stash the report and send the
  // visitor to register; initAuth persists it after login.
  function wireSaveBanner(report) {
    const banner = $("#save-banner");
    if (banner) banner.classList.remove("hidden");
    const btn = $("#save-scan-btn");
    if (btn) btn.addEventListener("click", () => {
      try { sessionStorage.setItem(PENDING_SAVE, JSON.stringify(report)); } catch (_) {}
      location.href = "login.html?mode=register";
    });
  }

  // Download an export either from a saved scan (by id) or a browser-held report.
  async function downloadExport(fmt, { id, report }) {
    try {
      let res;
      if (id) {
        res = await fetch(`${API_BASE}/api/v1/scans/${id}/export?format=${fmt}`, {
          headers: { Authorization: "Bearer " + getToken() },
        });
      } else {
        res = await fetch(`${API_BASE}/api/v1/export`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ report, format: fmt }),
        });
      }
      if (!res.ok) throw new Error("Export failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url; a.download = `quantumsafe_scan.${fmt}`;
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch (err) { showMsg($("#global-msg"), err.message); }
  }

  // =========================================================================
  //  MIGRATION PLAN
  // =========================================================================
  async function initMigration() {
    const authed = !!getToken();
    const mc = $("#mig-container");
    if (mc) {
      mc.innerHTML = ('<div class="mig-item"><span class="skel w-40"></span>' +
        '<div style="height:10px"></div><span class="skel w-80"></span></div>').repeat(3);
    }

    // Signed-in: build the plan from a saved scan.
    if (authed) {
      wireLogout();
      try {
        let id = new URLSearchParams(location.search).get("scan");
        if (!id) {
          const list = await api("/api/v1/scans?per_page=1");
          if (!list.scans.length) {
            $("#mig-container").innerHTML = `<div class="empty">No scans yet. Run a scan first.</div>`;
            return;
          }
          id = list.scans[0].id;
        }
        const d = await api(`/api/v1/scans/${id}/migration`);
        renderMigrationPlan(d, `Scan #${d.scan_id} · Score ${d.risk_score} (${d.risk_band})`);
      } catch (err) {
        showMsg($("#global-msg"), err.message);
        if (mc) mc.innerHTML = `<div class="empty">Couldn't load the migration plan. Refresh to retry.</div>`;
      }
      return;
    }

    // Anonymous: build the plan from the browser-held report.
    applyAnonChrome();
    const held = getResult();
    if (!held || !held.report) {
      if (mc) mc.innerHTML = `<div class="empty">No scan to plan for — <a href="index.html#scan">run one from the home page</a>.</div>`;
      return;
    }
    try {
      const d = await api("/api/v1/migration", { noRedirect: true, json: { report: held.report } });
      renderMigrationPlan(d, `Score ${d.risk_score} (${d.risk_band}) · not saved`);
    } catch (err) {
      showMsg($("#global-msg"), err.message);
      if (mc) mc.innerHTML = `<div class="empty">Couldn't build the migration plan. Refresh to retry.</div>`;
    }
  }

  function renderMigrationPlan(d, metaText) {
    $("#mig-meta").textContent = metaText;
    const order = [["HIGH", "Migrate immediately"], ["MEDIUM", "Plan migration"], ["LOW", "Monitor"]];
    const html = order.map(([lvl, label]) => {
      const items = d.plan[lvl] || [];
      if (!items.length) return "";
      return `<div class="mig-group">
        <h2 class="${riskClass(lvl)}">${lvl} — ${label} (${items.length})</h2>
        ${items.map((it) => migItem(it, lvl)).join("")}
      </div>`;
    }).join("");
    $("#mig-container").innerHTML = html ||
      `<div class="empty low">No quantum-vulnerable cryptography found. Good quantum hygiene.</div>`;
  }
  function migItem(it, lvl) {
    return `<div class="mig-item ${riskClass(lvl)}">
      <div class="row">
        <div><span class="algo">${esc(it.algorithm)}</span>
          <span class="arrow">→</span><span class="algo">${esc(it.replace_with)}</span></div>
        <div class="muted mono">×${it.occurrences}</div>
      </div>
      <div class="meta">${esc(it.detail)}</div>
      <div class="meta mono">${esc(it.nist_reference)} · Complexity: ${esc(it.complexity)} · e.g. ${esc(it.example)}</div>
    </div>`;
  }

  // ----- dispatch -----------------------------------------------------------
  document.addEventListener("DOMContentLoaded", () => {
    const page = location.pathname.split("/").pop() || "index.html";
    reflectAuthInNav();
    initMobileNav();
    if (page === "" || page === "index.html") initLanding();
    else if (page === "login.html") initAuth();
    else if (page === "dashboard.html") initDashboard();
    else if (page === "scan.html") initScanDetail();
    else if (page === "migration.html") initMigration();
    // privacy.html / terms.html need no page init. There is no storage banner:
    // the only storage is strictly necessary (sign-in token, current scan), so
    // it is disclosed on the sign-in forms and in the privacy policy instead.
  });
})();
