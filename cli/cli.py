"""quantumsafe command-line interface.

Commands:
    quantumsafe scan --path ./project [--output report.json|report.html]
    quantumsafe scan --repo https://github.com/org/app
    quantumsafe version
    quantumsafe auth --key <api-key>
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import reporter
from .scanner import scan_path, scan_repo

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".quantumsafe")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")


# --------------------------------------------------------------------------- #
# auth — store API key linking the CLI to a dashboard account
# --------------------------------------------------------------------------- #


def _save_config(data: dict) -> None:
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(CONFIG_PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    try:
        os.chmod(CONFIG_PATH, 0o600)  # best-effort; no-op on some platforms
    except OSError:
        pass


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def cmd_auth(args: argparse.Namespace) -> int:
    key = args.key.strip()
    if not key:
        print("Error: --key must not be empty.", file=sys.stderr)
        return 2
    cfg = load_config()
    cfg["api_key"] = key
    if args.api_url:
        cfg["api_url"] = args.api_url.rstrip("/")
    _save_config(cfg)
    print(f"API key saved to {CONFIG_PATH}")
    print("The CLI is now linked to your QuantumSafe dashboard account.")
    return 0


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #


def _through_link(output: str, root: str) -> bool:
    """True if ``output`` lies under ``root`` but a link there sends it elsewhere.

    A scanned repository is untrusted: it can contain a link named like the
    report, or like a folder on the way to it, and writing the report would
    then overwrite the link's target. Links outside ``root`` are the user's own.
    """
    real_root = os.path.normcase(os.path.realpath(root))
    path = os.path.abspath(output)
    parent = os.path.dirname(path)
    while os.path.normcase(os.path.realpath(parent)) != real_root:
        if parent == os.path.dirname(parent):
            return False  # reached the top: not under root
        parent = os.path.dirname(parent)
    expected = os.path.join(real_root, os.path.relpath(path, parent))
    return os.path.normcase(os.path.realpath(output)) != os.path.normcase(expected)


def cmd_scan(args: argparse.Namespace) -> int:
    chosen = [n for n in ("path", "repo", "url", "urls", "ssh") if getattr(args, n, None)]
    if len(chosen) != 1:
        print("Error: provide exactly one of --path, --repo, --url, --urls or --ssh.",
              file=sys.stderr)
        return 2
    # Z on its own says nothing: the inequality needs X. Fail rather than
    # silently ignore the flag the user bothered to pass.
    if args.origins and not args.url:
        print("Error: --origins needs --url (there are no third-party origins "
              "to sweep in a local path or a repository).", file=sys.stderr)
        return 2
    if args.crqc_years is not None and args.secrecy_years is None:
        print("Error: --crqc-years needs --secrecy-years (Mosca's inequality "
              "compares X + Y against Z; without X there is nothing to compare).",
              file=sys.stderr)
        return 2

    exclude = args.exclude or None
    scan_deps = not args.no_deps
    reachability = not args.no_rank
    endpoint = None
    coverage = None
    hosts = None
    ssh = None
    try:
        if args.ssh:
            from .sshscan import scan_ssh
            target = f"ssh://{args.ssh}"
            findings, ssh = scan_ssh(args.ssh)
        elif args.urls:
            from concurrent.futures import ThreadPoolExecutor
            targets = _read_hosts(args.urls)
            target = f"{len(targets)} hosts from {os.path.basename(args.urls)}"
            findings, hosts = [], []
            # Different hosts in parallel, still one connection per host; map keeps file order.
            with ThreadPoolExecutor(max_workers=_HOST_WORKERS) as pool:
                for found, row in pool.map(_check_host, targets):
                    findings += found
                    hosts.append(row)
        elif args.url:
            from .tlsscan import scan_url
            target = args.url
            findings, endpoint = scan_url(args.url)
            if args.origins:
                from .origins import sweep
                origin_findings, origin_summary = sweep(args.url)
                findings = findings + origin_findings
                endpoint["third_party"] = origin_summary
        elif args.repo:
            target = args.repo
            coverage = {}
            findings = scan_repo(args.repo, exclude=exclude, taint=args.taint,
                                 scan_deps=scan_deps, reachability=reachability,
                                 coverage=coverage)
        else:
            target = os.path.abspath(args.path)
            coverage = {}
            findings = scan_path(args.path, exclude=exclude, taint=args.taint,
                                 scan_deps=scan_deps, reachability=reachability,
                                 coverage=coverage)
    except (FileNotFoundError, ValueError, RuntimeError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    report = reporter.build_report(
        findings, target,
        endpoint=endpoint,
        secrecy_years=getattr(args, "secrecy_years", None),
        crqc_years=getattr(args, "crqc_years", None),
        coverage=coverage,
    )
    if hosts is not None:
        report["hosts"] = hosts
    if ssh is not None:
        report["ssh"] = ssh
        report["scope"] = reporter.SSH_SCOPE
    if hosts is not None:  # a hosts file can mix HTTPS and SSH
        protos = {h["protocol"] == "SSH" for h in hosts if not h.get("error")}
        parts = ([reporter.TLS_SCOPE] if False in protos else []) + ([reporter.SSH_SCOPE] if True in protos else [])
        if parts:
            report["scope"] = " ".join(parts)

    if args.output:
        name = args.output.lower()
        ext = os.path.splitext(name)[1]
        if name.endswith(".cbom.json") or name.endswith(".cdx.json"):
            content = reporter.to_cbom(report)
        elif ext == ".json":
            content = reporter.to_json(report)
        elif ext in (".html", ".htm"):
            content = reporter.to_html(report)
        elif ext == ".sarif":
            content = reporter.to_sarif(report)
        elif ext == ".svg":
            content = reporter.to_badge_svg(report)
        else:
            print("Error: --output must end in .json, .cbom.json, .html, .sarif, or .svg",
                  file=sys.stderr)
            return 2
        # In GitHub Actions the whole checkout is untrusted, even when only a
        # subfolder of it (or a live host) is scanned.
        for root in (args.path, os.environ.get("GITHUB_WORKSPACE")):
            if root and _through_link(args.output, root):
                print(f"Error: {args.output} goes through a link inside {root}; "
                      "not writing the report there. Choose another --output.",
                      file=sys.stderr)
                return 2
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(f"Report written to {args.output}")
        # Also show the summary in the terminal for convenience.
        reporter.print_terminal(report)
    else:
        reporter.print_terminal(report)

    _maybe_sync(report, args.no_sync)

    regressed = False
    if args.baseline:
        import json as _json
        from .diff import diff_reports
        try:
            with open(args.baseline, encoding="utf-8") as fh:
                baseline = _json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"Error: could not read baseline {args.baseline!r}: {exc}",
                  file=sys.stderr)
            return 2
        d = diff_reports(baseline, report)
        reporter.print_diff(d.to_dict())
        regressed = d.regressed

    # Non-zero exit for CI. --fail-on-new is the ratchet: tolerate the existing
    # backlog, fail only when it grows.
    if args.fail_on_new:
        if not args.baseline:
            print("Error: --fail-on-new needs --baseline to compare against.",
                  file=sys.stderr)
            return 2
        if regressed:
            return 1
    if args.fail_on_cnsa2 and report["cnsa2"]["not_allowed"] > 0:
        return 1
    return 1 if report["summary"]["high"] > 0 and args.fail_on_high else 0


_MAX_HOSTS = 200
_HOST_WORKERS = 8


def _check_host(h: str) -> tuple[list, dict]:
    """One --urls line: ``(findings, table row)``; a failure is a row, not an exception."""
    from . import sshscan, tlsscan
    try:
        if h.lower().startswith("ssh://"):
            found, ep = sshscan.scan_ssh(h)
            pq = [k for k in ep["kex"] if sshscan.is_pq(k)]
            return found, {"host": h, "key_exchange": (pq or ep["kex"] or ["none"])[0],
                           "post_quantum": bool(pq), "protocol": "SSH"}
        found, ep = tlsscan.scan_url(h)
        return found, {"host": h, "key_exchange": ep["key_exchange"],
                       "post_quantum": bool(ep["key_exchange_post_quantum"]),
                       "protocol": ep.get("protocol")}
    except (ValueError, RuntimeError, OSError) as exc:
        return [], {"host": h, "error": str(exc)}


def _read_hosts(path: str) -> list[str]:
    """Hosts from a file, one per line; blank lines and # comments skipped, duplicates dropped."""
    with open(path, encoding="utf-8") as fh:
        hosts = [ln.split("#", 1)[0].strip() for ln in fh]
    hosts = list(dict.fromkeys(h for h in hosts if h))
    if not hosts:
        raise ValueError(f"{path} lists no hosts.")
    if len(hosts) > _MAX_HOSTS:
        raise ValueError(f"{path} lists {len(hosts)} hosts; the limit is {_MAX_HOSTS} per run.")
    return hosts


def _maybe_sync(report: dict, no_sync: bool) -> None:
    """Upload the report to the linked dashboard (if `auth` was run with an API URL)."""
    if no_sync:
        return
    cfg = load_config()
    key, url = cfg.get("api_key"), cfg.get("api_url")
    if not key or not url:
        return  # not linked to a dashboard — nothing to do

    import json
    import urllib.error
    import urllib.request

    body = json.dumps({"report": report}).encode("utf-8")
    req = urllib.request.Request(
        url.rstrip("/") + "/api/v1/scan/import",
        data=body,
        headers={"Content-Type": "application/json", "X-API-Key": key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            res = json.load(resp)
        print(f"Synced to dashboard: scan #{res.get('scan_id')} ({url})")
    except urllib.error.HTTPError as exc:
        print(f"Dashboard sync failed (HTTP {exc.code}). Re-run 'quantumsafe auth' "
              f"to reconnect.", file=sys.stderr)
    except Exception as exc:
        print(f"Dashboard sync skipped ({exc}).", file=sys.stderr)


# --------------------------------------------------------------------------- #
# version
# --------------------------------------------------------------------------- #


def cmd_version(_args: argparse.Namespace) -> int:
    print(f"quantumsafe {__version__}")
    return 0


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="quantumsafe",
        description="Scan codebases for quantum-vulnerable cryptography.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan a local path or GitHub repo.")
    p_scan.add_argument("--path", help="Local directory or file to scan.")
    p_scan.add_argument("--repo", help="Public GitHub repository URL to scan.")
    p_scan.add_argument("--origins", action="store_true",
                        help="With --url, also scan the TLS of every third-party "
                             "origin the page loads from (fonts, CDNs, analytics). "
                             "A site can be post-quantum on its own domain while "
                             "its dependencies are not. Costs one handshake per "
                             "origin, so it is opt-in.")
    p_scan.add_argument("--url", metavar="HOST",
                        help="Live HTTPS endpoint to scan (e.g. example.com). "
                             "Reports the TLS key exchange -- including whether "
                             "a post-quantum hybrid was negotiated -- plus the "
                             "protocol version and cipher. One handshake, which "
                             "is what any browser does; no port or vulnerability "
                             "scanning.")
    p_scan.add_argument("--urls", metavar="FILE",
                        help="File of hosts, one per line (# comments allowed). "
                             "HTTPS hosts get the --url check; ssh://host[:port] lines "
                             "get the --ssh check. Checks up to 8 hosts at once and writes "
                             "one combined report with a per-host key-exchange table. "
                             "Up to 200 hosts.")
    p_scan.add_argument("--ssh", metavar="HOST",
                        help="Live SSH server to check (host or host:port; ports 22, 2222). "
                             "Reads the algorithm lists the server announces before login, "
                             "like ssh-keyscan, and reports whether it offers a "
                             "post-quantum key exchange. No login, no keys sent.")
    p_scan.add_argument("--output",
                        help="Write report to this file: .json, .cbom.json (CycloneDX CBOM), "
                             ".html, .sarif, or .svg (risk badge).")
    p_scan.add_argument("--exclude", action="append", metavar="GLOB",
                        help="Glob of paths to skip (repeatable), e.g. --exclude 'tests/*'.")
    p_scan.add_argument("--taint", action="store_true",
                        help="Also run interprocedural data-flow analysis to flag "
                             "quantum-vulnerable crypto reached through Python wrapper "
                             "functions, across files via a whole-program call graph "
                             "(experimental).")
    p_scan.add_argument("--no-deps", action="store_true",
                        help="Skip dependency scanning (manifests + lockfiles: "
                             "requirements.txt, package.json, go.mod, pom.xml, Gemfile, "
                             "pyproject.toml, package-lock.json, poetry.lock, go.sum, …). "
                             "Dependency scanning is on by default.")
    p_scan.add_argument("--no-rank", action="store_true",
                        help="Skip reachability ranking (on by default): labels each "
                             "source finding reachable / test-example / unreferenced so "
                             "exploitable findings sort above dead or example code.")
    p_scan.add_argument("--fail-on-high", action="store_true",
                        help="Exit with code 1 if any HIGH-risk finding is present (for CI).")
    p_scan.add_argument("--fail-on-cnsa2", action="store_true",
                        help="Exit with code 1 if any finding uses an algorithm outside "
                             "NSA's CNSA 2.0 suite (for CI). Post-quantum findings that "
                             "only need their parameter set checked do not fail it.")
    p_scan.add_argument("--baseline", metavar="REPORT.json",
                        help="Compare this scan against a previously saved JSON "
                             "report and print what was fixed, what is new and "
                             "what is unchanged.")
    p_scan.add_argument("--fail-on-new", action="store_true",
                        help="With --baseline, exit 1 only when the scan finds "
                             "something NEW. Lets CI ratchet down an existing "
                             "backlog instead of failing every build on it.")
    p_scan.add_argument("--no-sync", action="store_true",
                        help="Don't upload results to your linked dashboard account.")
    p_scan.add_argument("--secrecy-years", type=float, metavar="X",
                        help="How long the data this code protects must stay "
                             "confidential, in years (a session cookie: ~0; health "
                             "records: ~50). Enables the horizon assessment: whether "
                             "the migration finishes before that data is exposed.")
    p_scan.add_argument("--crqc-years", type=float, metavar="Z",
                        help="Years until you assume a cryptographically relevant "
                             "quantum computer exists. No default is supplied because "
                             "nobody knows it; omit it and you still get the break-even "
                             "year, which requires no such assumption.")
    p_scan.set_defaults(func=cmd_scan)

    p_version = sub.add_parser("version", help="Print the version.")
    p_version.set_defaults(func=cmd_version)

    p_auth = sub.add_parser("auth", help="Link the CLI to a dashboard account.")
    p_auth.add_argument("--key", required=True, help="API key from your dashboard Settings page.")
    p_auth.add_argument("--api-url", help="Override the dashboard API base URL.")
    p_auth.set_defaults(func=cmd_auth)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
