"""corstest command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .client import run
from .probes import SEVERITY_ORDER, worst_severity

COLORS = {"high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
BOLD, DIM, RESET = "\033[1m", "\033[90m", "\033[0m"


def render_text(report, color, show_probes):
    def paint(t, c):
        return f"{c}{t}{RESET}" if color else t

    out = [paint(report.url, BOLD) + paint(f"   (origin {report.origin})", DIM), ""]
    if show_probes:
        out.append(paint("Probes", BOLD))
        for r in report.results:
            if r.error:
                out.append(paint(f"  {r.probe.name:16} error: {r.error}", DIM))
            else:
                acac = "  +credentials" if r.acac.strip().lower() == "true" else ""
                out.append(f"  {r.probe.name:16} -> ACAO: {r.acao or '(none)'}{acac}")
        out.append("")
    out.append(paint("Findings", BOLD))
    if not report.findings:
        out.append("  No unsafe CORS behaviour detected by these probes.")
    for f in report.findings:
        tag = paint(f"[{f.severity.upper():6}]", COLORS[f.severity])
        out.append(f"  {tag} {f.title}")
        out.append(paint(f"           {f.detail}", DIM))
        if f.recommendation:
            out.append(f"           -> {f.recommendation}")
    return "\n".join(out)


def to_json(report):
    return {
        "url": report.url,
        "origin": report.origin,
        "probes": [{"name": r.probe.name, "origin_sent": r.probe.origin, "status": r.status,
                    "allow_origin": r.acao, "allow_credentials": r.acac, "error": r.error}
                   for r in report.results],
        "findings": [{"probe": f.probe, "severity": f.severity, "title": f.title,
                      "detail": f.detail, "recommendation": f.recommendation}
                     for f in report.findings],
        "worst_severity": worst_severity(report.findings),
    }


def build_parser():
    p = argparse.ArgumentParser(
        prog="corstest",
        description="Test a URL's CORS policy for common misconfigurations (origin "
                    "reflection, null origin, weak prefix/suffix matching, credentials).",
        epilog="Only test endpoints you own or are explicitly authorised to test. corstest "
               "sends a handful of GET/OPTIONS requests with different Origin headers.",
    )
    p.add_argument("targets", nargs="+", help="URLs to test (an API endpoint is ideal)")
    p.add_argument("-X", "--method", choices=("GET", "OPTIONS"), default="GET",
                   help="HTTP method for the probes (default GET)")
    p.add_argument("--delay", type=float, default=0.3, help="seconds between probes (default 0.3)")
    p.add_argument("--show-probes", action="store_true", help="print every probe's raw result")
    p.add_argument("-f", "--format", choices=("text", "json"), default="text")
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("-k", "--insecure", action="store_true")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
                   help="exit 2 if any finding is at least this severe")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    color = (not args.no_color and args.format == "text" and sys.stdout.isatty()
             and "NO_COLOR" not in os.environ)
    if color and os.name == "nt":
        os.system("")

    reports = [run(t, args.timeout, args.insecure, args.delay, args.method) for t in args.targets]

    if args.format == "json":
        print(json.dumps([to_json(r) for r in reports], indent=2, ensure_ascii=False))
    else:
        print("\n\n".join(render_text(r, color, args.show_probes) for r in reports))

    if args.fail_on is not None:
        threshold = SEVERITY_ORDER.index(args.fail_on)
        for r in reports:
            for f in r.findings:
                if SEVERITY_ORDER.index(f.severity) <= threshold:
                    return 2
    return 0
