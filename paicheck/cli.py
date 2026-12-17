"""Command-line entry point: `paicheck scan`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import __version__
from .agents import default_config_paths, scan_configs
from .baseline import diff, make_snapshot
from .findings import SEVERITIES, Finding, severity_rank, worst
from .models import scan_paths
from .services import assess, discover, lan_address

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m",
          "low": "\033[36m", "info": "\033[2m"}
RESET = "\033[0m"


def _color(sev: str, text: str, on: bool) -> str:
    return f"{COLORS[sev]}{text}{RESET}" if on else text


def render_text(findings: list[Finding], meta: dict, color: bool) -> str:
    lines = [f"paicheck {__version__}: private AI security self-check", ""]
    lines.append(f"Scanned: {meta['scanned']}")
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    lines.append("Result:  " + "  ".join(f"{s}={counts[s]}" for s in reversed(SEVERITIES)))
    lines.append("")
    if not any(f.severity != "info" for f in findings):
        lines.append("No problems found in what was checked.")
    for f in sorted(findings, key=lambda x: -severity_rank(x.severity)):
        tag = _color(f.severity, f"[{f.severity.upper()}]", color)
        lines.append(f"{tag} {f.title}")
        if f.target:
            lines.append(f"    where: {f.target}")
        if f.detail:
            lines.append(f"    what:  {f.detail}")
        if f.fix:
            lines.append(f"    fix:   {f.fix}")
        lines.append("")
    lines.append("Only scan systems you own or are authorised to test.")
    return "\n".join(lines)


def render_markdown(findings: list[Finding], meta: dict) -> str:
    out = ["# Private AI security self-check", "",
           f"*Generated {meta['time']} by paicheck {__version__}. Scanned: {meta['scanned']}.*", ""]
    counts = {s: sum(f.severity == s for f in findings) for s in SEVERITIES}
    out.append("| Critical | High | Medium | Low | Info |")
    out.append("|---|---|---|---|---|")
    out.append("| " + " | ".join(str(counts[s]) for s in reversed(SEVERITIES)) + " |")
    out.append("")
    for f in sorted(findings, key=lambda x: -severity_rank(x.severity)):
        out.append(f"## {f.severity.upper()}: {f.title}")
        if f.target:
            out.append(f"- **Where:** `{f.target}`")
        if f.detail:
            out.append(f"- **What we found:** {f.detail}")
        if f.fix:
            out.append(f"- **What to do:** {f.fix}")
        out.append("")
    return "\n".join(out)


def parse_ports(items: list[str]) -> dict[str, list[int]]:
    out: dict[str, list[int]] = {}
    for it in items or []:
        key, _, port = it.partition("=")
        out.setdefault(key.strip(), []).append(int(port))
    return out


def run_scan(args) -> int:
    findings: list[Finding] = []
    scanned = []
    services_out: list[dict] = []
    manifest: dict = {}
    inventory: dict = {}

    if not args.no_services:
        hosts = ["127.0.0.1"]
        lan = lan_address()
        if lan and not args.no_lan:
            hosts.append(lan)
        hosts += [h for h in (args.host or []) if h not in hosts]
        detected = discover(hosts, parse_ports(args.port))
        services_out = [d.to_dict() for d in detected]
        findings += assess(detected)
        scanned.append(f"services on {', '.join(hosts)}")
        if not detected:
            findings.append(Finding("services.none", "info", "No known AI services found on the checked ports",
                                    "Use --port name=port if yours run on non-default ports."))

    if args.models:
        mf, manifest = scan_paths(args.models, do_hash=not args.no_hash)
        findings += mf
        scanned.append(f"{len(manifest)} model file(s) in {', '.join(args.models)}")

    if not args.no_agents:
        paths = args.mcp_config or default_config_paths()
        af, inventory = scan_configs(paths)
        findings += af
        scanned.append(f"{len(inventory)} agent tool(s) in MCP configs")

    snapshot = make_snapshot(services_out, manifest, inventory)
    if args.compare:
        with open(args.compare, encoding="utf-8") as fh:
            old = json.load(fh)
        findings += diff(old, snapshot)
        scanned.append(f"changes since {old.get('created', args.compare)}")
    if args.save_baseline:
        with open(args.save_baseline, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2)

    meta = {"scanned": "; ".join(scanned) or "nothing", "time": time.strftime("%Y-%m-%d %H:%M")}
    color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
    print(render_text(findings, meta, color))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"version": __version__, "meta": meta, "services": services_out,
                       "findings": [f.to_dict() for f in findings]}, fh, indent=2)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(findings, meta))
    if args.save_baseline:
        print(f"Baseline saved to {args.save_baseline}")

    w = worst([f for f in findings if f.severity != "info"])
    return 2 if severity_rank(w) >= severity_rank("high") else (1 if w == "medium" else 0)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="paicheck",
                                description="An afternoon-sized security self-check for privately run AI.")
    p.add_argument("--version", action="version", version=f"paicheck {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="check services, model files and agent tools")
    s.add_argument("--host", action="append", help="extra address to test reachability on (e.g. the server's public IP); repeatable")
    s.add_argument("--port", action="append", help="non-default port, e.g. ollama=11500; repeatable")
    s.add_argument("--models", action="append", help="folder or file of model weights to inspect; repeatable")
    s.add_argument("--mcp-config", action="append", help="agent/MCP config file to audit (default: common locations)")
    s.add_argument("--no-services", action="store_true", help="skip network service checks")
    s.add_argument("--no-lan", action="store_true", help="don't test this machine's network address")
    s.add_argument("--no-agents", action="store_true", help="skip agent/MCP config checks")
    s.add_argument("--no-hash", action="store_true", help="don't hash model files (faster for very large files)")
    s.add_argument("--json", help="write findings as JSON")
    s.add_argument("--markdown", help="write a plain-language report as Markdown")
    s.add_argument("--save-baseline", help="save a snapshot to compare against later")
    s.add_argument("--compare", help="compare with a saved snapshot and report silent changes")
    args = p.parse_args(argv)
    if args.cmd == "scan":
        return run_scan(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
