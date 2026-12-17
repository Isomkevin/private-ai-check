"""Snapshots and silent-change detection.

Save a snapshot when the system is in a state you trust, then run again later
(for example daily from cron or Task Scheduler) to see what changed without
anyone telling you: new exposed services, models added or removed, model files
whose bytes changed, agent tools added or altered.
"""

from __future__ import annotations

import hashlib
import json
import time

from .findings import Finding


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def make_snapshot(services: list[dict], manifest: dict, agent_inventory: dict) -> dict:
    return {
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "services": {f"{s['type']}:{s['port']}": {
            "reachable_on": sorted(s["reachable_on"]),
            "version": s["facts"].get("version"),
            "models": sorted(m for m in s["facts"].get("models", []) if m),
        } for s in services},
        "model_files": {p: e.get("sha256") or f"size:{e.get('size')}" for p, e in manifest.items()},
        "agent_tools": {k: _digest(v) for k, v in agent_inventory.items()},
    }


def diff(old: dict, new: dict) -> list[Finding]:
    out: list[Finding] = []
    os_, ns = old.get("services", {}), new.get("services", {})
    for k in sorted(set(ns) - set(os_)):
        out.append(Finding("watch.service.new", "medium", f"New AI service appeared: {k}",
                           f"Reachable on {', '.join(ns[k]['reachable_on'])}.", "Confirm you started it.", k))
    for k in sorted(set(os_) - set(ns)):
        out.append(Finding("watch.service.gone", "low", f"AI service no longer found: {k}", target=k))
    for k in sorted(set(os_) & set(ns)):
        o, n = os_[k], ns[k]
        widened = sorted(set(n["reachable_on"]) - set(o["reachable_on"]))
        if widened:
            out.append(Finding("watch.service.exposure_widened", "high",
                               f"{k} is now reachable from more places",
                               f"Newly reachable on {', '.join(widened)}.",
                               "Check firewall and bind-address changes.", k))
        if o.get("version") != n.get("version"):
            out.append(Finding("watch.service.version_changed", "info",
                               f"{k} version changed: {o.get('version')} -> {n.get('version')}", target=k))
        added = sorted(set(n["models"]) - set(o["models"]))
        removed = sorted(set(o["models"]) - set(n["models"]))
        if added:
            out.append(Finding("watch.models.added", "medium", f"Models added on {k}",
                               ", ".join(added), "Confirm someone on your team added them.", k, {"added": added}))
        if removed:
            out.append(Finding("watch.models.removed", "medium", f"Models removed on {k}",
                               ", ".join(removed), "Confirm this was intentional.", k, {"removed": removed}))

    of, nf = old.get("model_files", {}), new.get("model_files", {})
    for p in sorted(set(of) & set(nf)):
        if of[p] != nf[p]:
            out.append(Finding("watch.model_file.changed", "high", "A model file changed on disk",
                               "Its contents differ from the trusted snapshot. A swapped model can behave "
                               "differently or carry hidden code.", "Re-download from a trusted source and compare hashes.", p))
    for p in sorted(set(nf) - set(of)):
        out.append(Finding("watch.model_file.new", "low", "New model file", target=p))

    oa, na = old.get("agent_tools", {}), new.get("agent_tools", {})
    for k in sorted(set(na) - set(oa)):
        out.append(Finding("watch.agent_tool.new", "medium", "New agent tool configured",
                           "An MCP server was added since the snapshot.", "Confirm who added it and what it can access.", k))
    for k in sorted(set(oa) & set(na)):
        if oa[k] != na[k]:
            out.append(Finding("watch.agent_tool.changed", "medium", "Agent tool configuration changed",
                               "Its command, arguments, permissions or environment differ from the snapshot.",
                               "Review the change.", k))
    return out
