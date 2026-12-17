"""Audit AI agent tool configurations (Model Context Protocol servers).

MCP servers give an AI agent tools: files, shell, databases, email. A
compromised or over-permissioned server, or a package that changes after
you approved it, can make the agent leak data or run commands.
"""

from __future__ import annotations

import json
import os
import platform
import re

from .findings import Finding

SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE|CREDENTIAL)", re.I)
RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "dlx"}


def default_config_paths() -> list[str]:
    home = os.path.expanduser("~")
    paths = [
        os.path.join(home, ".cursor", "mcp.json"),
        os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),
        os.path.join(home, ".claude.json"),
        os.path.join(os.getcwd(), ".mcp.json"),
        os.path.join(os.getcwd(), ".cursor", "mcp.json"),
        os.path.join(os.getcwd(), ".vscode", "mcp.json"),
    ]
    system = platform.system()
    if system == "Darwin":
        paths.append(os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"))
    elif system == "Windows":
        appdata = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        paths.append(os.path.join(appdata, "Claude", "claude_desktop_config.json"))
    else:
        paths.append(os.path.join(home, ".config", "Claude", "claude_desktop_config.json"))
    return paths


def load_servers(path: str) -> dict:
    """Return {server_name: spec} from any of the common config layouts."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    servers: dict = {}
    if not isinstance(data, dict):
        return servers
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            servers.update(data[key])
    # Claude Code keeps per-project servers under projects.<path>.mcpServers
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, cfg in projects.items():
            if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict):
                for name, spec in cfg["mcpServers"].items():
                    servers[f"{name} ({proj})"] = spec
    return servers


def _is_broad_path(arg: str, home: str) -> bool:
    a = arg.rstrip("/\\")
    if a in ("", "/", "~", "C:", "c:", "C:\\", "D:"):
        return True
    expanded = os.path.expanduser(a).rstrip("/\\")
    return expanded == home.rstrip("/\\")


def _unpinned_package(args: list[str]) -> str | None:
    for a in args:
        if a.startswith("-"):
            continue
        # npm: name@version or @scope/name@version ; python: name==version
        if "==" in a:
            return None
        bare = a[1:] if a.startswith("@") else a
        if "@" in bare:
            ver = bare.split("@", 1)[1]
            return None if ver and ver not in ("latest", "next") else a
        return a
    return None


def audit_server(name: str, spec: dict, source: str) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(spec, dict):
        return out
    tgt = f"{source} -> {name}"
    home = os.path.expanduser("~")
    cmd = str(spec.get("command", ""))
    args = [str(a) for a in spec.get("args", []) if a is not None]
    url = str(spec.get("url", "") or spec.get("serverUrl", ""))
    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    headers = spec.get("headers") if isinstance(spec.get("headers"), dict) else {}

    base = os.path.basename(cmd).lower().replace(".cmd", "").replace(".exe", "")
    if base in RUNNERS:
        pkg = _unpinned_package(args)
        if pkg:
            out.append(Finding("agents.mcp.unpinned_package", "medium",
                               f"Agent tool '{name}' downloads the latest version of {pkg} every time it starts",
                               "If the package is taken over or changes, your agent silently gets new behaviour "
                               "(a 'rug pull'). Malicious agent tools and skills have been found in public registries.",
                               f"Pin an exact version, e.g. {pkg}{'==' if base in ('uvx', 'pipx') else '@'}1.2.3, "
                               "and review updates before changing it.", tgt))

    broad = [a for a in args if _is_broad_path(a, home)]
    if broad:
        out.append(Finding("agents.mcp.broad_filesystem", "high",
                           f"Agent tool '{name}' can reach your whole disk or home folder",
                           f"Arguments include {', '.join(broad)}. A prompt-injected agent could read keys, documents "
                           "and browser data, or overwrite files.",
                           "Limit it to the specific project folder it needs.", tgt))

    if base == "docker" and any(a == "--privileged" or a.startswith("/:") for a in args):
        out.append(Finding("agents.mcp.privileged_container", "high",
                           f"Agent tool '{name}' runs a privileged container or mounts the whole disk",
                           "This removes the isolation the container was meant to give.",
                           "Drop --privileged and mount only the folders the tool needs.", tgt))

    secrets = [k for k, v in {**env, **headers}.items()
               if SECRET_NAME.search(str(k)) and isinstance(v, str) and v and not v.startswith("${")]
    if secrets:
        out.append(Finding("agents.mcp.plaintext_secret", "medium",
                           f"Agent tool '{name}' stores secrets in plain text",
                           f"These values sit unencrypted in the config file: {', '.join(secrets)}. Anything that can "
                           "read the file, including another agent tool, can steal them.",
                           "Reference them from environment variables or a secrets manager, and rotate them if the "
                           "file was ever shared or synced.", tgt, {"keys": secrets}))

    if url:
        if url.startswith("http://") and not re.match(r"http://(localhost|127\.|\[::1\])", url):
            out.append(Finding("agents.mcp.insecure_remote", "high",
                               f"Agent tool '{name}' talks to a remote server without encryption",
                               f"{url} uses plain HTTP, so prompts, tool results and tokens can be read or altered in transit.",
                               "Use an https:// endpoint.", tgt))
        elif not re.match(r"https?://(localhost|127\.|\[::1\])", url):
            out.append(Finding("agents.mcp.remote_server", "info",
                               f"Agent tool '{name}' is hosted by a third party",
                               f"Data the agent sends to {url} leaves your machine. Fine if intended; "
                               "know who runs it.", target=tgt))
    return out


def scan_configs(paths: list[str] | None = None) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    inventory: dict = {}
    for p in paths or default_config_paths():
        if not os.path.isfile(p):
            continue
        try:
            servers = load_servers(p)
        except Exception as e:
            findings.append(Finding("agents.config.unreadable", "info", "Could not read an agent config file",
                                    f"{type(e).__name__}: {e}", target=p))
            continue
        for name, spec in servers.items():
            inventory[f"{p}::{name}"] = spec
            findings.extend(audit_server(name, spec, p))
    return findings, inventory
