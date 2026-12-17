"""Find self-hosted AI services and check whether they are exposed and unauthenticated.

How exposure is judged: every service is probed on the loopback address
(127.0.0.1), on this machine's own network address, and on any extra hosts you
pass with --host. A service that answers on the network address is listening
beyond this machine, so anyone on the same network (or the internet, if the
port is forwarded or the machine has a public address) can reach it.
"""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from .findings import Finding

TIMEOUT = 1.5
USER_AGENT = "paicheck/0.1 (self-audit; https://github.com/Isomkevin/private-ai-check)"

# Ollama fixed CVE-2024-37032 ("Probllama", path traversal leading to RCE) in 0.1.34.
OLLAMA_MIN_SAFE = (0, 1, 34)

SUSPICIOUS_MODEL = re.compile(r"abliterat|uncensor|heretic|jailbr", re.I)
CLOUD_MODEL = re.compile(r"(:|-)cloud\b", re.I)


# --------------------------------------------------------------------------- http

def http_get(url: str, timeout: float = TIMEOUT):
    """Return (status, parsed_json_or_None, text). status is None on connection failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme is http by construction)
            body = resp.read(512_000).decode("utf-8", "replace")
            status = resp.status
    except urllib.error.HTTPError as e:
        try:
            body = e.read(64_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        status = e.code
    except Exception:
        return None, None, ""
    try:
        data = json.loads(body)
    except Exception:
        data = None
    return status, data, body


def port_open(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def lan_address() -> str | None:
    """This machine's own network address (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()
    if ip.startswith("127.") or ip == "0.0.0.0":
        return None
    return ip


def parse_version(v: str) -> tuple:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:3]) if nums else ()


# --------------------------------------------------------------------------- probes
# Each probe returns a dict of facts if the port is that service, else None.

def probe_ollama(base: str):
    st, data, _ = http_get(base + "/api/version")
    if st != 200 or not isinstance(data, dict) or "version" not in data:
        return None
    facts = {"version": data.get("version")}
    st, tags, _ = http_get(base + "/api/tags")
    if st == 200 and isinstance(tags, dict):
        facts["models"] = [m.get("name") or m.get("model") for m in tags.get("models", []) if isinstance(m, dict)]
    return facts


def probe_open_webui(base: str):
    st, data, _ = http_get(base + "/api/config")
    if st != 200 or not isinstance(data, dict):
        return None
    name = str(data.get("name", ""))
    feats = data.get("features") if isinstance(data.get("features"), dict) else {}
    if "webui" not in name.lower() and "enable_signup" not in feats:
        return None
    return {
        "name": name,
        "version": data.get("version"),
        "signup_enabled": feats.get("enable_signup"),
        "auth": data.get("auth", feats.get("auth")),
    }


def probe_openai_compatible(base: str):
    st, data, _ = http_get(base + "/v1/models")
    if st == 200 and isinstance(data, dict) and isinstance(data.get("data"), list):
        return {"auth_required": False, "models": [m.get("id") for m in data["data"] if isinstance(m, dict)]}
    if st in (401, 403):
        # Something OpenAI-compatible that does ask for a key.
        return {"auth_required": True, "models": []}
    return None


def probe_qdrant(base: str):
    st, data, _ = http_get(base + "/collections")
    if st == 200 and isinstance(data, dict) and isinstance(data.get("result"), dict) and "collections" in data["result"]:
        return {"auth_required": False, "collections": [c.get("name") for c in data["result"]["collections"]]}
    st, data, _ = http_get(base + "/")
    if isinstance(data, dict) and "qdrant" in str(data.get("title", "")).lower():
        return {"auth_required": st in (401, 403)}
    return None


def probe_chroma(base: str):
    for path in ("/api/v2/heartbeat", "/api/v1/heartbeat"):
        st, data, _ = http_get(base + path)
        if st == 200 and isinstance(data, dict) and any("heartbeat" in k for k in data):
            return {"auth_required": False, "api": path.split("/")[2]}
    return None


def probe_weaviate(base: str):
    st, data, _ = http_get(base + "/v1/meta")
    if isinstance(data, dict) and "version" in data and ("modules" in data or "hostname" in data):
        return {"auth_required": st in (401, 403), "version": data.get("version")}
    return None


def probe_jupyter(base: str):
    st, data, _ = http_get(base + "/api")
    if st != 200 or not isinstance(data, dict) or "version" not in data:
        return None
    kst, _, _ = http_get(base + "/api/kernels")
    return {"version": data.get("version"), "auth_required": kst != 200}


def probe_comfyui(base: str):
    st, data, _ = http_get(base + "/system_stats")
    if st == 200 and isinstance(data, dict) and "system" in data:
        return {"auth_required": False}
    return None


@dataclass
class ServiceType:
    key: str
    label: str
    ports: list
    probe: object


SERVICE_TYPES = [
    ServiceType("ollama", "Ollama model server", [11434], probe_ollama),
    ServiceType("open_webui", "Open WebUI chat interface", [3000, 8080], probe_open_webui),
    ServiceType("qdrant", "Qdrant vector database", [6333], probe_qdrant),
    ServiceType("chroma", "Chroma vector database", [8000], probe_chroma),
    ServiceType("weaviate", "Weaviate vector database", [8080], probe_weaviate),
    ServiceType("jupyter", "Jupyter notebook server", [8888], probe_jupyter),
    ServiceType("comfyui", "ComfyUI image generation server", [8188], probe_comfyui),
    # Generic OpenAI-compatible servers: vLLM, LM Studio, LocalAI, llama.cpp, etc.
    ServiceType("openai_compatible", "OpenAI-compatible model server", [8000, 1234, 8080, 5000, 8001], probe_openai_compatible),
]


@dataclass
class Detected:
    type_key: str
    label: str
    port: int
    facts: dict
    reachable_on: list = field(default_factory=list)  # addresses that answered

    def to_dict(self):
        return {"type": self.type_key, "label": self.label, "port": self.port,
                "facts": self.facts, "reachable_on": self.reachable_on}


# --------------------------------------------------------------------------- discovery

def discover(hosts: list[str], extra_ports: dict[str, list[int]] | None = None,
             types: list[ServiceType] | None = None) -> list[Detected]:
    """Identify services on the first host (normally 127.0.0.1) and test reachability on the rest."""
    types = types or SERVICE_TYPES
    extra_ports = extra_ports or {}
    found: list[Detected] = []
    claimed: set[int] = set()
    for st in types:
        for port in list(st.ports) + extra_ports.get(st.key, []):
            if port in claimed:
                continue
            reachable, facts = [], None
            for host in hosts:
                if not port_open(host, port):
                    continue
                f = st.probe(f"http://{_fmt(host)}:{port}")
                if f is None:
                    continue
                facts = facts or f
                reachable.append(host)
            if facts is not None:
                claimed.add(port)
                found.append(Detected(st.key, st.label, port, facts, reachable))
    return found


def _fmt(host: str) -> str:
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


# --------------------------------------------------------------------------- assessment

def assess(detected: list[Detected], loopback: str = "127.0.0.1") -> list[Finding]:
    out: list[Finding] = []
    for d in detected:
        beyond = [h for h in d.reachable_on if h != loopback]
        exposed = bool(beyond)
        where = ", ".join(beyond) if beyond else "this machine only"
        tgt = f"{d.label} on port {d.port}"
        auth_required = d.facts.get("auth_required")

        if d.type_key == "ollama":
            out.extend(_assess_ollama(d, exposed, where, tgt))
            continue

        if d.type_key == "open_webui":
            if d.facts.get("auth") is False:
                out.append(Finding("services.open_webui.no_auth", "high" if exposed else "medium",
                                   "Open WebUI is running with login turned off",
                                   f"Anyone who can reach it ({where}) can use your models and read chats.",
                                   "Remove WEBUI_AUTH=False and restart, then create an admin account.", tgt))
            if d.facts.get("signup_enabled") and exposed:
                out.append(Finding("services.open_webui.open_signup", "medium",
                                   "Anyone who can reach Open WebUI can create an account",
                                   f"New sign-ups are enabled and the interface is reachable at {where}.",
                                   "Turn off sign-ups in Admin Settings > General, or set ENABLE_SIGNUP=False.", tgt))
            if not exposed:
                out.append(Finding("services.open_webui.local", "info", "Open WebUI is only reachable from this machine", target=tgt))
            continue

        label_risk = {
            "openai_compatible": ("Model API answers without an API key",
                                  "Anyone who can reach it can run your models, see which models you use and push your hardware or bills up.",
                                  "Bind it to 127.0.0.1 or start it with an API key (e.g. vLLM --api-key), and firewall the port."),
            "qdrant": ("Vector database answers without an API key",
                       "Vector databases hold the documents your AI searches. Without a key, anyone who can reach it can read, change or delete them.",
                       "Set QDRANT__SERVICE__API_KEY, bind to 127.0.0.1 and firewall port 6333."),
            "chroma": ("Vector database answers without authentication",
                       "Chroma holds the documents your AI searches. Without authentication, anyone who can reach it can read or delete them.",
                       "Enable Chroma's token authentication, bind to 127.0.0.1 and firewall the port."),
            "weaviate": ("Vector database answers without authentication",
                         "Weaviate holds the documents your AI searches. Without authentication they can be read or changed.",
                         "Enable API-key authentication (AUTHENTICATION_APIKEY_ENABLED=true) and firewall the port."),
            "jupyter": ("Notebook server runs code without a token",
                        "Jupyter can run any command on this machine. Without a token, anyone who can reach it controls the machine.",
                        "Start Jupyter with a token or password and bind it to 127.0.0.1."),
            "comfyui": ("ComfyUI is open without a login",
                        "ComfyUI has no login. Anyone who can reach it can run workflows and custom nodes on this machine.",
                        "Bind ComfyUI to 127.0.0.1 (the default) and put it behind an authenticating proxy if shared."),
        }
        if d.type_key in label_risk and auth_required is False:
            title, why, fix = label_risk[d.type_key]
            if exposed:
                sev = "critical" if d.type_key == "jupyter" else "high"
                out.append(Finding(f"services.{d.type_key}.exposed_no_auth", sev, title,
                                   f"Reachable at {where}. {why}", fix, tgt, d.facts))
            else:
                out.append(Finding(f"services.{d.type_key}.local_no_auth", "low",
                                   f"{d.label} has no authentication but is only reachable from this machine",
                                   "Fine for a single-user laptop. Add authentication before sharing it on a network.",
                                   fix, tgt))
        elif exposed:
            out.append(Finding(f"services.{d.type_key}.exposed", "medium",
                               f"{d.label} is reachable from the network",
                               f"Reachable at {where}. It asks for credentials, but check it really needs to be exposed.",
                               "Restrict the port with a firewall to the machines that need it.", tgt))
    return out


def _assess_ollama(d: Detected, exposed: bool, where: str, tgt: str) -> list[Finding]:
    out = []
    ver = d.facts.get("version", "")
    models = [m for m in d.facts.get("models", []) if m]
    if exposed:
        out.append(Finding("services.ollama.exposed", "high",
                           "Ollama is reachable from the network without a login",
                           f"Reachable at {where}. Ollama has no built-in authentication: anyone who can reach this port "
                           f"can run, download, replace or delete your {len(models)} model(s). Internet scans find "
                           "tens of thousands of exposed Ollama servers, and many have been used by strangers.",
                           "Set OLLAMA_HOST=127.0.0.1 and restart. If other machines need it, put it behind a reverse proxy "
                           "with authentication and allow only known addresses in the firewall.",
                           tgt, {"models": models}))
    else:
        out.append(Finding("services.ollama.local", "info", "Ollama is only reachable from this machine",
                           f"Version {ver}, {len(models)} model(s).", target=tgt))
    pv = parse_version(ver)
    if pv and pv < OLLAMA_MIN_SAFE:
        out.append(Finding("services.ollama.cve_2024_37032", "critical" if exposed else "high",
                           f"Ollama {ver} has a known remote-code-execution flaw (CVE-2024-37032)",
                           "Versions before 0.1.34 let a request write files outside the model folder.",
                           "Update Ollama to the latest version.", tgt))
    odd = [m for m in models if SUSPICIOUS_MODEL.search(m)]
    if odd:
        out.append(Finding("services.ollama.unexpected_models", "medium",
                           "Models with safety removed are installed: check that you put them there",
                           "On exposed servers, strangers often pull 'abliterated' or 'uncensored' models. Found: " + ", ".join(odd),
                           "If you did not install these, treat the server as compromised: remove them, rotate any keys on the "
                           "machine and close the port.", tgt, {"models": odd}))
    cloud = [m for m in models if CLOUD_MODEL.search(m)]
    if cloud:
        out.append(Finding("services.ollama.cloud_models", "medium",
                           "Some models send prompts to a cloud service",
                           "These models run off this machine, so data typed into them leaves your network: " + ", ".join(cloud),
                           "Remove cloud-routed models if your data must stay in-house.", tgt, {"models": cloud}))
    origins = os.environ.get("OLLAMA_ORIGINS", "")
    if origins.strip() == "*":
        out.append(Finding("services.ollama.any_origin", "medium",
                           "OLLAMA_ORIGINS=* lets any website in your browser talk to Ollama",
                           "A malicious web page you visit could send requests to your local model server.",
                           "Unset OLLAMA_ORIGINS or list only the origins you use.", "environment"))
    return out
