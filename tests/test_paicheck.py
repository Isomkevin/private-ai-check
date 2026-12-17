import json
import os
import pickle
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from paicheck import agents, baseline, models, services


# ------------------------------------------------------------------ fake servers

def _serve(routes, bind="127.0.0.1"):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path in routes:
                code, body = routes[self.path]
                payload = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = HTTPServer((bind, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


OLLAMA_ROUTES = {
    "/api/version": (200, {"version": "0.1.30"}),
    "/api/tags": (200, {"models": [{"name": "llama3.2:3b"}, {"name": "qwen2.5-abliterated:7b"},
                                   {"name": "gpt-oss:120b-cloud"}]}),
}


def test_ollama_local_only_is_info_but_old_version_flagged():
    srv = _serve(OLLAMA_ROUTES)
    port = srv.server_address[1]
    det = services.discover(["127.0.0.1"], {"ollama": [port]},
                            types=[services.ServiceType("ollama", "Ollama", [], services.probe_ollama)])
    srv.shutdown()
    assert len(det) == 1 and det[0].facts["version"] == "0.1.30"
    f = {x.check: x for x in services.assess(det)}
    assert f["services.ollama.local"].severity == "info"
    assert f["services.ollama.cve_2024_37032"].severity == "high"
    assert "services.ollama.unexpected_models" in f
    assert "services.ollama.cloud_models" in f
    assert "services.ollama.exposed" not in f


def test_ollama_exposed_when_reachable_beyond_loopback():
    det = [services.Detected("ollama", "Ollama", 11434, {"version": "0.5.7", "models": ["llama3"]},
                             ["127.0.0.1", "192.168.1.20"])]
    f = {x.check: x for x in services.assess(det)}
    assert f["services.ollama.exposed"].severity == "high"
    assert "192.168.1.20" in f["services.ollama.exposed"].detail
    assert "services.ollama.cve_2024_37032" not in f


def test_real_lan_exposure_if_available():
    lan = services.lan_address()
    if not lan:
        pytest.skip("no LAN address in this environment")
    srv = _serve(OLLAMA_ROUTES, bind="0.0.0.0")
    port = srv.server_address[1]
    det = services.discover(["127.0.0.1", lan], {"ollama": [port]},
                            types=[services.ServiceType("ollama", "Ollama", [], services.probe_ollama)])
    srv.shutdown()
    assert lan in det[0].reachable_on
    assert any(x.check == "services.ollama.exposed" for x in services.assess(det))


def test_openai_compatible_and_qdrant_and_jupyter():
    srv = _serve({"/v1/models": (200, {"data": [{"id": "my-model"}]})})
    port = srv.server_address[1]
    det = services.discover(["127.0.0.1"], {"openai_compatible": [port]},
                            types=[services.ServiceType("openai_compatible", "OpenAI API", [], services.probe_openai_compatible)])
    srv.shutdown()
    assert det[0].facts["auth_required"] is False
    exposed = [services.Detected("qdrant", "Qdrant", 6333, {"auth_required": False}, ["127.0.0.1", "10.0.0.5"]),
               services.Detected("jupyter", "Jupyter", 8888, {"auth_required": False}, ["127.0.0.1", "10.0.0.5"])]
    sev = {x.check: x.severity for x in services.assess(exposed)}
    assert sev["services.qdrant.exposed_no_auth"] == "high"
    assert sev["services.jupyter.exposed_no_auth"] == "critical"


def test_non_matching_service_not_misidentified():
    srv = _serve({"/": (200, {"hello": "world"})})
    port = srv.server_address[1]
    det = services.discover(["127.0.0.1"], {"ollama": [port]},
                            types=[services.ServiceType("ollama", "Ollama", [], services.probe_ollama)])
    srv.shutdown()
    assert det == []


# ------------------------------------------------------------------ model files

class _Evil:
    def __reduce__(self):
        import os as _os
        return (_os.system, ("echo pwned",))  # never executed: we only write bytes


def test_malicious_raw_pickle_detected_without_executing(tmp_path):
    p = tmp_path / "model.pkl"
    p.write_bytes(pickle.dumps(_Evil()))
    f, manifest = models.scan_paths([str(tmp_path)])
    assert f[0].check == "models.pickle.dangerous_import" and f[0].severity == "critical"
    assert str(p) in manifest and manifest[str(p)]["sha256"]


def test_malicious_pickle_inside_torch_style_zip(tmp_path):
    p = tmp_path / "weights.pt"
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(_Evil(), protocol=2))
    f, _ = models.scan_paths([str(p)])
    assert f and f[0].severity == "critical"


def test_benign_pickle_and_safetensors(tmp_path):
    (tmp_path / "clean.pkl").write_bytes(pickle.dumps({"weights": [1.0, 2.0]}))
    (tmp_path / "m.safetensors").write_bytes(b"\x08\x00\x00\x00\x00\x00\x00\x00{}      ")
    f, manifest = models.scan_paths([str(tmp_path)])
    assert len(manifest) == 2
    assert [x.check for x in f] == ["models.pickle.format"]


# ------------------------------------------------------------------ agents / MCP

def test_mcp_config_audit(tmp_path):
    cfg = {"mcpServers": {
        "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", os.path.expanduser("~")]},
        "pinned": {"command": "npx", "args": ["-y", "some-server@1.4.2"]},
        "gh": {"command": "uvx", "args": ["mcp-github"], "env": {"GITHUB_TOKEN": "ghp_realtoken"}},
        "remote": {"url": "http://example.com/mcp"},
        "ok_env": {"command": "node", "args": ["server.js"], "env": {"API_KEY": "${API_KEY}"}},
    }}
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps(cfg))
    f, inv = agents.scan_configs([str(path)])
    checks = {(x.check, x.target.split(" -> ")[1]) for x in f}
    assert ("agents.mcp.unpinned_package", "fs") in checks
    assert ("agents.mcp.broad_filesystem", "fs") in checks
    assert ("agents.mcp.unpinned_package", "pinned") not in checks
    assert ("agents.mcp.plaintext_secret", "gh") in checks
    assert ("agents.mcp.insecure_remote", "remote") in checks
    assert not any(t == "ok_env" for _, t in checks)
    assert len(inv) == 5


# ------------------------------------------------------------------ baseline / watch

def test_silent_change_detection():
    svc = [{"type": "ollama", "port": 11434, "reachable_on": ["127.0.0.1"],
            "facts": {"version": "0.5.7", "models": ["llama3"]}}]
    old = baseline.make_snapshot(svc, {"/m/a.gguf": {"sha256": "aaa"}}, {"cfg::fs": {"command": "npx"}})
    svc2 = [{"type": "ollama", "port": 11434, "reachable_on": ["127.0.0.1", "10.0.0.9"],
             "facts": {"version": "0.5.7", "models": ["llama3", "qwen-uncensored"]}}]
    new = baseline.make_snapshot(svc2, {"/m/a.gguf": {"sha256": "bbb"}},
                                 {"cfg::fs": {"command": "npx", "args": ["/"]}, "cfg::new": {}})
    checks = {x.check for x in baseline.diff(old, new)}
    assert {"watch.service.exposure_widened", "watch.models.added", "watch.model_file.changed",
            "watch.agent_tool.changed", "watch.agent_tool.new"} <= checks


def test_cli_end_to_end(tmp_path, capsys):
    from paicheck.cli import main
    (tmp_path / "bad.pkl").write_bytes(pickle.dumps(_Evil()))
    rc = main(["scan", "--no-services", "--models", str(tmp_path), "--mcp-config", str(tmp_path / "none.json"),
               "--json", str(tmp_path / "r.json"), "--markdown", str(tmp_path / "r.md"),
               "--save-baseline", str(tmp_path / "b.json")])
    out = capsys.readouterr().out
    assert rc == 2 and "CRITICAL" in out
    assert json.loads((tmp_path / "r.json").read_text())["findings"]
    assert "What to do" in (tmp_path / "r.md").read_text()
    rc2 = main(["scan", "--no-services", "--no-agents", "--models", str(tmp_path),
                "--compare", str(tmp_path / "b.json")])
    assert rc2 == 2
