# paicheck: keep private AI private

**An afternoon-sized security self-check for organisations that run AI on their own machines.**

Across Africa and elsewhere, organisations are bringing AI in-house: law firms, clinics, co-operatives and NGOs that cannot send sensitive data to foreign cloud services. Running a model yourself keeps data in the building, but **private is not the same as secure**:

- Internet scans find roughly **175,000 Ollama model servers** exposed to the internet without a login, and in a November 2026 sample more than half showed signs of use by someone other than the owner.
- Model files in pickle-based formats (`.pkl`, `.pt`, `.pth`, `.ckpt`, many `.bin`) can **run code the moment they are loaded**, and malicious ones have been found on public model hubs.
- AI agents connected through the **Model Context Protocol (MCP)** are routinely given access to whole disks, unpinned packages that can change overnight, and API keys stored in plain text.

Large companies pay for audits. Small organisations usually can't. `paicheck` is a free, open, local-only first line of defence that an IT officer, or the developer who installed the AI, can run in minutes. It explains each finding in plain language and says what to do about it.

> Nothing leaves your machine. `paicheck` talks only to your own services and reads only your own files.

## What it checks

| Area | Checks |
|---|---|
| **Services** | Finds Ollama, Open WebUI, vLLM / LM Studio / LocalAI / llama.cpp (OpenAI-compatible APIs), Qdrant, Chroma, Weaviate, Jupyter and ComfyUI. Tests whether each is reachable **beyond this machine** and whether it answers **without a login**. Flags Ollama versions with CVE-2024-37032, models with safety removed that you may not have installed, cloud-routed models that send prompts off the machine, and `OLLAMA_ORIGINS=*`. |
| **Model files** | Inspects pickle-based files **without loading them** (opcode analysis), including PyTorch zip checkpoints, and flags imports that can run commands or reach the network (`os.system`, `subprocess`, `eval`, sockets…). Records SHA-256 hashes for provenance. |
| **Agents (MCP)** | Reads Claude Desktop, Claude Code, Cursor, Windsurf and VS Code MCP configs. Flags tools that can reach the whole disk or home folder, packages that aren't version-pinned (rug-pull risk), plaintext secrets, privileged containers and unencrypted remote servers. |
| **Watch** | Saves a trusted snapshot, then reports **silent changes**: newly exposed services, models added or removed, model files whose bytes changed, agent tools added or altered. Run it daily from cron or Task Scheduler. |

## Quick start

```bash
pip install git+https://github.com/Isomkevin/private-ai-check
paicheck scan                                   # services + agent configs on this machine
paicheck scan --models ~/.ollama/models --models ./checkpoints
paicheck scan --host 203.0.113.10               # also test your server's public address
paicheck scan --markdown report.md --json report.json
```

Silent-change watch:

```bash
paicheck scan --models ./models --save-baseline baseline.json   # once, when things are known-good
paicheck scan --models ./models --compare baseline.json         # daily
```

Exit codes: `0` nothing above low, `1` medium findings, `2` high or critical findings, so you can wire it into scripts and CI.

## Example output

```
[CRITICAL] Model file contains code that runs when it is loaded
    where: /srv/models/finetune.pkl
    what:  This pickle-based file imports functions that can run commands or reach the network: posix.system
    fix:   Do not load it. Delete it, find where it came from, and get the model in .safetensors or .gguf format from a trusted publisher.

[HIGH] Ollama is reachable from the network without a login
    where: Ollama model server on port 11434
    what:  Reachable at 192.168.1.20. Ollama has no built-in authentication: anyone who can reach this port can run, download, replace or delete your 2 model(s)...
    fix:   Set OLLAMA_HOST=127.0.0.1 and restart. If other machines need it, put it behind a reverse proxy with authentication...

[HIGH] Agent tool 'files' can reach your whole disk or home folder
    where: ~/.cursor/mcp.json -> files
    fix:   Limit it to the specific project folder it needs.
```

## Design principles

- **Local only, no dependencies.** Pure Python standard library. No telemetry, no accounts, no data sent anywhere.
- **Plain language.** Every finding says what was found, why it matters and what to do, so a non-specialist can act on it.
- **Bridge, not moat.** Complements specialist tools such as [garak](https://github.com/NVIDIA/garak) (LLM probing) and [ModelScan](https://github.com/protectai/modelscan) / picklescan (model-file scanning). The goal is a single kit a small organisation can actually run.
- **Safe by construction.** Model files are never loaded or executed during scanning.

## Roadmap

- [x] Exposure and authentication checks for common self-hosted AI services
- [x] Pickle model-file inspection and SHA-256 manifest
- [x] MCP / agent configuration audit
- [x] Snapshot and silent-change detection
- [ ] Prompt-injection and permission tests for deployed agents (wrapping garak-style probes)
- [ ] Data-egress checks (telemetry, cloud-routed models, outbound connections)
- [ ] Plain-language reports in Swahili
- [ ] Secure-by-default deployment guide for small open models on modest hardware
- [ ] Hash allow-lists for popular open models (verify you got the file the publisher released)

## Responsible use

Only scan systems you own or are authorised to test. See [SECURITY.md](SECURITY.md) to report a vulnerability in `paicheck` itself.

## Licence

MIT © Kevin Isom
