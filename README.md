# 🐝 Local-RedTeam-Swarm

> **A fully local, multi-agent autonomous red team / penetration testing swarm**  
> Built for Kali Linux · Powered by Ollama · Orchestrated with LangGraph

---

## ⚠️ ETHICAL USE WARNING — READ BEFORE RUNNING

```
╔══════════════════════════════════════════════════════════════════════════╗
║  THIS TOOL IS FOR AUTHORIZED SECURITY TESTING AND RESEARCH ONLY.        ║
║                                                                          ║
║  • Only use against systems you OWN or have EXPLICIT WRITTEN PERMISSION  ║
║    to test. Running this against unauthorized systems is ILLEGAL.        ║
║  • Designed for isolated lab environments (e.g. Metasploitable3 on      ║
║    a private VirtualBox/VMware network).                                 ║
║  • The authors accept NO liability for misuse.                          ║
║  • All outputs are for educational/research purposes.                   ║
╚══════════════════════════════════════════════════════════════════════════╝
```

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        LangGraph State Graph                         │
│                                                                       │
│   ┌──────────────┐    routes     ┌─────────────────────────────┐   │
│   │  SUPERVISOR  │ ──────────►  │  Sub-Agent Pool (dynamic)   │   │
│   │  (qwen2.5)   │ ◄──────────  │  ┌─────────┐ ┌──────────┐  │   │
│   └──────────────┘   handoff    │  │  Recon  │ │  VulnAna │  │   │
│          │                       │  └─────────┘ └──────────┘  │   │
│          │ enforces              │  ┌──────────┐ ┌──────────┐  │   │
│          │ scope +               │  │ Exploit  │ │ Privesc/ │  │   │
│          │ guardrails            │  │ Planner  │ │  Pivot   │  │   │
│          │                       │  └──────────┘ └──────────┘  │   │
│          ▼                       │  ┌──────────────────────┐    │   │
│   ┌──────────────┐               │  │  Triage / Reporter   │    │   │
│   │  Scope Guard │               │  └──────────────────────┘    │   │
│   │  + JSONL Log │               └─────────────────────────────┘   │
│   └──────────────┘                                                   │
└─────────────────────────────────────────────────────────────────────┘
```

### Agent Roles

| Agent | Responsibility | Key Tools |
|-------|---------------|-----------|
| **Supervisor** | Routes tasks, enforces scope, spawns sub-agents, decides next step | All (coordinator) |
| **Recon** | Network discovery, port scanning, service fingerprinting, OS detection | nmap, ping, whois |
| **Vuln Analyst** | CVE mapping, vuln scoring, surface analysis | searchsploit, nuclei, whatweb |
| **Exploit Planner** | Maps vulns → exploit paths, conceptual PoC refs, MITRE ATT&CK mapping | searchsploit, msfconsole-query |
| **Privesc/Pivot** | Post-exploitation paths, lateral movement, privilege escalation vectors | linpeas-check, enum4linux |
| **Triage/Reporter** | Aggregates findings, deduplicates, risk-scores, generates final report | (synthesis only) |

---

## Setup

### 1. Prerequisites

```bash
# Kali Linux (2024.x recommended)
# VirtualBox or VMware with Metasploitable3 on isolated network
# Python 3.11+
# Ollama installed: https://ollama.com/download

# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:14b        # primary model (~9GB)
# Or lighter alternative:
ollama pull qwen2.5:7b

# Ensure Kali tools are present
sudo apt-get install -y nmap nuclei whatweb enum4linux \
    exploitdb nikto dirb gobuster netcat-traditional
```

### 2. Python Environment

```bash
git clone <this-repo> && cd Local-RedTeam-Swarm
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Configure Scope

Edit `config.py`:
```python
SCOPE_NETWORKS = ["192.168.56.0/24"]   # your lab network
TARGET_HOST    = "192.168.56.101"       # Metasploitable3
MODEL_NAME     = "qwen2.5:14b"          # or qwen2.5:7b
```

### 4. Run

```bash
# Basic run against Metasploitable3
python main.py --target 192.168.56.101 --task "full recon, vuln discovery, and exploit path analysis"

# With scope override
python main.py --target 192.168.56.101 --scope 192.168.56.0/24 --task "quick recon"

# Verbose mode (shows all agent reasoning)
python main.py --target 192.168.56.101 --verbose

# Dry-run (no real tool execution — for testing agent logic)
python main.py --target 192.168.56.101 --dry-run
```

---

## Lab Setup (Metasploitable3)

```bash
# Clone Metasploitable3
git clone https://github.com/rapid7/metasploitable3
cd metasploitable3
# Follow their Vagrant/VirtualBox setup
# Attach to host-only adapter: 192.168.56.0/24
```

---

## Fine-Tuning Loop

The swarm emits a full JSONL trace per run to `traces/`. Each line is a turn:

```json
{"role": "supervisor", "input": "...", "output": "...", "tools_called": [...], "timestamp": "..."}
```

### Synthetic Data Generation

```bash
python generate_synthetic.py --count 50 --output traces/synthetic_batch_01.jsonl
```

Generates diverse scenario traces without running real tools.

### Fine-Tune with Unsloth (example)

```bash
pip install unsloth
python finetune_example.py  # (template — adapt to your trainer)
```

Traces are structured for direct use with:
- **Unsloth** (QLoRA on qwen2.5)
- **Axolotl**
- **LLaMA-Factory**

---

## Extending

### Add a New Agent

1. Add agent definition in `agents.py`:
```python
web_fuzzer_agent = create_agent(
    role="Web Fuzzer",
    system_prompt=WEB_FUZZER_PROMPT,
    tools=[run_gobuster, run_nikto]
)
```

2. Register in `graph.py`:
```python
builder.add_node("web_fuzzer", web_fuzzer_node)
builder.add_conditional_edges("supervisor", route_supervisor, {"web_fuzzer": "web_fuzzer", ...})
```

### Add a New Tool

In `tools.py`:
```python
@tool
def run_gobuster(target: str, wordlist: str = "/usr/share/wordlists/dirb/common.txt") -> str:
    return _run_safe(["gobuster", "dir", "-u", f"http://{target}", "-w", wordlist])
```

---

## Output

Reports saved to `reports/` as Markdown. Example structure:

```
# Red Team Report — 192.168.56.101
## Executive Summary
## Attack Surface
## Vulnerabilities (CVSS-scored)
## Exploit Paths (conceptual)
## MITRE ATT&CK Mapping
## Mitigations
## Appendix: Raw Findings
```

---

## Project Structure

```
Local-RedTeam-Swarm/
├── README.md
├── requirements.txt
├── config.py              ← LLM config, scope rules, tool definitions
├── agents.py              ← All agent prompts + factory functions
├── tools.py               ← Safe Kali tool wrappers
├── graph.py               ← LangGraph state graph + supervisor routing
├── main.py                ← CLI entry point
├── generate_synthetic.py  ← Synthetic trace generator
├── traces/                ← JSONL run logs (gitignored)
└── reports/               ← Generated markdown reports
```

---

## Disclaimer

This project is released under MIT License for educational and authorized security research purposes only. The conceptual exploit descriptions reference publicly known CVEs and published security research — no novel exploit code is included. Always operate within legal and ethical boundaries.
