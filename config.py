"""
config.py — Central configuration for Local-RedTeam-Swarm
==========================================================
Supports two engagement modes:

  PENTEST MODE  — classic IP/CIDR scope against lab VMs / HTB / THM
  CTF MODE      — hostname/port scope for CTF challenge servers + local files

Edit SCOPE_NETWORKS (pentest) or pass --ctf-host flags (CTF mode).
"""

import os
from pathlib import Path

# ─── Project Paths ──────────────────────────────────────────────────────────
BASE_DIR    = Path(__file__).parent
TRACES_DIR  = BASE_DIR / "traces"
REPORTS_DIR = BASE_DIR / "reports"
CTF_FILES_DIR = BASE_DIR / "ctf_files"

TRACES_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)
CTF_FILES_DIR.mkdir(exist_ok=True)

# ─── LLM Configuration ──────────────────────────────────────────────────────
OLLAMA_BASE_URL   = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
MODEL_NAME        = os.getenv("REDTEAM_MODEL",        "qwen2.5:14b")
WORKER_MODEL_NAME = os.getenv("REDTEAM_WORKER_MODEL", "qwen2.5:7b")
LLM_TEMPERATURE   = float(os.getenv("LLM_TEMPERATURE",  "0.1"))
LLM_MAX_TOKENS    = int(os.getenv("LLM_MAX_TOKENS",     "4096"))
LLM_CONTEXT_SIZE  = int(os.getenv("LLM_CONTEXT_SIZE",   "8192"))

# ─── Pentest Scope (IP/CIDR) ─────────────────────────────────────────────────
SCOPE_NETWORKS: list[str] = [
    "192.168.56.0/24",   # VirtualBox host-only — Metasploitable3 default
    "10.0.2.0/24",       # VirtualBox NAT
    "10.10.0.0/16",      # HackTheBox VPN
    "10.129.0.0/16",     # HackTheBox VPN (alt)
    "10.13.37.0/24",     # TryHackMe VPN (common)
]
DEFAULT_TARGET = "192.168.56.101"

# Hosts never allowed as targets regardless of scope
EXCLUDED_HOSTS: list[str] = [
    "192.168.56.1",
    "127.0.0.1",
    "::1",
]

# ─── CTF Scope ───────────────────────────────────────────────────────────────
# Populated at runtime via --ctf-host flags in main.py or set directly here.
# Accepts hostnames, IPs, and host:port strings.
# Example: ["ctf.example.com", "web.ctf.local:8080", "10.0.0.5"]
CTF_SCOPE_HOSTS: list[str] = []

# Set True when running in CTF mode (uses CTF_SCOPE_HOSTS instead of CIDR check)
CTF_MODE: bool = False

# ─── Engagement Mode ─────────────────────────────────────────────────────────
# "pentest" or "ctf"
ENGAGEMENT_MODE: str = os.getenv("ENGAGEMENT_MODE", "pentest")

# ─── Graph Limits ────────────────────────────────────────────────────────────
MAX_AGENT_SPAWNS     = 15
MAX_GRAPH_ITERATIONS = 30

# ─── Tool Definitions ────────────────────────────────────────────────────────
TOOL_DEFS: dict[str, dict] = {

    # ── Recon / scanning ────────────────────────────────────────────────
    "nmap": {
        "path": "/usr/bin/nmap",
        "description": "Port scan, service/version detection, OS fingerprinting",
        "default_args": ["-sV", "--open", "-T3"],
        "timeout_seconds": 300,
    },
    "nuclei": {
        "path": "/usr/bin/nuclei",
        "description": "Fast vulnerability scanner",
        "default_args": ["-severity", "medium,high,critical", "-silent"],
        "timeout_seconds": 180,
    },
    "searchsploit": {
        "path": "/usr/bin/searchsploit",
        "description": "Exploit-DB local search",
        "default_args": ["--json"],
        "timeout_seconds": 30,
    },
    "whatweb": {
        "path": "/usr/bin/whatweb",
        "description": "Web technology fingerprinting",
        "default_args": ["-a", "3", "--log-json=-"],
        "timeout_seconds": 60,
    },
    "enum4linux": {
        "path": "/usr/bin/enum4linux",
        "description": "SMB/Samba enumeration",
        "default_args": ["-a"],
        "timeout_seconds": 120,
    },
    "ping": {
        "path": "/bin/ping",
        "description": "ICMP reachability check",
        "default_args": ["-c", "3", "-W", "2"],
        "timeout_seconds": 15,
    },

    # ── Web exploitation ────────────────────────────────────────────────
    "gobuster": {
        "path": "/usr/bin/gobuster",
        "description": "Directory and DNS brute-forcing",
        "default_args": ["dir", "-q"],
        "timeout_seconds": 120,
        "wordlist_default": "/usr/share/wordlists/dirb/common.txt",
    },
    "ffuf": {
        "path": "/usr/bin/ffuf",
        "description": "Fast web fuzzer (dirs, params, subdomains, vhosts)",
        "default_args": ["-silent"],
        "timeout_seconds": 120,
        "wordlist_default": "/usr/share/wordlists/dirb/common.txt",
    },
    "nikto": {
        "path": "/usr/bin/nikto",
        "description": "Web server vulnerability scanner",
        "default_args": ["-Format", "json"],
        "timeout_seconds": 180,
    },
    "sqlmap": {
        "path": "/usr/bin/sqlmap",
        "description": "Automated SQL injection detection and data extraction",
        "default_args": ["--batch", "--level=2", "--risk=1",
                         "--output-dir=/tmp/sqlmap_out"],
        "timeout_seconds": 180,
    },
    "curl": {
        "path": "/usr/bin/curl",
        "description": "HTTP request tool for manual web probing",
        "default_args": ["-sk", "--max-time", "15"],
        "timeout_seconds": 20,
    },

    # ── Password / credential tools ─────────────────────────────────────
    "hydra": {
        "path": "/usr/bin/hydra",
        "description": "Online brute-force (SSH, FTP, HTTP-form, etc.)",
        "default_args": ["-t", "4"],
        "timeout_seconds": 120,
        "wordlist_default": "/usr/share/wordlists/rockyou.txt",
    },
    "hashcat": {
        "path": "/usr/bin/hashcat",
        "description": "GPU offline password cracking",
        "default_args": ["--quiet", "--potfile-disable"],
        "timeout_seconds": 300,
        "wordlist_default": "/usr/share/wordlists/rockyou.txt",
    },
    "john": {
        "path": "/usr/sbin/john",
        "description": "CPU offline password cracking (John the Ripper)",
        "default_args": [],
        "timeout_seconds": 180,
        "wordlist_default": "/usr/share/wordlists/rockyou.txt",
    },

    # ── Forensics / file analysis ────────────────────────────────────────
    "binwalk": {
        "path": "/usr/bin/binwalk",
        "description": "Firmware/file analysis and extraction",
        "default_args": [],
        "timeout_seconds": 60,
    },
    "strings": {
        "path": "/usr/bin/strings",
        "description": "Extract printable strings from binary/file",
        "default_args": ["-n", "8"],
        "timeout_seconds": 30,
    },
    "file": {
        "path": "/usr/bin/file",
        "description": "Identify file type",
        "default_args": [],
        "timeout_seconds": 10,
    },
    "exiftool": {
        "path": "/usr/bin/exiftool",
        "description": "Read/write EXIF and metadata from files",
        "default_args": ["-json"],
        "timeout_seconds": 30,
    },
    "volatility": {
        "path": "/usr/bin/vol",
        "description": "Memory forensics (Volatility 3)",
        "default_args": [],
        "timeout_seconds": 300,
    },
    "zsteg": {
        "path": "/usr/local/bin/zsteg",
        "description": "LSB steganography detection in PNG/BMP",
        "default_args": ["-a"],
        "timeout_seconds": 60,
    },
    "tshark": {
        "path": "/usr/bin/tshark",
        "description": "CLI packet analyser (Wireshark engine)",
        "default_args": [],
        "timeout_seconds": 60,
    },

    # ── Reversing / binary analysis ──────────────────────────────────────
    "objdump": {
        "path": "/usr/bin/objdump",
        "description": "Binary disassembly and section analysis",
        "default_args": [],
        "timeout_seconds": 30,
    },
    "checksec": {
        "path": "/usr/bin/checksec",
        "description": "Binary mitigations check (NX, PIE, canary, RELRO)",
        "default_args": ["--output=json"],
        "timeout_seconds": 15,
    },
    "ltrace": {
        "path": "/usr/bin/ltrace",
        "description": "Library call tracer — useful for reversing",
        "default_args": ["-s", "512"],
        "timeout_seconds": 30,
    },
    "netcat": {
        "path": "/usr/bin/nc",
        "description": "TCP/UDP network utility",
        "default_args": [],
        "timeout_seconds": 20,
    },
}

# ─── Phase Definitions ───────────────────────────────────────────────────────
PHASES = [
    "INIT",
    "RECON",
    "VULN_ANALYSIS",
    "EXPLOIT_PLAN",
    "PRIVESC_PIVOT",
    "REPORTING",
    "COMPLETE",
    # CTF-specific
    "CTF_WEB_EXPLOIT",
    "CTF_PWN",
    "CTF_CRYPTO",
    "CTF_FORENSICS",
    "CTF_REV",
    "CTF_OSINT",
]

# CTF category → specialist agent
CTF_CATEGORY_AGENTS: dict[str, str] = {
    "web":       "ctf_web_agent",
    "pwn":       "ctf_pwn_agent",
    "crypto":    "ctf_crypto_agent",
    "forensics": "ctf_forensics_agent",
    "rev":       "ctf_rev_agent",
    "osint":     "ctf_osint_agent",
    "misc":      "ctf_web_agent",
    "network":   "ctf_forensics_agent",
    "cloud":     "ctf_web_agent",
}

# ─── CVSS Severity Thresholds ────────────────────────────────────────────────
SEVERITY_THRESHOLDS = {
    "CRITICAL": 9.0,
    "HIGH":     7.0,
    "MEDIUM":   4.0,
    "LOW":      0.1,
    "INFO":     0.0,
}

# ─── MITRE ATT&CK Tactic Tags ────────────────────────────────────────────────
MITRE_TACTICS = [
    "TA0001-Initial Access",   "TA0002-Execution",
    "TA0003-Persistence",      "TA0004-Privilege Escalation",
    "TA0005-Defense Evasion",  "TA0006-Credential Access",
    "TA0007-Discovery",        "TA0008-Lateral Movement",
    "TA0009-Collection",       "TA0010-Exfiltration",
    "TA0011-Command and Control", "TA0043-Reconnaissance",
]

# ─── Trace / Logging ─────────────────────────────────────────────────────────
TRACE_SCHEMA_VERSION     = "1.1"
TRACE_INCLUDE_RAW_OUTPUT = True

# ─── Ethical Guardrail Message ───────────────────────────────────────────────
ETHICS_REMINDER = """
╔══════════════════════════════════════════════════════════════════════════╗
║  ⚠  AUTHORIZED SYSTEMS ONLY — YOU CONFIRMED EXPLICIT PERMISSION  ⚠     ║
║  Scope: {scope}
║  Target: {target}
║  By proceeding you affirm: written authorization is in place.           ║
╚══════════════════════════════════════════════════════════════════════════╝
"""

SUPERVISOR_SYSTEM_PROMPT = "See agents.py SUPERVISOR_SYSTEM_PROMPT"
