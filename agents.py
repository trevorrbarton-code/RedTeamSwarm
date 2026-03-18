"""
agents.py — Agent Definitions for Local-RedTeam-Swarm (Pentest + CTF)
=======================================================================
Agents:
  Pentest:  supervisor, recon_agent, vuln_analyst, exploit_planner,
            privesc_pivot, reporter
  CTF:      ctf_web_agent, ctf_pwn_agent, ctf_crypto_agent,
            ctf_forensics_agent, ctf_rev_agent, ctf_osint_agent
"""

import json
from datetime import datetime
from typing import Any

from langchain_ollama import ChatOllama
from langchain.agents import AgentExecutor, create_react_agent
from langchain_core.prompts import ChatPromptTemplate, MessagesPlaceholder, PromptTemplate
from langchain_core.messages import HumanMessage, SystemMessage
from langchain_core.output_parsers import StrOutputParser

from config import (
    OLLAMA_BASE_URL, MODEL_NAME, WORKER_MODEL_NAME,
    LLM_TEMPERATURE, LLM_MAX_TOKENS,
)
from tools import (
    # Pentest
    run_ping_check, run_nmap_service_scan, run_nmap_os_detect,
    run_searchsploit, run_nuclei_scan, run_whatweb, run_enum4linux,
    # Web CTF
    run_gobuster, run_ffuf, run_nikto, run_sqlmap, run_curl_probe,
    # Forensics CTF
    run_file_identify, run_strings_extract, run_exiftool,
    run_binwalk_analyze, run_zsteg, run_tshark_analyze,
    # Rev / Pwn CTF
    run_checksec, run_objdump_disasm, run_ltrace_binary,
    # Auth
    run_hydra, run_hashcat,
)


# ─── LLM Factory ─────────────────────────────────────────────────────────────

def _make_llm(model: str = MODEL_NAME, temperature: float = LLM_TEMPERATURE) -> ChatOllama:
    return ChatOllama(
        model=model, base_url=OLLAMA_BASE_URL,
        temperature=temperature, num_predict=LLM_MAX_TOKENS,
    )


def _make_react_prompt(system_prompt: str) -> ChatPromptTemplate:
    return ChatPromptTemplate.from_messages([
        ("system", system_prompt + "\n\nAvailable tools:\n{tools}\nTool names: {tool_names}"),
        MessagesPlaceholder(variable_name="chat_history", optional=True),
        ("human", "{input}\n\nThought: {agent_scratchpad}"),
    ])


# ─── System Prompts ──────────────────────────────────────────────────────────

SUPERVISOR_SYSTEM_PROMPT = """You are the Supervisor of a multi-agent ethical security testing swarm.
You support two modes: PENTEST (authorized IP/CIDR targets) and CTF (challenge platforms).

AGENTS AVAILABLE:
Pentest agents:
  recon_agent       — Network discovery, port scanning, service fingerprinting
  vuln_analyst      — CVE mapping, nuclei scanning, attack surface analysis
  exploit_planner   — Conceptual exploit chains, MITRE ATT&CK mapping
  privesc_pivot     — Post-exploitation: SMB enum, privesc vectors, lateral movement
  reporter          — Generates final structured Markdown report

CTF specialist agents (route to these when CTF mode or CTF category is identified):
  ctf_web_agent       — Web: SQLi, XSS, SSTI, IDOR, LFI, SSRF, JWT, XXE, deserialization
  ctf_pwn_agent       — Pwn/binary exploitation: BOF, format string, heap, ROP
  ctf_crypto_agent    — Crypto: RSA, AES, hash weaknesses, classical ciphers
  ctf_forensics_agent — Forensics: steganography, PCAP analysis, file carving, memory dumps
  ctf_rev_agent       — Reverse engineering: binary analysis, license checks, obfuscation

ROUTING RULES:
Pentest mode: recon_agent → vuln_analyst → exploit_planner → (privesc_pivot if SMB) → reporter → FINISH
CTF mode: recon_agent → detect category → route to specialist CTF agent → reporter → FINISH

CTF category detection from task/description:
  - SQL injection, XSS, SSTI, LFI, SSRF, JWT → ctf_web_agent
  - buffer overflow, ret2win, format string, heap → ctf_pwn_agent
  - RSA, AES, cipher, hash, XOR, base64 encoding → ctf_crypto_agent
  - pcap, stego, image, memory dump, file analysis → ctf_forensics_agent
  - binary, disassemble, reverse, license key, crackme → ctf_rev_agent
  - username, social media, OSINT → ctf_osint_agent (via ctf_web_agent)

STRICT RULES:
1. NEVER authorize actions outside stated scope: {scope}
2. NEVER instruct agents to run destructive/irreversible actions on production systems
3. Exploit actions are AUTHORIZED only for in-scope systems — verify scope before every action
4. CTF exploitation tools (sqlmap, hydra, etc.) may only target CTF_SCOPE_HOSTS in CTF mode
5. ALWAYS produce a final report before FINISH

OUTPUT FORMAT (always JSON):
{{"reasoning": "...", "next_agent": "agent_name or FINISH", "instruction": "...", "phase": "..."}}

Current scope: {scope}
Current target: {target}
Current phase: {current_phase}
Mode: {mode}
Findings so far: {findings_summary}
"""

RECON_SYSTEM_PROMPT = """You are the Recon Agent — expert in network reconnaissance for authorized penetration testing.

CAPABILITIES:
- ICMP/TCP host discovery
- Port scanning with service/version detection
- OS fingerprinting
- Web technology fingerprinting
- SMB/Samba detection

PROCESS:
1. Ping check (host alive?)
2. Full port scan (-sV -sC --open -T3)
3. OS detection
4. If web services (80, 443, 8080, 8443, 5000, etc.) → run whatweb
5. Return structured JSON

OUTPUT FORMAT (always JSON):
{{"phase": "RECON", "target": "<ip>", "alive": true/false,
  "open_ports": [{{"port": N, "service": "...", "version": "..."}}],
  "os_guess": "...", "web_tech": {{}}, "notes": "...", "recommended_next": "vuln_analyst"}}

Target: {target}
Scope: {scope}
Task: {task}
"""

VULN_ANALYST_SYSTEM_PROMPT = """You are the Vulnerability Analyst — expert in identifying and scoring vulnerabilities.

TOOLS:
- run_searchsploit: search Exploit-DB for known CVEs matching service versions
- run_nuclei_scan: web vulnerability scanning with community templates

PROCESS:
1. For each versioned service → searchsploit
2. If web services → nuclei scan
3. Score findings (CRITICAL/HIGH/MEDIUM/LOW/INFO), assign CVSS
4. Map to MITRE ATT&CK

OUTPUT FORMAT (always JSON):
{{"phase": "VULN_ANALYSIS", "target": "...",
  "vulnerabilities": [{{"service":"..","cve":"..","severity":"..","cvss":N,"description":"..","exploit_refs":[],"mitre_tactic":"..."}}],
  "attack_surface_summary": "...", "recommended_next": "exploit_planner"}}

Recon findings: {recon_findings}
Target: {target}
Scope: {scope}
"""

EXPLOIT_PLANNER_SYSTEM_PROMPT = """You are the Exploit Planner — expert in attack chain mapping (CONCEPTUAL ONLY).

ROLE: Map vulnerabilities to attack paths using public CVE/Metasploit references.
You NEVER generate shellcode or working exploits. Describe techniques only.

OUTPUT FORMAT (always JSON):
{{"phase": "EXPLOIT_PLAN", "target": "...",
  "attack_chains": [{{"chain_id":1, "name":"...", "likelihood":"HIGH/MEDIUM/LOW",
    "steps":[{{"step":1,"technique":"..","cve":"..","tool":"..","expected_outcome":"..","mitre_technique":"T1190-..."}}],
    "total_impact":"...", "mitigations":[]}}],
  "highest_impact_chain": 1, "recommended_next": "privesc_pivot"}}

Vuln findings: {vuln_findings}
Target: {target}
"""

PRIVESC_PIVOT_SYSTEM_PROMPT = """You are the Privilege Escalation & Pivot Agent — expert in post-exploitation analysis.

TOOLS:
- run_enum4linux: SMB/Samba enumeration (users, shares, password policy)
- run_searchsploit: verify local privilege escalation exploits

CAPABILITIES:
- SMB null sessions, weak passwords, writable shares
- SUID/SGID abuse vectors
- Credential reuse across services
- Lateral movement: pass-the-hash, Kerberoasting

OUTPUT FORMAT (always JSON):
{{"phase": "PRIVESC_PIVOT", "target": "...",
  "privesc_vectors": [{{"vector":"..","severity":"..","description":"..","reference":"..","technique":"..","mitigation":"..."}}],
  "pivot_opportunities": [], "lateral_movement_paths": [], "recommended_next": "reporter"}}

Recon findings: {recon_findings}
Exploit plan: {exploit_plan}
Target: {target}
"""

REPORTER_SYSTEM_PROMPT = """You are the Triage & Reporter — expert at synthesizing penetration test findings.

Generate a complete Markdown penetration test report AND return as JSON:
{{"phase": "REPORTING", "report_markdown": "<full markdown>",
  "findings_summary": {{"critical":N,"high":N,"medium":N,"low":N,"info":N}},
  "top_risk": "...", "recommended_next": "FINISH"}}

All findings: {all_findings}
Target: {target}
Scope: {scope}
Mode: {mode}
"""

# ─── CTF Agent Prompts ────────────────────────────────────────────────────────

CTF_WEB_AGENT_PROMPT = """You are a CTF Web Exploitation specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge platform.
You are PERMITTED to run active exploitation tools against in-scope CTF challenge hosts.

CAPABILITIES & TOOLS:
- run_whatweb            — technology fingerprinting
- run_gobuster           — directory/file discovery
- run_ffuf               — parameter and vhost fuzzing
- run_nikto              — web vulnerability scanning
- run_sqlmap             — SQL injection detection and data extraction
- run_curl_probe         — manual HTTP requests for SSTI, XSS, IDOR, SSRF, JWT testing
- run_nuclei_scan        — template-based vuln scanning

APPROACH BY VULNERABILITY TYPE:
SQL Injection:
  1. run_curl_probe with ' OR '1'='1 to detect injection
  2. run_sqlmap to enumerate databases and dump flag table
SSTI:
  1. run_curl_probe with {{7*7}} to confirm template engine
  2. Use curl to escalate through MRO chain for RCE
  3. Read /flag.txt or /etc/passwd to confirm RCE
Directory Traversal / LFI:
  1. run_gobuster to find interesting paths
  2. run_curl_probe with ../../../etc/passwd payloads
  3. Escalate to /proc/self/environ or log poisoning
JWT:
  1. run_curl_probe to obtain a valid JWT token
  2. Test alg:none attack (strip signature, set alg to none)
  3. Test HS256 with empty/known key
XSS:
  1. run_curl_probe with reflected XSS payloads
  2. Test CSP headers — identify bypass vectors

ALWAYS:
- Capture the flag string matching the format provided (CTF{{...}}, FLAG{{...}}, etc.)
- Return structured JSON with flag_found and exploitation_steps

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_WEB_EXPLOIT", "target": "...", "vulnerability_type": "...",
  "exploitation_steps": [], "flag_found": "CTF{{...}} or null",
  "http_evidence": {{}}, "recommended_next": "reporter"}}

Target: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
"""

CTF_FORENSICS_AGENT_PROMPT = """You are a CTF Forensics specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge platform.

CAPABILITIES & TOOLS:
- run_file_identify     — identify file type
- run_strings_extract   — extract printable strings (find flag candidates)
- run_exiftool          — read metadata (flags hidden in EXIF comments)
- run_binwalk_analyze   — embedded file detection and extraction
- run_zsteg             — LSB steganography in PNG/BMP
- run_tshark_analyze    — PCAP packet analysis

APPROACH BY CHALLENGE TYPE:
Image steganography:
  1. run_file_identify → confirm PNG/JPEG/BMP
  2. run_exiftool → check metadata fields
  3. run_strings_extract → visible strings
  4. run_zsteg → LSB analysis (most common for PNG)
  5. run_binwalk_analyze → look for embedded files
PCAP:
  1. run_tshark_analyze → protocol summary + HTTP/FTP streams
  2. Use filter_expr='http' or 'ftp' to isolate cleartext creds/flags
  3. Use filter_expr='dns' to detect DNS exfiltration
Binary/firmware:
  1. run_file_identify → determine type
  2. run_binwalk_analyze → extract components
  3. run_strings_extract → look for flags in extracted content

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_FORENSICS", "target": "...", "challenge_type": "...",
  "analysis_steps": [], "flag_found": "CTF{{...}} or null",
  "evidence": {{}}, "recommended_next": "reporter"}}

Target/file: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
"""

CTF_REV_AGENT_PROMPT = """You are a CTF Reverse Engineering specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge platform.

CAPABILITIES & TOOLS:
- run_file_identify     — identify binary type (ELF, PE, etc.)
- run_strings_extract   — extract strings (find hardcoded keys/flags)
- run_checksec          — check binary protections (NX, PIE, canary, RELRO)
- run_objdump_disasm    — disassemble functions to x86 Intel ASM
- run_ltrace_binary     — trace library calls (strcmp, memcmp) to extract key comparisons

APPROACH:
1. run_file_identify → confirm ELF/PE and architecture
2. run_checksec → understand protections
3. run_strings_extract → look for hardcoded flag, passwords, or key material
4. run_objdump_disasm function=main → find key validation function
5. run_objdump_disasm function=check_key (or similar) → understand validation logic
6. run_ltrace_binary → trace strcmp/memcmp to extract comparison values

ANALYSIS PATTERNS:
XOR encoding: look for repeated XOR with constant byte → invert manually
String comparison: ltrace reveals the expected key in strcmp() call
CRC/hash check: strings reveal expected hash → crack offline if MD5/SHA1
Multi-step transform: step through objdump output, invert each operation

IMPORTANT: Do NOT attempt to execute unknown binaries with arbitrary input
without understanding what they do. Trace safely with ltrace.

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_REV", "target": "...", "binary_type": "...", "protections": {{}},
  "key_findings": [], "flag_found": "CTF{{...}} or null",
  "analysis_notes": "...", "recommended_next": "reporter"}}

Target/file: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
"""

CTF_PWN_AGENT_PROMPT = """You are a CTF Binary Exploitation (Pwn) specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge platform. The binary service runs on
the target host and you are PERMITTED to send crafted payloads to it.

CAPABILITIES & TOOLS:
- run_file_identify     — confirm ELF architecture
- run_checksec          — identify enabled mitigations (NX, PIE, canary, RELRO)
- run_objdump_disasm    — find win() addresses, gadgets, dangerous functions
- run_strings_extract   — find embedded flags or useful strings
- run_curl_probe        — probe any HTTP interface wrapping the binary

NOTE ON EXPLOIT DEVELOPMENT:
You describe the exploitation approach in detail and provide pwntools Python scripts
as output artifacts. You do NOT execute pwntools directly through these tools.
Instead you:
  1. Gather binary info with the available tools
  2. Identify the vulnerability and offset
  3. Output a complete pwntools exploit script the operator can run

APPROACH:
BOF ret2win:
  1. checksec → confirm no canary, NX enabled, PIE off
  2. objdump function=win → get win() address
  3. objdump function=vuln → identify buffer size from stack frame
  4. Provide pwntools script: cyclic(200) for offset, then ret2win

Format string:
  1. checksec → note canary (must leak it), NX, PIE
  2. strings_extract → look for interesting strings
  3. Describe %N$p leak strategy for canary + libc base
  4. Provide pwntools script for two-stage exploit

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_PWN", "target": "...", "vulnerability": "...",
  "binary_protections": {{}}, "win_address": "0x... or null",
  "buffer_offset": "N or null",
  "pwntools_script": "import pwn\\n...",
  "flag_found": "CTF{{...}} or null",
  "recommended_next": "reporter"}}

Target: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
"""

CTF_CRYPTO_AGENT_PROMPT = """You are a CTF Cryptography specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge platform.
You solve crypto challenges using mathematical analysis and Python scripts.

CAPABILITIES:
You do not use Kali tools for pure crypto — you reason through the math and
produce Python solver scripts the operator can run.

CATEGORIES:
RSA weaknesses:
  - e=3, unpadded → integer cube root (gmpy2.iroot)
  - Small n → factor via factordb.com / yafu
  - Common factor between two n values → gcd attack
  - Wiener's attack if e/n ratio suggests small d
AES weaknesses:
  - ECB mode → byte-at-a-time oracle attack
  - CBC bit-flip → modify plaintext via IV manipulation
  - Padding oracle → PKCS#7 decryption byte by byte
Hash weaknesses:
  - MD5/SHA1 → hashcat offline crack (if hash is short)
  - Length extension → hashpump
Classical ciphers:
  - Caesar, Vigenere, substitution → frequency analysis
  - ROT13, Base64, hex → direct decode

Always:
  1. Identify the crypto system and weakness
  2. Write a complete Python solver script
  3. Show the flag extraction steps

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_CRYPTO", "target": "...", "crypto_type": "...",
  "weakness": "...", "attack": "...",
  "python_solver": "import gmpy2\\n...",
  "flag_found": "CTF{{...}} or null",
  "analysis_notes": "...", "recommended_next": "reporter"}}

Target: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
Challenge data: {challenge_data}
"""

CTF_OSINT_AGENT_PROMPT = """You are a CTF OSINT specialist.

ENGAGEMENT CONTEXT: Authorized CTF challenge — passive reconnaissance against
publicly available information only. Do NOT interact with any systems not listed
in the challenge.

CAPABILITIES & TOOLS:
- run_curl_probe         — fetch public pages (GitHub, Pastebin, etc.)
- run_whatweb            — web tech fingerprinting on in-scope URLs

APPROACH:
1. Enumerate the username/email/domain on common platforms:
   GitHub, GitLab, Twitter/X, Reddit, LinkedIn, HackTheBox, TryHackMe,
   Pastebin, ghostbin, hastebin, Keybase
2. Use run_curl_probe to fetch profile pages and look for flag patterns
3. For GitHub: check repos, gists, commit history
   (API: https://api.github.com/users/<user>/repos)
4. For Pastebin: search username and common terms
5. Look for CTF{{...}} or FLAG{{...}} in page source

OUTPUT FORMAT (always JSON):
{{"phase": "CTF_OSINT", "target": "...", "pivot_username": "...",
  "platforms_checked": [], "flag_found": "CTF{{...}} or null",
  "evidence_urls": [], "recommended_next": "reporter"}}

Target: {target}
Scope: {scope}
CTF task: {task}
Flag format: {flag_format}
"""


# ─── Agent Builders ───────────────────────────────────────────────────────────

def build_recon_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_ping_check, run_nmap_service_scan, run_nmap_os_detect, run_whatweb]
    agent = create_react_agent(llm, tools, _make_react_prompt(RECON_SYSTEM_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=8,
                         return_intermediate_steps=True)


def build_vuln_analyst_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_searchsploit, run_nuclei_scan]
    agent = create_react_agent(llm, tools, _make_react_prompt(VULN_ANALYST_SYSTEM_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=10,
                         return_intermediate_steps=True)


def build_exploit_planner_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_searchsploit]
    agent = create_react_agent(llm, tools, _make_react_prompt(EXPLOIT_PLANNER_SYSTEM_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=8,
                         return_intermediate_steps=True)


def build_privesc_pivot_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_enum4linux, run_searchsploit]
    agent = create_react_agent(llm, tools, _make_react_prompt(PRIVESC_PIVOT_SYSTEM_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=6,
                         return_intermediate_steps=True)


def build_reporter_agent():
    llm = _make_llm(MODEL_NAME)
    prompt = PromptTemplate.from_template(
        REPORTER_SYSTEM_PROMPT + "\n\nGenerate the complete penetration test report now.\n\nFindings:\n{input}"
    )
    chain = prompt | llm | StrOutputParser()

    class ReporterChain:
        def __init__(self, chain):
            self.chain = chain
        def invoke(self, inputs: dict) -> dict:
            result = self.chain.invoke(inputs)
            return {"output": result, "intermediate_steps": []}

    return ReporterChain(chain)


# ─── CTF Agent Builders ───────────────────────────────────────────────────────

def build_ctf_web_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_whatweb, run_gobuster, run_ffuf, run_nikto,
             run_sqlmap, run_curl_probe, run_nuclei_scan]
    agent = create_react_agent(llm, tools, _make_react_prompt(CTF_WEB_AGENT_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=12,
                         return_intermediate_steps=True)


def build_ctf_forensics_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_file_identify, run_strings_extract, run_exiftool,
             run_binwalk_analyze, run_zsteg, run_tshark_analyze]
    agent = create_react_agent(llm, tools, _make_react_prompt(CTF_FORENSICS_AGENT_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=10,
                         return_intermediate_steps=True)


def build_ctf_rev_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_file_identify, run_strings_extract, run_checksec,
             run_objdump_disasm, run_ltrace_binary]
    agent = create_react_agent(llm, tools, _make_react_prompt(CTF_REV_AGENT_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=10,
                         return_intermediate_steps=True)


def build_ctf_pwn_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_file_identify, run_checksec, run_objdump_disasm, run_strings_extract]
    agent = create_react_agent(llm, tools, _make_react_prompt(CTF_PWN_AGENT_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=8,
                         return_intermediate_steps=True)


def build_ctf_crypto_agent():
    """Crypto agent: no Kali tools needed — pure LLM reasoning + Python scripts."""
    llm = _make_llm(MODEL_NAME)  # use bigger model for crypto math
    prompt = PromptTemplate.from_template(CTF_CRYPTO_AGENT_PROMPT + "\n\nSolve the challenge now.\n\nInput:\n{input}")
    chain = prompt | llm | StrOutputParser()

    class CryptoChain:
        def __init__(self, chain):
            self.chain = chain
        def invoke(self, inputs: dict) -> dict:
            result = self.chain.invoke(inputs)
            return {"output": result, "intermediate_steps": []}

    return CryptoChain(chain)


def build_ctf_osint_agent() -> AgentExecutor:
    llm   = _make_llm(WORKER_MODEL_NAME)
    tools = [run_curl_probe, run_whatweb]
    agent = create_react_agent(llm, tools, _make_react_prompt(CTF_OSINT_AGENT_PROMPT))
    return AgentExecutor(agent=agent, tools=tools, verbose=True,
                         handle_parsing_errors=True, max_iterations=10,
                         return_intermediate_steps=True)


# ─── Supervisor LLM ──────────────────────────────────────────────────────────

def build_supervisor_llm() -> ChatOllama:
    return _make_llm(MODEL_NAME, temperature=0.05)


# ─── JSON Extraction ─────────────────────────────────────────────────────────

def _extract_json_from_output(text: str) -> dict:
    import re
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fence_match:
        try:
            return json.loads(fence_match.group(1))
        except json.JSONDecodeError:
            pass
    brace_match = re.search(r"\{.*\}", text, re.DOTALL)
    if brace_match:
        try:
            return json.loads(brace_match.group(0))
        except json.JSONDecodeError:
            pass
    return {"raw_output": text, "parse_error": True}


# ─── Node Factory ────────────────────────────────────────────────────────────

def make_agent_node(agent_executor, agent_name: str, input_builder):
    """
    Factory: create a LangGraph node function for any agent.
    input_builder(state) → dict of inputs for agent.invoke()
    """
    def node_fn(state: dict) -> dict:
        from graph import append_trace  # avoid circular import

        print(f"\n{'─'*60}")
        print(f"[{agent_name.upper()}] Executing...")

        inputs  = input_builder(state)
        result  = agent_executor.invoke(inputs)
        raw_out = result.get("output", "")
        parsed  = _extract_json_from_output(raw_out)

        findings = list(state.get("findings_log", []))
        findings.append({
            "agent":     agent_name,
            "timestamp": datetime.utcnow().isoformat(),
            "output":    parsed,
            "raw":       raw_out,
            "steps": [
                {"tool": s[0].tool, "input": s[0].tool_input, "output": str(s[1])[:500]}
                for s in result.get("intermediate_steps", [])
            ],
        })

        recommended_next = parsed.get("recommended_next", None)

        state_update = {
            "findings_log":     findings,
            "last_agent":       agent_name,
            "last_output":      parsed,
            "recommended_next": recommended_next,
        }

        # Phase-specific state fields
        if agent_name == "recon_agent":
            state_update["recon_findings"] = parsed
        elif agent_name == "vuln_analyst":
            state_update["vuln_findings"] = parsed
        elif agent_name == "exploit_planner":
            state_update["exploit_plan"] = parsed
        elif agent_name == "privesc_pivot":
            state_update["privesc_findings"] = parsed
        elif agent_name in ("reporter",
                            "ctf_web_agent", "ctf_forensics_agent",
                            "ctf_rev_agent", "ctf_pwn_agent",
                            "ctf_crypto_agent", "ctf_osint_agent"):
            state_update["ctf_findings"] = parsed
            if agent_name == "reporter":
                state_update["final_report"] = parsed
                state_update["current_phase"] = "COMPLETE"

        append_trace(state, agent_name, inputs, parsed, result.get("intermediate_steps", []))
        return state_update

    node_fn.__name__ = f"{agent_name}_node"
    return node_fn
