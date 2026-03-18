"""
graph.py — LangGraph Stateful Swarm Orchestration (Pentest + CTF)
==================================================================
Supports two engagement modes:
  PENTEST — IP/CIDR scope, classic pentest phase order
  CTF     — hostname/port/file scope, CTF specialist agent routing
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, TypedDict

import jsonlines
from langchain_core.messages import HumanMessage, SystemMessage

from config import (
    MAX_GRAPH_ITERATIONS,
    PHASES,
    TRACES_DIR,
    TRACE_SCHEMA_VERSION,
    SCOPE_NETWORKS,
    CTF_CATEGORY_AGENTS,
    ENGAGEMENT_MODE,
    SUPERVISOR_SYSTEM_PROMPT,  # noqa: F401
)
from langgraph.graph import StateGraph, END


# ─── Shared Swarm State ──────────────────────────────────────────────────────

class SwarmState(TypedDict, total=False):
    # ── Engagement context
    target:           str
    scope:            list[str]
    task:             str
    current_phase:    str
    iteration_count:  int
    mode:             str            # "pentest" or "ctf"

    # ── CTF-specific context
    ctf_category:     str            # web / pwn / crypto / forensics / rev / osint
    ctf_file:         str            # path to challenge file (if any)
    ctf_flag_format:  str            # e.g. "CTF{...}"
    challenge_data:   str            # raw challenge description / params

    # ── Agent outputs
    recon_findings:   dict
    vuln_findings:    dict
    exploit_plan:     dict
    privesc_findings: dict
    ctf_findings:     dict           # output from any CTF specialist agent
    final_report:     dict

    # ── Routing state
    last_agent:         str
    last_output:        dict
    recommended_next:   Optional[str]
    supervisor_decision: dict

    # ── Logs
    findings_log: list[dict]
    trace_path:   str


# ─── Trace Logger ────────────────────────────────────────────────────────────

def _init_trace(state: SwarmState) -> str:
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    target_safe = re.sub(r'[^a-zA-Z0-9_\-]', '_', state.get("target", "unknown"))
    mode = state.get("mode", "pentest")
    path = TRACES_DIR / f"trace_{mode}_{target_safe}_{ts}.jsonl"
    return str(path)


def append_trace(state: SwarmState, agent_name: str,
                 inputs: dict, output: dict, steps: list):
    trace_path = state.get("trace_path")
    if not trace_path:
        return
    record = {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      datetime.utcnow().isoformat(),
        "run_id":         Path(trace_path).stem,
        "target":         state.get("target"),
        "scope":          state.get("scope"),
        "mode":           state.get("mode", "pentest"),
        "ctf_category":   state.get("ctf_category"),
        "phase":          state.get("current_phase"),
        "agent":          agent_name,
        "input_summary":  {k: str(v)[:500] for k, v in inputs.items()},
        "output":         output,
        "tool_calls": [
            {
                "tool":   s[0].tool if hasattr(s[0], "tool") else str(s[0]),
                "input":  s[0].tool_input if hasattr(s[0], "tool_input") else {},
                "output": str(s[1])[:1000],
            }
            for s in steps
        ],
        "iteration": state.get("iteration_count", 0),
    }
    try:
        with jsonlines.open(trace_path, mode="a") as writer:
            writer.write(record)
    except Exception as e:
        print(f"[TRACE] Warning: {e}")


# ─── CTF Category Detection ──────────────────────────────────────────────────

def _detect_ctf_category(task: str, challenge_data: str = "") -> str:
    """
    Infer CTF category from task description and challenge data.
    Returns one of: web, pwn, crypto, forensics, rev, osint, misc
    """
    text = (task + " " + challenge_data).lower()

    web_keywords     = ["sql", "inject", "xss", "ssti", "lfi", "rfi", "ssrf", "jwt",
                        "cookie", "login", "http", "web", "flask", "php", "node",
                        "idor", "xxe", "deserializ", "upload", "command inject",
                        "directory trav", "path trav", "api", "graphql", "oauth", "saml",
                        "s3", "cloud", "bucket"]
    pwn_keywords     = ["overflow", "bof", "ret2win", "rop", "format string",
                        "heap", "libc", "shellcode", "binary", "exploit",
                        "buffer", "stack", "canary", "nx", "pie", "aslr",
                        "nc ", "netcat", "pwn", "pwntools"]
    crypto_keywords  = ["rsa", "aes", "cipher", "encrypt", "decrypt", "hash",
                        "md5", "sha", "xor", "base64", "vigenere", "caesar",
                        "modular", "prime", "key", "padding oracle", "ecb", "cbc",
                        "gmpy", "crypto"]
    forensics_kws    = ["pcap", "wireshark", "stego", "steganography", "lsb",
                        "image", "png", "jpg", "jpeg", "bmp", "memory", "volatility",
                        "dump", "forensic", "hidden", "exif", "metadata", "wav",
                        "audio", "video", "binwalk", "firmware"]
    rev_keywords     = ["reverse", "disassemble", "crackme", "license",
                        "keygen", "binary analysis", "ghidra", "ida",
                        "objdump", "decompile", "obfuscat", "anti-debug",
                        "angr", "z3", "elf", "pe file"]
    osint_keywords   = ["osint", "username", "social media", "github",
                        "twitter", "reddit", "pastebin", "linkedin",
                        "email", "domain", "whois", "google dork"]

    scores = {
        "web":      sum(1 for k in web_keywords     if k in text),
        "pwn":      sum(1 for k in pwn_keywords     if k in text),
        "crypto":   sum(1 for k in crypto_keywords  if k in text),
        "forensics": sum(1 for k in forensics_kws   if k in text),
        "rev":      sum(1 for k in rev_keywords     if k in text),
        "osint":    sum(1 for k in osint_keywords   if k in text),
    }
    best = max(scores, key=lambda k: scores[k])
    return best if scores[best] > 0 else "web"  # default to web if unclear


# ─── Supervisor Node ──────────────────────────────────────────────────────────

def _build_findings_summary(state: SwarmState) -> str:
    parts = []
    if state.get("recon_findings"):
        hosts = state["recon_findings"].get("hosts", [])
        total_ports = sum(len(h.get("ports", [])) for h in hosts)
        parts.append(f"RECON: {len(hosts)} host(s), {total_ports} ports")
    if state.get("vuln_findings"):
        vulns = state["vuln_findings"].get("vulnerabilities", [])
        parts.append(f"VULNS: {len(vulns)} findings")
    if state.get("exploit_plan"):
        chains = state["exploit_plan"].get("attack_chains", [])
        parts.append(f"EXPLOIT: {len(chains)} chains")
    if state.get("privesc_findings"):
        vectors = state["privesc_findings"].get("privesc_vectors", [])
        parts.append(f"PRIVESC: {len(vectors)} vectors")
    if state.get("ctf_findings"):
        flag = state["ctf_findings"].get("flag_found")
        parts.append(f"CTF: flag={'FOUND' if flag else 'not yet'}")
    if state.get("final_report"):
        parts.append("REPORT: done")
    return " | ".join(parts) if parts else "No findings yet"


def supervisor_node(state: SwarmState) -> dict:
    from agents import build_supervisor_llm

    iteration = state.get("iteration_count", 0) + 1
    if iteration > MAX_GRAPH_ITERATIONS:
        print(f"[SUPERVISOR] Max iterations reached — forcing FINISH")
        return {
            "iteration_count": iteration,
            "supervisor_decision": {"next_agent": "FINISH", "reasoning": "Max iterations", "phase": "COMPLETE"},
            "current_phase": "COMPLETE",
        }

    llm = build_supervisor_llm()
    mode = state.get("mode", ENGAGEMENT_MODE)
    ctf_category = state.get("ctf_category", "")
    if not ctf_category and mode == "ctf":
        ctf_category = _detect_ctf_category(
            state.get("task", ""), state.get("challenge_data", "")
        )

    scope_str        = ", ".join(state.get("scope", SCOPE_NETWORKS))
    findings_summary = _build_findings_summary(state)
    phase            = state.get("current_phase", "INIT")

    system_msg = SystemMessage(content=(
        f"You are the Supervisor of an ethical security testing swarm.\n\n"
        f"Mode: {mode.upper()}\n"
        f"Scope: {scope_str}\n"
        f"Target: {state.get('target', 'unknown')}\n"
        f"CTF Category: {ctf_category or 'N/A'}\n"
        f"Phase: {phase} | Iteration: {iteration}/{MAX_GRAPH_ITERATIONS}\n\n"
        f"PENTEST agents: recon_agent, vuln_analyst, exploit_planner, privesc_pivot, reporter\n"
        f"CTF agents: ctf_web_agent, ctf_forensics_agent, ctf_rev_agent, ctf_pwn_agent, ctf_crypto_agent, ctf_osint_agent\n\n"
        + (
            # CTF routing rules
            "ROUTING (CTF mode):\n"
            "1. Start with recon_agent for network/web targets, OR skip to specialist for file challenges\n"
            "2. Route to CTF specialist based on category:\n"
            "   web→ctf_web_agent, pwn→ctf_pwn_agent, crypto→ctf_crypto_agent,\n"
            "   forensics/network→ctf_forensics_agent, rev→ctf_rev_agent, osint→ctf_osint_agent\n"
            "3. After specialist → reporter → FINISH\n"
            if mode == "ctf"
            else
            # Pentest routing rules
            "ROUTING (pentest mode):\n"
            "1. recon_agent → vuln_analyst → exploit_planner\n"
            "2. If SMB/Samba found → privesc_pivot\n"
            "3. reporter → FINISH\n"
        ) +
        f"\nFINDINGS: {findings_summary}\n\n"
        f'Respond ONLY with JSON: {{"reasoning":"...","next_agent":"...","instruction":"...","phase":"..."}}'
    ))

    human_msg = HumanMessage(content=(
        f"Task: {state.get('task', 'security assessment')}\n"
        f"Last agent: {state.get('last_agent', 'none')}\n"
        f"Last recommendation: {state.get('recommended_next', 'none')}\n"
        f"What next?"
    ))

    try:
        response = llm.invoke([system_msg, human_msg])
        raw = response.content
        json_match = re.search(r"\{.*\}", raw, re.DOTALL)
        decision = json.loads(json_match.group(0)) if json_match else _fallback_routing(state, mode, ctf_category)
    except Exception as e:
        print(f"[SUPERVISOR] LLM error: {e} — fallback routing")
        decision = _fallback_routing(state, mode, ctf_category)

    print(f"\n[SUPERVISOR] → {decision.get('next_agent')} | {decision.get('reasoning', '')[:80]}")

    phase_map = {
        "recon_agent":          "RECON",
        "vuln_analyst":         "VULN_ANALYSIS",
        "exploit_planner":      "EXPLOIT_PLAN",
        "privesc_pivot":        "PRIVESC_PIVOT",
        "reporter":             "REPORTING",
        "ctf_web_agent":        "CTF_WEB_EXPLOIT",
        "ctf_pwn_agent":        "CTF_PWN",
        "ctf_crypto_agent":     "CTF_CRYPTO",
        "ctf_forensics_agent":  "CTF_FORENSICS",
        "ctf_rev_agent":        "CTF_REV",
        "ctf_osint_agent":      "CTF_OSINT",
        "FINISH":               "COMPLETE",
    }
    new_phase = phase_map.get(decision.get("next_agent", ""), phase)

    append_trace(state, "supervisor",
                 {"task": state.get("task"), "mode": mode, "ctf_category": ctf_category},
                 decision, [])

    return {
        "iteration_count":     iteration,
        "supervisor_decision": decision,
        "current_phase":       new_phase,
        "ctf_category":        ctf_category,
    }


def _fallback_routing(state: SwarmState, mode: str, ctf_category: str) -> dict:
    recon   = state.get("recon_findings")
    vuln    = state.get("vuln_findings")
    exploit = state.get("exploit_plan")
    privesc = state.get("privesc_findings")
    ctf_f   = state.get("ctf_findings")
    report  = state.get("final_report")

    if mode == "ctf":
        ctf_file  = state.get("ctf_file", "")
        is_file_challenge = bool(ctf_file) or ctf_category in ("forensics", "rev", "pwn", "crypto")

        if not ctf_f:
            # Skip recon for pure file challenges
            if is_file_challenge:
                agent = CTF_CATEGORY_AGENTS.get(ctf_category, "ctf_web_agent")
                return {"next_agent": agent, "reasoning": f"Fallback: CTF {ctf_category} file challenge", "phase": f"CTF_{ctf_category.upper()}"}
            if not recon:
                return {"next_agent": "recon_agent", "reasoning": "Fallback: no recon yet", "phase": "RECON"}
            agent = CTF_CATEGORY_AGENTS.get(ctf_category, "ctf_web_agent")
            return {"next_agent": agent, "reasoning": f"Fallback: route to {ctf_category} specialist", "phase": f"CTF_{ctf_category.upper()}"}
        if not report:
            return {"next_agent": "reporter", "reasoning": "Fallback: need report", "phase": "REPORTING"}
        return {"next_agent": "FINISH", "reasoning": "Fallback: CTF complete", "phase": "COMPLETE"}

    # Pentest fallback
    if not recon:
        return {"next_agent": "recon_agent",    "reasoning": "Fallback: no recon",     "phase": "RECON"}
    if not vuln:
        return {"next_agent": "vuln_analyst",   "reasoning": "Fallback: no vuln",      "phase": "VULN_ANALYSIS"}
    if not exploit:
        return {"next_agent": "exploit_planner","reasoning": "Fallback: no exploit",   "phase": "EXPLOIT_PLAN"}
    if not privesc:
        return {"next_agent": "privesc_pivot",  "reasoning": "Fallback: no privesc",   "phase": "PRIVESC_PIVOT"}
    if not report:
        return {"next_agent": "reporter",       "reasoning": "Fallback: need report",  "phase": "REPORTING"}
    return {"next_agent": "FINISH", "reasoning": "Fallback: complete", "phase": "COMPLETE"}


# ─── Routing Edge ─────────────────────────────────────────────────────────────

VALID_NODES = {
    "recon_agent", "vuln_analyst", "exploit_planner", "privesc_pivot",
    "reporter", "ctf_web_agent", "ctf_forensics_agent", "ctf_rev_agent",
    "ctf_pwn_agent", "ctf_crypto_agent", "ctf_osint_agent", "FINISH",
}

def route_from_supervisor(state: SwarmState) -> str:
    next_agent = state.get("supervisor_decision", {}).get("next_agent", "FINISH")
    if next_agent not in VALID_NODES:
        print(f"[ROUTER] Unknown '{next_agent}' — defaulting to FINISH")
        return "FINISH"
    return next_agent


# ─── Agent Node Builders ─────────────────────────────────────────────────────

def _build_recon_node():
    from agents import build_recon_agent, make_agent_node
    executor = build_recon_agent()
    def input_builder(state):
        return {
            "input": (
                f"Target: {state['target']}\n"
                f"Scope: {', '.join(state.get('scope', SCOPE_NETWORKS))}\n"
                f"Task: {state.get('task', 'full recon')}\n\n"
                "Execute: ping check, full port scan (-sV -sC), OS detection, "
                "web fingerprinting if web services found. Return structured JSON."
            ),
            "target": state["target"],
            "scope":  ", ".join(state.get("scope", SCOPE_NETWORKS)),
            "task":   state.get("task", "full recon"),
        }
    return make_agent_node(executor, "recon_agent", input_builder)


def _build_vuln_node():
    from agents import build_vuln_analyst_agent, make_agent_node
    executor = build_vuln_analyst_agent()
    def input_builder(state):
        recon = json.dumps(state.get("recon_findings", {}), indent=2)[:3000]
        return {
            "input": (
                f"Target: {state['target']}\nRECON:\n{recon}\n\n"
                "Search exploitdb for each versioned service. "
                "Run nuclei on web services. Score vulnerabilities. Return JSON with CVEs."
            ),
            "recon_findings": recon,
            "target": state["target"],
            "scope":  ", ".join(state.get("scope", SCOPE_NETWORKS)),
        }
    return make_agent_node(executor, "vuln_analyst", input_builder)


def _build_exploit_planner_node():
    from agents import build_exploit_planner_agent, make_agent_node
    executor = build_exploit_planner_agent()
    def input_builder(state):
        vuln = json.dumps(state.get("vuln_findings", {}), indent=2)[:3000]
        return {
            "input": (
                f"Target: {state['target']}\nVULNS:\n{vuln}\n\n"
                "Map vulnerabilities to conceptual attack chains. "
                "Reference Metasploit modules and CVEs. NO shellcode. Return JSON."
            ),
            "vuln_findings": vuln,
            "target": state["target"],
        }
    return make_agent_node(executor, "exploit_planner", input_builder)


def _build_privesc_node():
    from agents import build_privesc_pivot_agent, make_agent_node
    executor = build_privesc_pivot_agent()
    def input_builder(state):
        recon   = json.dumps(state.get("recon_findings", {}), indent=2)[:2000]
        exploit = json.dumps(state.get("exploit_plan", {}), indent=2)[:2000]
        return {
            "input": (
                f"Target: {state['target']}\nRECON: {recon}\nEXPLOIT: {exploit}\n\n"
                "Enumerate SMB/Samba. Identify privesc vectors. Return JSON."
            ),
            "recon_findings": recon,
            "exploit_plan":   exploit,
            "target":         state["target"],
        }
    return make_agent_node(executor, "privesc_pivot", input_builder)


def _build_reporter_node():
    from agents import build_reporter_agent, make_agent_node
    executor = build_reporter_agent()
    def input_builder(state):
        mode = state.get("mode", "pentest")
        all_findings = {
            "mode":     mode,
            "recon":    state.get("recon_findings", {}),
            "vulns":    state.get("vuln_findings", {}),
            "exploit":  state.get("exploit_plan", {}),
            "privesc":  state.get("privesc_findings", {}),
            "ctf":      state.get("ctf_findings", {}),
        }
        all_str = json.dumps(all_findings, indent=2)[:6000]
        scope   = ", ".join(state.get("scope", SCOPE_NETWORKS))
        return {
            "input": (
                f"Target: {state['target']}\nScope: {scope}\nMode: {mode}\n\n"
                f"ALL FINDINGS:\n{all_str}\n\n"
                "Generate complete Markdown penetration test / CTF report with "
                "executive summary, findings table (CVSS-scored), exploit paths, "
                "MITRE ATT&CK mapping, and prioritised mitigations."
            ),
            "all_findings": all_str,
            "target": state["target"],
            "scope":  scope,
            "mode":   mode,
        }
    return make_agent_node(executor, "reporter", input_builder)


# ─── CTF Node Builders ────────────────────────────────────────────────────────

def _ctf_input_builder(state: SwarmState, agent_name: str) -> dict:
    """Shared input builder for all CTF specialist agents."""
    return {
        "input": (
            f"CTF Task: {state.get('task', 'find the flag')}\n"
            f"Target: {state.get('target', 'unknown')}\n"
            f"Scope: {', '.join(state.get('scope', []))}\n"
            f"Flag format: {state.get('ctf_flag_format', 'CTF{...}')}\n"
            f"CTF file: {state.get('ctf_file', 'N/A')}\n"
            f"Challenge data: {state.get('challenge_data', 'N/A')}\n\n"
            f"Recon findings: {json.dumps(state.get('recon_findings', {}))[:1000]}\n\n"
            "Use your tools to analyse and exploit this challenge. Find the flag."
        ),
        "target":         state.get("target", "unknown"),
        "scope":          ", ".join(state.get("scope", [])),
        "task":           state.get("task", "find the flag"),
        "flag_format":    state.get("ctf_flag_format", "CTF{...}"),
        "challenge_data": state.get("challenge_data", ""),
    }


def _build_ctf_web_node():
    from agents import build_ctf_web_agent, make_agent_node
    executor = build_ctf_web_agent()
    return make_agent_node(executor, "ctf_web_agent",
                           lambda s: _ctf_input_builder(s, "ctf_web_agent"))


def _build_ctf_forensics_node():
    from agents import build_ctf_forensics_agent, make_agent_node
    executor = build_ctf_forensics_agent()
    return make_agent_node(executor, "ctf_forensics_agent",
                           lambda s: _ctf_input_builder(s, "ctf_forensics_agent"))


def _build_ctf_rev_node():
    from agents import build_ctf_rev_agent, make_agent_node
    executor = build_ctf_rev_agent()
    return make_agent_node(executor, "ctf_rev_agent",
                           lambda s: _ctf_input_builder(s, "ctf_rev_agent"))


def _build_ctf_pwn_node():
    from agents import build_ctf_pwn_agent, make_agent_node
    executor = build_ctf_pwn_agent()
    return make_agent_node(executor, "ctf_pwn_agent",
                           lambda s: _ctf_input_builder(s, "ctf_pwn_agent"))


def _build_ctf_crypto_node():
    from agents import build_ctf_crypto_agent, make_agent_node
    executor = build_ctf_crypto_agent()
    return make_agent_node(executor, "ctf_crypto_agent",
                           lambda s: _ctf_input_builder(s, "ctf_crypto_agent"))


def _build_ctf_osint_node():
    from agents import build_ctf_osint_agent, make_agent_node
    executor = build_ctf_osint_agent()
    return make_agent_node(executor, "ctf_osint_agent",
                           lambda s: _ctf_input_builder(s, "ctf_osint_agent"))


# ─── Graph Assembly ───────────────────────────────────────────────────────────

def build_swarm_graph():
    """
    Assemble the complete LangGraph state machine.
    Handles both pentest and CTF routing from a single supervisor.
    """
    builder = StateGraph(SwarmState)

    # ── Nodes ────────────────────────────────────────────────────────────
    builder.add_node("supervisor",          supervisor_node)
    # Pentest
    builder.add_node("recon_agent",         _build_recon_node())
    builder.add_node("vuln_analyst",        _build_vuln_node())
    builder.add_node("exploit_planner",     _build_exploit_planner_node())
    builder.add_node("privesc_pivot",       _build_privesc_node())
    builder.add_node("reporter",            _build_reporter_node())
    # CTF
    builder.add_node("ctf_web_agent",       _build_ctf_web_node())
    builder.add_node("ctf_forensics_agent", _build_ctf_forensics_node())
    builder.add_node("ctf_rev_agent",       _build_ctf_rev_node())
    builder.add_node("ctf_pwn_agent",       _build_ctf_pwn_node())
    builder.add_node("ctf_crypto_agent",    _build_ctf_crypto_node())
    builder.add_node("ctf_osint_agent",     _build_ctf_osint_node())

    # ── Entry → supervisor ───────────────────────────────────────────────
    builder.set_entry_point("supervisor")

    # ── Supervisor → conditional route ───────────────────────────────────
    route_map = {n: n for n in VALID_NODES}
    route_map["FINISH"] = END
    builder.add_conditional_edges("supervisor", route_from_supervisor, route_map)

    # ── All sub-agents loop back to supervisor ────────────────────────────
    all_agent_nodes = [
        "recon_agent", "vuln_analyst", "exploit_planner", "privesc_pivot", "reporter",
        "ctf_web_agent", "ctf_forensics_agent", "ctf_rev_agent",
        "ctf_pwn_agent", "ctf_crypto_agent", "ctf_osint_agent",
    ]
    for node in all_agent_nodes:
        builder.add_edge(node, "supervisor")

    return builder.compile()


# ─── Initial State Factory ────────────────────────────────────────────────────

def make_initial_state(
    target: str,
    task: str,
    scope: list[str] | None = None,
    mode: str = "pentest",
    ctf_category: str = "",
    ctf_file: str = "",
    ctf_flag_format: str = "CTF{...}",
    challenge_data: str = "",
) -> SwarmState:
    """Create the initial SwarmState for a new engagement."""
    from tools import _validate_in_scope, _sanitize_target
    import config

    # Apply mode to config module so scope checks use the right logic
    config.CTF_MODE = (mode == "ctf")

    if scope is None:
        scope = list(SCOPE_NETWORKS) if mode == "pentest" else []

    # Scope validation
    if mode == "pentest":
        try:
            clean = _sanitize_target(target)
        except ValueError as e:
            raise ValueError(f"Invalid target: {e}")
        if not _validate_in_scope(clean):
            raise ValueError(
                f"Target '{clean}' is NOT in scope {scope}. "
                "Update SCOPE_NETWORKS in config.py or pass --scope."
            )
        target = clean
    else:
        # CTF mode: register the target as a scope host
        config.CTF_SCOPE_HOSTS.clear()
        config.CTF_SCOPE_HOSTS.append(target.split(":")[0])
        for s in scope:
            config.CTF_SCOPE_HOSTS.append(s.split(":")[0])

    # Auto-detect CTF category if not provided
    if mode == "ctf" and not ctf_category:
        ctf_category = _detect_ctf_category(task, challenge_data)
        print(f"[INIT] Auto-detected CTF category: {ctf_category}")

    return SwarmState(
        target=target, scope=scope or [target], task=task,
        mode=mode, current_phase="INIT", iteration_count=0,
        ctf_category=ctf_category, ctf_file=ctf_file,
        ctf_flag_format=ctf_flag_format, challenge_data=challenge_data,
        recon_findings={}, vuln_findings={}, exploit_plan={},
        privesc_findings={}, ctf_findings={}, final_report={},
        last_agent="", last_output={}, recommended_next=None,
        supervisor_decision={}, findings_log=[], trace_path="",
    )
