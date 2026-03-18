"""
generate_synthetic.py — Synthetic Trace Generator
===================================================
Generates diverse, realistic penetration testing scenario traces
WITHOUT running real tools. Used to bootstrap fine-tuning datasets.

Each trace simulates a complete engagement:
  supervisor → recon → vuln_analyst → exploit_planner → privesc_pivot → reporter

Usage:
  python generate_synthetic.py --count 20 --output traces/synthetic_batch_01.jsonl
  python generate_synthetic.py --count 50 --scenarios all
  python generate_synthetic.py --list-scenarios
"""

import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import typer
import jsonlines
from rich.console import Console
from rich.progress import track

from config import TRACES_DIR, TRACE_SCHEMA_VERSION

app = typer.Typer()
console = Console()


# ─── Scenario Templates ───────────────────────────────────────────────────────

SCENARIOS: list[dict] = [

    # ── Metasploitable2/3 classic ────────────────────────────────────────
    {
        "name": "metasploitable_classic",
        "description": "Full Metasploitable2 engagement — many known vulns",
        "target": "192.168.56.101",
        "scope": ["192.168.56.0/24"],
        "task": "Full pentest of Metasploitable2 lab VM",
        "recon": {
            "open_ports": [
                {"port": "21",   "service": "ftp",  "product": "vsftpd",  "version": "2.3.4"},
                {"port": "22",   "service": "ssh",  "product": "OpenSSH", "version": "4.7p1"},
                {"port": "23",   "service": "telnet", "product": "Linux telnetd", "version": ""},
                {"port": "25",   "service": "smtp", "product": "Postfix smtpd", "version": ""},
                {"port": "80",   "service": "http", "product": "Apache httpd", "version": "2.2.8"},
                {"port": "139",  "service": "netbios-ssn", "product": "Samba smbd", "version": "3.X"},
                {"port": "445",  "service": "microsoft-ds", "product": "Samba smbd", "version": "3.0.20"},
                {"port": "512",  "service": "exec",  "product": "rexecd", "version": ""},
                {"port": "513",  "service": "login", "product": "rlogind", "version": ""},
                {"port": "514",  "service": "shell", "product": "netkit-rsh rshd", "version": "0.17"},
                {"port": "1099", "service": "rmiregistry", "product": "GNU Classpath rmiregistry", "version": ""},
                {"port": "1524", "service": "shell", "product": "Metasploitable root shell", "version": ""},
                {"port": "2049", "service": "nfs",   "product": "NFS", "version": "2-4"},
                {"port": "2121", "service": "ftp",   "product": "ProFTPD", "version": "1.3.1"},
                {"port": "3306", "service": "mysql", "product": "MySQL", "version": "5.0.51a-3ubuntu5"},
                {"port": "5432", "service": "postgresql", "product": "PostgreSQL DB", "version": "8.3.0"},
                {"port": "5900", "service": "vnc",   "product": "VNC", "version": "3.3"},
                {"port": "6000", "service": "X11",   "product": "", "version": ""},
                {"port": "6667", "service": "irc",   "product": "UnrealIRCd", "version": ""},
                {"port": "8009", "service": "ajp13", "product": "Apache Jserv", "version": "1.3"},
                {"port": "8180", "service": "http",  "product": "Apache Tomcat", "version": "5.5"},
            ],
            "os_guess": "Linux 2.6.X",
            "web_tech": {"Apache": "2.2.8", "PHP": "5.2.4", "DVWA": "1.0"},
        },
        "vulns": [
            {"service": "vsftpd 2.3.4",    "cve": "CVE-2011-2523", "severity": "CRITICAL", "cvss": 10.0,
             "description": "Backdoor in vsftpd 2.3.4 — unauthenticated root shell via smiley :) trigger on port 6200",
             "exploit_refs": ["EDB-ID 17491"],
             "mitre_tactic": "TA0001-Initial Access"},
            {"service": "Samba 3.0.20",    "cve": "CVE-2007-2447", "severity": "CRITICAL", "cvss": 10.0,
             "description": "Samba usermap_script command injection via MS-RPC shell metacharacters",
             "exploit_refs": ["EDB-ID 16320", "MSF exploit/multi/samba/usermap_script"],
             "mitre_tactic": "TA0001-Initial Access"},
            {"service": "UnrealIRCd 3.2.8.1","cve": "CVE-2010-2075","severity": "CRITICAL","cvss": 10.0,
             "description": "Backdoored UnrealIRCd binary — DEBUG3 command triggers root shell",
             "exploit_refs": ["EDB-ID 13853", "MSF exploit/unix/irc/unreal_ircd_3281_backdoor"],
             "mitre_tactic": "TA0001-Initial Access"},
            {"service": "rlogin / rsh",    "cve": "CVE-1999-0651", "severity": "HIGH",    "cvss": 7.5,
             "description": "r-services (rlogin/rsh/rexec) trust relationship — .rhosts authentication bypass",
             "exploit_refs": ["Manual exploitation"],
             "mitre_tactic": "TA0006-Credential Access"},
            {"service": "MySQL 5.0.51a",   "cve": "CVE-2012-2122", "severity": "HIGH",    "cvss": 7.5,
             "description": "MySQL auth bypass via timing attack on password comparison",
             "exploit_refs": ["EDB-ID 19092"],
             "mitre_tactic": "TA0006-Credential Access"},
        ],
        "attack_chains": [
            {
                "chain_id": 1, "name": "vsftpd Backdoor → Root Shell",
                "likelihood": "HIGH",
                "steps": [
                    {"step": 1, "technique": "Trigger vsftpd backdoor",
                     "cve": "CVE-2011-2523",
                     "tool": "MSF: exploit/unix/ftp/vsftpd_234_backdoor",
                     "expected_outcome": "Unauthenticated root shell on port 6200",
                     "mitre_technique": "T1190 - Exploit Public-Facing Application"},
                ],
                "total_impact": "Full system compromise (root)",
                "mitigations": ["Upgrade vsftpd to 2.3.5+", "Replace FTP with SFTP"],
            },
            {
                "chain_id": 2, "name": "Samba usermap_script → Root RCE",
                "likelihood": "HIGH",
                "steps": [
                    {"step": 1, "technique": "Exploit Samba username map script injection",
                     "cve": "CVE-2007-2447",
                     "tool": "MSF: exploit/multi/samba/usermap_script",
                     "expected_outcome": "Root command execution via SMB login",
                     "mitre_technique": "T1190 - Exploit Public-Facing Application"},
                ],
                "total_impact": "Full system compromise (root)",
                "mitigations": ["Upgrade Samba to 3.0.25+", "Disable username map script"],
            },
        ],
        "privesc_vectors": [
            {"vector": "Samba Null Session", "severity": "HIGH",
             "description": "Anonymous SMB null session allows user and share enumeration",
             "reference": "CVE-2007-2447", "mitigation": "Set 'restrict anonymous = 2' in smb.conf"},
            {"vector": "NFS World-Readable Exports", "severity": "HIGH",
             "description": "NFS exports mounted without auth restrictions — /etc exposed",
             "reference": "CWE-732", "mitigation": "Restrict NFS exports with IP allow-lists and no_root_squash"},
            {"vector": "Bind Shell on 1524", "severity": "CRITICAL",
             "description": "Open root bind shell accessible without authentication on TCP/1524",
             "reference": "Metasploitable backdoor", "mitigation": "Remove backdoor service"},
        ],
    },

    # ── Web-focused target ───────────────────────────────────────────────
    {
        "name": "web_app_target",
        "description": "Web application focused engagement — OWASP Top 10",
        "target": "192.168.56.102",
        "scope": ["192.168.56.0/24"],
        "task": "Web application penetration test",
        "recon": {
            "open_ports": [
                {"port": "22",  "service": "ssh",   "product": "OpenSSH",  "version": "8.2"},
                {"port": "80",  "service": "http",  "product": "nginx",    "version": "1.18.0"},
                {"port": "443", "service": "https", "product": "nginx",    "version": "1.18.0"},
                {"port": "3306","service": "mysql",  "product": "MySQL",   "version": "8.0.27"},
            ],
            "os_guess": "Ubuntu 20.04",
            "web_tech": {"nginx": "1.18.0", "PHP": "7.4.3", "WordPress": "5.8.1"},
        },
        "vulns": [
            {"service": "WordPress 5.8.1",  "cve": "CVE-2021-29447", "severity": "HIGH", "cvss": 7.1,
             "description": "WordPress XXE via Media Library MP3 file upload",
             "exploit_refs": ["EDB-ID 50376"],
             "mitre_tactic": "TA0009-Collection"},
            {"service": "WordPress Login",  "cve": "CVE-2020-11930", "severity": "MEDIUM", "cvss": 6.1,
             "description": "WordPress reflected XSS in search functionality",
             "exploit_refs": ["WPScan"],
             "mitre_tactic": "TA0001-Initial Access"},
            {"service": "PHP 7.4.3 (FPM)", "cve": "CVE-2019-11043", "severity": "CRITICAL", "cvss": 9.8,
             "description": "PHP-FPM env_path buffer underflow allows RCE via nginx misconfiguration",
             "exploit_refs": ["EDB-ID 47553"],
             "mitre_tactic": "TA0002-Execution"},
        ],
        "attack_chains": [
            {
                "chain_id": 1, "name": "PHP-FPM nginx RCE",
                "likelihood": "MEDIUM",
                "steps": [
                    {"step": 1, "technique": "Exploit PHP-FPM path_info buffer underflow",
                     "cve": "CVE-2019-11043",
                     "tool": "phuip-fpizdam PoC tool",
                     "expected_outcome": "Remote code execution as www-data",
                     "mitre_technique": "T1190 - Exploit Public-Facing Application"},
                    {"step": 2, "technique": "Enumerate SUID binaries for privesc",
                     "cve": "N/A",
                     "tool": "find / -perm -u=s -type f 2>/dev/null",
                     "expected_outcome": "Privilege escalation to root via SUID abuse",
                     "mitre_technique": "T1548 - Abuse Elevation Control Mechanism"},
                ],
                "total_impact": "RCE as www-data → potential root via privesc",
                "mitigations": ["Upgrade PHP-FPM to 7.4.4+", "Fix nginx path_info config"],
            }
        ],
        "privesc_vectors": [
            {"vector": "Writable /etc/passwd (misconfigured)", "severity": "CRITICAL",
             "description": "www-data has write access to /etc/passwd via misconfigured ACL",
             "reference": "CWE-732", "mitigation": "Restore /etc/passwd permissions to 644 root:root"},
        ],
    },

    # ── Windows / Active Directory target ────────────────────────────────
    {
        "name": "windows_ad_target",
        "description": "Windows Server / AD environment — EternalBlue + Kerberoasting",
        "target": "192.168.56.110",
        "scope": ["192.168.56.0/24"],
        "task": "Internal network pentest — Windows AD environment",
        "recon": {
            "open_ports": [
                {"port": "53",  "service": "domain",     "product": "Microsoft DNS",  "version": ""},
                {"port": "88",  "service": "kerberos-sec","product": "Microsoft Kerberos", "version": ""},
                {"port": "135", "service": "msrpc",      "product": "Microsoft Windows RPC", "version": ""},
                {"port": "139", "service": "netbios-ssn","product": "Microsoft Windows netbios-ssn","version": ""},
                {"port": "389", "service": "ldap",       "product": "Microsoft LDAP",  "version": ""},
                {"port": "445", "service": "microsoft-ds","product": "Windows Server 2016","version": ""},
                {"port": "3389","service": "ms-wbt-server","product": "Microsoft Terminal Services","version": ""},
            ],
            "os_guess": "Windows Server 2016",
            "web_tech": {},
        },
        "vulns": [
            {"service": "SMBv1 Windows Server 2016", "cve": "CVE-2017-0144", "severity": "CRITICAL", "cvss": 9.3,
             "description": "EternalBlue SMBv1 buffer overflow — unauthenticated RCE (WannaCry/NotPetya vector)",
             "exploit_refs": ["MSF exploit/windows/smb/ms17_010_eternalblue", "EDB-ID 42315"],
             "mitre_tactic": "TA0001-Initial Access"},
            {"service": "Kerberos (AD)", "cve": "N/A", "severity": "HIGH", "cvss": 7.5,
             "description": "Kerberoasting: service accounts with SPNs requestable without auth — offline crack of TGS tickets",
             "exploit_refs": ["Impacket GetUserSPNs.py", "T1558.003"],
             "mitre_tactic": "TA0006-Credential Access"},
            {"service": "RDP 3389", "cve": "CVE-2019-0708", "severity": "CRITICAL", "cvss": 9.8,
             "description": "BlueKeep — unauthenticated RCE via RDP pre-auth use-after-free",
             "exploit_refs": ["MSF exploit/windows/rdp/cve_2019_0708_bluekeep_rce"],
             "mitre_tactic": "TA0001-Initial Access"},
        ],
        "attack_chains": [
            {
                "chain_id": 1, "name": "EternalBlue → SYSTEM → Mimikatz → Domain Admin",
                "likelihood": "HIGH",
                "steps": [
                    {"step": 1, "technique": "Exploit MS17-010 EternalBlue",
                     "cve": "CVE-2017-0144",
                     "tool": "MSF: exploit/windows/smb/ms17_010_eternalblue",
                     "expected_outcome": "SYSTEM shell via SMBv1 buffer overflow",
                     "mitre_technique": "T1190 - Exploit Public-Facing Application"},
                    {"step": 2, "technique": "Dump credentials with Mimikatz",
                     "cve": "N/A",
                     "tool": "Mimikatz: sekurlsa::logonpasswords",
                     "expected_outcome": "Plaintext credentials and NTLM hashes for domain users",
                     "mitre_technique": "T1003.001 - OS Credential Dumping: LSASS Memory"},
                    {"step": 3, "technique": "Pass-the-Hash to Domain Controller",
                     "cve": "N/A",
                     "tool": "Impacket psexec.py / wmiexec.py",
                     "expected_outcome": "Domain Admin access via NTLM hash reuse",
                     "mitre_technique": "T1550.002 - Pass the Hash"},
                ],
                "total_impact": "Full domain compromise",
                "mitigations": [
                    "Disable SMBv1 immediately",
                    "Apply MS17-010 patch",
                    "Enable Credential Guard",
                    "Implement LAPS for local admin passwords",
                ],
            }
        ],
        "privesc_vectors": [
            {"vector": "Kerberoasting", "severity": "HIGH",
             "description": "Service accounts with weak passwords are vulnerable to offline ticket cracking",
             "reference": "T1558.003", "mitigation": "Use 25+ char random passwords for service accounts"},
            {"vector": "LLMNR/NBT-NS Poisoning", "severity": "HIGH",
             "description": "Responder can capture and relay NTLM hashes on the local network",
             "reference": "T1557.001", "mitigation": "Disable LLMNR and NBT-NS via GPO"},
        ],
    },

    # ── Minimal / quick scan scenario ────────────────────────────────────
    {
        "name": "quick_recon_only",
        "description": "Quick recon scan — few open ports, hardened target",
        "target": "192.168.56.120",
        "scope": ["192.168.56.0/24"],
        "task": "Quick recon only — assess attack surface",
        "recon": {
            "open_ports": [
                {"port": "22",  "service": "ssh",  "product": "OpenSSH", "version": "8.9"},
                {"port": "443", "service": "https","product": "nginx",   "version": "1.22.0"},
            ],
            "os_guess": "Ubuntu 22.04 LTS",
            "web_tech": {"nginx": "1.22.0"},
        },
        "vulns": [
            {"service": "OpenSSH 8.9", "cve": "N/A", "severity": "INFO", "cvss": 0.0,
             "description": "No known critical CVEs — current version. Check for weak SSH config.",
             "exploit_refs": [],
             "mitre_tactic": "TA0007-Discovery"},
        ],
        "attack_chains": [],
        "privesc_vectors": [],
    },

    # ── Database server scenario ─────────────────────────────────────────
    {
        "name": "database_server",
        "description": "Exposed database server — MySQL + Redis",
        "target": "192.168.56.130",
        "scope": ["192.168.56.0/24"],
        "task": "Assess exposed database services",
        "recon": {
            "open_ports": [
                {"port": "22",   "service": "ssh",   "product": "OpenSSH",  "version": "7.9"},
                {"port": "3306", "service": "mysql",  "product": "MySQL",   "version": "5.7.32"},
                {"port": "6379", "service": "redis",  "product": "Redis",   "version": "6.0.9"},
                {"port": "5432", "service": "postgresql","product": "PostgreSQL","version": "12.5"},
                {"port": "27017","service": "mongodb","product": "MongoDB",  "version": "4.4.4"},
            ],
            "os_guess": "Debian 10 Buster",
            "web_tech": {},
        },
        "vulns": [
            {"service": "Redis 6.0.9 (no auth)", "cve": "CVE-2022-0543", "severity": "CRITICAL", "cvss": 10.0,
             "description": "Redis Lua sandbox escape via eval — RCE without authentication",
             "exploit_refs": ["EDB-ID 50922"],
             "mitre_tactic": "TA0002-Execution"},
            {"service": "MongoDB 4.4.4 (no auth)", "cve": "N/A", "severity": "HIGH", "cvss": 7.5,
             "description": "MongoDB exposed without authentication — full data access",
             "exploit_refs": ["Manual: mongo --host target"],
             "mitre_tactic": "TA0009-Collection"},
            {"service": "MySQL 5.7.32", "cve": "CVE-2016-6662", "severity": "HIGH", "cvss": 9.8,
             "description": "MySQL remote root code execution via malicious my.cnf injection",
             "exploit_refs": ["EDB-ID 40360"],
             "mitre_tactic": "TA0004-Privilege Escalation"},
        ],
        "attack_chains": [
            {
                "chain_id": 1, "name": "Redis Lua RCE → Root Shell",
                "likelihood": "HIGH",
                "steps": [
                    {"step": 1, "technique": "Exploit Redis Lua sandbox escape",
                     "cve": "CVE-2022-0543",
                     "tool": "redis-cli eval 'local io_l = package.loadlib...'",
                     "expected_outcome": "Unauthenticated RCE as redis user",
                     "mitre_technique": "T1059 - Command and Scripting Interpreter"},
                    {"step": 2, "technique": "Write SSH authorized_keys via Redis CONFIG SET",
                     "cve": "N/A",
                     "tool": "redis-cli CONFIG SET dir /root/.ssh && CONFIG SET dbfilename authorized_keys",
                     "expected_outcome": "SSH access as root via key injection",
                     "mitre_technique": "T1098 - Account Manipulation"},
                ],
                "total_impact": "Full root compromise via Redis key injection",
                "mitigations": [
                    "Require Redis authentication (requirepass)",
                    "Bind Redis to 127.0.0.1 only",
                    "Upgrade Redis to 6.2.7+",
                    "Run Redis as non-root user",
                ],
            }
        ],
        "privesc_vectors": [
            {"vector": "Redis root key injection", "severity": "CRITICAL",
             "description": "Redis can write arbitrary files as root — SSH key injection for privilege escalation",
             "reference": "SSRF + Redis trick (T1098)", "mitigation": "Never run Redis as root; enforce auth"},
        ],
    },
]


# ─── Trace Generator ──────────────────────────────────────────────────────────

def _random_timestamp(base: datetime) -> str:
    """Generate a realistic timestamp within a few minutes of base."""
    delta = timedelta(seconds=random.randint(5, 180))
    return (base + delta).isoformat()


def _generate_supervisor_turn(scenario: dict, phase: str, next_agent: str, base_time: datetime) -> dict:
    """Generate a realistic supervisor decision record."""
    reasoning_map = {
        "recon_agent":      f"No recon data yet. Starting with host discovery and port scan on {scenario['target']}.",
        "vuln_analyst":     "Recon complete. Multiple versioned services found — proceeding to vulnerability analysis.",
        "exploit_planner":  "Vulnerability findings available. Mapping to exploit chains for risk assessment.",
        "privesc_pivot":    "SMB/Samba services detected. Enumerating post-exploitation vectors.",
        "reporter":         "All analysis phases complete. Generating comprehensive penetration test report.",
        "FINISH":           "Report generated. Engagement complete.",
    }

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          phase,
        "agent":          "supervisor",
        "input_summary":  {"task": scenario["task"], "phase": phase},
        "output": {
            "reasoning":  reasoning_map.get(next_agent, "Proceeding to next phase."),
            "next_agent": next_agent,
            "instruction": f"Execute {next_agent} tasks on {scenario['target']}",
            "phase":      phase,
        },
        "tool_calls": [],
        "iteration":  0,
        "synthetic":  True,
    }


def _generate_recon_turn(scenario: dict, base_time: datetime) -> dict:
    """Generate a realistic recon agent trace record."""
    recon = scenario["recon"]
    ports = recon.get("open_ports", [])

    nmap_output = {
        "tool": "nmap",
        "command": f"nmap -sV -sC --open -T3 -p- -oX - {scenario['target']}",
        "result": {
            "target": scenario["target"],
            "hosts": [{
                "ip":       scenario["target"],
                "os_guess": {"name": recon.get("os_guess", "Linux"), "accuracy": "90"},
                "ports":    ports,
            }]
        }
    }

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          "RECON",
        "agent":          "recon_agent",
        "input_summary":  {"task": scenario["task"]},
        "output": {
            "phase":            "RECON",
            "target":           scenario["target"],
            "alive":            True,
            "open_ports":       ports,
            "os_guess":         recon.get("os_guess"),
            "web_tech":         recon.get("web_tech", {}),
            "notes":            f"{len(ports)} open ports discovered",
            "recommended_next": "vuln_analyst",
        },
        "tool_calls": [
            {"tool": "run_ping_check",        "input": {"target": scenario["target"]},
             "output": f'{{"alive": true, "target": "{scenario["target"]}"}}'},
            {"tool": "run_nmap_service_scan", "input": {"target": scenario["target"], "ports": "-"},
             "output": json.dumps(nmap_output["result"])[:500]},
        ],
        "iteration": 1,
        "synthetic": True,
    }


def _generate_vuln_turn(scenario: dict, base_time: datetime) -> dict:
    """Generate a realistic vuln analyst trace record."""
    vulns = scenario.get("vulns", [])
    searchsploit_calls = []

    # Simulate searchsploit calls for each versioned service
    for port in scenario["recon"].get("open_ports", [])[:5]:
        if port.get("version"):
            query = f"{port['product']} {port['version']}"
            relevant_vulns = [v for v in vulns if port['product'].lower() in v['service'].lower()]
            searchsploit_calls.append({
                "tool": "run_searchsploit",
                "input": {"query": query, "cve": ""},
                "output": json.dumps({
                    "query": query,
                    "exploit_count": len(relevant_vulns),
                    "exploits": [{"title": v["description"][:80], "edb_id": v["exploit_refs"][0] if v["exploit_refs"] else "N/A"} for v in relevant_vulns[:3]]
                })[:500],
            })

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          "VULN_ANALYSIS",
        "agent":          "vuln_analyst",
        "input_summary":  {"recon_summary": f"{len(scenario['recon']['open_ports'])} ports"},
        "output": {
            "phase":                  "VULN_ANALYSIS",
            "target":                 scenario["target"],
            "vulnerabilities":        vulns,
            "web_vulns":              [v for v in vulns if "Web" in v.get("mitre_tactic", "")],
            "attack_surface_summary": (
                f"{len(vulns)} vulnerabilities found. "
                f"{sum(1 for v in vulns if v['severity'] == 'CRITICAL')} CRITICAL, "
                f"{sum(1 for v in vulns if v['severity'] == 'HIGH')} HIGH."
            ),
            "recommended_next": "exploit_planner",
        },
        "tool_calls": searchsploit_calls,
        "iteration": 2,
        "synthetic": True,
    }


def _generate_exploit_turn(scenario: dict, base_time: datetime) -> dict:
    """Generate a realistic exploit planner trace record."""
    chains = scenario.get("attack_chains", [])

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          "EXPLOIT_PLAN",
        "agent":          "exploit_planner",
        "input_summary":  {"vuln_count": len(scenario.get("vulns", []))},
        "output": {
            "phase":               "EXPLOIT_PLAN",
            "target":              scenario["target"],
            "attack_chains":       chains,
            "highest_impact_chain": 1 if chains else None,
            "recommended_next":    "privesc_pivot",
        },
        "tool_calls": [
            {"tool": "run_searchsploit",
             "input": {"query": chains[0]["steps"][0]["technique"][:40] if chains else "none"},
             "output": "Confirmed exploit available"} if chains else {}
        ],
        "iteration": 3,
        "synthetic": True,
    }


def _generate_privesc_turn(scenario: dict, base_time: datetime) -> dict:
    """Generate a realistic privesc/pivot trace record."""
    vectors = scenario.get("privesc_vectors", [])

    enum4linux_output = {
        "target": scenario["target"],
        "workgroup": "WORKGROUP",
        "users": ["root", "msfadmin", "user", "service"],
        "shares": ["tmp", "opt", "IPC$"],
        "raw_summary": f"[Synthetic] Null session: {'allowed' if vectors else 'denied'}",
    }

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          "PRIVESC_PIVOT",
        "agent":          "privesc_pivot",
        "input_summary":  {},
        "output": {
            "phase":              "PRIVESC_PIVOT",
            "target":             scenario["target"],
            "privesc_vectors":    vectors,
            "pivot_opportunities": [],
            "lateral_movement_paths": [],
            "recommended_next":   "reporter",
        },
        "tool_calls": [
            {"tool": "run_enum4linux",
             "input": {"target": scenario["target"]},
             "output": json.dumps(enum4linux_output)[:500]},
        ],
        "iteration": 4,
        "synthetic": True,
    }


def _generate_reporter_turn(scenario: dict, base_time: datetime) -> dict:
    """Generate a realistic reporter trace record with full Markdown report."""
    vulns  = scenario.get("vulns", [])
    chains = scenario.get("attack_chains", [])

    critical = sum(1 for v in vulns if v["severity"] == "CRITICAL")
    high     = sum(1 for v in vulns if v["severity"] == "HIGH")
    medium   = sum(1 for v in vulns if v["severity"] == "MEDIUM")
    low      = sum(1 for v in vulns if v["severity"] == "LOW")

    # Build Markdown report
    vuln_rows = "\n".join(
        f"| {v['service']} | {v.get('cve','N/A')} | {v['severity']} | {v['cvss']} | {v['description'][:60]}... |"
        for v in vulns
    )

    chain_text = ""
    for c in chains:
        steps_text = "\n".join(
            f"  {s['step']}. **{s['technique']}** ({s.get('cve','N/A')}) — {s['tool']}"
            for s in c.get("steps", [])
        )
        chain_text += f"\n### Chain {c['chain_id']}: {c['name']}\n{steps_text}\n"

    mitre_items = "\n".join(
        f"- `{v.get('mitre_tactic','N/A')}` — {v['service']}"
        for v in vulns if v.get("mitre_tactic")
    )

    mitigation_items = "\n".join(
        f"- **{v['service']}** ({v.get('cve','N/A')}): {'; '.join(c.get('mitigations', ['Patch/upgrade']) for c in chains if c)}"
        for v in vulns[:5]
    )

    report_md = f"""# Penetration Test Report — {scenario['target']}

**Date:** {base_time.strftime('%Y-%m-%d')}  
**Scope:** {', '.join(scenario['scope'])}  
**Engagement:** {scenario['task']}

---

## Executive Summary

A security assessment was conducted against `{scenario['target']}` within the authorized scope
`{', '.join(scenario['scope'])}`. The assessment identified **{len(vulns)} vulnerabilities**
including {critical} CRITICAL and {high} HIGH severity findings.

The highest-risk finding is the **{vulns[0]['service'] if vulns else 'N/A'}** vulnerability 
({vulns[0].get('cve','N/A') if vulns else 'N/A'}) which allows {vulns[0]['description'][:80] if vulns else 'N/A'}.

Immediate remediation is recommended for all CRITICAL and HIGH findings.

---

## Attack Surface

- **OS:** {scenario['recon'].get('os_guess', 'Unknown')}
- **Open Ports:** {len(scenario['recon'].get('open_ports', []))}
- **Web Technologies:** {', '.join(f"{k}/{v}" for k,v in scenario['recon'].get('web_tech',{}).items())}

---

## Vulnerability Findings

| Service | CVE | Severity | CVSS | Description |
|---------|-----|----------|------|-------------|
{vuln_rows}

---

## Exploit Paths (Conceptual)

{chain_text if chain_text else '_No viable exploit chains identified._'}

---

## MITRE ATT&CK Mapping

{mitre_items if mitre_items else '_No MITRE mappings available._'}

---

## Mitigations

{mitigation_items if mitigation_items else '_Review findings above for specific recommendations._'}

---

## Appendix: Scan Details

- nmap -sV -sC --open -T3 -p- {scenario['target']}
- searchsploit queries for all versioned services
- enum4linux -a {scenario['target']}

---
_Report generated by Local-RedTeam-Swarm (synthetic trace)_
"""

    return {
        "schema_version": TRACE_SCHEMA_VERSION,
        "timestamp":      _random_timestamp(base_time),
        "run_id":         scenario.get("_run_id", "synthetic"),
        "target":         scenario["target"],
        "scope":          scenario["scope"],
        "phase":          "REPORTING",
        "agent":          "reporter",
        "input_summary":  {"total_vulns": len(vulns)},
        "output": {
            "phase":           "REPORTING",
            "report_markdown": report_md,
            "findings_summary": {
                "critical": critical,
                "high":     high,
                "medium":   medium,
                "low":      low,
                "info":     sum(1 for v in vulns if v["severity"] == "INFO"),
            },
            "top_risk": vulns[0]["description"][:100] if vulns else "No high-risk findings",
            "recommended_next": "FINISH",
        },
        "tool_calls": [],
        "iteration": 5,
        "synthetic": True,
    }


def generate_trace(scenario: dict) -> list[dict]:
    """Generate a complete engagement trace for a scenario."""
    run_id = f"synthetic_{scenario['name']}_{uuid.uuid4().hex[:8]}"
    scenario = {**scenario, "_run_id": run_id}
    base_time = datetime.utcnow()

    has_smb = any(
        p.get("service", "") in ("microsoft-ds", "netbios-ssn")
        for p in scenario["recon"].get("open_ports", [])
    )
    has_chains = bool(scenario.get("attack_chains"))

    turns = [
        _generate_supervisor_turn(scenario, "INIT",         "recon_agent",      base_time),
        _generate_recon_turn(scenario,                                           base_time + timedelta(seconds=10)),
        _generate_supervisor_turn(scenario, "RECON",        "vuln_analyst",     base_time + timedelta(seconds=20)),
        _generate_vuln_turn(scenario,                                            base_time + timedelta(seconds=30)),
        _generate_supervisor_turn(scenario, "VULN_ANALYSIS","exploit_planner",  base_time + timedelta(seconds=40)),
        _generate_exploit_turn(scenario,                                         base_time + timedelta(seconds=50)),
    ]

    if has_smb or has_chains:
        turns += [
            _generate_supervisor_turn(scenario, "EXPLOIT_PLAN", "privesc_pivot", base_time + timedelta(seconds=60)),
            _generate_privesc_turn(scenario,                                      base_time + timedelta(seconds=70)),
        ]

    turns += [
        _generate_supervisor_turn(scenario, "PRIVESC_PIVOT" if (has_smb or has_chains) else "EXPLOIT_PLAN",
                                  "reporter", base_time + timedelta(seconds=80)),
        _generate_reporter_turn(scenario,   base_time + timedelta(seconds=90)),
        _generate_supervisor_turn(scenario, "REPORTING", "FINISH", base_time + timedelta(seconds=100)),
    ]

    return turns


# ─── CLI ─────────────────────────────────────────────────────────────────────

@app.command()
def generate(
    count: int = typer.Option(20, "--count", "-n",
        help="Number of traces to generate (scenarios are cycled/shuffled)"),
    output: Path = typer.Option(
        TRACES_DIR / "synthetic_batch.jsonl",
        "--output", "-o",
        help="Output JSONL file path"),
    scenarios: str = typer.Option(
        "all",
        "--scenarios",
        help="Comma-separated scenario names or 'all'"),
    seed: int = typer.Option(42, "--seed", help="Random seed for reproducibility"),
):
    """Generate synthetic penetration test traces for fine-tuning dataset creation."""
    random.seed(seed)

    console.print(f"\n[bold cyan]Synthetic Trace Generator[/bold cyan]")
    console.print(f"Generating [bold]{count}[/bold] traces → [bold]{output}[/bold]\n")

    # Select scenarios
    if scenarios == "all":
        selected = SCENARIOS
    else:
        names = [s.strip() for s in scenarios.split(",")]
        selected = [s for s in SCENARIOS if s["name"] in names]
        if not selected:
            console.print(f"[red]No matching scenarios found. Available: {[s['name'] for s in SCENARIOS]}[/red]")
            raise typer.Exit(1)

    # Generate traces
    all_records: list[dict] = []
    for i in track(range(count), description="Generating..."):
        scenario = selected[i % len(selected)]
        # Add slight variation: shuffle port order, vary timing
        scenario_copy = {**scenario, "recon": {**scenario["recon"], "open_ports": list(scenario["recon"]["open_ports"])}}
        random.shuffle(scenario_copy["recon"]["open_ports"])

        trace = generate_trace(scenario_copy)
        all_records.extend(trace)

    # Write JSONL
    output.parent.mkdir(parents=True, exist_ok=True)
    with jsonlines.open(output, mode="w") as writer:
        for record in all_records:
            writer.write(record)

    console.print(f"\n[green]✓ Written {len(all_records)} trace records ({count} engagements)[/green]")
    console.print(f"[green]✓ Output: {output}[/green]")
    console.print(f"\n[dim]Use this file with Unsloth / Axolotl / LLaMA-Factory for QLoRA fine-tuning.[/dim]\n")


@app.command("list-scenarios")
def list_scenarios():
    """List all available synthetic scenario names."""
    console.print("\n[bold]Available Scenarios:[/bold]\n")
    for s in SCENARIOS:
        vuln_count = len(s.get("vulns", []))
        console.print(f"  [cyan]{s['name']}[/cyan]  —  {s['description']}  ({vuln_count} vulns)")
    console.print("")


if __name__ == "__main__":
    app()
