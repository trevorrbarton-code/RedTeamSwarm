"""
tools.py — Safe Kali Linux Tool Wrappers (Pentest + CTF)
=========================================================
All tool invocations:
  • Sanitize inputs (no shell injection, shell=False always)
  • Enforce timeouts
  • Validate target is in scope (IP/CIDR for pentest, hostname list for CTF)
  • Return structured output dicts
  • Never use shell=True
"""

import json
import re
import shlex
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any

from langchain_core.tools import tool

from config import (
    SCOPE_NETWORKS,
    EXCLUDED_HOSTS,
    TOOL_DEFS,
    CTF_MODE,
    CTF_SCOPE_HOSTS,
    CTF_FILES_DIR,
)


# ─── Shared Utilities ────────────────────────────────────────────────────────

def _check_tool_available(tool_name: str) -> bool:
    configured = TOOL_DEFS.get(tool_name, {}).get("path", tool_name)
    return shutil.which(configured) is not None or shutil.which(tool_name) is not None


def _get_tool_path(tool_name: str) -> str:
    configured = TOOL_DEFS.get(tool_name, {}).get("path", tool_name)
    if shutil.which(configured):
        return configured
    fallback = shutil.which(tool_name)
    if fallback:
        return fallback
    raise FileNotFoundError(
        f"Tool '{tool_name}' not found. Install: sudo apt-get install {tool_name}"
    )


def _sanitize_target(target: str) -> str:
    """Allowlist: IPv4, CIDR, hostname, host:port. Rejects shell metacharacters."""
    if not re.match(r'^[a-zA-Z0-9.\-/:_]+$', target):
        raise ValueError(f"Target '{target}' contains disallowed characters.")
    return target


def _sanitize_filepath(path: str) -> str:
    """Restrict file paths to CTF_FILES_DIR and /tmp for safety."""
    p = Path(path).resolve()
    allowed_roots = [CTF_FILES_DIR.resolve(), Path("/tmp").resolve()]
    for root in allowed_roots:
        try:
            p.relative_to(root)
            return str(p)
        except ValueError:
            continue
    raise ValueError(
        f"File path '{path}' is outside allowed directories "
        f"({CTF_FILES_DIR}, /tmp). Move your file there first."
    )


def _validate_in_scope(target: str) -> bool:
    """
    Scope check: in CTF mode checks CTF_SCOPE_HOSTS list (hostname / IP / host:port).
    In pentest mode checks SCOPE_NETWORKS CIDR list.
    """
    import ipaddress

    # Strip port if present (host:port)
    host = target.split(":")[0] if ":" in target and not target.count(":") > 1 else target
    host = host.split("/")[0]  # strip CIDR for single-host check

    if host in EXCLUDED_HOSTS:
        return False

    # CTF mode: check against hostname/IP allowlist
    if CTF_MODE:
        if not CTF_SCOPE_HOSTS:
            # If CTF mode active but no hosts defined, allow all (CTF platform context)
            return True
        for allowed in CTF_SCOPE_HOSTS:
            allowed_host = allowed.split(":")[0]
            if host == allowed_host or target == allowed:
                return True
        return False

    # Pentest mode: IP/CIDR check
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        # Hostname — allow if not in excluded list (DNS resolves externally)
        return True

    for network_str in SCOPE_NETWORKS:
        try:
            if target_ip in ipaddress.ip_network(network_str, strict=False):
                return True
        except ValueError:
            continue

    return False


def _run_command(cmd: list[str], timeout: int = 120, tool_name: str = "unknown") -> dict[str, Any]:
    """Execute a command — NO shell=True. Returns structured result dict."""
    result: dict[str, Any] = {
        "tool":       tool_name,
        "command":    " ".join(cmd),
        "returncode": None,
        "stdout":     "",
        "stderr":     "",
        "error":      None,
        "timestamp":  datetime.utcnow().isoformat(),
        "timed_out":  False,
    }
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        result["returncode"] = proc.returncode
        result["stdout"]     = proc.stdout.strip()
        result["stderr"]     = proc.stderr.strip()
    except subprocess.TimeoutExpired:
        result["timed_out"] = True
        result["error"]     = f"Timed out after {timeout}s"
    except FileNotFoundError as e:
        result["error"] = str(e)
    except Exception as e:  # noqa: BLE001
        result["error"] = f"Unexpected error: {e}"
    return result


def _scope_check(target: str, tool_name: str) -> str | None:
    """Returns error JSON string if target fails scope/sanitize check, else None."""
    try:
        clean = _sanitize_target(target)
    except ValueError as e:
        return json.dumps({"error": str(e), "tool": tool_name})
    if not _validate_in_scope(clean):
        mode = "CTF_SCOPE_HOSTS" if CTF_MODE else f"SCOPE_NETWORKS {SCOPE_NETWORKS}"
        return json.dumps({
            "error": f"TARGET OUT OF SCOPE: '{clean}' not in {mode}. "
                     "Ensure authorization and update config.py.",
            "tool": tool_name,
        })
    return None


# ─── Pentest Tools ────────────────────────────────────────────────────────────

@tool
def run_ping_check(target: str) -> str:
    """ICMP reachability check. Args: target (IP or hostname, must be in scope)."""
    err = _scope_check(target, "run_ping_check")
    if err:
        return err
    cmd = ["/bin/ping", "-c", "3", "-W", "2", target]
    raw = _run_command(cmd, timeout=15, tool_name="ping")
    return json.dumps({"target": target, "alive": raw["returncode"] == 0,
                       "output": raw["stdout"], "error": raw.get("error")})


@tool
def run_nmap_service_scan(target: str, ports: str = "-") -> str:
    """
    nmap service/version + default scripts scan.
    Args: target (IP/CIDR in scope), ports (e.g. '22,80,443' or '-' for all).
    """
    err = _scope_check(target, "run_nmap_service_scan")
    if err:
        return err
    if not _check_tool_available("nmap"):
        return json.dumps({"error": "nmap not found. sudo apt-get install nmap"})
    cmd = [_get_tool_path("nmap"), "-sV", "-sC", "--open", "-T3",
           "-p", ports or "-", "-oX", "-", target]
    raw = _run_command(cmd, timeout=TOOL_DEFS["nmap"]["timeout_seconds"], tool_name="nmap")
    if raw.get("error"):
        return json.dumps({"error": raw["error"], "command": raw["command"]})
    parsed = _parse_nmap_xml(raw["stdout"], target)
    parsed["raw_command"] = raw["command"]
    return json.dumps(parsed, indent=2)


@tool
def run_nmap_os_detect(target: str) -> str:
    """nmap OS fingerprinting. Args: target (single IP in scope)."""
    err = _scope_check(target, "run_nmap_os_detect")
    if err:
        return err
    if not _check_tool_available("nmap"):
        return json.dumps({"error": "nmap not found."})
    import os as _os
    extra = ["-O", "--osscan-guess"] if _os.geteuid() == 0 else ["-A"]
    cmd = [_get_tool_path("nmap"), *extra, "-T3", "--open", "-oX", "-", target]
    raw = _run_command(cmd, timeout=120, tool_name="nmap-os")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    return json.dumps(_parse_nmap_xml(raw["stdout"], target), indent=2)


def _parse_nmap_xml(xml_output: str, target: str) -> dict:
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(xml_output)
    except Exception:
        return {"target": target, "raw_output": xml_output[:4000], "parse_error": True}

    findings: dict[str, Any] = {"target": target, "hosts": []}
    for host in root.findall("host"):
        h: dict[str, Any] = {"ports": [], "os_guess": None}
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                h["ip"] = addr.get("addr")
        os_elem = host.find("os")
        if os_elem is not None:
            ms = os_elem.findall("osmatch")
            if ms:
                h["os_guess"] = {"name": ms[0].get("name"), "accuracy": ms[0].get("accuracy")}
        ports_elem = host.find("ports")
        if ports_elem is not None:
            for port in ports_elem.findall("port"):
                state = port.find("state")
                if state is None or state.get("state") != "open":
                    continue
                svc = port.find("service")
                pd = {
                    "port":     port.get("portid"),
                    "protocol": port.get("protocol"),
                    "state":    "open",
                    "service":  svc.get("name", "unknown") if svc is not None else "unknown",
                    "product":  svc.get("product", "")     if svc is not None else "",
                    "version":  svc.get("version", "")     if svc is not None else "",
                    "scripts":  [],
                }
                for script in port.findall("script"):
                    pd["scripts"].append({
                        "id": script.get("id"),
                        "output": script.get("output", "")[:500],
                    })
                h["ports"].append(pd)
        findings["hosts"].append(h)
    return findings


@tool
def run_searchsploit(query: str, cve: str = "") -> str:
    """
    Search Exploit-DB for known exploits.
    Args: query (service name e.g. 'vsftpd 2.3.4'), cve (optional CVE ID).
    """
    if not _check_tool_available("searchsploit"):
        return json.dumps({"error": "searchsploit not found. sudo apt-get install exploitdb"})
    search_term = f"{query} {cve}".strip()
    if not re.match(r'^[a-zA-Z0-9 .\-_/]+$', search_term):
        return json.dumps({"error": "Query contains disallowed characters."})
    cmd = [_get_tool_path("searchsploit"), "--json", search_term]
    raw = _run_command(cmd, timeout=30, tool_name="searchsploit")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    try:
        data = json.loads(raw["stdout"])
        exploits = data.get("RESULTS_EXPLOIT", [])
        return json.dumps({
            "query": search_term,
            "exploit_count": len(exploits),
            "exploits": [
                {"title": e.get("Title"), "type": e.get("Type"),
                 "platform": e.get("Platform"), "path": e.get("Path"),
                 "edb_id": e.get("EDB-ID")}
                for e in exploits[:20]
            ],
        }, indent=2)
    except (json.JSONDecodeError, KeyError):
        return json.dumps({"query": search_term, "raw_output": raw["stdout"][:3000]})


@tool
def run_nuclei_scan(target: str, severity: str = "medium,high,critical") -> str:
    """
    Nuclei web vulnerability scan.
    Args: target (URL or IP in scope), severity (comma-separated: info/low/medium/high/critical).
    """
    host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_nuclei_scan")
    if err:
        return err
    if not _check_tool_available("nuclei"):
        return json.dumps({"error": "nuclei not found. sudo apt-get install nuclei"})
    allowed_severities = {"info", "low", "medium", "high", "critical"}
    if not all(s.strip() in allowed_severities for s in severity.split(",")):
        return json.dumps({"error": f"Invalid severity: {severity}"})
    url = target if target.startswith("http") else f"http://{target}"
    cmd = [_get_tool_path("nuclei"), "-u", url, "-severity", severity,
           "-silent", "-json", "-no-interactsh", "-timeout", "10", "-retries", "1"]
    raw = _run_command(cmd, timeout=TOOL_DEFS["nuclei"]["timeout_seconds"], tool_name="nuclei")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    findings = []
    for line in raw["stdout"].splitlines():
        try:
            findings.append(json.loads(line.strip()))
        except json.JSONDecodeError:
            continue
    simplified = [
        {"template_id": f.get("template-id"), "name": f.get("info", {}).get("name"),
         "severity": f.get("info", {}).get("severity"),
         "description": f.get("info", {}).get("description", "")[:300],
         "matched_at": f.get("matched-at"),
         "cve_ids": f.get("info", {}).get("classification", {}).get("cve-id", [])}
        for f in findings
    ]
    return json.dumps({"target": url, "finding_count": len(simplified), "findings": simplified}, indent=2)


@tool
def run_whatweb(target: str) -> str:
    """Web technology fingerprinting. Args: target (URL or IP in scope)."""
    host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_whatweb")
    if err:
        return err
    if not _check_tool_available("whatweb"):
        return json.dumps({"error": "whatweb not found. sudo apt-get install whatweb"})
    url = target if target.startswith("http") else f"http://{target}"
    cmd = [_get_tool_path("whatweb"), "-a", "3", "--log-json=-", url]
    raw = _run_command(cmd, timeout=60, tool_name="whatweb")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    try:
        data = json.loads(raw["stdout"])
        plugins = data[0].get("plugins", {}) if isinstance(data, list) else {}
        return json.dumps({
            "target": url,
            "technologies": list(plugins.keys()),
            "details": {k: v.get("string", v.get("version", "")) or ""
                        for k, v in plugins.items() if k not in ("Title", "IP", "Country")},
        }, indent=2)
    except Exception:
        return json.dumps({"target": url, "raw_output": raw["stdout"][:2000]})


@tool
def run_enum4linux(target: str) -> str:
    """SMB/Samba enumeration (users, shares, OS info). Args: target (IP in scope)."""
    err = _scope_check(target, "run_enum4linux")
    if err:
        return err
    if not _check_tool_available("enum4linux"):
        return json.dumps({"error": "enum4linux not found. sudo apt-get install enum4linux"})
    cmd = [_get_tool_path("enum4linux"), "-a", target]
    raw = _run_command(cmd, timeout=120, tool_name="enum4linux")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    output = raw["stdout"]
    findings: dict[str, Any] = {
        "target": target, "workgroup": None,
        "os_info": None, "users": [], "shares": [], "password_policy": [],
    }
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Workgroup:"):
            findings["workgroup"] = line.split(":", 1)[1].strip()
        elif "OS=" in line and "LanManager=" in line:
            findings["os_info"] = line
        elif line.startswith("user:"):
            findings["users"].append(line)
        elif "Disk" in line and "$" not in line and "IPC" not in line:
            findings["shares"].append(line)
        elif "Password" in line and "Minimum" in line:
            findings["password_policy"].append(line)
    findings["raw_summary"] = output[:3000]
    return json.dumps(findings, indent=2)


# ─── Web CTF Tools ────────────────────────────────────────────────────────────

@tool
def run_gobuster(target: str, wordlist: str = "", extensions: str = "") -> str:
    """
    Directory/file brute-forcing with gobuster.
    Args:
      target    — Base URL (e.g. http://ctf.local:8080, must be in scope)
      wordlist  — Path to wordlist (defaults to dirb/common.txt)
      extensions — Comma-separated extensions to test, e.g. 'php,txt,html'
    """
    host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_gobuster")
    if err:
        return err
    if not _check_tool_available("gobuster"):
        return json.dumps({"error": "gobuster not found. sudo apt-get install gobuster"})
    wl = wordlist or TOOL_DEFS["gobuster"]["wordlist_default"]
    if not Path(wl).exists():
        return json.dumps({"error": f"Wordlist not found: {wl}. Install: sudo apt-get install wordlists"})
    url = target if target.startswith("http") else f"http://{target}"
    cmd = [_get_tool_path("gobuster"), "dir", "-u", url, "-w", wl, "-q", "--no-error"]
    if extensions:
        if not re.match(r'^[a-zA-Z0-9,]+$', extensions):
            return json.dumps({"error": "Extensions must be alphanumeric comma-separated."})
        cmd += ["-x", extensions]
    raw = _run_command(cmd, timeout=TOOL_DEFS["gobuster"]["timeout_seconds"], tool_name="gobuster")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Parse gobuster text output
    hits = []
    for line in raw["stdout"].splitlines():
        if line.startswith("/") or "(Status:" in line:
            hits.append(line.strip())
    return json.dumps({"target": url, "paths_found": len(hits), "results": hits[:100]}, indent=2)


@tool
def run_ffuf(target: str, wordlist: str = "", param: str = "FUZZ",
             filters: str = "") -> str:
    """
    Fast web fuzzer — directory, parameter, or vhost discovery.
    Args:
      target   — URL with FUZZ placeholder, e.g. http://ctf.local/FUZZ (must be in scope)
      wordlist — Path to wordlist (defaults to dirb/common.txt)
      param    — Fuzzing keyword (default FUZZ)
      filters  — Optional ffuf filter string, e.g. '-fc 404' (status code filter)
    """
    host_raw = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host_raw, "run_ffuf")
    if err:
        return err
    if not _check_tool_available("ffuf"):
        return json.dumps({"error": "ffuf not found. sudo apt-get install ffuf"})
    wl = wordlist or TOOL_DEFS["ffuf"]["wordlist_default"]
    if not Path(wl).exists():
        return json.dumps({"error": f"Wordlist not found: {wl}"})
    cmd = [_get_tool_path("ffuf"), "-u", target, "-w", f"{wl}:{param}",
           "-silent", "-o", "/tmp/ffuf_out.json", "-of", "json"]
    if filters:
        # Safe: only allow -fc/-fl/-fw/-fs prefixed flag patterns
        if not re.match(r'^-f[clws] [0-9,]+$', filters.strip()):
            return json.dumps({"error": "filters must be like '-fc 404' or '-fs 0'"})
        cmd += filters.split()
    raw = _run_command(cmd, timeout=TOOL_DEFS["ffuf"]["timeout_seconds"], tool_name="ffuf")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Parse JSON output file
    try:
        out_path = Path("/tmp/ffuf_out.json")
        if out_path.exists():
            data = json.loads(out_path.read_text())
            results = data.get("results", [])
            return json.dumps({
                "target": target,
                "hits": len(results),
                "results": [
                    {"url": r.get("url"), "status": r.get("status"),
                     "length": r.get("length"), "words": r.get("words")}
                    for r in results[:50]
                ],
            }, indent=2)
    except Exception:
        pass
    return json.dumps({"target": target, "raw_output": raw["stdout"][:3000]})


@tool
def run_nikto(target: str) -> str:
    """
    Nikto web server vulnerability scan.
    Args: target — URL or IP:port (must be in scope).
    """
    host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_nikto")
    if err:
        return err
    if not _check_tool_available("nikto"):
        return json.dumps({"error": "nikto not found. sudo apt-get install nikto"})
    url = target if target.startswith("http") else f"http://{target}"
    out_path = "/tmp/nikto_out.json"
    cmd = [_get_tool_path("nikto"), "-h", url, "-Format", "json",
           "-output", out_path, "-nointeractive"]
    raw = _run_command(cmd, timeout=TOOL_DEFS["nikto"]["timeout_seconds"], tool_name="nikto")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    try:
        data = json.loads(Path(out_path).read_text())
        vulns = data.get("vulnerabilities", [])
        return json.dumps({
            "target": url,
            "finding_count": len(vulns),
            "findings": [
                {"id": v.get("id"), "osvdb": v.get("OSVDB"),
                 "url": v.get("url"), "msg": v.get("msg")}
                for v in vulns[:50]
            ],
        }, indent=2)
    except Exception:
        return json.dumps({"target": url, "raw_output": raw["stdout"][:3000]})


@tool
def run_sqlmap(target_url: str, data: str = "", cookie: str = "",
               level: int = 2, risk: int = 1) -> str:
    """
    SQLMap automated SQL injection scan.
    IMPORTANT: only use against in-scope targets with explicit permission.
    Args:
      target_url — Full URL including parameter, e.g. http://ctf.local/login.php?id=1
      data       — POST data string, e.g. 'user=admin&pass=test'
      cookie     — Session cookie string
      level      — 1-5 (default 2)
      risk       — 1-3 (default 1, use 1 for safe testing)
    """
    host = target_url.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_sqlmap")
    if err:
        return err
    if not _check_tool_available("sqlmap"):
        return json.dumps({"error": "sqlmap not found. sudo apt-get install sqlmap"})
    # Validate level/risk bounds
    level = max(1, min(5, int(level)))
    risk  = max(1, min(3, int(risk)))
    out_dir = "/tmp/sqlmap_out"
    cmd = [_get_tool_path("sqlmap"), "-u", target_url, "--batch",
           f"--level={level}", f"--risk={risk}",
           "--output-dir", out_dir, "--forms", "--smart"]
    if data:
        cmd += ["--data", data]
    if cookie:
        # Sanitize cookie — no newlines
        safe_cookie = cookie.replace("\n", "").replace("\r", "")[:500]
        cmd += ["--cookie", safe_cookie]
    raw = _run_command(cmd, timeout=TOOL_DEFS["sqlmap"]["timeout_seconds"], tool_name="sqlmap")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Parse stdout for key findings
    stdout = raw["stdout"]
    findings = {
        "target": target_url,
        "injectable": "injectable" in stdout.lower() or "parameter" in stdout.lower(),
        "dbms": None,
        "parameters": [],
        "tables": [],
        "raw_summary": stdout[-3000:] if len(stdout) > 3000 else stdout,
    }
    for line in stdout.splitlines():
        if "DBMS:" in line or "back-end DBMS" in line.lower():
            findings["dbms"] = line.strip()
        if "Parameter:" in line:
            findings["parameters"].append(line.strip())
        if "[INFO] fetching tables" in line or "Database:" in line:
            findings["tables"].append(line.strip())
    return json.dumps(findings, indent=2)


@tool
def run_curl_probe(target_url: str, method: str = "GET", headers: str = "",
                   body: str = "", follow_redirects: bool = True) -> str:
    """
    HTTP probe with curl — useful for manual web exploit steps.
    Args:
      target_url       — Full URL (must be in scope)
      method           — HTTP method: GET, POST, PUT, DELETE, OPTIONS, HEAD
      headers          — Newline-separated 'Key: Value' headers
      body             — Request body (for POST/PUT)
      follow_redirects — Whether to follow 3xx redirects
    """
    host = target_url.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
    err = _scope_check(host, "run_curl_probe")
    if err:
        return err
    if not _check_tool_available("curl"):
        return json.dumps({"error": "curl not found."})
    allowed_methods = {"GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD", "PATCH"}
    if method.upper() not in allowed_methods:
        return json.dumps({"error": f"Method '{method}' not allowed."})
    cmd = [_get_tool_path("curl"), "-sk", "--max-time", "15",
           "-X", method.upper(),
           "-w", "\n---HTTP_CODE:%{http_code}---",
           "--dump-header", "/tmp/curl_headers.txt"]
    if follow_redirects:
        cmd.append("-L")
    # Parse and add headers
    if headers:
        for hdr_line in headers.splitlines():
            hdr_line = hdr_line.strip()
            if ":" not in hdr_line:
                continue
            if not re.match(r'^[a-zA-Z0-9\-]+: .{0,500}$', hdr_line):
                return json.dumps({"error": f"Invalid header format: {hdr_line}"})
            cmd += ["-H", hdr_line]
    if body:
        cmd += ["--data", body[:4096]]
    cmd.append(target_url)
    raw = _run_command(cmd, timeout=20, tool_name="curl")
    # Parse HTTP code from output
    http_code = None
    response_body = raw["stdout"]
    code_match = re.search(r'---HTTP_CODE:(\d+)---', response_body)
    if code_match:
        http_code = int(code_match.group(1))
        response_body = response_body[:code_match.start()]
    # Read response headers
    resp_headers = ""
    try:
        resp_headers = Path("/tmp/curl_headers.txt").read_text()
    except Exception:
        pass
    return json.dumps({
        "target": target_url, "method": method.upper(),
        "http_code": http_code,
        "response_headers": resp_headers[:1000],
        "response_body": response_body[:4000],
        "error": raw.get("error"),
    }, indent=2)


# ─── Password / Credential Tools ─────────────────────────────────────────────

@tool
def run_hydra(target: str, service: str, username: str = "",
              userlist: str = "", passlist: str = "", port: int = 0) -> str:
    """
    Hydra online brute-force.
    Only use against in-scope systems with explicit authorization.
    Args:
      target   — IP or hostname (must be in scope)
      service  — Service to attack: ssh, ftp, http-post-form, smb, mysql, etc.
      username — Single username (or empty to use userlist)
      userlist — Path to username wordlist
      passlist — Path to password wordlist (defaults to rockyou.txt)
      port     — Optional non-default port
    """
    err = _scope_check(target, "run_hydra")
    if err:
        return err
    if not _check_tool_available("hydra"):
        return json.dumps({"error": "hydra not found. sudo apt-get install hydra"})
    allowed_services = {
        "ssh", "ftp", "http-post-form", "http-get-form", "smb",
        "mysql", "mssql", "postgres", "rdp", "telnet", "vnc",
        "imap", "pop3", "smtp",
    }
    if service not in allowed_services:
        return json.dumps({"error": f"Service '{service}' not in allowed list: {allowed_services}"})
    pl = passlist or TOOL_DEFS["hydra"]["wordlist_default"]
    if not Path(pl).exists():
        return json.dumps({"error": f"Password list not found: {pl}"})
    cmd = [_get_tool_path("hydra"), "-t", "4"]
    if username:
        cmd += ["-l", username]
    elif userlist and Path(userlist).exists():
        cmd += ["-L", userlist]
    else:
        cmd += ["-l", "admin"]   # safe fallback for demo
    cmd += ["-P", pl]
    if port:
        cmd += ["-s", str(port)]
    cmd += [target, service]
    raw = _run_command(cmd, timeout=TOOL_DEFS["hydra"]["timeout_seconds"], tool_name="hydra")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Parse credentials found
    creds = []
    for line in raw["stdout"].splitlines():
        if "[" in line and "host:" in line.lower() or "login:" in line.lower():
            creds.append(line.strip())
    return json.dumps({
        "target": target, "service": service,
        "credentials_found": creds,
        "raw_summary": raw["stdout"][-2000:],
    }, indent=2)


@tool
def run_hashcat(hash_value: str, hash_type: int, wordlist: str = "",
                rules: str = "") -> str:
    """
    Offline hash cracking with hashcat.
    Args:
      hash_value — The hash string to crack
      hash_type  — Hashcat mode number (e.g. 0=MD5, 100=SHA1, 1000=NTLM, 1800=sha512crypt)
      wordlist   — Path to wordlist (defaults to rockyou.txt)
      rules      — Optional rules file path (e.g. /usr/share/hashcat/rules/best64.rule)
    """
    if not _check_tool_available("hashcat"):
        return json.dumps({"error": "hashcat not found. sudo apt-get install hashcat"})
    # Validate hash_type is a reasonable integer
    if not isinstance(hash_type, int) or hash_type < 0 or hash_type > 30000:
        return json.dumps({"error": "hash_type must be an integer 0–30000 (hashcat mode)"})
    wl = wordlist or TOOL_DEFS["hashcat"]["wordlist_default"]
    if not Path(wl).exists():
        return json.dumps({"error": f"Wordlist not found: {wl}"})
    # Write hash to temp file
    hash_file = "/tmp/hc_hash.txt"
    Path(hash_file).write_text(hash_value.strip() + "\n")
    potfile = "/tmp/hc_potfile.txt"
    cmd = [_get_tool_path("hashcat"), "-m", str(hash_type), "-a", "0",
           hash_file, wl, "--quiet", f"--potfile-path={potfile}", "--force"]
    if rules and Path(rules).exists():
        cmd += ["-r", rules]
    raw = _run_command(cmd, timeout=TOOL_DEFS["hashcat"]["timeout_seconds"], tool_name="hashcat")
    # Read potfile for cracked hash
    cracked = []
    try:
        for line in Path(potfile).read_text().splitlines():
            if hash_value.lower() in line.lower():
                cracked.append(line.strip())
    except Exception:
        pass
    return json.dumps({
        "hash": hash_value,
        "mode": hash_type,
        "cracked": cracked,
        "status": "cracked" if cracked else "not_cracked",
        "raw_summary": raw["stdout"][-1000:] if raw["stdout"] else raw.get("error", ""),
    }, indent=2)


# ─── Forensics / File Analysis Tools ─────────────────────────────────────────

@tool
def run_file_identify(filepath: str) -> str:
    """
    Identify file type with 'file' command.
    Args: filepath — Path inside ctf_files/ or /tmp/ (safety enforced).
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    cmd = [_get_tool_path("file"), safe_path]
    raw = _run_command(cmd, timeout=10, tool_name="file")
    return json.dumps({"file": safe_path, "type": raw["stdout"], "error": raw.get("error")})


@tool
def run_strings_extract(filepath: str, min_length: int = 8) -> str:
    """
    Extract printable strings from a binary or file.
    Args:
      filepath   — Path inside ctf_files/ or /tmp/
      min_length — Minimum string length (default 8)
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    min_length = max(4, min(32, int(min_length)))
    cmd = [_get_tool_path("strings"), "-n", str(min_length), safe_path]
    raw = _run_command(cmd, timeout=30, tool_name="strings")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    lines = raw["stdout"].splitlines()
    # Filter for flag-like strings and interesting patterns
    flaglike = [l for l in lines if re.search(r'[A-Z_]{2,}\{', l) or
                re.search(r'flag|Flag|FLAG|password|secret|key', l, re.I)]
    return json.dumps({
        "file": safe_path,
        "total_strings": len(lines),
        "flag_candidates": flaglike[:20],
        "all_strings_preview": lines[:100],
    }, indent=2)


@tool
def run_exiftool(filepath: str) -> str:
    """
    Read EXIF and metadata from a file.
    Args: filepath — Path inside ctf_files/ or /tmp/
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("exiftool"):
        return json.dumps({"error": "exiftool not found. sudo apt-get install libimage-exiftool-perl"})
    cmd = [_get_tool_path("exiftool"), "-json", safe_path]
    raw = _run_command(cmd, timeout=30, tool_name="exiftool")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    try:
        return raw["stdout"]
    except Exception:
        return json.dumps({"file": safe_path, "raw": raw["stdout"][:2000]})


@tool
def run_binwalk_analyze(filepath: str, extract: bool = False) -> str:
    """
    Binwalk firmware/file analysis and optional extraction.
    Args:
      filepath — Path inside ctf_files/ or /tmp/
      extract  — If True, extract embedded files (into /tmp/binwalk_out/)
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("binwalk"):
        return json.dumps({"error": "binwalk not found. sudo apt-get install binwalk"})
    cmd = [_get_tool_path("binwalk")]
    if extract:
        cmd += ["-e", "--directory", "/tmp/binwalk_out"]
    cmd.append(safe_path)
    raw = _run_command(cmd, timeout=60, tool_name="binwalk")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Parse for embedded file signatures
    signatures = []
    for line in raw["stdout"].splitlines():
        if re.match(r'^\d+\s+0x', line.strip()):
            signatures.append(line.strip())
    return json.dumps({
        "file": safe_path,
        "signature_count": len(signatures),
        "signatures": signatures[:50],
        "extracted_to": "/tmp/binwalk_out/" if extract else None,
    }, indent=2)


@tool
def run_zsteg(filepath: str) -> str:
    """
    LSB steganography analysis with zsteg (PNG/BMP).
    Args: filepath — Path to PNG or BMP file inside ctf_files/ or /tmp/
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("zsteg"):
        return json.dumps({"error": "zsteg not found. sudo gem install zsteg"})
    cmd = [_get_tool_path("zsteg"), "-a", safe_path]
    raw = _run_command(cmd, timeout=60, tool_name="zsteg")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Look for flag-like patterns
    flag_hits = [l for l in raw["stdout"].splitlines()
                 if re.search(r'[A-Z_]{2,}\{|flag|Flag', l)]
    return json.dumps({
        "file": safe_path,
        "flag_candidates": flag_hits,
        "full_output": raw["stdout"][:5000],
    }, indent=2)


@tool
def run_tshark_analyze(filepath: str, filter_expr: str = "") -> str:
    """
    PCAP analysis with tshark.
    Args:
      filepath    — Path to .pcap/.pcapng file inside ctf_files/ or /tmp/
      filter_expr — Optional Wireshark display filter, e.g. 'http' or 'ftp' or 'dns'
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("tshark"):
        return json.dumps({"error": "tshark not found. sudo apt-get install tshark"})
    # Validate filter expression (basic allowlist)
    if filter_expr and not re.match(r'^[a-zA-Z0-9 .\-_=!<>&|()\"\']+$', filter_expr):
        return json.dumps({"error": "filter_expr contains disallowed characters."})
    # Protocol summary
    cmd_summary = [_get_tool_path("tshark"), "-r", safe_path, "-q", "-z", "io,phs"]
    raw_summary = _run_command(cmd_summary, timeout=30, tool_name="tshark-summary")
    # Packet export
    cmd_packets = [_get_tool_path("tshark"), "-r", safe_path, "-T", "fields",
                   "-e", "frame.number", "-e", "ip.src", "-e", "ip.dst",
                   "-e", "_ws.col.Protocol", "-e", "frame.len"]
    if filter_expr:
        cmd_packets += ["-Y", filter_expr]
    cmd_packets += ["-c", "200"]  # cap at 200 packets
    raw_packets = _run_command(cmd_packets, timeout=30, tool_name="tshark-packets")
    # Extract HTTP objects summary
    cmd_http = [_get_tool_path("tshark"), "-r", safe_path, "-Y", "http.request",
                "-T", "fields", "-e", "http.request.method",
                "-e", "http.request.uri", "-e", "http.host"]
    raw_http = _run_command(cmd_http, timeout=30, tool_name="tshark-http")
    # Look for flag patterns in raw packets
    cmd_strings = [_get_tool_path("tshark"), "-r", safe_path,
                   "-Y", filter_expr if filter_expr else "tcp or udp",
                   "-T", "fields", "-e", "data.text"]
    raw_data = _run_command(cmd_strings, timeout=30, tool_name="tshark-data")
    flag_hits = [l for l in raw_data.get("stdout", "").splitlines()
                 if re.search(r'[A-Z_]{2,}\{', l)]
    return json.dumps({
        "file": safe_path,
        "protocol_summary": raw_summary.get("stdout", "")[:2000],
        "packet_sample": raw_packets.get("stdout", "")[:3000],
        "http_requests": raw_http.get("stdout", "")[:1000],
        "flag_candidates": flag_hits[:20],
    }, indent=2)


# ─── Reversing / Binary Tools ─────────────────────────────────────────────────

@tool
def run_checksec(filepath: str) -> str:
    """
    Check binary security mitigations (NX, PIE, canary, RELRO, RPATH).
    Args: filepath — Path to ELF binary inside ctf_files/ or /tmp/
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("checksec"):
        return json.dumps({"error": "checksec not found. sudo apt-get install checksec"})
    cmd = [_get_tool_path("checksec"), "--output=json", f"--file={safe_path}"]
    raw = _run_command(cmd, timeout=15, tool_name="checksec")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    try:
        data = json.loads(raw["stdout"])
        return json.dumps({"file": safe_path, "mitigations": data}, indent=2)
    except Exception:
        return json.dumps({"file": safe_path, "raw": raw["stdout"][:1000]})


@tool
def run_objdump_disasm(filepath: str, function: str = "main") -> str:
    """
    Disassemble a specific function from an ELF binary.
    Args:
      filepath — Path to ELF binary inside ctf_files/ or /tmp/
      function — Function name to disassemble (default: main)
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    # Validate function name
    if not re.match(r'^[a-zA-Z0-9_@.]+$', function):
        return json.dumps({"error": "Function name contains disallowed characters."})
    if not _check_tool_available("objdump"):
        return json.dumps({"error": "objdump not found. sudo apt-get install binutils"})
    cmd = [_get_tool_path("objdump"), "-d", "-M", "intel", safe_path]
    raw = _run_command(cmd, timeout=30, tool_name="objdump")
    if raw.get("error"):
        return json.dumps({"error": raw["error"]})
    # Extract just the target function
    output = raw["stdout"]
    func_pattern = re.compile(
        rf"<{re.escape(function)}(?:@[^>]*)?>:.*?(?=\n\n|\n[0-9a-f]{{4,}} <|\Z)",
        re.DOTALL
    )
    match = func_pattern.search(output)
    func_asm = match.group(0) if match else "Function not found in binary"
    # Also extract all function names
    func_names = re.findall(r'<([a-zA-Z0-9_@.]+)>:', output)
    return json.dumps({
        "file": safe_path,
        "requested_function": function,
        "disassembly": func_asm[:5000],
        "all_functions": list(dict.fromkeys(func_names))[:50],
    }, indent=2)


@tool
def run_ltrace_binary(filepath: str, input_data: str = "") -> str:
    """
    Trace library calls of a binary (useful for license check reversing).
    Args:
      filepath   — Path to ELF binary inside ctf_files/ or /tmp/
      input_data — Optional stdin data to pass to the binary
    """
    try:
        safe_path = _sanitize_filepath(filepath)
    except ValueError as e:
        return json.dumps({"error": str(e)})
    if not Path(safe_path).exists():
        return json.dumps({"error": f"File not found: {safe_path}"})
    if not _check_tool_available("ltrace"):
        return json.dumps({"error": "ltrace not found. sudo apt-get install ltrace"})
    cmd = [_get_tool_path("ltrace"), "-s", "512", safe_path]
    # Pass input via stdin if provided
    try:
        proc = subprocess.run(
            cmd, input=input_data, capture_output=True, text=True, timeout=30,
        )
        output = proc.stderr + proc.stdout  # ltrace outputs to stderr
    except subprocess.TimeoutExpired:
        return json.dumps({"error": "ltrace timed out after 30s"})
    except Exception as e:
        return json.dumps({"error": str(e)})
    # Look for strcmp/memcmp calls that reveal keys
    comparisons = [l for l in output.splitlines()
                   if any(fn in l for fn in ["strcmp", "memcmp", "strncmp", "strncasecmp", "bcmp"])]
    return json.dumps({
        "file": safe_path,
        "comparison_calls": comparisons[:30],
        "full_trace_preview": output[:4000],
    }, indent=2)


# ─── Dry-run mock mode ────────────────────────────────────────────────────────

def make_dry_run_tool(real_tool):
    """Wraps a tool to return mock output in --dry-run mode."""
    def dry_wrapper(target: str, *args, **kwargs) -> str:
        return json.dumps({
            "dry_run": True,
            "tool": real_tool.name,
            "target": target,
            "mock_output": f"[DRY RUN] Would execute {real_tool.name} against {target}",
        })
    dry_wrapper.__name__ = real_tool.name
    return dry_wrapper


# ─── Tool Registries ──────────────────────────────────────────────────────────

PENTEST_TOOLS = [
    run_ping_check, run_nmap_service_scan, run_nmap_os_detect,
    run_searchsploit, run_nuclei_scan, run_whatweb, run_enum4linux,
]

CTF_WEB_TOOLS = [
    run_whatweb, run_gobuster, run_ffuf, run_nikto,
    run_sqlmap, run_curl_probe, run_nuclei_scan,
]

CTF_FORENSICS_TOOLS = [
    run_file_identify, run_strings_extract, run_exiftool,
    run_binwalk_analyze, run_zsteg, run_tshark_analyze,
]

CTF_REV_TOOLS = [
    run_file_identify, run_strings_extract, run_checksec,
    run_objdump_disasm, run_ltrace_binary,
]

CTF_PWN_TOOLS = [
    run_file_identify, run_checksec, run_objdump_disasm, run_strings_extract,
]

CTF_OSINT_TOOLS = [
    run_curl_probe, run_whatweb,
]

ALL_TOOLS = list({t.name: t for t in (
    PENTEST_TOOLS + CTF_WEB_TOOLS + CTF_FORENSICS_TOOLS +
    CTF_REV_TOOLS + CTF_PWN_TOOLS
)}.values())

TOOL_REGISTRY: dict[str, Any] = {t.name: t for t in ALL_TOOLS}
