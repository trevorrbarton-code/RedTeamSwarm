"""
main.py — Local-RedTeam-Swarm Entry Point (Pentest + CTF)
==========================================================
Usage:
  # Pentest mode (authorized lab VM)
  python main.py --target 192.168.56.101 --task "full pentest of Metasploitable3"
  python main.py --target 10.10.11.50 --scope 10.10.0.0/16 --task "HackTheBox full pentest"

  # CTF mode (challenge platform)
  python main.py --mode ctf --ctf-host web.ctf.local:8080 --task "SQL injection login bypass"
  python main.py --mode ctf --ctf-host ctf.example.com --ctf-category web --flag-format "FLAG{...}"

  # CTF file challenge (forensics / rev / crypto)
  python main.py --mode ctf --ctf-file ctf_files/challenge.pcap --task "Extract flag from PCAP" --ctf-category forensics
  python main.py --mode ctf --ctf-file ctf_files/vuln --task "ret2win BOF" --ctf-category pwn

  # Flags
  python main.py --target 192.168.56.101 --verbose
  python main.py --target 192.168.56.101 --dry-run
"""

import json
import sys
from datetime import datetime
from pathlib import Path
from shutil import copy2

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich import print as rprint

from config import (
    DEFAULT_TARGET, SCOPE_NETWORKS, ETHICS_REMINDER,
    REPORTS_DIR, TRACES_DIR, CTF_FILES_DIR,
)

app = typer.Typer(
    name="redteam-swarm",
    help="Local multi-agent autonomous pentest + CTF swarm. Authorized use only.",
    add_completion=False,
)
console = Console()

BANNER = r"""
  _     ___   ____    _    _       ____  _______     _    __  __
 | |   / _ \ / ___|  / \  | |     |  _ \| ____\ \   / /  / \|  \/  |
 | |  | | | | |     / _ \ | |     | |_) |  _|  \ \ / /  / _ \ |\/| |
 | |__| |_| | |___ / ___ \| |___  |  _ <| |___  \ V /  / ___ \ |  | |
 |_____\___/ \____/_/   \_\_____| |_| \_\_____|  \_/  /_/   \_ \_|  |_|

    Local Multi-Agent Pentest + CTF Swarm · Kali Linux · Ollama · v3.0
    ──────────────────────────────────────────────────────────────────
    Authorized systems only. Ethics confirmation required.
"""


def check_ollama_running() -> bool:
    import urllib.request
    from config import OLLAMA_BASE_URL
    try:
        urllib.request.urlopen(f"{OLLAMA_BASE_URL}/api/tags", timeout=3)
        return True
    except Exception:
        return False


def check_model_available(model_name: str) -> bool:
    import urllib.request
    from config import OLLAMA_BASE_URL
    try:
        response = urllib.request.urlopen(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        data = json.loads(response.read())
        models = [m["name"] for m in data.get("models", [])]
        return any(model_name in m or m.startswith(model_name.split(":")[0]) for m in models)
    except Exception:
        return False


def run_preflight(model: str, skip_checks: bool = False) -> None:
    console.print("\n[bold cyan]Pre-flight checks...[/bold cyan]")
    if not check_ollama_running():
        console.print("[bold red]✗ Ollama not running.[/bold red] Start: [cyan]ollama serve[/cyan]")
        if not skip_checks:
            raise typer.Exit(1)
    else:
        console.print("[green]✓ Ollama server reachable[/green]")
    if not check_model_available(model):
        console.print(f"[yellow]⚠ Model '{model}' may not be pulled.[/yellow] Run: [cyan]ollama pull {model}[/cyan]")
    else:
        console.print(f"[green]✓ Model '{model}' available[/green]")


def ethics_gate(target: str, scope: list[str], mode: str) -> None:
    scope_str = ", ".join(scope) if scope else target
    warning = ETHICS_REMINDER.format(scope=scope_str, target=target)
    console.print(Panel(warning.strip(),
                        title="[bold red]⚠  AUTHORIZATION REQUIRED  ⚠[/bold red]",
                        border_style="red", padding=(1, 2)))
    console.print(f"\n[bold yellow]Mode: {mode.upper()}[/bold yellow]")
    console.print("[bold yellow]You must confirm EXPLICIT WRITTEN AUTHORIZATION to test these systems.[/bold yellow]\n")
    confirm = typer.prompt("Type 'I CONFIRM' to proceed", default="")
    if confirm.strip() != "I CONFIRM":
        console.print("\n[bold red]Aborted.[/bold red]")
        raise typer.Exit(0)
    console.print("[bold green]\n✓ Authorization confirmed.[/bold green]\n")


def save_report(final_report: dict, target: str, mode: str) -> Path:
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    target_safe = target.replace(".", "_").replace("/", "_").replace(":", "_")
    report_path = REPORTS_DIR / f"report_{mode}_{target_safe}_{ts}.md"
    markdown_content = final_report.get("report_markdown", "")
    if not markdown_content:
        markdown_content = (
            f"# {'CTF' if mode == 'ctf' else 'Pentest'} Report — {target}\n\n"
            f"**Generated:** {datetime.utcnow().isoformat()}\n\n"
            f"## Raw Findings\n\n```json\n{json.dumps(final_report, indent=2)[:10000]}\n```\n"
        )
    report_path.write_text(markdown_content, encoding="utf-8")
    return report_path


def display_run_summary(final_state: dict, report_path: Path, trace_path: str) -> None:
    console.print("\n")
    console.print(Panel("[bold green]Engagement Complete[/bold green]",
                        border_style="green", expand=False))
    findings_log = final_state.get("findings_log", [])

    table = Table(title="Agent Execution Summary", show_header=True, header_style="bold magenta")
    table.add_column("Agent",     style="cyan",  no_wrap=True)
    table.add_column("Phase",     style="yellow")
    table.add_column("Tools Run", style="green")
    table.add_column("Flag / Status", style="white")

    for entry in findings_log:
        agent   = entry.get("agent", "?")
        output  = entry.get("output", {})
        phase   = output.get("phase", "?")
        steps   = entry.get("steps", [])
        flag    = output.get("flag_found", "")
        status  = f"🚩 {flag}" if flag else ("✓ OK" if not output.get("error") else "✗ Error")
        table.add_row(agent, phase, str(len(steps)), status)
    console.print(table)

    final_report = final_state.get("final_report", {})
    findings_summary = final_report.get("findings_summary", {})
    if findings_summary:
        console.print("\n[bold]Vulnerability Summary:[/bold]")
        sev_table = Table(show_header=True, header_style="bold")
        sev_table.add_column("Severity", style="bold")
        sev_table.add_column("Count")
        colors = {"critical": "red", "high": "orange3", "medium": "yellow", "low": "blue", "info": "white"}
        for sev, count in findings_summary.items():
            color = colors.get(sev, "white")
            sev_table.add_row(f"[{color}]{sev.upper()}[/{color}]", str(count))
        console.print(sev_table)

    # CTF flag summary
    ctf_findings = final_state.get("ctf_findings", {})
    if ctf_findings.get("flag_found"):
        console.print(f"\n[bold green]🚩 FLAG FOUND: {ctf_findings['flag_found']}[/bold green]")

    console.print(f"\n[bold green]📄 Report:[/bold green]  {report_path}")
    console.print(f"[bold cyan]🔍 Trace:[/bold cyan]   {trace_path}\n")


@app.command()
def main(
    # ── Core targeting ────────────────────────────────────────────────────
    target: str = typer.Option(
        DEFAULT_TARGET, "--target", "-t",
        help="Target IP/hostname. For pentest: IP in SCOPE_NETWORKS. "
             "For CTF web: use --ctf-host instead.",
    ),
    task: str = typer.Option(
        "Full reconnaissance, vulnerability discovery, exploit path analysis, and report",
        "--task",
        help="Engagement objective",
    ),
    scope: list[str] = typer.Option(
        None, "--scope", "-s",
        help="CIDR scope (pentest) or additional allowed hosts (CTF). Repeatable.",
    ),

    # ── Mode selection ────────────────────────────────────────────────────
    mode: str = typer.Option(
        "pentest", "--mode", "-M",
        help="Engagement mode: 'pentest' (IP/CIDR) or 'ctf' (challenge platform).",
    ),

    # ── CTF-specific flags ────────────────────────────────────────────────
    ctf_host: str = typer.Option(
        "", "--ctf-host",
        help="[CTF mode] Challenge host, e.g. web.ctf.local:8080 or 10.0.0.5",
    ),
    ctf_category: str = typer.Option(
        "", "--ctf-category",
        help="[CTF mode] Category: web, pwn, crypto, forensics, rev, osint. "
             "Auto-detected from task if omitted.",
    ),
    ctf_file: str = typer.Option(
        "", "--ctf-file",
        help="[CTF mode] Path to challenge file (PCAP, binary, image, etc.). "
             "Will be copied into ctf_files/ if not already there.",
    ),
    flag_format: str = typer.Option(
        "CTF{...}", "--flag-format",
        help="[CTF mode] Flag format hint, e.g. 'FLAG{...}' or 'HTB{...}'.",
    ),
    challenge_data: str = typer.Option(
        "", "--challenge-data",
        help="[CTF mode] Extra challenge description or parameters (JSON or text).",
    ),

    # ── Model override ────────────────────────────────────────────────────
    model: str = typer.Option(
        None, "--model", "-m",
        help="Ollama model name (overrides config.py)",
    ),

    # ── Runtime flags ─────────────────────────────────────────────────────
    verbose: bool = typer.Option(False, "--verbose", "-v",
                                 help="Show detailed agent reasoning"),
    dry_run: bool = typer.Option(False, "--dry-run",
                                 help="Return mock tool output (no real tool execution)"),
    skip_ethics_prompt: bool = typer.Option(False, "--skip-ethics-prompt",
                                            help="[TESTING ONLY] Skip ethics confirmation", hidden=True),
    skip_preflight: bool = typer.Option(False, "--skip-preflight",
                                        help="Skip Ollama availability checks", hidden=True),
):
    """
    🐝 Local-RedTeam-Swarm: Autonomous multi-agent pentest + CTF swarm.

    Two modes:
      pentest — classic IP/CIDR scope (Metasploitable, HackTheBox, TryHackMe)
      ctf     — CTF challenge platform exploitation (web, pwn, crypto, forensics, rev, osint)
    """
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")

    # ── Validate mode ────────────────────────────────────────────────────
    if mode not in ("pentest", "ctf"):
        console.print(f"[red]Invalid mode '{mode}'. Use 'pentest' or 'ctf'.[/red]")
        raise typer.Exit(1)

    # ── Resolve effective target and scope ──────────────────────────────
    if mode == "ctf":
        if ctf_host:
            effective_target = ctf_host
        elif ctf_file:
            effective_target = str(Path(ctf_file).name)
        elif target != DEFAULT_TARGET:
            effective_target = target
        else:
            console.print("[red]CTF mode: provide --ctf-host or --ctf-file.[/red]")
            raise typer.Exit(1)
        effective_scope = list(scope) if scope else []
    else:
        effective_target = target
        effective_scope  = list(scope) if scope else list(SCOPE_NETWORKS)

    # ── Model override ───────────────────────────────────────────────────
    if model:
        import config as _cfg
        _cfg.MODEL_NAME = model
        _cfg.WORKER_MODEL_NAME = model
    effective_model = model or __import__("config").MODEL_NAME

    # ── Handle CTF file (copy to ctf_files/ if external path) ───────────
    resolved_ctf_file = ""
    if ctf_file:
        src = Path(ctf_file)
        if not src.exists():
            console.print(f"[red]CTF file not found: {ctf_file}[/red]")
            raise typer.Exit(1)
        dest = CTF_FILES_DIR / src.name
        if not dest.exists():
            copy2(str(src), str(dest))
            console.print(f"[dim]Copied challenge file to {dest}[/dim]")
        resolved_ctf_file = str(dest)

    # ── Pre-flight ───────────────────────────────────────────────────────
    run_preflight(effective_model, skip_checks=skip_preflight)

    # ── Ethics Gate ──────────────────────────────────────────────────────
    if not skip_ethics_prompt:
        ethics_gate(effective_target, effective_scope, mode)
    else:
        console.print("[yellow]⚠  Ethics prompt skipped.[/yellow]")

    # ── Dry-run patches ──────────────────────────────────────────────────
    if dry_run:
        console.print("\n[bold yellow]DRY-RUN MODE: Tools return mock output[/bold yellow]\n")
        _patch_dry_run_tools(mode)

    # ── Status display ───────────────────────────────────────────────────
    console.print(f"[bold]Mode:[/bold]    {mode.upper()}")
    console.print(f"[bold]Target:[/bold]  {effective_target}")
    if effective_scope:
        console.print(f"[bold]Scope:[/bold]   {', '.join(effective_scope)}")
    if mode == "ctf":
        console.print(f"[bold]Category:[/bold] {ctf_category or 'auto-detect'}")
        console.print(f"[bold]Flag fmt:[/bold] {flag_format}")
        if resolved_ctf_file:
            console.print(f"[bold]File:[/bold]    {resolved_ctf_file}")
    console.print(f"[bold]Task:[/bold]    {task}")
    console.print(f"[bold]Model:[/bold]   {effective_model}\n")

    # ── Build graph + initial state ──────────────────────────────────────
    try:
        from graph import build_swarm_graph, make_initial_state, _init_trace
    except ImportError as e:
        console.print(f"[red]Import error: {e}[/red]")
        console.print("Install deps: pip install -r requirements.txt")
        raise typer.Exit(1)

    try:
        initial_state = make_initial_state(
            target=effective_target,
            task=task,
            scope=effective_scope,
            mode=mode,
            ctf_category=ctf_category,
            ctf_file=resolved_ctf_file,
            ctf_flag_format=flag_format,
            challenge_data=challenge_data,
        )
    except ValueError as e:
        console.print(f"[bold red]Scope validation failed: {e}[/bold red]")
        raise typer.Exit(1)

    trace_path = _init_trace(initial_state)
    initial_state["trace_path"] = trace_path
    console.print(f"[dim]Trace: {trace_path}[/dim]\n")

    # ── Run graph ────────────────────────────────────────────────────────
    graph = build_swarm_graph()
    console.print("[bold cyan]Starting swarm engagement...[/bold cyan]\n")
    start_time = datetime.utcnow()
    final_state = None

    try:
        for event in graph.stream(initial_state, stream_mode="values"):
            final_state = event
            if verbose:
                _print_verbose_event(event)
            else:
                _print_progress_tick(event)
    except KeyboardInterrupt:
        console.print("\n\n[bold yellow]⚠  Interrupted.[/bold yellow]")
        console.print(f"[yellow]Partial trace: {trace_path}[/yellow]")
        raise typer.Exit(0)
    except Exception as e:
        console.print(f"\n[bold red]Graph error: {e}[/bold red]")
        if verbose:
            import traceback
            console.print(traceback.format_exc())
        raise typer.Exit(1)

    # ── Save report ──────────────────────────────────────────────────────
    if final_state:
        final_report = final_state.get("final_report", {})
        report_path  = save_report(final_report, effective_target, mode)
        elapsed      = (datetime.utcnow() - start_time).seconds
        console.print(f"\n[dim]Elapsed: {elapsed}s[/dim]")
        display_run_summary(final_state, report_path, trace_path)
    else:
        console.print("[yellow]No final state — engagement may not have completed.[/yellow]")


# ─── Dry-run mock patches ─────────────────────────────────────────────────────

def _patch_dry_run_tools(mode: str):
    import tools
    import json as _json

    # Pentest mocks (unchanged)
    mock_nmap = {
        "target": "192.168.56.101",
        "hosts": [{"ip": "192.168.56.101",
                   "os_guess": {"name": "Linux 3.x (dry-run)", "accuracy": "90"},
                   "ports": [
                       {"port": "21",  "service": "ftp",   "product": "vsftpd",  "version": "2.3.4"},
                       {"port": "22",  "service": "ssh",   "product": "OpenSSH", "version": "5.3"},
                       {"port": "80",  "service": "http",  "product": "Apache",  "version": "2.2.8"},
                       {"port": "445", "service": "microsoft-ds", "product": "Samba", "version": "3.0.20"},
                   ]}]
    }
    tools.run_nmap_service_scan.func = lambda t, p="-": _json.dumps(mock_nmap)
    tools.run_ping_check.func        = lambda t: _json.dumps({"target": t, "alive": True})
    tools.run_nmap_os_detect.func    = lambda t: _json.dumps(mock_nmap)
    tools.run_searchsploit.func      = lambda q, c="": _json.dumps({
        "query": q, "exploit_count": 1,
        "exploits": [{"title": f"[DRY RUN] {q} exploit", "type": "remote", "edb_id": "99999"}],
    })
    tools.run_nuclei_scan.func = lambda t, s="medium,high,critical": _json.dumps(
        {"target": t, "finding_count": 0, "findings": [], "dry_run": True}
    )
    tools.run_whatweb.func    = lambda t: _json.dumps({"target": t, "technologies": ["Apache/2.2.8"], "dry_run": True})
    tools.run_enum4linux.func = lambda t: _json.dumps({"target": t, "workgroup": "WORKGROUP", "dry_run": True})

    if mode == "ctf":
        # CTF web mocks
        tools.run_gobuster.func   = lambda t, wl="", ext="": _json.dumps({
            "target": t, "paths_found": 3,
            "results": ["/admin (Status: 200)", "/login.php (Status: 200)", "/flag.txt (Status: 403)"],
            "dry_run": True,
        })
        tools.run_ffuf.func       = lambda t, wl="", p="FUZZ", f="": _json.dumps(
            {"target": t, "hits": 2, "results": [{"url": f"{t}/admin", "status": 200}], "dry_run": True}
        )
        tools.run_sqlmap.func     = lambda url, data="", cookie="", level=2, risk=1: _json.dumps({
            "target": url, "injectable": True, "dbms": "MySQL 8.0",
            "parameters": ["Parameter: id (GET)"], "tables": ["ctf_flags"], "dry_run": True,
        })
        tools.run_curl_probe.func = lambda url, method="GET", headers="", body="", follow=True: _json.dumps({
            "target": url, "method": method, "http_code": 200,
            "response_body": f"[DRY RUN] Response from {url}\nCTF{{dry_run_flag_example}}",
            "dry_run": True,
        })
        tools.run_nikto.func      = lambda t: _json.dumps({"target": t, "finding_count": 0, "dry_run": True})
        # CTF forensics mocks
        tools.run_file_identify.func   = lambda f: _json.dumps({"file": f, "type": "PNG image data, 800 x 600 [DRY RUN]"})
        tools.run_strings_extract.func = lambda f, n=8: _json.dumps({
            "file": f, "total_strings": 100, "flag_candidates": ["CTF{dry_run_steg_flag}"], "dry_run": True
        })
        tools.run_exiftool.func        = lambda f: _json.dumps([{"SourceFile": f, "Comment": "CTF{exif_flag}", "dry_run": True}])
        tools.run_binwalk_analyze.func = lambda f, e=False: _json.dumps({"file": f, "signature_count": 0, "dry_run": True})
        tools.run_zsteg.func           = lambda f: _json.dumps({"file": f, "flag_candidates": ["b1,rgb,lsb,xy .. text: CTF{lsb_flag}"], "dry_run": True})
        tools.run_tshark_analyze.func  = lambda f, flt="": _json.dumps({"file": f, "flag_candidates": ["CTF{pcap_flag}"], "dry_run": True})
        # CTF rev mocks
        tools.run_checksec.func        = lambda f: _json.dumps({"file": f, "mitigations": {"nx": True, "pie": False, "canary": False}, "dry_run": True})
        tools.run_objdump_disasm.func  = lambda f, fn="main": _json.dumps({
            "file": f, "requested_function": fn,
            "disassembly": f"[DRY RUN] {fn}:\n  push rbp\n  mov rdi, 0x401196\n  call win",
            "all_functions": ["main", "vuln", "win"],
        })
        tools.run_ltrace_binary.func   = lambda f, i="": _json.dumps({
            "file": f, "comparison_calls": ['strcmp("user_input", "s3cr3t_k3y") = 1'], "dry_run": True
        })


def _print_verbose_event(event: dict):
    last_agent = event.get("last_agent", "")
    phase      = event.get("current_phase", "")
    sup_dec    = event.get("supervisor_decision", {})
    ctf_f      = event.get("ctf_findings", {})
    if last_agent:
        rprint(f"[cyan]▶ {last_agent}[/cyan] [dim](phase: {phase})[/dim]")
    if sup_dec.get("reasoning"):
        rprint(f"  [dim]Supervisor: {sup_dec['reasoning'][:120]}[/dim]")
    if ctf_f.get("flag_found"):
        rprint(f"  [bold green]🚩 FLAG: {ctf_f['flag_found']}[/bold green]")


def _print_progress_tick(event: dict):
    last_agent = event.get("last_agent", "")
    phase      = event.get("current_phase", "")
    ctf_f      = event.get("ctf_findings", {})
    if last_agent:
        flag_note = f" 🚩 {ctf_f['flag_found']}" if ctf_f.get("flag_found") else ""
        console.print(f"  [cyan]✓[/cyan] {last_agent} [dim]→ {phase}[/dim]{flag_note}")


if __name__ == "__main__":
    app()
