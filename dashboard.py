"""
securedash/dashboard.py
────────────────────────
Terminal dashboard for SecureDash.
Rich colored output, live scan display, interactive menus.
"""

from __future__ import annotations

import os
import sys
import time
import shutil
import threading
from datetime import datetime
from typing import List, Optional

from securedash.scanner import (
    PortScanner, ScanResult, PortResult,
    SSLChecker, SSLResult,
    LogAnalyzer, LogReport, LogAnomaly,
    CVETracker,
    PasswordPolicyAuditor,
    COMMON_PORTS, RISKY_PORTS,
)


# ─── ANSI ─────────────────────────────────────────────────────

class C:
    RST="\033[0m"; BOLD="\033[1m"; DIM="\033[2m"; ITALIC="\033[3m"
    RED="\033[31m"; GRN="\033[32m"; YLW="\033[33m"; BLU="\033[34m"
    MGT="\033[35m"; CYN="\033[36m"; GRY="\033[90m"
    BRED="\033[91m"; BGRN="\033[92m"; BYLW="\033[93m"; BBLU="\033[94m"
    BMGT="\033[95m"; BCYN="\033[96m"; BWHT="\033[97m"
    BG_RED="\033[41m"; BG_GRN="\033[42m"; BG_YLW="\033[43m"

def col(t, *c): return "".join(getattr(C,k) for k in c) + str(t) + C.RST
def tw(): return shutil.get_terminal_size((100,24)).columns
def hr(ch="─", c="GRY", w=None): print(col(ch*(w or tw()), c))

SEV_COLOR = {
    "CRITICAL": ("BRED","BOLD"),
    "HIGH":     ("BYLW","BOLD"),
    "MEDIUM":   ("BCYN",),
    "LOW":      ("GRY",),
    "OK":       ("BGRN",),
    "WARNING":  ("BYLW",),
    "ERROR":    ("BRED",),
}

BANNER = """
  ███████╗███████╗ ██████╗██╗   ██╗██████╗ ███████╗██████╗  █████╗ ███████╗██╗  ██╗
  ██╔════╝██╔════╝██╔════╝██║   ██║██╔══██╗██╔════╝██╔══██╗██╔══██╗██╔════╝██║  ██║
  ███████╗█████╗  ██║     ██║   ██║██████╔╝█████╗  ██║  ██║███████║███████╗███████║
  ╚════██║██╔══╝  ██║     ██║   ██║██╔══██╗██╔══╝  ██║  ██║██╔══██║╚════██║██╔══██║
  ███████║███████╗╚██████╗╚██████╔╝██║  ██║███████╗██████╔╝██║  ██║███████║██║  ██║
  ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
"""


# ─── Loading animation ────────────────────────────────────────

class Spinner:
    FRAMES = ["⠋","⠙","⠹","⠸","⠼","⠴","⠦","⠧","⠇","⠏"]

    def __init__(self, label: str = ""):
        self.label   = label
        self._stop   = threading.Event()
        self._thread = None

    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def stop(self, final: str = ""):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
        print(f"\r  {col('✓','BGRN')}  {final or self.label}          ")

    def _spin(self):
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            print(f"\r  {col(frame,'BCYN')}  {col(self.label,'GRY')}…", end="", flush=True)
            time.sleep(0.08)
            i += 1


# ─── Dashboard sections ───────────────────────────────────────

def print_banner():
    for line in BANNER.strip("\n").split("\n"):
        print(col(line, "BRED"))
    print(col("  Defensive Security Monitoring Dashboard  v1.0.0", "DIM"))
    print()


def print_main_menu() -> str:
    print()
    hr("═", "BRED")
    print(col("  MAIN MENU", "BOLD", "BWHT"))
    hr("═", "BRED")
    print()
    options = [
        ("1", "Port Scanner",         "Scan your own servers for open ports"),
        ("2", "SSL Certificate Check","Check cert expiry for your domains"),
        ("3", "Log Analyzer",         "Detect anomalies in server logs"),
        ("4", "CVE Tracker",          "Check software versions against known CVEs"),
        ("5", "Password Policy Audit","Audit your password policy strength"),
        ("6", "Full Security Report", "Run all checks and generate a report"),
        ("q", "Quit",                 ""),
    ]
    for key, label, desc in options:
        desc_str = col(f"  — {desc}", "GRY") if desc else ""
        print(f"  {col(f'[{key}]','BCYN','BOLD')}  {col(label,'BWHT')}{desc_str}")
    print()
    return input(col("  Select: ", "BCYN")).strip().lower()


# ─── Port Scanner display ─────────────────────────────────────

def run_port_scanner():
    print()
    hr("─", "GRY")
    print(col("  ⚡  PORT SCANNER", "BOLD", "BCYN"))
    hr("─", "GRY")
    print()
    print(col("  Scan your own servers to find open ports.", "GRY"))
    print(col("  Only scan hosts you own or have permission to scan.\n", "DIM"))

    host = input(col("  Target host (IP or hostname): ", "BCYN")).strip()
    if not host:
        print(col("  No host entered.", "BRED")); return

    print()
    print(col("  Scan profile:", "GRY"))
    print("  1. Common ports (fast, ~25 ports)")
    print("  2. Top 100 ports")
    print("  3. Full range 1–1024")
    print("  4. Custom port list")
    choice = input(col("  Choice [1]: ", "BCYN")).strip() or "1"

    ports = None
    port_range = None
    if choice == "1":
        ports = list(COMMON_PORTS.keys())
    elif choice == "2":
        ports = list(COMMON_PORTS.keys()) + list(range(1, 100))
        ports = sorted(set(ports))
    elif choice == "3":
        port_range = (1, 1024)
    elif choice == "4":
        raw = input(col("  Enter ports (comma-separated, e.g. 80,443,8080): ", "BCYN"))
        try:
            ports = [int(p.strip()) for p in raw.split(",") if p.strip()]
        except ValueError:
            print(col("  Invalid ports.", "BRED")); return

    spinner = Spinner(f"Scanning {host}")
    spinner.start()

    scanner = PortScanner(timeout=1.0)
    try:
        result = scanner.scan(host, ports=ports, port_range=port_range)
    except Exception as e:
        spinner.stop()
        print(col(f"  Scan error: {e}", "BRED")); return

    spinner.stop(f"Scan complete ({result.duration_s}s)")

    display_scan_result(result)


def display_scan_result(r: ScanResult):
    print()
    hr("─","GRY")
    print(col(f"  Scan Results: {r.host} ({r.ip})", "BOLD","BWHT"))
    print(col(f"  Scanned: {r.scan_time.strftime('%Y-%m-%d %H:%M:%S')}  |  Duration: {r.duration_s}s", "GRY"))
    hr("─","GRY")
    print()

    open_ports = r.open_ports
    if not open_ports:
        print(col("  No open ports found in the scanned range.", "BGRN"))
        return

    print(col(f"  {len(open_ports)} open port(s) found:", "BWHT","BOLD"))
    print()

    # Table header
    print(f"  {col('PORT','GRY'):<18} {col('SERVICE','GRY'):<16} {col('STATUS','GRY'):<14} {col('RISK','GRY'):<12} {col('BANNER','GRY')}")
    hr("·","GRY")

    for p in open_ports:
        port_str  = col(str(p.port), "BCYN","BOLD")
        svc_str   = col(p.service, "BWHT")
        stat_str  = col("OPEN", "BGRN","BOLD")
        risk_str  = col("⚠ RISKY","BYLW","BOLD") if p.risky else col("OK","GRY")
        banner    = col(p.banner[:30],"DIM") if p.banner else ""
        print(f"  {port_str:<26} {svc_str:<24} {stat_str:<22} {risk_str:<20} {banner}")

    if r.risky_open:
        print()
        hr("─","BYLW")
        print(col("  ⚠  RISKY PORTS DETECTED", "BOLD","BYLW"))
        hr("─","BYLW")
        for p in r.risky_open:
            advice = {
                23:    "Telnet transmits in plaintext — disable and use SSH",
                21:    "FTP transmits in plaintext — use SFTP instead",
                3389:  "RDP exposed — restrict to VPN/allowlist only",
                5900:  "VNC exposed — restrict access immediately",
                445:   "SMB exposed — high exploitation risk (EternalBlue etc.)",
                6379:  "Redis with no auth by default — restrict to localhost",
                27017: "MongoDB with no auth by default — restrict access",
                9200:  "Elasticsearch — restrict to internal network only",
            }.get(p.port, "Review if this port needs to be publicly exposed")
            print(f"\n  {col(f'Port {p.port} ({p.service})','BYLW','BOLD')}")
            print(col(f"  → {advice}", "YLW"))
    print()


# ─── SSL display ──────────────────────────────────────────────

def run_ssl_checker():
    print()
    hr("─","GRY")
    print(col("  🔒  SSL CERTIFICATE CHECKER", "BOLD","BGRN"))
    hr("─","GRY")
    print()
    raw = input(col("  Enter domains (comma-separated): ", "BCYN")).strip()
    if not raw:
        print(col("  No domains entered.", "BRED")); return

    domains = [d.strip() for d in raw.split(",") if d.strip()]
    checker = SSLChecker()
    spinner = Spinner("Checking certificates")
    spinner.start()
    results = checker.check_many(domains)
    spinner.stop(f"Checked {len(results)} domain(s)")

    print()
    hr("─","GRY")
    print(col("  SSL Certificate Status", "BOLD","BWHT"))
    hr("─","GRY")
    print()
    print(f"  {col('DOMAIN','GRY'):<35} {col('STATUS','GRY'):<14} {col('DAYS LEFT','GRY'):<14} {col('ISSUER','GRY'):<30} {col('EXPIRES','GRY')}")
    hr("·","GRY")

    for r in results:
        colors = SEV_COLOR.get(r.status, ("GRY",))
        status_str  = col(r.status, *colors)
        days_str    = col(str(r.days_left) if r.days_left is not None else "—", *colors)
        domain_str  = col(r.domain, "BWHT")
        issuer_str  = col(r.issuer[:28], "GRY")
        expiry_str  = col(r.expiry.strftime("%Y-%m-%d") if r.expiry else r.error[:20], "GRY")
        print(f"  {domain_str:<43} {status_str:<22} {days_str:<22} {issuer_str:<38} {expiry_str}")

    critical = [r for r in results if r.status in ("CRITICAL","EXPIRED","ERROR")]
    if critical:
        print()
        for r in critical:
            print(col(f"  ⚠  ACTION REQUIRED: {r.domain} — {r.status} "
                       f"({'EXPIRED' if r.days_left and r.days_left < 0 else f'{r.days_left} days'})",
                       "BRED","BOLD"))
    print()


# ─── Log Analyzer display ─────────────────────────────────────

def run_log_analyzer():
    print()
    hr("─","GRY")
    print(col("  📋  LOG ANALYZER", "BOLD","BCYN"))
    hr("─","GRY")
    print()
    print(col("  Paste your server logs (nginx/Apache/custom).", "GRY"))
    print(col("  Supported: Combined Log Format, JSON logs, plain error logs.", "DIM"))
    print(col("  Enter an empty line when done.\n", "GRY"))

    # Check if a file path was given
    path = input(col("  Log file path (or press Enter to paste): ", "BCYN")).strip()
    if path:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                log_content = f.read()
            print(col(f"  Loaded {len(log_content.splitlines())} lines from {path}", "BGRN"))
        except Exception as e:
            print(col(f"  Cannot open file: {e}", "BRED")); return
    else:
        lines = []
        print(col("  Paste logs (empty line to finish):", "GRY"))
        while True:
            try:
                line = input()
                if line == "":
                    break
                lines.append(line)
            except EOFError:
                break
        log_content = "\n".join(lines)

    if not log_content.strip():
        print(col("  No log content provided.", "BRED")); return

    spinner = Spinner("Analyzing logs")
    spinner.start()
    analyzer = LogAnalyzer()
    report   = analyzer.analyze(log_content)
    spinner.stop(f"Analyzed {report.total_lines} lines")

    display_log_report(report)


def display_log_report(r: LogReport):
    print()
    hr("─","GRY")
    print(col("  Log Analysis Report", "BOLD","BWHT"))
    hr("─","GRY")
    print()

    # Summary
    print(col(f"  Lines analyzed:   {r.total_lines}", "BWHT"))
    print(col(f"  Parsed (access):  {r.parsed_lines}", "BWHT"))
    print(col(f"  Anomalies found:  {len(r.anomalies)}", "BYLW" if r.anomalies else "BGRN"))
    print(col(f"  Error rate:       {r.error_rate}%", "BYLW" if r.error_rate > 5 else "BGRN"))
    print()

    # Status codes
    if r.status_counts:
        print(col("  HTTP Status Distribution:", "GRY"))
        for code, count in sorted(r.status_counts.items()):
            bar = "█" * min(30, count)
            color = "BGRN" if code.startswith("2") else "BYLW" if code.startswith("3") else \
                    "BRED" if code.startswith("5") else "BCYN"
            print(f"    {col(code, color)}  {col(bar, color, 'DIM')} {col(count,'GRY')}")
        print()

    # Top IPs
    if r.top_ips:
        print(col("  Top Source IPs:", "GRY"))
        for ip, count in list(r.top_ips.items())[:5]:
            bar = "█" * min(20, count // 5 + 1)
            print(f"    {col(ip,'BCYN'):<20} {col(bar,'BCYN','DIM')} {col(count,'GRY')}")
        print()

    # Anomalies
    if not r.anomalies:
        print(col("  ✓  No security anomalies detected.", "BGRN","BOLD"))
        return

    for sev in ["CRITICAL","HIGH","MEDIUM","LOW"]:
        items = [a for a in r.anomalies if a.severity == sev]
        if not items:
            continue
        colors = SEV_COLOR.get(sev, ("GRY",))
        print(col(f"\n  {sev} ({len(items)})", *colors, "BOLD"))
        hr("·","GRY")
        for a in items[:5]:   # show top 5 per severity
            print(f"  {col(a.anomaly, *colors)}")
            if a.line_num > 0:
                print(col(f"    Line {a.line_num}: {a.line[:80]}", "DIM"))
        if len(items) > 5:
            print(col(f"  … and {len(items)-5} more", "GRY"))
    print()


# ─── CVE Tracker display ──────────────────────────────────────

def run_cve_tracker():
    print()
    hr("─","GRY")
    print(col("  🛡  CVE TRACKER", "BOLD","BYLW"))
    hr("─","GRY")
    print()
    print(col("  Check software versions against NIST National Vulnerability Database.", "GRY"))
    print()
    software = input(col("  Software name (e.g. nginx, openssl, wordpress): ", "BCYN")).strip()
    version  = input(col("  Version (optional, e.g. 1.21.0): ", "BCYN")).strip()
    if not software:
        print(col("  No software entered.", "BRED")); return

    spinner = Spinner(f"Querying NVD for {software}")
    spinner.start()
    tracker = CVETracker()
    try:
        report = tracker.check(software, version)
    except Exception as e:
        spinner.stop()
        print(col(f"  CVE lookup failed: {e}", "BRED"))
        return
    spinner.stop(f"Found {len(report.cves)} CVE(s)")

    print()
    hr("─","GRY")
    print(col(f"  CVE Report: {software} {version}", "BOLD","BWHT"))
    hr("─","GRY")

    if not report.cves:
        print(col(f"\n  ✓  No CVEs found for '{software} {version}'", "BGRN"))
        print(col("  (Check software name spelling or try without version)", "DIM"))
        return

    for cve in report.cves:
        score_color = "BRED" if cve.cvss_score >= 9 else "BYLW" if cve.cvss_score >= 7 \
            else "BCYN" if cve.cvss_score >= 4 else "GRY"
        sev_colors  = SEV_COLOR.get(cve.severity, ("GRY",))
        print()
        print(f"  {col(cve.cve_id,'BWHT','BOLD')}  {col(f'CVSS {cve.cvss_score}', score_color,'BOLD')}  {col(cve.severity, *sev_colors)}")
        print(col(f"  Published: {cve.published}", "GRY"))
        print(f"  {col(cve.description, 'TEXT2' if False else 'DIM')}")
        if cve.references:
            print(col(f"  Ref: {cve.references[0]}", "BLU"))
    print()


# ─── Password Policy Audit display ───────────────────────────

def run_policy_auditor():
    print()
    hr("─","GRY")
    print(col("  🔑  PASSWORD POLICY AUDITOR", "BOLD","BMGT"))
    hr("─","GRY")
    print()
    print(col("  Audit your password POLICY settings (not actual passwords).", "GRY"))
    print()

    def ask_int(prompt, default):
        raw = input(col(f"  {prompt} [{default}]: ", "BCYN")).strip()
        try: return int(raw) if raw else default
        except ValueError: return default

    def ask_bool(prompt, default=False):
        raw = input(col(f"  {prompt} [{'Y/n' if default else 'y/N'}]: ", "BCYN")).strip().lower()
        if not raw: return default
        return raw == 'y'

    name            = input(col("  Policy name [Default Policy]: ","BCYN")).strip() or "Default Policy"
    min_length      = ask_int("Minimum password length", 8)
    require_upper   = ask_bool("Require uppercase letters?")
    require_lower   = ask_bool("Require lowercase letters?")
    require_digit   = ask_bool("Require digits?")
    require_special = ask_bool("Require special characters?")
    max_age         = ask_int("Password max age in days (0=never expires)", 0)
    prevent_reuse   = ask_int("Prevent reuse of last N passwords (0=no limit)", 0)
    lockout         = ask_int("Account lockout after N failed attempts (0=no lockout)", 0)

    auditor = PasswordPolicyAuditor()
    result  = auditor.audit(
        min_length=min_length,
        require_upper=require_upper,
        require_lower=require_lower,
        require_digit=require_digit,
        require_special=require_special,
        max_age_days=max_age,
        prevent_reuse=prevent_reuse,
        lockout_attempts=lockout,
        policy_name=name,
    )

    print()
    hr("─","GRY")
    print(col(f"  Policy Audit: {result.policy_name}", "BOLD","BWHT"))
    hr("─","GRY")
    print()

    grade_color = {"A":"BGRN","B":"BGRN","C":"BYLW","D":"BYLW","F":"BRED"}.get(result.grade,"GRY")
    score_bar   = "█" * (result.score // 10) + "░" * (10 - result.score // 10)
    print(f"  Score:  {col(score_bar, grade_color)}  {col(f'{result.score}/100', grade_color,'BOLD')}  Grade: {col(result.grade, grade_color,'BOLD')}")
    print()

    if result.passed:
        print(col("  ✓  Passing:", "BGRN","BOLD"))
        for p in result.passed:
            print(col(f"     ✓ {p}", "GRY"))
        print()

    if result.issues:
        print(col("  ✗  Issues:", "BRED","BOLD"))
        for issue in result.issues:
            print(col(f"     ✗ {issue}", "BYLW"))
        print()

    if result.recommendations:
        print(col("  Recommendations:", "BCYN","BOLD"))
        for r in result.recommendations:
            print(col(f"     → {r}", "CYN"))
        print()


# ─── Full report ──────────────────────────────────────────────

def run_full_report():
    print()
    hr("═","BRED")
    print(col("  📊  FULL SECURITY REPORT", "BOLD","BWHT"))
    hr("═","BRED")
    print()

    print(col("  This will run: Port Scan + SSL Check", "GRY"))
    host    = input(col("  Your server hostname/IP: ", "BCYN")).strip()
    domains = input(col("  Domains for SSL check (comma-sep): ", "BCYN")).strip()
    log_path= input(col("  Log file path (optional): ", "BCYN")).strip()

    report_lines = []
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    report_lines.append(f"SecureDash Full Security Report — {ts}")
    report_lines.append("=" * 60)

    if host:
        spinner = Spinner(f"Port scanning {host}")
        spinner.start()
        scanner = PortScanner()
        try:
            scan_result = scanner.scan(host)
            spinner.stop(f"Port scan complete")
            report_lines.append(f"\nPORT SCAN: {host} ({scan_result.ip})")
            report_lines.append(f"Open ports: {len(scan_result.open_ports)}")
            for p in scan_result.open_ports:
                risk = " [RISKY]" if p.risky else ""
                report_lines.append(f"  {p.port}/{p.service}{risk}")
            if scan_result.risky_open:
                report_lines.append(f"⚠ {len(scan_result.risky_open)} risky port(s) open!")
            display_scan_result(scan_result)
        except Exception as e:
            spinner.stop()
            print(col(f"  Port scan failed: {e}", "BRED"))

    if domains:
        domain_list = [d.strip() for d in domains.split(",") if d.strip()]
        spinner = Spinner("Checking SSL certificates")
        spinner.start()
        checker = SSLChecker()
        ssl_results = checker.check_many(domain_list)
        spinner.stop("SSL check complete")
        report_lines.append("\nSSL CERTIFICATES:")
        for r in ssl_results:
            report_lines.append(f"  {r.domain}: {r.status} ({r.days_left} days)")
        display_ssl_results_brief(ssl_results)

    if log_path:
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                log_content = f.read()
            spinner = Spinner("Analyzing logs")
            spinner.start()
            analyzer = LogAnalyzer()
            log_report = analyzer.analyze(log_content)
            spinner.stop(f"Log analysis complete")
            report_lines.append(f"\nLOG ANALYSIS: {log_report.total_lines} lines")
            report_lines.append(f"Anomalies: {len(log_report.anomalies)}")
            report_lines.append(f"Error rate: {log_report.error_rate}%")
            display_log_report(log_report)
        except Exception as e:
            print(col(f"  Log analysis failed: {e}", "BRED"))

    # Save report
    save = input(col("\n  Save report to file? [y/N]: ", "BCYN")).strip().lower()
    if save == 'y':
        fname = f"securedash_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        with open(fname, "w") as f:
            f.write("\n".join(report_lines))
        print(col(f"  ✓  Report saved to {fname}", "BGRN"))


def display_ssl_results_brief(results: list):
    for r in results:
        colors = SEV_COLOR.get(r.status, ("GRY",))
        status = col(r.status, *colors)
        days   = f"{r.days_left}d" if r.days_left is not None else "—"
        print(f"  {col(r.domain,'BWHT'):<40} {status:<22} {col(days,'GRY')}")


# ─── Main dashboard loop ──────────────────────────────────────

def run():
    os.system("cls" if os.name == "nt" else "clear")
    print_banner()

    print(col("  Defensive Security Monitoring Dashboard", "DIM"))
    print(col("  All tools are for defensive use on systems you own or administer.\n", "GRY"))

    while True:
        choice = print_main_menu()

        if choice == "1":
            run_port_scanner()
        elif choice == "2":
            run_ssl_checker()
        elif choice == "3":
            run_log_analyzer()
        elif choice == "4":
            run_cve_tracker()
        elif choice == "5":
            run_policy_auditor()
        elif choice == "6":
            run_full_report()
        elif choice in ("q", "quit", "exit"):
            print(col("\n  SecureDash closed.\n", "GRY"))
            break
        else:
            print(col("  Invalid choice.", "BRED"))

        input(col("\n  Press Enter to continue…", "GRY"))
        os.system("cls" if os.name == "nt" else "clear")
        print_banner()
