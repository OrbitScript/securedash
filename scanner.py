"""
securedash/scanner.py
──────────────────────
Defensive security scanning modules.

Modules:
  PortScanner     — scan your own hosts for open ports
  SSLChecker      — check certificate expiry across your domains
  LogAnalyzer     — parse server logs for anomalies
  CVETracker      — check software versions against known CVEs
  PasswordAuditor — audit password policy strength (no actual passwords)
"""

from __future__ import annotations

import re
import ssl
import socket
import hashlib
import datetime
import ipaddress
import urllib.request
import urllib.error
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed


# ─── Port Scanner ─────────────────────────────────────────────

COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    993:  "IMAPS",
    995:  "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017:"MongoDB",
}

RISKY_PORTS = {23, 21, 3389, 5900, 445, 6379, 27017, 9200}


@dataclass
class PortResult:
    port:    int
    service: str
    open:    bool
    banner:  str = ""
    risky:   bool = False


@dataclass
class ScanResult:
    host:       str
    ip:         str
    scan_time:  datetime.datetime
    ports:      List[PortResult]
    duration_s: float

    @property
    def open_ports(self) -> List[PortResult]:
        return [p for p in self.ports if p.open]

    @property
    def risky_open(self) -> List[PortResult]:
        return [p for p in self.open_ports if p.risky]


class PortScanner:
    """
    Scan your own hosts/servers for open ports.
    Uses non-blocking TCP connect — no root needed.
    """

    def __init__(self, timeout: float = 1.0, max_workers: int = 50):
        self.timeout     = timeout
        self.max_workers = max_workers

    def scan(self, host: str,
             ports: List[int] = None,
             port_range: Tuple[int,int] = None) -> ScanResult:
        """
        Scan a host for open ports.

        Args:
            host:       hostname or IP (your own server)
            ports:      specific list of ports to check
            port_range: (start, end) range instead

        Returns:
            ScanResult with all port findings
        """
        if ports is None:
            if port_range:
                ports = list(range(port_range[0], port_range[1] + 1))
            else:
                ports = list(COMMON_PORTS.keys())

        # Resolve hostname
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as e:
            raise ValueError(f"Cannot resolve '{host}': {e}")

        start = datetime.datetime.now()

        results = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as ex:
            futures = {ex.submit(self._check_port, ip, p): p for p in ports}
            for future in as_completed(futures):
                results.append(future.result())

        duration = (datetime.datetime.now() - start).total_seconds()
        results.sort(key=lambda r: r.port)

        return ScanResult(
            host=host, ip=ip,
            scan_time=start,
            ports=results,
            duration_s=round(duration, 2),
        )

    def _check_port(self, ip: str, port: int) -> PortResult:
        service = COMMON_PORTS.get(port, "unknown")
        risky   = port in RISKY_PORTS
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                # Try to grab banner
                banner = ""
                try:
                    sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = sock.recv(256).decode("utf-8", errors="ignore").split("\n")[0][:80]
                except Exception:
                    pass
                sock.close()
                return PortResult(port=port, service=service,
                                   open=True, banner=banner.strip(), risky=risky)
            sock.close()
        except Exception:
            pass
        return PortResult(port=port, service=service, open=False, risky=risky)


# ─── SSL Certificate Checker ──────────────────────────────────

@dataclass
class SSLResult:
    domain:      str
    valid:       bool
    expiry:      Optional[datetime.datetime]
    days_left:   Optional[int]
    issuer:      str
    subject:     str
    error:       str = ""

    @property
    def status(self) -> str:
        if self.error:              return "ERROR"
        if not self.valid:          return "INVALID"
        if self.days_left is None:  return "UNKNOWN"
        if self.days_left < 0:      return "EXPIRED"
        if self.days_left < 7:      return "CRITICAL"
        if self.days_left < 30:     return "WARNING"
        return "OK"

    @property
    def status_color(self) -> str:
        return {
            "OK":       "\033[92m",
            "WARNING":  "\033[93m",
            "CRITICAL": "\033[91m",
            "EXPIRED":  "\033[91m",
            "INVALID":  "\033[91m",
            "ERROR":    "\033[90m",
            "UNKNOWN":  "\033[90m",
        }.get(self.status, "\033[0m")


class SSLChecker:
    """Check SSL certificate status for your domains."""

    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout

    def check(self, domain: str, port: int = 443) -> SSLResult:
        """Check SSL certificate for a domain."""
        domain = domain.replace("https://","").replace("http://","").split("/")[0]
        try:
            ctx  = ssl.create_default_context()
            conn = ctx.wrap_socket(
                socket.create_connection((domain, port), timeout=self.timeout),
                server_hostname=domain
            )
            cert      = conn.getpeercert()
            conn.close()

            # Parse expiry
            expiry_str = cert.get("notAfter","")
            expiry     = None
            if expiry_str:
                expiry = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")

            days_left = None
            if expiry:
                days_left = (expiry - datetime.datetime.utcnow()).days

            # Parse issuer / subject
            issuer  = dict(x[0] for x in cert.get("issuer",  []))
            subject = dict(x[0] for x in cert.get("subject", []))

            return SSLResult(
                domain=domain, valid=True,
                expiry=expiry, days_left=days_left,
                issuer=issuer.get("organizationName","Unknown"),
                subject=subject.get("commonName", domain),
            )
        except ssl.SSLCertVerificationError as e:
            return SSLResult(domain=domain, valid=False, expiry=None,
                             days_left=None, issuer="", subject="",
                             error=str(e)[:80])
        except Exception as e:
            return SSLResult(domain=domain, valid=False, expiry=None,
                             days_left=None, issuer="", subject="",
                             error=str(e)[:80])

    def check_many(self, domains: List[str]) -> List[SSLResult]:
        results = []
        with ThreadPoolExecutor(max_workers=10) as ex:
            futures = {ex.submit(self.check, d): d for d in domains}
            for f in as_completed(futures):
                results.append(f.result())
        return sorted(results, key=lambda r: r.days_left or 9999)


# ─── Log Analyzer ─────────────────────────────────────────────

@dataclass
class LogAnomaly:
    line_num:   int
    line:       str
    anomaly:    str
    severity:   str   # LOW / MEDIUM / HIGH / CRITICAL
    category:   str


@dataclass
class LogReport:
    total_lines:   int
    parsed_lines:  int
    anomalies:     List[LogAnomaly]
    top_ips:       Dict[str, int]
    status_counts: Dict[str, int]
    error_rate:    float

    @property
    def critical(self) -> List[LogAnomaly]:
        return [a for a in self.anomalies if a.severity == "CRITICAL"]

    @property
    def high(self) -> List[LogAnomaly]:
        return [a for a in self.anomalies if a.severity == "HIGH"]


class LogAnalyzer:
    """
    Analyze web server / application logs for security anomalies.
    Detects: brute force, path traversal, injection attempts, scanner signatures.
    """

    # Suspicious patterns in request paths/agents
    ATTACK_PATTERNS = [
        (r'\.\./|\.\.\\',                         "CRITICAL", "path_traversal",   "Path traversal attempt"),
        (r'(?i)(union\s+select|select\s+from|drop\s+table|insert\s+into)', "CRITICAL", "sql_injection", "SQL injection attempt"),
        (r'(?i)(<script|javascript:|onload=|onerror=|alert\()', "HIGH",     "xss",            "XSS attempt"),
        (r'(?i)(eval\(|base64_decode|system\(|exec\(|passthru)', "CRITICAL", "rce",            "Remote code execution attempt"),
        (r'(?i)(wp-login|wp-admin|xmlrpc\.php)',   "MEDIUM",   "cms_probe",      "WordPress probe"),
        (r'(?i)(\.env|\.git/|\.htpasswd|web\.config|secrets)', "HIGH",  "sensitive_file", "Sensitive file access attempt"),
        (r'(?i)(nikto|sqlmap|nmap|masscan|zgrab|gobuster|dirb)', "HIGH", "scanner",       "Security scanner detected"),
        (r'(?i)(admin|phpmyadmin|pma|mysql|dbadmin)',            "MEDIUM","admin_probe",   "Admin panel probe"),
        (r'(?i)(/etc/passwd|/etc/shadow|/proc/self)', "CRITICAL","lfi",           "Local file inclusion attempt"),
        (r'(?i)(curl|wget|python-requests).{0,20}(attack|exploit|hack)', "HIGH", "malicious_tool", "Malicious tool signature"),
    ]

    # Nginx/Apache combined log format
    LOG_PATTERN = re.compile(
        r'(?P<ip>\d+\.\d+\.\d+\.\d+)\s+'
        r'(?P<ident>\S+)\s+(?P<user>\S+)\s+'
        r'\[(?P<time>[^\]]+)\]\s+'
        r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+'
        r'(?P<status>\d+)\s+(?P<size>\S+)'
        r'(?:\s+"(?P<referer>[^"]*)")?'
        r'(?:\s+"(?P<agent>[^"]*)")?'
    )

    def __init__(self):
        self._compiled = [(re.compile(p), sev, cat, desc)
                          for p, sev, cat, desc in self.ATTACK_PATTERNS]

    def analyze(self, log_content: str) -> LogReport:
        lines      = log_content.strip().splitlines()
        anomalies  = []
        ip_counts: Dict[str,int]     = {}
        status_counts: Dict[str,int] = {}
        parsed     = 0
        error_count = 0

        for i, line in enumerate(lines):
            line = line.strip()
            if not line:
                continue

            m = self.LOG_PATTERN.match(line)
            if m:
                parsed += 1
                ip     = m.group("ip")
                status = m.group("status")
                path   = m.group("path") or ""
                agent  = m.group("agent") or ""

                ip_counts[ip] = ip_counts.get(ip, 0) + 1
                status_counts[status] = status_counts.get(status, 0) + 1

                if status.startswith("5"):
                    error_count += 1

                # Check attack patterns — collect ALL matches per line
                check_text = path + " " + agent
                seen_cats = set()
                for pattern, sev, cat, desc in self._compiled:
                    if cat in seen_cats:
                        continue
                    if pattern.search(check_text):
                        anomalies.append(LogAnomaly(
                            line_num=i+1, line=line[:200],
                            anomaly=desc, severity=sev, category=cat
                        ))
                        seen_cats.add(cat)
            else:
                # Try plain-text anomaly detection
                check_text = line
                seen_cats = set()
                for pattern, sev, cat, desc in self._compiled:
                    if cat in seen_cats:
                        continue
                    if pattern.search(check_text):
                        anomalies.append(LogAnomaly(
                            line_num=i+1, line=line[:200],
                            anomaly=desc, severity=sev, category=cat
                        ))
                        seen_cats.add(cat)

        # Brute force: IP with > 50 requests
        for ip, count in ip_counts.items():
            if count > 50:
                anomalies.append(LogAnomaly(
                    line_num=0, line=f"IP {ip}: {count} requests",
                    anomaly=f"High request volume: {count} requests",
                    severity="HIGH", category="brute_force"
                ))

        # Sort anomalies by severity
        sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
        anomalies.sort(key=lambda a: sev_order.get(a.severity, 4))

        top_ips = dict(sorted(ip_counts.items(), key=lambda x: -x[1])[:10])
        error_rate = (error_count / max(parsed, 1)) * 100

        return LogReport(
            total_lines=len(lines),
            parsed_lines=parsed,
            anomalies=anomalies,
            top_ips=top_ips,
            status_counts=status_counts,
            error_rate=round(error_rate, 2),
        )


# ─── CVE Tracker ──────────────────────────────────────────────

@dataclass
class CVEEntry:
    cve_id:      str
    description: str
    severity:    str
    cvss_score:  float
    published:   str
    references:  List[str] = field(default_factory=list)


@dataclass
class CVEReport:
    software:  str
    version:   str
    cves:      List[CVEEntry]
    checked_at: datetime.datetime

    @property
    def critical_count(self) -> int:
        return sum(1 for c in self.cves if c.severity == "CRITICAL")


class CVETracker:
    """
    Check software versions against NIST NVD (National Vulnerability Database).
    Uses the public NVD API — no key required for basic use.
    """

    NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def check(self, software: str, version: str = "") -> CVEReport:
        """
        Query NVD for CVEs matching software name.
        """
        query = f"{software} {version}".strip()
        params = f"?keywordSearch={urllib.parse.quote(query)}&resultsPerPage=10"

        try:
            import urllib.parse
            url = self.NVD_API + f"?keywordSearch={urllib.parse.quote(query)}&resultsPerPage=10"
            req = urllib.request.Request(url, headers={"User-Agent": "SecureDash/1.0"})
            with urllib.request.urlopen(req, timeout=10) as r:
                import json
                data = json.loads(r.read())
        except Exception as e:
            return CVEReport(software=software, version=version,
                             cves=[], checked_at=datetime.datetime.now())

        cves = []
        for item in data.get("vulnerabilities", []):
            cve  = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc = next(
                (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "No description"
            )
            metrics = cve.get("metrics", {})
            cvss_data = (
                metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {}) or
                metrics.get("cvssMetricV30", [{}])[0].get("cvssData", {}) or
                metrics.get("cvssMetricV2",  [{}])[0].get("cvssData", {})
            )
            score    = cvss_data.get("baseScore", 0.0)
            severity = cvss_data.get("baseSeverity", "UNKNOWN")
            refs     = [r["url"] for r in cve.get("references", [])[:3]]

            cves.append(CVEEntry(
                cve_id=cve_id,
                description=desc[:200],
                severity=severity,
                cvss_score=score,
                published=cve.get("published","")[:10],
                references=refs,
            ))

        return CVEReport(
            software=software, version=version,
            cves=cves, checked_at=datetime.datetime.now()
        )


# ─── Password Policy Auditor ──────────────────────────────────

@dataclass
class PolicyAuditResult:
    """Audit a PASSWORD POLICY, not actual passwords."""
    policy_name:    str
    score:          int         # 0-100
    grade:          str
    issues:         List[str]
    recommendations: List[str]
    passed:         List[str]


class PasswordPolicyAuditor:
    """
    Audit password policy configuration (minimum length, complexity rules, etc.)
    Does NOT handle or store actual passwords.
    """

    def audit(self,
              min_length: int       = 8,
              require_upper: bool   = False,
              require_lower: bool   = False,
              require_digit: bool   = False,
              require_special: bool = False,
              max_age_days: int     = 0,
              prevent_reuse: int    = 0,
              lockout_attempts: int = 0,
              policy_name: str      = "Default Policy") -> PolicyAuditResult:
        """
        Score a password policy against security best practices.
        Input: policy settings (not actual passwords).
        """
        score  = 0
        issues = []
        passed = []
        recs   = []

        # Length checks
        if min_length >= 16:
            score += 30; passed.append(f"Minimum length {min_length} chars (excellent)")
        elif min_length >= 12:
            score += 20; passed.append(f"Minimum length {min_length} chars (good)")
        elif min_length >= 8:
            score += 10; issues.append(f"Min length {min_length} is acceptable but 12+ recommended")
            recs.append("Increase minimum password length to 12 or more characters")
        else:
            issues.append(f"Min length {min_length} is dangerously short")
            recs.append("CRITICAL: Increase minimum password length to at least 12 characters")

        # Complexity
        complexity = sum([require_upper, require_lower, require_digit, require_special])
        if complexity >= 3:
            score += 20; passed.append("Strong complexity requirements")
        elif complexity == 2:
            score += 10; issues.append("Only 2 complexity rules — consider adding more")
        else:
            issues.append("Weak complexity requirements")
            recs.append("Require uppercase, lowercase, digits, and special characters")

        # Max age
        if 60 <= max_age_days <= 180:
            score += 15; passed.append(f"Password expiry: {max_age_days} days (reasonable)")
        elif max_age_days == 0:
            issues.append("No password expiry policy")
            recs.append("Consider password expiry every 90-180 days")
        elif max_age_days < 30:
            issues.append("Password expiry too frequent — leads to weak incremental passwords")
            recs.append("Set password expiry to 60-180 days")
        else:
            score += 10

        # Reuse prevention
        if prevent_reuse >= 10:
            score += 15; passed.append(f"Prevents reuse of last {prevent_reuse} passwords")
        elif prevent_reuse >= 5:
            score += 8; passed.append(f"Prevents reuse of last {prevent_reuse} passwords")
        elif prevent_reuse == 0:
            issues.append("No password reuse prevention")
            recs.append("Prevent reuse of last 10 passwords")

        # Lockout
        if 3 <= lockout_attempts <= 10:
            score += 20; passed.append(f"Account lockout after {lockout_attempts} attempts")
        elif lockout_attempts == 0:
            issues.append("No account lockout policy — brute force risk")
            recs.append("Implement lockout after 5 failed attempts")
        else:
            score += 10

        # Grade
        if score >= 85:   grade = "A"
        elif score >= 70: grade = "B"
        elif score >= 55: grade = "C"
        elif score >= 40: grade = "D"
        else:             grade = "F"

        return PolicyAuditResult(
            policy_name=policy_name,
            score=score,
            grade=grade,
            issues=issues,
            recommendations=recs,
            passed=passed,
        )


# Lazy import fix for CVETracker
import urllib.parse
