# 🛡 SecureDash — Defensive Security Dashboard

> *A Python security monitoring toolkit for sysadmins and developers. All defensive. Zero dependencies.*

SecureDash is a terminal dashboard for monitoring the security posture of **your own systems**. Run it against your servers, check your SSL certificates, analyze your logs, track CVEs for your stack.

---

## Quick Start

```bash
git clone https://github.com/OrbitScript/securedash
cd securedash

# Run the interactive dashboard
python -m securedash

# Or install and run
pip install -e .
securedash
```

---

## Modules

### ⚡ Port Scanner
Scan your own servers for open ports. Flags risky services (Telnet, RDP, VNC, Redis, MongoDB) and gives specific remediation advice for each.

```
PORT       SERVICE    STATUS    RISK         BANNER
22         SSH        OPEN      OK
80         HTTP       OPEN      OK           Apache/2.4
3389       RDP        OPEN      ⚠ RISKY
23         Telnet     OPEN      ⚠ RISKY

→ Port 3389 (RDP): Restrict to VPN/allowlist only
→ Port 23 (Telnet): Disable and use SSH instead
```

### 🔒 SSL Certificate Checker
Check expiry dates across all your domains simultaneously. Color-coded: green (OK), amber (< 30 days), red (< 7 days / expired).

```
DOMAIN               STATUS     DAYS LEFT   ISSUER
example.com          OK         87          Let's Encrypt
api.example.com      WARNING    22          DigiCert
old.example.com      CRITICAL   4           Let's Encrypt
test.example.com     EXPIRED    -3          Let's Encrypt
```

### 📋 Log Analyzer
Paste or load nginx/Apache/application logs. Detects:
- Path traversal (`../../etc/passwd`)
- SQL injection (`UNION SELECT`)
- XSS (`<script>`, `onerror=`)
- Remote code execution (`eval()`, `system()`)
- Security scanners (nikto, sqlmap, nmap, gobuster)
- Sensitive file access (`.env`, `.git/`, `.htpasswd`)
- Brute force (> 50 requests from same IP)
- WordPress/admin probes

### 🛡 CVE Tracker
Query the NIST National Vulnerability Database for known CVEs affecting your software stack.

```
CVE-2024-1234   CVSS 9.8   CRITICAL
Published: 2024-03-15
Remote code execution in nginx < 1.25.3
Ref: https://nvd.nist.gov/vuln/detail/CVE-2024-1234
```

### 🔑 Password Policy Auditor
Audit your password policy configuration — not actual passwords. Scores your policy 0–100 and grades it A–F.

```
Score:  ████████░░  78/100   Grade: B

✓ Passing:
   ✓ Minimum length 14 chars (good)
   ✓ Strong complexity requirements
   ✓ Account lockout after 5 attempts

✗ Issues:
   ✗ No password reuse prevention

→ Prevent reuse of last 10 passwords
```

### 📊 Full Security Report
Runs all checks in sequence and saves a timestamped report to disk.

---

## Usage

```bash
# Interactive dashboard
python -m securedash

# Import modules directly
from securedash.scanner import PortScanner, SSLChecker, LogAnalyzer

# Port scan your server
scanner = PortScanner(timeout=1.0)
result  = scanner.scan("your-server.com")
for port in result.open_ports:
    print(f"{port.port}/{port.service} {'RISKY' if port.risky else 'OK'}")

# SSL check
checker = SSLChecker()
results = checker.check_many(["example.com", "api.example.com"])
for r in results:
    print(f"{r.domain}: {r.status} ({r.days_left} days)")

# Log analysis
with open("/var/log/nginx/access.log") as f:
    log = f.read()
analyzer = LogAnalyzer()
report   = analyzer.analyze(log)
for anomaly in report.critical:
    print(f"CRITICAL: {anomaly.anomaly} — line {anomaly.line_num}")
```

---

## Zero Dependencies

Pure Python 3.8+ stdlib. No pip installs needed.

```
socket          — port scanning
ssl             — certificate checking
re              — log pattern matching
threading       — concurrent scanning
urllib          — CVE API queries
concurrent.futures — parallel checks
```

---

## License

MIT — defensive security tools for your own systems.
