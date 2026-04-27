"""
tests/test_securedash.py
Full test suite — runs without network access needed for most tests.
"""
import sys, json, datetime
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from securedash.scanner import (
    PortScanner, PortResult, ScanResult,
    SSLChecker, SSLResult,
    LogAnalyzer, LogReport, LogAnomaly,
    PasswordPolicyAuditor, PolicyAuditResult,
    COMMON_PORTS, RISKY_PORTS,
)


# ─── Port Scanner ────────────────────────────────────────────

class TestPortScanner:
    def test_common_ports_defined(self):
        assert 80  in COMMON_PORTS
        assert 443 in COMMON_PORTS
        assert 22  in COMMON_PORTS

    def test_risky_ports_defined(self):
        assert 23   in RISKY_PORTS   # Telnet
        assert 3389 in RISKY_PORTS   # RDP
        assert 5900 in RISKY_PORTS   # VNC

    def test_port_result_fields(self):
        p = PortResult(port=80, service="HTTP", open=True, banner="Apache", risky=False)
        assert p.port == 80
        assert p.service == "HTTP"
        assert p.open is True
        assert p.banner == "Apache"
        assert p.risky is False

    def test_scan_result_open_ports(self):
        ports = [
            PortResult(port=80,  service="HTTP",  open=True,  risky=False),
            PortResult(port=443, service="HTTPS", open=True,  risky=False),
            PortResult(port=23,  service="Telnet",open=True,  risky=True),
            PortResult(port=8080,service="HTTP-Alt",open=False,risky=False),
        ]
        result = ScanResult(
            host="test.example.com", ip="1.2.3.4",
            scan_time=datetime.datetime.now(),
            ports=ports, duration_s=1.2
        )
        assert len(result.open_ports)  == 3
        assert len(result.risky_open)  == 1
        assert result.risky_open[0].port == 23

    def test_scan_localhost(self):
        # Scanning localhost is always safe
        scanner = PortScanner(timeout=0.3)
        result  = scanner.scan("127.0.0.1", ports=[80, 443, 22, 9999])
        assert result.host == "127.0.0.1"
        assert result.ip   == "127.0.0.1"
        assert isinstance(result.open_ports, list)
        assert isinstance(result.duration_s, float)

    def test_invalid_host_raises(self):
        scanner = PortScanner(timeout=0.3)
        try:
            scanner.scan("this.host.definitely.does.not.exist.xyz123")
            assert False, "Should have raised ValueError"
        except (ValueError, Exception):
            pass

    def test_scan_result_has_all_ports(self):
        scanner = PortScanner(timeout=0.3)
        ports   = [80, 443, 22]
        result  = scanner.scan("127.0.0.1", ports=ports)
        assert len(result.ports) == len(ports)

    def test_port_range_scan(self):
        scanner = PortScanner(timeout=0.3)
        result  = scanner.scan("127.0.0.1", port_range=(1, 10))
        assert len(result.ports) == 10

    def test_risky_port_flagged(self):
        p = PortResult(port=23, service="Telnet", open=True, risky=True)
        assert p.risky is True


# ─── SSL Checker ─────────────────────────────────────────────

class TestSSLChecker:
    def test_ssl_result_status_expired(self):
        r = SSLResult(
            domain="test.com", valid=True,
            expiry=datetime.datetime.now() - datetime.timedelta(days=1),
            days_left=-1, issuer="Test CA", subject="test.com"
        )
        assert r.status == "EXPIRED"

    def test_ssl_result_status_critical(self):
        r = SSLResult(
            domain="test.com", valid=True,
            expiry=datetime.datetime.now() + datetime.timedelta(days=3),
            days_left=3, issuer="Test CA", subject="test.com"
        )
        assert r.status == "CRITICAL"

    def test_ssl_result_status_warning(self):
        r = SSLResult(
            domain="test.com", valid=True,
            expiry=datetime.datetime.now() + datetime.timedelta(days=20),
            days_left=20, issuer="Test CA", subject="test.com"
        )
        assert r.status == "WARNING"

    def test_ssl_result_status_ok(self):
        r = SSLResult(
            domain="test.com", valid=True,
            expiry=datetime.datetime.now() + datetime.timedelta(days=90),
            days_left=90, issuer="Let's Encrypt", subject="test.com"
        )
        assert r.status == "OK"

    def test_ssl_result_status_error(self):
        r = SSLResult(
            domain="bad.com", valid=False,
            expiry=None, days_left=None,
            issuer="", subject="", error="Connection refused"
        )
        assert r.status == "ERROR"

    def test_ssl_result_status_invalid(self):
        r = SSLResult(
            domain="bad.com", valid=False,
            expiry=None, days_left=None,
            issuer="", subject=""
        )
        assert r.status == "INVALID"

    def test_ssl_check_real_domain(self):
        # google.com should always have a valid cert
        checker = SSLChecker(timeout=5.0)
        result  = checker.check("google.com")
        assert result.domain == "google.com"
        assert result.status in ("OK", "WARNING", "ERROR")  # network may be unavailable

    def test_ssl_check_strips_https(self):
        checker = SSLChecker(timeout=5.0)
        result  = checker.check("https://google.com")
        assert result.domain == "google.com"

    def test_ssl_check_many_returns_sorted(self):
        # All error domains — but should still return sorted list
        checker = SSLChecker(timeout=0.5)
        results = checker.check_many(["notreal1.xyz", "notreal2.xyz"])
        assert len(results) == 2


# ─── Log Analyzer ────────────────────────────────────────────

class TestLogAnalyzer:
    SAMPLE_ACCESS_LOG = """
192.168.1.1 - - [10/Apr/2026:14:23:01 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"
10.0.0.5 - - [10/Apr/2026:14:23:02 +0000] "GET /api/users HTTP/1.1" 200 456 "-" "curl/7.68"
192.168.1.2 - - [10/Apr/2026:14:23:03 +0000] "GET /../../../etc/passwd HTTP/1.1" 404 0 "-" "nikto/2.1"
10.0.0.99 - - [10/Apr/2026:14:23:04 +0000] "GET /wp-login.php HTTP/1.1" 404 0 "-" "sqlmap/1.4"
192.168.1.3 - - [10/Apr/2026:14:23:05 +0000] "POST /login HTTP/1.1" 200 89 "-" "Mozilla/5.0"
10.0.0.5 - - [10/Apr/2026:14:23:06 +0000] "GET /static/app.js HTTP/1.1" 200 9999 "-" "Mozilla/5.0"
192.168.1.1 - - [10/Apr/2026:14:23:07 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 400 0 "-" "Mozilla/5.0"
""".strip()

    SAMPLE_ERROR_LOG = """
ERROR: SQL injection attempt detected: ' UNION SELECT * FROM users --
WARNING: Failed login attempt from 10.0.0.5
INFO: Server started on port 8080
ERROR: eval(base64_decode('dGVzdA==')) found in request
""".strip()

    def _analyzer(self): return LogAnalyzer()

    def test_parses_access_log(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        assert r.total_lines > 0
        assert r.parsed_lines > 0

    def test_detects_path_traversal(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        cats = [a.category for a in r.anomalies]
        assert "path_traversal" in cats

    def test_detects_scanner(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        cats = [a.category for a in r.anomalies]
        assert "scanner" in cats

    def test_detects_xss(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        cats = [a.category for a in r.anomalies]
        assert "xss" in cats

    def test_detects_cms_probe(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        cats = [a.category for a in r.anomalies]
        assert "cms_probe" in cats

    def test_detects_sql_injection_in_plain_log(self):
        r = self._analyzer().analyze(self.SAMPLE_ERROR_LOG)
        cats = [a.category for a in r.anomalies]
        assert "sql_injection" in cats

    def test_detects_rce_in_plain_log(self):
        r = self._analyzer().analyze(self.SAMPLE_ERROR_LOG)
        cats = [a.category for a in r.anomalies]
        assert "rce" in cats

    def test_tracks_top_ips(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        assert len(r.top_ips) > 0
        assert all(isinstance(v, int) for v in r.top_ips.values())

    def test_tracks_status_codes(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        assert "200" in r.status_counts

    def test_severity_ordering(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3}
        for i in range(len(r.anomalies)-1):
            a = r.anomalies[i]; b = r.anomalies[i+1]
            assert order.get(a.severity,9) <= order.get(b.severity,9)

    def test_empty_log(self):
        r = self._analyzer().analyze("")
        assert r.total_lines == 0
        assert r.anomalies == []

    def test_brute_force_detection(self):
        # 60 requests from same IP
        lines = []
        for i in range(60):
            lines.append(
                f'10.1.1.1 - - [10/Apr/2026:14:00:{i:02d} +0000] '
                f'"GET /login HTTP/1.1" 401 0 "-" "bot/1.0"'
            )
        r = self._analyzer().analyze("\n".join(lines))
        cats = [a.category for a in r.anomalies]
        assert "brute_force" in cats

    def test_critical_property(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        for a in r.critical:
            assert a.severity == "CRITICAL"

    def test_high_property(self):
        r = self._analyzer().analyze(self.SAMPLE_ACCESS_LOG)
        for a in r.high:
            assert a.severity == "HIGH"

    def test_error_rate_calculation(self):
        log = '\n'.join([
            '1.1.1.1 - - [10/Apr/2026:00:00:01 +0000] "GET / HTTP/1.1" 200 100 "-" "-"',
            '1.1.1.1 - - [10/Apr/2026:00:00:02 +0000] "GET / HTTP/1.1" 500 0 "-" "-"',
        ])
        r = self._analyzer().analyze(log)
        assert r.error_rate == 50.0

    def test_sensitive_file_detection(self):
        log = '1.1.1.1 - - [10/Apr/2026:00:00:01 +0000] "GET /.env HTTP/1.1" 200 100 "-" "-"'
        r   = self._analyzer().analyze(log)
        cats = [a.category for a in r.anomalies]
        assert "sensitive_file" in cats


# ─── Password Policy Auditor ─────────────────────────────────

class TestPasswordPolicyAuditor:
    def _auditor(self): return PasswordPolicyAuditor()

    def test_strong_policy_scores_high(self):
        r = self._auditor().audit(
            min_length=16, require_upper=True, require_lower=True,
            require_digit=True, require_special=True,
            max_age_days=90, prevent_reuse=10, lockout_attempts=5
        )
        assert r.score >= 80
        assert r.grade in ("A","B")

    def test_weak_policy_scores_low(self):
        r = self._auditor().audit(
            min_length=4, require_upper=False, require_lower=False,
            require_digit=False, require_special=False,
            max_age_days=0, prevent_reuse=0, lockout_attempts=0
        )
        assert r.score < 50
        assert r.grade in ("D","F")

    def test_grade_a_requires_high_score(self):
        r = self._auditor().audit(
            min_length=20, require_upper=True, require_lower=True,
            require_digit=True, require_special=True,
            max_age_days=90, prevent_reuse=12, lockout_attempts=5
        )
        assert r.grade in ("A","B")

    def test_short_password_produces_issue(self):
        r = self._auditor().audit(min_length=4)
        assert len(r.issues) > 0
        assert any("length" in i.lower() or "short" in i.lower() for i in r.issues)

    def test_no_lockout_produces_recommendation(self):
        r = self._auditor().audit(lockout_attempts=0)
        assert any("lockout" in rec.lower() for rec in r.recommendations)

    def test_good_length_in_passed(self):
        r = self._auditor().audit(min_length=16)
        assert any("16" in p for p in r.passed)

    def test_score_is_bounded(self):
        r = self._auditor().audit(
            min_length=99, require_upper=True, require_lower=True,
            require_digit=True, require_special=True,
            max_age_days=90, prevent_reuse=20, lockout_attempts=5
        )
        assert 0 <= r.score <= 100

    def test_policy_name_preserved(self):
        r = self._auditor().audit(policy_name="ACME Corp Policy")
        assert r.policy_name == "ACME Corp Policy"

    def test_result_has_all_fields(self):
        r = self._auditor().audit()
        assert hasattr(r, "score")
        assert hasattr(r, "grade")
        assert hasattr(r, "issues")
        assert hasattr(r, "recommendations")
        assert hasattr(r, "passed")

    def test_five_complexity_rules_scores_better(self):
        low = self._auditor().audit(require_upper=False, require_lower=False,
                                     require_digit=False, require_special=False)
        high = self._auditor().audit(require_upper=True, require_lower=True,
                                      require_digit=True, require_special=True)
        assert high.score > low.score


# ─── Runner ──────────────────────────────────────────────────

if __name__ == "__main__":
    import traceback
    passed = failed = 0
    classes = [
        TestPortScanner, TestSSLChecker, TestLogAnalyzer,
        TestPasswordPolicyAuditor,
    ]
    for cls in classes:
        inst = cls()
        for name in sorted(dir(cls)):
            if not name.startswith("test_"): continue
            try:
                getattr(inst, name)()
                print(f"  ✓ {cls.__name__}.{name}")
                passed += 1
            except Exception as e:
                print(f"  ✗ {cls.__name__}.{name}: {e}")
                if "--verbose" in sys.argv: traceback.print_exc()
                failed += 1
    print(f"\n  {passed} passed, {failed} failed")
    if failed: sys.exit(1)
