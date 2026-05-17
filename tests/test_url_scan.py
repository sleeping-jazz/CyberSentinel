from cybersentinel.scanners.url_risk import scan_url


def test_flags_ip_literal():
    result = scan_url("http://127.0.0.1/login")
    codes = {f.code for f in result.findings}
    assert "url_ip_literal" in codes


def test_flags_userinfo():
    result = scan_url("http://user:pass@example.com/")
    codes = {f.code for f in result.findings}
    assert "url_userinfo" in codes

