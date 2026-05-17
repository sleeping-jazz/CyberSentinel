from cybersentinel.scanners.passwords import check_password


def test_short_password_high_risk():
    result = check_password("password")
    assert result.risk_score >= 30
    codes = {f.code for f in result.findings}
    assert "pw_blacklisted" in codes or "pw_too_short" in codes

