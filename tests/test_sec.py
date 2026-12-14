import sec_utils


def test_parse_syslog_normal_day():
    result = sec_utils.parse_syslog_ts("Nov 18 02:10:03", 2026)
    assert result.year == 2026
    assert result.month == 11
    assert result.day == 18
    assert result.hour == 2
    assert result.minute == 10
    assert result.second == 3


def test_parse_syslog_padded_day():
    result = sec_utils.parse_syslog_ts("Nov  8 02:10:03", 2026)
    assert result.day == 8


def test_private_ip_10_range():
    assert sec_utils.is_private_ip("10.20.0.31") is True


def test_private_ip_172_range():
    assert sec_utils.is_private_ip("172.31.5.1") is True


def test_private_ip_192_range():
    assert sec_utils.is_private_ip("192.168.1.10") is True


def test_non_private_ip():
    assert sec_utils.is_private_ip("203.0.113.45") is False


def test_carrier_grade_nat_not_private():
    assert sec_utils.is_private_ip("100.64.0.1") is False


def test_defang_http():
    assert sec_utils.defang("http://a.b.example/x") == "hxxp://a[.]b[.]example/x"


def test_defang_https():
    assert sec_utils.defang("https://portal.example.com/login") == \
        "hxxps://portal[.]example[.]com/login"


def test_defang_ip():
    assert sec_utils.defang("203.0.113.45") == "203[.]0[.]113[.]45"


def test_entropy_empty():
    assert sec_utils.shannon_entropy("") == 0.0


def test_entropy_repeated():
    assert sec_utils.shannon_entropy("aaaa") == 0.0


def test_entropy_two_symbols():
    assert sec_utils.shannon_entropy("ab") == 1.0


def test_entropy_four_symbols():
    assert sec_utils.shannon_entropy("abcd") == 2.0


def test_roundup_normal():
    assert sec_utils.roundup(4.02) == 4.1


def test_roundup_exact():
    assert sec_utils.roundup(4.0) == 4.0


def test_roundup_cvss():
    assert sec_utils.roundup(7.51) == 7.6


def test_severity_none():
    assert sec_utils.cvss_severity(0.0) == "None"


def test_severity_low():
    assert sec_utils.cvss_severity(3.9) == "Low"


def test_severity_medium():
    assert sec_utils.cvss_severity(4.0) == "Medium"


def test_severity_high():
    assert sec_utils.cvss_severity(7.0) == "High"


def test_severity_critical():
    assert sec_utils.cvss_severity(9.0) == "Critical"