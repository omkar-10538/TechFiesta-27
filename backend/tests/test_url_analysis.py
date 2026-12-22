"""Unit tests for deterministic offline URL analysis."""

import pytest

from app.schemas.analysis import RiskLevel
from app.services.url_analysis import ANALYSIS_METHOD, analyze_url


def test_normal_https_url_is_low_risk_no_indicators() -> None:
    res = analyze_url("https://www.wikipedia.org/wiki/India")
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert res.indicators == []
    assert res.analysis_method == ANALYSIS_METHOD
    assert res.url_metadata is not None
    assert res.url_metadata.registered_domain == "wikipedia.org"
    assert res.url_metadata.defanged_url.startswith("hxxps://")


@pytest.mark.parametrize(
    "url",
    [
        "https://retail.onlinesbi.sbi/retail/login.htm",
        "https://www.hdfcbank.com/personal/pay/cards/credit-cards/login",
        "https://www.incometax.gov.in/iec/foportal/verify-pan",
        "https://github.com/myorg/bank-login-tutorial",
        "https://medium.com/@author/how-to-avoid-kyc-scams",
        "https://docs.python.org/3/library/urllib.parse.html",
        "https://example.com/reset-password?next=/dashboard",
    ],
)
def test_legitimate_urls_with_sensitive_words_stay_low_risk(url: str) -> None:
    res = analyze_url(url)
    assert res.risk_level == RiskLevel.LOW
    assert res.risk_score == 0
    assert res.indicators == []


def test_http_only_is_low_weight_indicator() -> None:
    res = analyze_url("http://example.com")
    assert res.risk_level == RiskLevel.LOW
    assert 0 < res.risk_score <= 15
    assert [ind.id for ind in res.indicators] == ["url_insecure_http"]


def test_bare_domain_does_not_penalize_omitted_scheme() -> None:
    res = analyze_url("example.com/about")
    assert res.risk_score == 0
    assert res.risk_level == RiskLevel.LOW
    assert res.url_metadata is not None
    assert res.url_metadata.scheme == "unspecified"


def test_ip_based_url_is_flagged() -> None:
    res = analyze_url("http://192.168.1.10/login")
    ids = {ind.id for ind in res.indicators}
    assert "url_ip_address_host" in ids
    assert "url_insecure_http" in ids
    assert res.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH)


def test_url_shortener_alone_does_not_overclaim_critical() -> None:
    res = analyze_url("https://bit.ly/3abc123")
    ids = {ind.id for ind in res.indicators}
    assert "url_shortener_detected" in ids
    assert res.risk_level == RiskLevel.LOW
    assert "not confirm fraud" in res.summary.lower() or "not indicate confirmed fraud" in res.summary.lower()


def test_punycode_cyrillic_homograph_flagged_high() -> None:
    res = analyze_url("https://xn--80ak6aa92e.com")
    ids = {ind.id for ind in res.indicators}
    assert "url_idn_homograph_risk" in ids
    assert res.url_metadata is not None
    assert res.url_metadata.decoded_hostname is not None
    assert res.risk_score >= 30


def test_punycode_single_script_latin_is_mild_low_notice() -> None:
    res = analyze_url("https://xn--bcher-kva.example")
    ids = {ind.id for ind in res.indicators}
    assert "url_punycode_idn" in ids
    assert "url_idn_homograph_risk" not in ids
    assert res.risk_level == RiskLevel.LOW


def test_misleading_subdomain_brand_spoof() -> None:
    res = analyze_url("https://www.sbi.co.in.evil.xyz/verify")
    ids = {ind.id for ind in res.indicators}
    assert "url_subdomain_brand_impersonation" in ids
    assert "url_excessive_subdomains" in ids
    assert "url_suspicious_tld" in ids
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_at_userinfo_obfuscation() -> None:
    res = analyze_url("https://www.hdfcbank.com@evil-login.xyz/auth")
    ids = {ind.id for ind in res.indicators}
    assert "url_at_userinfo_obfuscation" in ids
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_suspicious_query_parameters_and_external_redirect() -> None:
    res = analyze_url(
        "https://secure-bank.example/verify?otp=123456&pin=9999&redirect=https://evil.xyz/steal"
    )
    ids = {ind.id for ind in res.indicators}
    assert "url_sensitive_query_params" in ids
    assert "url_open_redirect_param" in ids
    assert "url_credential_host_keywords" in ids
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    # Parameter values must not leak into url_metadata.query_param_keys
    assert res.url_metadata is not None
    assert "123456" not in " ".join(res.url_metadata.query_param_keys)
    assert "otp" in res.url_metadata.query_param_keys


def test_brand_impersonation_and_typosquatting() -> None:
    mismatch = analyze_url("https://sbi-kyc-update.com")
    assert "url_brand_impersonation" in {ind.id for ind in mismatch.indicators}

    typo = analyze_url("https://payt0m-rewards.com")
    assert "url_typosquatting" in {ind.id for ind in typo.indicators}

    typo_extra = analyze_url("https://hdfcbankk.xyz/login")
    assert "url_typosquatting" in {ind.id for ind in typo_extra.indicators}


def test_apk_download_and_non_standard_port() -> None:
    res = analyze_url("https://verify-portal.xyz:8443/app/bank-kyc.apk")
    ids = {ind.id for ind in res.indicators}
    assert "url_executable_download" in ids
    assert "url_non_standard_port" in ids
    assert "url_suspicious_tld" in ids
    assert res.risk_level in (RiskLevel.HIGH, RiskLevel.CRITICAL)


def test_frontend_sample_url_is_assessed_honestly() -> None:
    res = analyze_url("https://secure-bank-verify.example/login")
    assert res.risk_level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
    ids = {ind.id for ind in res.indicators}
    assert "url_credential_host_keywords" in ids
    assert "url_credential_path_combo" in ids
