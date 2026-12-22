"""Deterministic, offline URL analysis module.

Performs structural, lexical, punycode/IDN homograph, subdomain, query-parameter,
shortener, and brand-impersonation/typosquatting analysis completely offline.
Never visits, crawls, resolves DNS for, or opens submitted URLs.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit

import idna
import tldextract
from rapidfuzz import fuzz

from app.schemas.analysis import (
    AnalysisResponse,
    ExtractedUrl,
    Indicator,
    Severity,
    UrlMetadata,
)
from app.services.scoring import build_summary, score_indicators

ANALYSIS_METHOD = "deterministic_rules"

# Offline-only PSL extractor (zero outbound HTTP calls).
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "cutt.ly",
    "rb.gy",
    "is.gd",
    "t.co",
    "shorturl.at",
    "rebrand.ly",
    "ow.ly",
    "tiny.cc",
    "goo.gl",
    "bit.do",
    "s.id",
    "v.gd",
    "shorte.st",
}

_MESSAGING_DOMAINS = {
    "t.me",
    "telegram.me",
    "telegram.dog",
    "wa.me",
    "chat.whatsapp.com",
}

_SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "loan",
    "buzz",
    "vip",
    "shop",
    "link",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "cyou",
    "icu",
    "cfd",
    "sbs",
    "rest",
    "work",
    "support",
    "zip",
    "mov",
}

_EXECUTABLE_EXTENSIONS = (".apk", ".exe", ".msi", ".bat", ".scr", ".ps1", ".dmg")

_HOST_PHISHING_KEYWORDS = {
    "kyc",
    "verify",
    "verification",
    "secure",
    "security",
    "update",
    "login",
    "signin",
    "logon",
    "unblock",
    "unlock",
    "reactivate",
    "suspend",
    "suspended",
    "refund",
    "cashback",
    "reward",
    "rewards",
    "claim",
    "prize",
    "lottery",
    "challan",
    "electricity",
    "pan",
    "aadhaar",
    "adhar",
    "netbanking",
    "ebanking",
    "banking",
    "bank",
    "account",
    "wallet",
    "upi",
    "auth",
    "authenticate",
    "credential",
    "password",
    "otp",
    "support",
    "helpdesk",
}

_CREDENTIAL_PATH_KEYWORDS = {
    "login",
    "signin",
    "logon",
    "verify",
    "kyc",
    "password",
    "reset",
    "otp",
    "pin",
    "cvv",
    "auth",
    "update-kyc",
    "unlock",
    "unblock",
    "refund",
}

_SENSITIVE_QUERY_KEYS = {
    "otp",
    "pin",
    "mpin",
    "upipin",
    "upi_pin",
    "atmpin",
    "atm_pin",
    "cvv",
    "cvc",
    "password",
    "passwd",
    "pwd",
    "passcode",
    "aadhaar",
    "aadhar",
    "pan",
    "card",
    "cardnumber",
    "card_number",
    "cardno",
    "accountno",
    "account_no",
    "accno",
    "ssn",
}

_REDIRECT_QUERY_KEYS = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "redirecturl",
    "url",
    "next",
    "goto",
    "return",
    "return_to",
    "returnto",
    "return_url",
    "dest",
    "destination",
    "continue",
    "callback",
    "target",
}

# Brand keyword -> official registered domains.
_BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net", "hdfc.com"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net"},
    "icici": {"icicibank.com", "icicidirect.com"},
    "icicibank": {"icicibank.com", "icicidirect.com"},
    "axis": {"axisbank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "kotakbank": {"kotak.com", "kotakbank.com"},
    "pnb": {"pnbindia.in", "netpnb.com"},
    "pnbindia": {"pnbindia.in", "netpnb.com"},
    "bankofbaroda": {"bankofbaroda.in"},
    "canarabank": {"canarabank.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com", "pay.google.com"},
    "googlepay": {"google.com", "pay.google.com"},
    "npci": {"npci.org.in"},
    "rbi": {"rbi.org.in"},
    "sebi": {"sebi.gov.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "irctc": {"irctc.co.in"},
    "indiapost": {"indiapost.gov.in"},
    "amazon": {"amazon.in", "amazon.com", "amazon.co.uk"},
    "flipkart": {"flipkart.com"},
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.in", "pay.google.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com"},
    "netflix": {"netflix.com"},
}

# Longer distinctive brand stems used for typosquatting checks (minimizes false positives).
_TYPOSQUAT_STEMS = {
    stem: domains
    for stem, domains in _BRAND_OFFICIAL_DOMAINS.items()
    if len(stem) >= 5
}

# Known benign domains skipped for noisy heuristic checks.
_ALL_OFFICIAL_DOMAINS: set[str] = set().union(*_BRAND_OFFICIAL_DOMAINS.values())

_FAKE_TLD_SUBDOMAIN_TOKENS = {"com", "org", "net", "gov", "in", "co", "bank", "sbi"}


def _defang_url(url: str) -> str:
    """Return a non-clickable representation of a URL for safe display."""
    defanged = re.sub(r"(?i)^http", "hxxp", url, count=1)
    return defanged.replace(".", "[.]")


def _normalize_lookalike_token(token: str) -> str:
    """Fold common ASCII digit/character substitutions used in typosquatting."""
    folded = token.lower()
    folded = folded.replace("0", "o").replace("1", "l").replace("5", "s")
    folded = folded.replace("rn", "m").replace("vv", "w")
    return folded


def _script_family(ch: str) -> str | None:
    """Return broad Unicode script name for letters."""
    if not ch.isalpha():
        return None
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return None
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "DEVANAGARI" in name:
        return "DEVANAGARI"
    if "ARABIC" in name:
        return "ARABIC"
    return name.split()[0]


def _detect_scripts(text: str) -> set[str]:
    scripts: set[str] = set()
    for ch in text:
        family = _script_family(ch)
        if family:
            scripts.add(family)
    return scripts


def _is_official_domain(registered_domain: str) -> bool:
    return registered_domain in _ALL_OFFICIAL_DOMAINS or registered_domain.endswith(
        (".gov.in", ".nic.in", ".sbi")
    )


def _find_typosquat_match(domain_label: str, registered_domain: str) -> tuple[str, float] | None:
    """Detect lookalike spelling against distinctive brand stems using RapidFuzz."""
    if not domain_label or len(domain_label) < 4 or _is_official_domain(registered_domain):
        return None

    candidates = [domain_label]
    # Also inspect hyphen-separated chunks in case brand typo is embedded
    for chunk in re.split(r"[^a-z0-9]+", domain_label):
        if len(chunk) >= 5 and chunk != domain_label:
            candidates.append(chunk)

    best: tuple[str, float] | None = None
    for candidate in candidates:
        folded = _normalize_lookalike_token(candidate)
        for stem, official_domains in _TYPOSQUAT_STEMS.items():
            if registered_domain in official_domains:
                continue
            # Exact match after folding (e.g. "payt0m" -> "paytom" / "amaz0n" -> "amazon")
            if folded == stem and candidate != stem:
                return stem, 100.0
            # Skip very different lengths
            if abs(len(folded) - len(stem)) > 2:
                continue
            # Exact match is handled by brand_mismatch, not typosquatting
            if candidate == stem:
                continue
            score = fuzz.ratio(folded, stem)
            if score >= 82.0 and (best is None or score > best[1]):
                best = (stem, score)
    return best


def _extract_host_domain(raw_host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, suffix) using offline PSL data."""
    parts = _TLD_EXTRACTOR(raw_host)
    if parts.domain and parts.suffix:
        registered = f"{parts.domain}.{parts.suffix}".lower()
        return parts.subdomain.lower(), registered, parts.suffix.lower()
    return "", raw_host.lower(), ""


def analyze_url(raw_url: str) -> AnalysisResponse:
    """Analyze a single URL using deterministic offline rules and return a scored report."""
    trimmed = raw_url.strip()
    has_explicit_scheme = bool(
        re.match(r"^(?:https?|HTTPS?)://", trimmed)
    )
    has_backslash = "\\" in trimmed
    sanitized_for_parse = trimmed.replace("\\", "/")
    parse_target = sanitized_for_parse if has_explicit_scheme else f"http://{sanitized_for_parse}"

    parsed = urlsplit(parse_target)
    explicit_scheme = parsed.scheme.lower() if has_explicit_scheme else ""
    netloc = parsed.netloc
    raw_host = (parsed.hostname or "").lower().rstrip(".")
    path_lower = unquote(parsed.path or "").lower()
    query_raw = parsed.query or ""
    port = parsed.port

    defanged = _defang_url(trimmed)
    subdomain, registered_domain, suffix = _extract_host_domain(raw_host)
    domain_label = registered_domain.split(".")[0] if registered_domain else raw_host
    official_domain = _is_official_domain(registered_domain)

    indicators: list[Indicator] = []
    flags: list[str] = []

    # 1. Backslash or percent-encoding inside hostname / unusual characters
    if has_backslash:
        flags.append("backslash_in_url")
    netloc_unusual = has_backslash or ("%" in netloc) or any(
        ord(ch) > 127 for ch in netloc if not ch.isalpha()
    )
    if netloc_unusual:
        flags.append("unusual_characters")
        indicators.append(
            Indicator(
                id="url_unusual_characters",
                category="url_obfuscation",
                title="Unusual or misleading characters in URL",
                severity=Severity.MEDIUM,
                weight=20,
                description=(
                    "The URL contains backslashes, percent-encoding, or unusual symbols "
                    "in its host portion, which can cause browsers and parsers to interpret "
                    "the destination differently from how it looks."
                ),
                evidence=[defanged],
            )
        )

    # 2. Authority '@' obfuscation (user@host)
    if "@" in netloc:
        flags.append("at_userinfo_obfuscation")
        after_at = netloc.rsplit("@", 1)[-1]
        indicators.append(
            Indicator(
                id="url_at_userinfo_obfuscation",
                category="url_obfuscation",
                title="Misleading '@' redirect syntax in URL",
                severity=Severity.HIGH,
                weight=32,
                description=(
                    "Everything before the '@' symbol is ignored as userinfo by browsers. "
                    f"The real destination host appears to be '{after_at}', not the text before '@'."
                ),
                evidence=[defanged, f"Actual host: {after_at}"],
            )
        )

    # 3. Raw IP-based host
    is_ip_host = False
    try:
        ip_obj = ipaddress.ip_address(raw_host)
        is_ip_host = True
        flags.append("ip_address_host")
        indicators.append(
            Indicator(
                id="url_ip_address_host",
                category="url_obfuscation",
                title="IP address used instead of domain name",
                severity=Severity.HIGH,
                weight=28,
                description=(
                    "Legitimate banking, payment, and government websites almost always use "
                    "registered domain names rather than raw IP addresses."
                ),
                evidence=[f"Host IP: {ip_obj}"],
            )
        )
    except ValueError:
        pass

    # 4. Punycode / IDN homograph checks
    decoded_hostname: str | None = None
    if not is_ip_host:
        has_punycode = "xn--" in raw_host
        is_non_ascii = False
        try:
            raw_host.encode("ascii")
        except UnicodeEncodeError:
            is_non_ascii = True

        if has_punycode or is_non_ascii:
            flags.append("punycode_idn" if has_punycode else "non_ascii_idn")
            try:
                decoded_hostname = idna.decode(raw_host) if has_punycode else raw_host
            except idna.IDNAError:
                decoded_hostname = None
                flags.append("invalid_idn")

            scripts = _detect_scripts(decoded_hostname or raw_host)
            is_mixed_or_confusable = (
                len(scripts) >= 2
                or ("CYRILLIC" in scripts)
                or ("GREEK" in scripts)
            )
            if is_mixed_or_confusable:
                flags.append("homograph_script_risk")
                indicators.append(
                    Indicator(
                        id="url_idn_homograph_risk",
                        category="url_obfuscation",
                        title="Potential homograph (lookalike script) domain",
                        severity=Severity.HIGH,
                        weight=30,
                        description=(
                            "This internationalized domain uses non-Latin or mixed scripts "
                            "(such as Cyrillic or Greek characters) that can visually mimic "
                            "familiar English brand names."
                        ),
                        evidence=[
                            f"ASCII host: {raw_host}",
                            f"Decoded: {decoded_hostname or 'unparseable'}",
                            f"Scripts: {', '.join(sorted(scripts))}",
                        ],
                    )
                )
            else:
                indicators.append(
                    Indicator(
                        id="url_punycode_idn",
                        category="url_obfuscation",
                        title="Internationalized / punycode domain",
                        severity=Severity.LOW,
                        weight=14,
                        description=(
                            "The domain uses punycode or non-ASCII characters. While many IDNs "
                            "are legitimate, verify the spelling carefully to ensure it is not "
                            "a lookalike domain."
                        ),
                        evidence=[
                            f"Host: {raw_host}",
                            f"Decoded: {decoded_hostname or 'unparseable'}",
                        ],
                    )
                )

    # 5. Non-standard port
    if port is not None and port not in (80, 443):
        flags.append("non_standard_port")
        indicators.append(
            Indicator(
                id="url_non_standard_port",
                category="url_obfuscation",
                title="Non-standard port in URL",
                severity=Severity.MEDIUM,
                weight=16,
                description=(
                    f"The URL specifies port {port} instead of standard web ports (80/443). "
                    "Unusual ports are uncommon for official consumer or banking websites."
                ),
                evidence=[f"Port: {port}"],
            )
        )

    # 6. Plain HTTP transport (explicitly low-weight indicator)
    if explicit_scheme == "http":
        flags.append("insecure_http")
        indicators.append(
            Indicator(
                id="url_insecure_http",
                category="url_transport",
                title="Unencrypted HTTP connection",
                severity=Severity.LOW,
                weight=8,
                description=(
                    "The URL uses plain HTTP instead of HTTPS, meaning data sent to the site "
                    "is not encrypted. HTTP alone does not prove fraud, but never enter "
                    "credentials or payment details on HTTP pages."
                ),
                evidence=[f"Scheme: http:// ({defanged})"],
            )
        )

    # 7. URL shorteners and messaging redirects
    if registered_domain in _SHORTENER_DOMAINS or raw_host in _SHORTENER_DOMAINS:
        flags.append("url_shortener")
        indicators.append(
            Indicator(
                id="url_shortener_detected",
                category="url_redirect",
                title="Shortened URL hides true destination",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "URL shorteners hide the actual target website. Legitimate companies "
                    "occasionally use them, so this alone does not confirm fraud—avoid "
                    "clicking if the message is unexpected."
                ),
                evidence=[f"Shortener domain: {registered_domain}"],
            )
        )
    elif registered_domain in _MESSAGING_DOMAINS or raw_host in _MESSAGING_DOMAINS:
        flags.append("messaging_redirect")
        indicators.append(
            Indicator(
                id="url_messaging_redirect",
                category="url_redirect",
                title="Redirects to a WhatsApp or Telegram chat/group",
                severity=Severity.MEDIUM,
                weight=16,
                description=(
                    "This link directs users to a messaging chat or group rather than an "
                    "official website—commonly used in investment, task, and fake support scams."
                ),
                evidence=[f"Messaging domain: {registered_domain}"],
            )
        )

    # 8. Executable / APK downloads
    if any(path_lower.endswith(ext) for ext in _EXECUTABLE_EXTENSIONS):
        flags.append("executable_download")
        indicators.append(
            Indicator(
                id="url_executable_download",
                category="url_structure",
                title="Direct app or executable file download",
                severity=Severity.CRITICAL,
                weight=36,
                description=(
                    "The link points directly to an installable file (such as an APK or EXE). "
                    "Installing apps from unsolicited links is a major cause of malware and OTP theft."
                ),
                evidence=[f"Path: {parsed.path}"],
            )
        )

    # 9. Subdomain & domain-structure checks (skip official domains & shorteners)
    sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
    if not is_ip_host and not official_domain and registered_domain not in _SHORTENER_DOMAINS:
        if len(sub_labels) >= 3:
            flags.append("excessive_subdomains")
            indicators.append(
                Indicator(
                    id="url_excessive_subdomains",
                    category="url_structure",
                    title="Excessive nested subdomains",
                    severity=Severity.MEDIUM,
                    weight=16,
                    description=(
                        "Multiple nested subdomains can push the real registered domain out of "
                        f"sight on mobile screens. The actual registered domain is '{registered_domain}'."
                    ),
                    evidence=[f"Subdomain depth: {len(sub_labels)}", f"Registered domain: {registered_domain}"],
                )
            )

        if suffix in _SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")
            indicators.append(
                Indicator(
                    id="url_suspicious_tld",
                    category="url_structure",
                    title="Higher-risk top-level domain",
                    severity=Severity.LOW,
                    weight=14,
                    description=(
                        f"The ending '.{suffix}' is frequently used in low-cost disposable phishing "
                        "domains. A TLD alone does not prove fraud, so evaluate it alongside other signals."
                    ),
                    evidence=[f"TLD: .{suffix}"],
                )
            )

        hyphen_count = raw_host.count("-")
        if hyphen_count >= 3:
            flags.append("hyphenated_domain")
            indicators.append(
                Indicator(
                    id="url_hyphenated_domain",
                    category="url_structure",
                    title="Heavily hyphenated hostname",
                    severity=Severity.LOW,
                    weight=10,
                    description=(
                        "Domain names stuffed with multiple hyphens are often generated to imitate "
                        "official portals or combine urgent action words."
                    ),
                    evidence=[f"Host: {raw_host} ({hyphen_count} hyphens)"],
                )
            )

        if len(raw_host) >= 45:
            flags.append("long_hostname")
            indicators.append(
                Indicator(
                    id="url_long_hostname",
                    category="url_structure",
                    title="Unusually long hostname",
                    severity=Severity.LOW,
                    weight=8,
                    description=(
                        "Very long hostnames make it harder to notice the real registered domain, "
                        "especially on mobile browsers."
                    ),
                    evidence=[f"Hostname length: {len(raw_host)} characters"],
                )
            )

        # Brand checks: distinguish deceptive subdomain spoofing vs registered-domain mismatch vs typosquat
        sub_tokens = set(re.split(r"[^a-z0-9]+", subdomain))
        domain_tokens = set(re.split(r"[^a-z0-9]+", domain_label))

        matched_sub_brand: str | None = None
        for brand, official_set in _BRAND_OFFICIAL_DOMAINS.items():
            if brand in sub_tokens and registered_domain not in official_set:
                matched_sub_brand = brand
                break

        has_fake_tld_in_sub = len(sub_tokens & _FAKE_TLD_SUBDOMAIN_TOKENS) >= 2 and bool(sub_labels)

        if matched_sub_brand or has_fake_tld_in_sub:
            flags.append("subdomain_brand_spoof")
            evidence = [f"Registered domain: {registered_domain}"]
            if matched_sub_brand:
                evidence.insert(0, f"Brand '{matched_sub_brand}' appears in subdomain '{subdomain}'")
            if has_fake_tld_in_sub:
                evidence.append(f"Domain-like labels in subdomain: {subdomain}")
            indicators.append(
                Indicator(
                    id="url_subdomain_brand_impersonation",
                    category="url_impersonation",
                    title="Deceptive subdomain may impersonate a trusted brand",
                    severity=Severity.HIGH,
                    weight=30,
                    description=(
                        "A trusted brand or domain-like label appears in the subdomain, while the "
                        f"actual website belongs to '{registered_domain}'. Attackers use this layout "
                        "to look official at a glance."
                    ),
                    evidence=evidence,
                )
            )
        else:
            matched_domain_brand: str | None = None
            for brand, official_set in _BRAND_OFFICIAL_DOMAINS.items():
                if brand in domain_tokens and registered_domain not in official_set:
                    matched_domain_brand = brand
                    break

            if matched_domain_brand:
                flags.append("brand_domain_mismatch")
                indicators.append(
                    Indicator(
                        id="url_brand_impersonation",
                        category="url_impersonation",
                        title="Possible brand impersonation in domain",
                        severity=Severity.HIGH,
                        weight=28,
                        description=(
                            f"The domain references '{matched_domain_brand}', but '{registered_domain}' "
                            "is not in ScamShield's list of official domains for that brand."
                        ),
                        evidence=[f"Brand token: {matched_domain_brand}", f"Domain: {registered_domain}"],
                    )
                )
            else:
                typo = _find_typosquat_match(domain_label, registered_domain)
                if typo:
                    target_brand, similarity = typo
                    flags.append("typosquatting_similarity")
                    indicators.append(
                        Indicator(
                            id="url_typosquatting",
                            category="url_impersonation",
                            title="Possible lookalike / typosquatted domain",
                            severity=Severity.HIGH,
                            weight=26,
                            description=(
                                f"The domain name closely resembles '{target_brand}' "
                                f"({similarity:.0f}% similarity), which may indicate typosquatting "
                                "or character-substitution impersonation."
                            ),
                            evidence=[f"Domain: {registered_domain}", f"Similar to: {target_brand} ({similarity:.0f}%)"],
                        )
                    )

        # Credential/phishing keywords in hostname (skip single mild word on unrelated sites)
        host_tokens = set(re.split(r"[^a-z0-9]+", raw_host))
        matched_host_kw = sorted(host_tokens & _HOST_PHISHING_KEYWORDS)
        if len(matched_host_kw) >= 2:
            flags.append("phishing_keywords_in_host")
            indicators.append(
                Indicator(
                    id="url_credential_host_keywords",
                    category="url_structure",
                    title="Multiple sensitive action words in domain name",
                    severity=Severity.MEDIUM,
                    weight=22,
                    description=(
                        "Combining multiple banking, KYC, security, or login words inside a domain "
                        "name is a common pattern in phishing URLs."
                    ),
                    evidence=[f"Keywords: {', '.join(matched_host_kw[:5])}"],
                )
            )
            # Small bonus note only when paired with a credential-collection path
            path_tokens = set(re.split(r"[^a-z0-9]+", path_lower))
            matched_path_kw = sorted(path_tokens & _CREDENTIAL_PATH_KEYWORDS)
            if matched_path_kw:
                flags.append("credential_path_combo")
                indicators.append(
                    Indicator(
                        id="url_credential_path_combo",
                        category="url_structure",
                        title="Credential-style path on suspicious hostname",
                        severity=Severity.LOW,
                        weight=12,
                        description=(
                            "The path resembles a login or verification page on a domain that "
                            "already contains multiple sensitive action words."
                        ),
                        evidence=[f"Path keywords: {', '.join(matched_path_kw[:3])}"],
                    )
                )

    # 10. Query parameter inspection (record keys only, never expose sensitive values)
    query_pairs = parse_qsl(query_raw, keep_blank_values=True)
    query_keys = [k for k, _ in query_pairs if k]
    unique_query_keys = list(dict.fromkeys(query_keys))

    sensitive_keys = sorted({k.lower() for k in query_keys} & _SENSITIVE_QUERY_KEYS)
    if sensitive_keys:
        flags.append("sensitive_query_params")
        indicators.append(
            Indicator(
                id="url_sensitive_query_params",
                category="url_parameters",
                title="Sensitive personal or credential parameters in URL",
                severity=Severity.HIGH,
                weight=26,
                description=(
                    "The URL query string references sensitive fields such as OTP, PIN, password, "
                    "Aadhaar, PAN, or card details. Legitimate services avoid placing secrets in URLs."
                ),
                evidence=[f"Parameter names: {', '.join(sensitive_keys[:5])}"],
            )
        )

    redirect_evidence: list[str] = []
    for key, val in query_pairs:
        if key.lower() not in _REDIRECT_QUERY_KEYS:
            continue
        decoded_val = unquote(val).strip()
        if re.match(r"(?i)^(?:https?://|//)", decoded_val):
            target_parse = f"http:{decoded_val}" if decoded_val.startswith("//") else decoded_val
            target_host = (urlsplit(target_parse).hostname or "").lower().rstrip(".")
            _, target_reg, _ = _extract_host_domain(target_host)
            if target_reg and target_reg != registered_domain:
                redirect_evidence.append(f"{key} -> {target_reg}")

    if redirect_evidence:
        flags.append("external_redirect_param")
        indicators.append(
            Indicator(
                id="url_open_redirect_param",
                category="url_parameters",
                title="URL parameter redirects to another external domain",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "A query parameter points to a different website domain, a pattern sometimes "
                    "abused for open redirects to phishing pages."
                ),
                evidence=redirect_evidence[:3],
            )
        )

    if len(query_pairs) >= 8 or (len(query_raw) >= 200 and query_raw.count("%") >= 5):
        flags.append("noisy_query_string")
        indicators.append(
            Indicator(
                id="url_noisy_query_string",
                category="url_parameters",
                title="Unusually long or heavily encoded query string",
                severity=Severity.LOW,
                weight=8,
                description=(
                    "Complex query strings can be legitimate (for tracking or analytics), but "
                    "are also used to obscure redirects or phishing parameters."
                ),
                evidence=[f"{len(query_pairs)} parameters, {len(query_raw)} characters"],
            )
        )

    if "//" in (parsed.path or ""):
        flags.append("double_slash_path")
        indicators.append(
            Indicator(
                id="url_path_double_slash",
                category="url_structure",
                title="Repeated slashes in URL path",
                severity=Severity.LOW,
                weight=8,
                description=(
                    "Extra '//' segments in a URL path can occasionally be used to disguise "
                    "redirects or confuse readers."
                ),
                evidence=[f"Path: {parsed.path[:60]}"],
            )
        )

    scoring = score_indicators(indicators)
    summary = build_summary(
        risk_level=scoring.risk_level,
        risk_score=scoring.risk_score,
        indicators=scoring.indicators,
        subject="URL",
    )

    metadata = UrlMetadata(
        defanged_url=defanged,
        scheme=explicit_scheme or "unspecified",
        hostname=raw_host,
        decoded_hostname=decoded_hostname,
        registered_domain=registered_domain,
        subdomain=subdomain,
        port=port,
        query_param_keys=unique_query_keys[:15],
        flags=flags,
    )

    return AnalysisResponse(
        risk_score=scoring.risk_score,
        risk_level=scoring.risk_level,
        summary=summary,
        indicators=scoring.indicators,
        recommendations=scoring.recommendations,
        analysis_method=ANALYSIS_METHOD,
        extracted_urls=[
            ExtractedUrl(
                url=trimmed,
                defanged_url=defanged,
                domain=registered_domain,
                flags=flags,
            )
        ],
        url_metadata=metadata,
        score_breakdown=scoring.breakdown,
    )
