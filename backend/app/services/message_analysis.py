"""Deterministic, offline SMS & WhatsApp message analysis module.

Supports English, Hindi (Devanagari), and Hinglish social-engineering patterns.
Never visits or resolves extracted URLs and never logs raw user messages.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

import idna
import phonenumbers
import tldextract

from app.schemas.analysis import (
    AnalysisResponse,
    ExtractedPhone,
    ExtractedUrl,
    Indicator,
    Severity,
)
from app.services.scoring import build_summary, score_indicators

ANALYSIS_METHOD = "deterministic_rules"

# Offline-only PSL extractor (never makes outbound HTTP requests).
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
_HORIZONTAL_WS_RE = re.compile(r"[^\S\r\n]+")

_URL_RE = re.compile(
    r"(?i)(?<![@\w])"
    r"("
    r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+"
    r"|"
    r"(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|t\.co|shorturl\.at|rebrand\.ly|"
    r"ow\.ly|tiny\.cc|goo\.gl|t\.me|wa\.me|chat\.whatsapp\.com)/[^\s<>\"'()\[\]{}]+"
    r")"
)
_TRAILING_URL_PUNCT = ".,;:!?)]}>\"'"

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
}

_PHISHING_HOST_KEYWORDS = {
    "kyc",
    "verify",
    "verification",
    "secure",
    "update",
    "login",
    "signin",
    "unblock",
    "unlock",
    "reactivate",
    "suspend",
    "refund",
    "cashback",
    "reward",
    "claim",
    "prize",
    "lottery",
    "challan",
    "electricity",
    "bill",
    "pan",
    "aadhaar",
    "adhar",
    "netbanking",
    "ebanking",
    "upi",
}

# Known official domains for brand-mismatch checks (offline allowlist).
_BRAND_OFFICIAL_DOMAINS: dict[str, set[str]] = {
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "sbi.bank.in"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net", "hdfc.com"},
    "icici": {"icicibank.com", "icicidirect.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "pnb": {"pnbindia.in", "netpnb.com"},
    "bob": {"bankofbaroda.in"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com", "pay.google.com"},
    "npci": {"npci.org.in"},
    "rbi": {"rbi.org.in"},
    "sebi": {"sebi.gov.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "epfo": {"epfindia.gov.in"},
    "irctc": {"irctc.co.in"},
    "indiapost": {"indiapost.gov.in"},
}

# Patterns indicating a safety advisory / negation rather than a credential ask.
_SAFETY_NEGATION_RE = re.compile(
    r"(?i)("
    r"never\s+(?:share|disclose|give|tell|reveal|send)|"
    r"do\s+not\s+(?:share|disclose|give|tell|reveal|send)|"
    r"don['’]t\s+(?:share|disclose|give|tell|reveal|send)|"
    r"not\s+to\s+share|"
    r"(?:bank|we|rbi|npci|officials?)\s+(?:never|will\s+never|do\s+not|does\s+not)\s+(?:ask|call|request)|"
    r"avoid\s+sharing|"
    r"kabhi\s+(?:bhi\s+)?(?:na|mat)\s+(?:bata|share|de|bhej)|"
    r"share\s+(?:mat|na)\s+kar|"
    r"kisi\s+(?:ko|ke\s+sath)\s+(?:bhi\s+)?(?:na|mat)\s+(?:bata|share)|"
    r"कभी\s+(?:भी\s+)?(?:न|मत)\s*(?:बता|साझा|दे|भेज)|"
    r"साझा\s+(?:न|मत)\s+करें|"
    r"किसी\s+(?:को|के\s+साथ)\s+.*?(?:न|मत)\s+(?:बता|साझा)|"
    r"कभी\s+नहीं\s+मांग"
    r")"
)

_SENSITIVE_OTP_RE = re.compile(
    r"(?i)("
    r"(?:share|send|tell|give|provide|forward|read|verify|enter|submit|confirm|reply\s+with|type)"
    r"[^.!?\n]{0,35}\b(?:otp|one[\s-]?time[\s-]?password|cvv|cvc|atm\s*pin|upi\s*pin|mpin|pin\s*number|passcode|password|netbanking\s*password)\b"
    r"|"
    r"\b(?:otp|cvv|atm\s*pin|upi\s*pin|mpin|password|passcode)\b"
    r"[^.!?\n]{0,25}(?:bata(?:ye|iye|o|ein)?|bhej(?:o|ein|iye)?|share\s*kar(?:o|ein)?|daal(?:o|ein)?|de\s*d(?:o|ijiye)|mang|bhejiye)"
    r"|"
    r"(?:apna|aapka)\s+(?:otp|pin|cvv|password)\s+(?:bata|bhej|share|de|daal)"
    r"|"
    r"(?:ओटीपी|वन\s*टाइम\s*पासवर्ड|सीवीवी|पिन|पासवर्ड)[^।\n]{0,30}(?:बता|भेज|साझा|शेयर|दर्ज|डाल|दे)"
    r"|"
    r"(?:साझा|शेयर|बता|भेज)[^।\n]{0,25}(?:ओटीपी|सीवीवी|पिन|पासवर्ड)"
    r")"
)

_SENSITIVE_CARD_ID_RE = re.compile(
    r"(?i)("
    r"(?:share|send|update|verify|submit|enter|provide)[^.!?\n]{0,35}"
    r"\b(?:card\s*number|debit\s*card|credit\s*card|expiry\s*date|aadhaar|aadhar|pan\s*card|pan\s*number|account\s*number)\b"
    r"|"
    r"\b(?:aadhaar|aadhar|pan\s*card|card\s*details|bank\s*details)\b[^.!?\n]{0,25}(?:bhej|bata|share|update|verify)"
    r"|"
    r"(?:आधार|पैन\s*कार्ड|कार्ड\s*नंबर|खाता\s*संख्या)[^।\n]{0,25}(?:बता|भेज|साझा|अपडेट)"
    r")"
)

_ACCOUNT_BLOCK_RE = re.compile(
    r"(?i)("
    r"\b(?:account|a/c|acct|bank|card|debit\s*card|credit\s*card|sim|number|wallet|upi|netbanking|electricity|power|connection|service)\b"
    r"[^.!?\n]{0,40}"
    r"\b(?:block(?:ed)?|suspend(?:ed)?|deactivat(?:e|ed|ion)|freez(?:e|ed|en)|frozen|close(?:d)?|terminat(?:e|ed)|disconnect(?:ed|ion)?|hold|expire(?:d|s)?)\b"
    r"|"
    r"\b(?:khata|account|sim|card|upi|bijli|connection)\b[^.!?\n]{0,30}\b(?:band|block|suspend|kat|deactivat)\w*"
    r"|"
    r"(?:खाता|अकाउंट|कार्ड|सिम|बिजली|कनेक्शन)[^।\n]{0,30}(?:बंद|ब्लॉक|निलंबित|काट|निष्क्रिय|फ्रिज)"
    r")"
)

_KYC_TERM_RE = re.compile(
    r"(?i)("
    r"\b(?:e[\s-]?kyc|re[\s-]?kyc|kyc)\b"
    r"|"
    r"केवाईसी"
    r")"
)

_KYC_ACTION_RE = re.compile(
    r"(?i)("
    r"\b(?:update|verify|complete|submit|renew|pending|expired|overdue|immediately|urgent|online|link|click|call|block|suspend|deactivate)\b"
    r"|"
    r"\b(?:update\s*kar|pura\s*kar|turant|abhi|band|block|khatam)\w*"
    r"|"
    r"(?:अपडेट|सत्यापित|पूरा|तुरंत|बंद|ब्लॉक|लिंक)"
    r")"
)

_BRANCH_ONLY_RE = re.compile(
    r"(?i)\b(?:nearest\s+branch|visit\s+(?:the\s+)?branch|at\s+(?:your\s+)?(?:bank\s+)?branch|official\s+branch)\b"
)

_URGENCY_RE = re.compile(
    r"(?i)("
    r"\b(?:urgent(?:ly)?|immediately|right\s+now|act\s+now|asap|today(?:\s+only)?|"
    r"within\s+\d+\s*(?:min|mins|minutes?|hr|hrs|hours?|days?)|"
    r"last\s+(?:warning|chance|notice|date)|final\s+(?:warning|notice|reminder)|"
    r"expire(?:s|d)?\s+(?:today|soon|tonight)|tonight|deadline|hurry|"
    r"before\s+\d{1,2}\s*(?:am|pm)|avoid\s+(?:suspension|blocking|deactivation|penalty|disconnection))\b"
    r"|"
    r"\b(?:turant|abhi|aaj\s*hi|jaldi|aakhri\s*(?:mauka|chetavni)|24\s*ghante|warn\w*)\b"
    r"|"
    r"(?:तुरंत|अभी|आज\s*ही|जल्दी|अंतिम\s*चेतावनी|आखिरी\s*मौका|\d+\s*घंट[ेों])"
    r")"
)

_IMPERSONATION_ENTITY_RE = re.compile(
    r"(?i)("
    r"\b(?:sbi|state\s+bank|hdfc|icici|axis\s+bank|kotak|pnb|bank\s+of\s+baroda|canara\s+bank|"
    r"union\s+bank|yes\s+bank|rbi|reserve\s+bank|sebi|npci|uidai|aadhaar|income\s+tax|it\s+dept|"
    r"epfo|pf\s+office|lic|india\s+post|trai|dot|telecom|electricity\s+board|bescom|msedcl|"
    r"tata\s+power|paytm|phonepe|google\s+pay|gpay|amazon|flipkart|customer\s+care|bank\s+support|"
    r"bank\s+manager|helpdesk)\b"
    r"|"
    r"(?:भारतीय\s+रिजर्व\s+बैंक|स्टेट\s+बैंक|बैंक\s+अधिकारी|कस्टमर\s+केयर|आयकर\s+विभाग|बिजली\s+विभाग)"
    r")"
)

_INVESTMENT_GUARANTEE_RE = re.compile(
    r"(?i)("
    r"\b(?:guaranteed|assured|fixed|risk[\s-]?free|sure[\s-]?shot)\b[^.!?\n]{0,35}"
    r"(?:\b(?:return|returns|profit|profits|income|earning|earnings|roi|payout|rs\.?|inr)\b|₹|\d+\s*[%x])"
    r"|"
    r"\b(?:double|triple|10x|5x|2x|3x)\b[^.!?\n]{0,25}\b(?:money|investment|amount|cash|paisa|paise)\b"
    r"|"
    r"\binvest\s+(?:₹|rs\.?|inr)?\s*[\d,]+\b[^.!?\n]{0,60}\b(?:get|earn|receive|win|return)\b[^.!?\n]{0,25}(?:₹|rs\.?|inr)?\s*[\d,]+"
    r"|"
    r"\b(?:daily|weekly|monthly)\s+(?:guaranteed|fixed|assured)?\s*(?:return|profit|income)\b[^.!?\n]{0,25}(?:\d+%|₹|\b(?:rs\.?|inr)\b)"
    r"|"
    r"\b(?:pakka\s+munafa|double\s+paisa|guaranteed\s+return|roz\s+kamay[ei]|ghar\s+baithe\s+kamay[ei])\b"
    r"|"
    r"(?:गारंटीड|पक्का\s*मुनाफा|दोगुना|निश्चित\s*रिटर्न|बिना\s*जोखिम\s*लाभ|रोज\s*कमाएं)"
    r")"
)

_SCARCITY_RE = re.compile(
    r"(?i)("
    r"\b(?:limited\s+(?:slots?|seats?|spots?|offer|time)|only\s+\d+\s+(?:slots?|seats?|spots?)\s+left|"
    r"vip\s+(?:group|channel|tip|member)|exclusive\s+(?:offer|tip|group)|join\s+fast|few\s+seats)\b"
    r"|"
    r"\b(?:sirf\s+\d+\s*(?:seat|slot)|limited\s+slot|jaldi\s+join)\b"
    r"|"
    r"(?:सीमित\s*सीट|सीमित\s*स्लॉट|जल्दी\s*जुड़ें)"
    r")"
)

_MESSAGING_GROUP_TEXT_RE = re.compile(
    r"(?i)("
    r"\b(?:join\s+(?:our\s+)?(?:telegram|whatsapp)\s+(?:group|channel)|"
    r"dm\s+(?:me\s+)?on\s+(?:whatsapp|telegram)|"
    r"message\s+(?:us\s+)?on\s+whatsapp\s+(?:for|to))\b"
    r"|"
    r"\b(?:telegram\s+group\s+join|whatsapp\s+par\s+message)\b"
    r")"
)

_UPI_REFUND_TRAP_RE = re.compile(
    r"(?i)("
    r"\b(?:enter|type|input|put)\s+(?:your\s+)?(?:upi\s*)?pin\b[^.!?\n]{0,55}\b(?:receive|get|claim|refund|cashback|credit|prize)\b"
    r"|"
    r"\b(?:scan|approve)\s+(?:the\s+|this\s+)?(?:qr|collect\s+request|payment\s+request)\b[^.!?\n]{0,55}\b(?:receive|get|claim|refund|cashback|prize)\b"
    r"|"
    r"\b(?:refund|cashback|prize)\b[^.!?\n]{0,60}\b(?:enter\s+(?:your\s+)?(?:upi\s*)?pin|scan\s+(?:the\s+|this\s+)?qr|approve\s+(?:the\s+|this\s+)?(?:collect|payment)?\s*request)\b"
    r"|"
    r"\b(?:paise|paisa|refund|cashback)\s+(?:paane|lene|milega)\s+ke\s+liye\s+(?:upi\s*)?pin\b"
    r"|"
    r"(?:पैसे|रिफंड|कैशबैक)[^।\n]{0,35}(?:पिन\s*डालें|क्यूआर\s*स्कैन)"
    r")"
)

_UPFRONT_FEE_RE = re.compile(
    r"(?i)("
    r"\b(?:processing\s+fee|registration\s+fee|release\s+charge|customs?\s+(?:duty|fee|clearance)|"
    r"security\s+deposit|advance\s+fee|pay\s+tax\s+first|unlock\s+fee|joining\s+fee)\b"
    r"|"
    r"(?:प्रोसेसिंग\s*फीस|रजिस्ट्रेशन\s*फीस|कस्टम\s*शुल्क|अग्रिम\s*भुगतान)"
    r")"
)

_LOTTERY_PRIZE_RE = re.compile(
    r"(?i)("
    r"\b(?:congratulations|congrats)\b[!,\s]{1,5}[^\n?]{0,45}\b(?:won|winner|prize|lottery|jackpot|lucky\s+draw|kbc|reward)\b"
    r"|"
    r"\b(?:lottery\s+winner|kbc\s+winner|lucky\s+draw\s+winner|claim\s+your\s+prize|won\s+(?:₹|rs\.?|inr)\s*[\d,]+(?:\s*(?:lakh|crore))?)\b"
    r"|"
    r"\b(?:aapne|aap)\s+.*\b(?:lakh|crore|inam|lottery|kbc)\b.*\b(?:jeeta|jeete)\b"
    r"|"
    r"(?:लॉटरी|इनाम|केबीसी)[^।\n]{0,25}(?:जीता|विजेता|क्लेम)"
    r")"
)

_JOB_TASK_RE = re.compile(
    r"(?i)("
    r"\b(?:part[\s-]?time\s+job|work\s+from\s+home|online\s+task|prepaid\s+task|like\s+and\s+subscribe|rate\s+hotels?|youtube\s+like)\b"
    r"[^.!?\n]{0,45}"
    r"\b(?:earn|salary|income|daily|per\s+day|₹|rs\.?|inr|telegram|whatsapp)\b"
    r")"
)

_REMOTE_ACCESS_RE = re.compile(
    r"(?i)("
    r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|ammyy|screen[\s-]?share\s+app)\b"
    r")"
)

_DIGITAL_ARREST_RE = re.compile(
    r"(?i)("
    r"\b(?:digital\s+arrest|arrest\s+warrant|money\s+laundering|narcotics|drugs?\s+found\s+in\s+(?:your\s+)?parcel|"
    r"cbi\s+officer|ed\s+officer|crime\s+branch|cyber\s+cell\s+warrant|customs\s+seized)\b"
    r"|"
    r"(?:डिजिटल\s*अरेस्ट|गिरफ्तारी\s*वारंट|मनी\s*लॉन्ड्रिंग|सीबीआई\s*अधिकारी)"
    r")"
)

_FALLBACK_IN_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+91[\s-]?|0)?([6-9]\d{4}[\s-]?\d{5})(?!\d)"
)


@dataclass(frozen=True)
class _UrlAnalysisSummary:
    extracted: list[ExtractedUrl]
    has_shortener: bool
    has_phishing_structure: bool
    has_apk: bool
    has_insecure_http: bool
    has_messaging_redirect: bool
    shortener_evidence: list[str]
    phishing_evidence: list[str]
    apk_evidence: list[str]
    http_evidence: list[str]
    messaging_evidence: list[str]


def normalize_text(raw: str) -> str:
    """Normalize Unicode compatibility forms and remove invisible characters."""
    text = unicodedata.normalize("NFKC", raw)
    text = _ZERO_WIDTH_RE.sub("", text)
    text = _HORIZONTAL_WS_RE.sub(" ", text)
    return text.strip()


def _defang_url(url: str) -> str:
    """Return a non-clickable representation of a URL for safe display."""
    defanged = re.sub(r"(?i)^http", "hxxp", url, count=1)
    return defanged.replace(".", "[.]")


def _extract_matches(pattern: re.Pattern[str], text: str, max_items: int = 3) -> list[str]:
    """Return up to ``max_items`` unique matched snippets (trimmed for readability)."""
    results: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(text):
        snippet = " ".join(match.group(0).strip().split())
        if len(snippet) > 90:
            snippet = snippet[:87] + "..."
        key = snippet.lower()
        if snippet and key not in seen:
            seen.add(key)
            results.append(snippet)
            if len(results) >= max_items:
                break
    return results


def _has_safety_negation(text: str, match_start: int, match_end: int) -> bool:
    """Check whether a sensitive-data match sits inside a safety warning/negation."""
    window_start = max(0, match_start - 55)
    window_end = min(len(text), match_end + 35)
    window = text[window_start:window_end]
    return bool(_SAFETY_NEGATION_RE.search(window))


def _find_non_negated_matches(
    pattern: re.Pattern[str],
    text: str,
    max_items: int = 3,
) -> list[str]:
    """Return matched snippets that are not inside safety-advisory negation context."""
    results: list[str] = []
    seen: set[str] = set()
    for match in pattern.finditer(text):
        if _has_safety_negation(text, match.start(), match.end()):
            continue
        snippet = " ".join(match.group(0).strip().split())
        if len(snippet) > 90:
            snippet = snippet[:87] + "..."
        key = snippet.lower()
        if snippet and key not in seen:
            seen.add(key)
            results.append(snippet)
            if len(results) >= max_items:
                break
    return results


def _detect_script_hint(text: str) -> str:
    """Best-effort lightweight script hint for explainability."""
    has_devanagari = any("\u0900" <= ch <= "\u097f" for ch in text)
    has_latin = any("a" <= ch.lower() <= "z" for ch in text)
    if has_devanagari and has_latin:
        return "hi+en"
    if has_devanagari:
        return "hi"
    return "en"


def _analyze_urls_offline(text: str) -> _UrlAnalysisSummary:
    """Extract and structurally inspect URLs completely offline."""
    extracted: list[ExtractedUrl] = []
    seen_urls: set[str] = set()

    shortener_evidence: list[str] = []
    phishing_evidence: list[str] = []
    apk_evidence: list[str] = []
    http_evidence: list[str] = []
    messaging_evidence: list[str] = []

    for match in _URL_RE.finditer(text):
        raw_url = match.group(1).rstrip(_TRAILING_URL_PUNCT)
        if not raw_url or raw_url.lower() in seen_urls:
            continue
        seen_urls.add(raw_url.lower())

        parse_target = raw_url if "://" in raw_url else f"http://{raw_url}"
        parsed = urlsplit(parse_target)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc
        host = (parsed.hostname or "").lower().rstrip(".")
        path_lower = (parsed.path or "").lower()

        flags: list[str] = []
        tld_parts = _TLD_EXTRACTOR(host)
        registered_domain = (
            f"{tld_parts.domain}.{tld_parts.suffix}".lower()
            if tld_parts.domain and tld_parts.suffix
            else host
        )
        suffix = tld_parts.suffix.lower()
        subdomain = tld_parts.subdomain.lower()

        defanged = _defang_url(raw_url)

        # Insecure plain HTTP when explicit scheme provided
        if raw_url.lower().startswith("http://"):
            flags.append("insecure_http")
            http_evidence.append(defanged)

        # URL shorteners hide true destination
        if registered_domain in _SHORTENER_DOMAINS or host in _SHORTENER_DOMAINS:
            flags.append("url_shortener")
            shortener_evidence.append(defanged)

        # Messaging group/chat redirects
        if registered_domain in _MESSAGING_DOMAINS or host in _MESSAGING_DOMAINS:
            flags.append("messaging_redirect")
            messaging_evidence.append(defanged)

        # APK download links
        if path_lower.endswith(".apk") or ".apk?" in raw_url.lower():
            flags.append("apk_download")
            apk_evidence.append(defanged)

        # Authority @ obfuscation
        if "@" in netloc:
            flags.append("at_obfuscation")
            phishing_evidence.append(f"{defanged} (contains '@' redirect syntax)")

        # Raw IP host
        try:
            ipaddress.ip_address(host)
            flags.append("ip_address_host")
            phishing_evidence.append(f"{defanged} (uses raw IP address)")
        except ValueError:
            pass

        # Punycode / IDN homograph indicator
        if "xn--" in host:
            flags.append("punycode_idn")
            phishing_evidence.append(f"{defanged} (internationalized/punycode domain)")
        else:
            try:
                host.encode("ascii")
            except UnicodeEncodeError:
                try:
                    idna.encode(host)
                    flags.append("non_ascii_host")
                    phishing_evidence.append(f"{defanged} (non-ASCII characters in domain)")
                except idna.IDNAError:
                    flags.append("invalid_idn_host")
                    phishing_evidence.append(f"{defanged} (malformed domain encoding)")

        # Non-standard port
        if parsed.port is not None and parsed.port not in (80, 443):
            flags.append("non_standard_port")
            phishing_evidence.append(f"{defanged} (non-standard port :{parsed.port})")

        # Suspicious TLD
        if suffix in _SUSPICIOUS_TLDS:
            flags.append("suspicious_tld")
            phishing_evidence.append(f"{defanged} (high-risk TLD '.{suffix}')")

        # Excessive subdomains
        sub_labels = [lbl for lbl in subdomain.split(".") if lbl]
        if len(sub_labels) >= 3:
            flags.append("excessive_subdomains")
            phishing_evidence.append(f"{defanged} (excessive subdomains)")

        # Financial/phishing keywords in domain tokens (skip shorteners/messaging)
        if registered_domain not in _SHORTENER_DOMAINS and registered_domain not in _MESSAGING_DOMAINS:
            host_tokens = set(re.split(r"[^a-z0-9]+", host))
            matched_kw = sorted(host_tokens & _PHISHING_HOST_KEYWORDS)
            if matched_kw:
                flags.append("phishing_keywords_in_domain")
                phishing_evidence.append(
                    f"{defanged} (domain contains {', '.join(matched_kw[:3])})"
                )

            # Brand mismatch check
            for brand, official_domains in _BRAND_OFFICIAL_DOMAINS.items():
                if brand in host_tokens and registered_domain not in official_domains:
                    flags.append("brand_domain_mismatch")
                    phishing_evidence.append(
                        f"{defanged} (references '{brand}' on unofficial domain '{registered_domain}')"
                    )
                    break

        extracted.append(
            ExtractedUrl(
                url=raw_url,
                defanged_url=defanged,
                domain=registered_domain,
                flags=flags,
            )
        )

    return _UrlAnalysisSummary(
        extracted=extracted,
        has_shortener=bool(shortener_evidence),
        has_phishing_structure=bool(phishing_evidence),
        has_apk=bool(apk_evidence),
        has_insecure_http=bool(http_evidence),
        has_messaging_redirect=bool(messaging_evidence),
        shortener_evidence=shortener_evidence,
        phishing_evidence=phishing_evidence,
        apk_evidence=apk_evidence,
        http_evidence=http_evidence,
        messaging_evidence=messaging_evidence,
    )


def _strip_urls(text: str) -> str:
    """Remove URL substrings before extracting phone numbers to avoid URL ID false positives."""
    return _URL_RE.sub(" ", text)


def _extract_phone_numbers(text: str) -> list[ExtractedPhone]:
    """Extract phone numbers offline without labeling unfamiliar numbers as scams."""
    cleaned = _strip_urls(text)
    extracted: list[ExtractedPhone] = []
    seen_digits: set[str] = set()

    for match in phonenumbers.PhoneNumberMatcher(cleaned, "IN"):
        number = match.number
        formatted = phonenumbers.format_number(
            number, phonenumbers.PhoneNumberFormat.INTERNATIONAL
        )
        digits = re.sub(r"\D", "", formatted)
        if digits in seen_digits:
            continue
        seen_digits.add(digits)

        is_valid = phonenumbers.is_valid_number(number)
        region = phonenumbers.region_code_for_number(number)
        num_type = phonenumbers.number_type(number)
        flags: list[str] = []
        if num_type == phonenumbers.PhoneNumberType.MOBILE:
            flags.append("mobile_format")
        elif num_type == phonenumbers.PhoneNumberType.TOLL_FREE:
            flags.append("toll_free_format")

        extracted.append(
            ExtractedPhone(
                display=formatted,
                is_valid_format=is_valid,
                region=region,
                flags=flags,
            )
        )

    if not extracted:
        for match in _FALLBACK_IN_PHONE_RE.finditer(cleaned):
            raw_digits = re.sub(r"\D", "", match.group(1))
            if raw_digits in seen_digits:
                continue
            seen_digits.add(raw_digits)
            extracted.append(
                ExtractedPhone(
                    display=f"+91 {raw_digits[:5]} {raw_digits[5:]}",
                    is_valid_format=True,
                    region="IN",
                    flags=["mobile_format"],
                )
            )

    return extracted


def analyze_message(message: str, channel: str | None = None) -> AnalysisResponse:
    """Analyze an SMS/WhatsApp message using deterministic rules and return a scored report."""
    normalized = normalize_text(message)
    script_hint = _detect_script_hint(normalized)
    indicators: list[Indicator] = []

    url_summary = _analyze_urls_offline(normalized)
    phone_numbers = _extract_phone_numbers(normalized)

    # 1. Sensitive data requests (negation-aware)
    otp_matches = _find_non_negated_matches(_SENSITIVE_OTP_RE, normalized)
    if otp_matches:
        indicators.append(
            Indicator(
                id="otp_pin_credential_request",
                category="sensitive_data",
                title="Request for OTP, PIN, or password",
                severity=Severity.CRITICAL,
                weight=40,
                description=(
                    "The message asks you to share, send, or enter confidential credentials "
                    "such as an OTP, PIN, CVV, or password. Legitimate banks and officials "
                    "do not ask for these over SMS or WhatsApp."
                ),
                evidence=otp_matches,
                language=script_hint,
            )
        )

    card_id_matches = _find_non_negated_matches(_SENSITIVE_CARD_ID_RE, normalized)
    if card_id_matches:
        indicators.append(
            Indicator(
                id="sensitive_id_card_request",
                category="sensitive_data",
                title="Request for sensitive ID or card details",
                severity=Severity.HIGH,
                weight=25,
                description=(
                    "The message requests card, Aadhaar, PAN, or account details via chat/SMS. "
                    "Verify through official apps or branches before submitting identity data."
                ),
                evidence=card_id_matches,
                language=script_hint,
            )
        )

    # 2. Account-blocking / disconnection threats
    block_matches = _extract_matches(_ACCOUNT_BLOCK_RE, normalized)
    if block_matches:
        indicators.append(
            Indicator(
                id="account_block_threat",
                category="kyc_account_threat",
                title="Threat of account, card, or service suspension",
                severity=Severity.HIGH,
                weight=24,
                description=(
                    "The message threatens to block, suspend, freeze, or disconnect an account, "
                    "card, SIM, or utility service—a common pressure tactic used in Indian scams."
                ),
                evidence=block_matches,
                language=script_hint,
            )
        )

    # 3. KYC mentions (distinguish urgent/action prompts from benign branch reminders)
    kyc_matches = _extract_matches(_KYC_TERM_RE, normalized)
    has_kyc_action = bool(_KYC_ACTION_RE.search(normalized))
    is_branch_only = (
        bool(_BRANCH_ONLY_RE.search(normalized))
        and not url_summary.extracted
        and not otp_matches
        and not block_matches
    )
    if kyc_matches:
        if (has_kyc_action or url_summary.extracted or block_matches) and not is_branch_only:
            indicators.append(
                Indicator(
                    id="kyc_urgent_action_prompt",
                    category="kyc_account_threat",
                    title="KYC verification or update lure",
                    severity=Severity.MEDIUM,
                    weight=20,
                    description=(
                        "Fake KYC update alerts are frequently used to steal banking credentials "
                        "or push phishing links. Always check KYC status inside your official bank app."
                    ),
                    evidence=kyc_matches,
                    language=script_hint,
                )
            )
        else:
            indicators.append(
                Indicator(
                    id="kyc_keyword_mention",
                    category="kyc_account_threat",
                    title="KYC topic mentioned",
                    severity=Severity.LOW,
                    weight=8,
                    description=(
                        "KYC is mentioned without threats or suspicious links. This alone does not "
                        "indicate fraud, but complete KYC only through official branches or apps."
                    ),
                    evidence=kyc_matches,
                    language=script_hint,
                )
            )

    # 4. Urgency and pressure tactics
    urgency_matches = _extract_matches(_URGENCY_RE, normalized)
    if urgency_matches:
        indicators.append(
            Indicator(
                id="urgency_threat_language",
                category="urgency_pressure",
                title="Urgency and pressure tactics",
                severity=Severity.MEDIUM,
                weight=15,
                description=(
                    "The message uses urgent deadlines or warnings to push quick action before "
                    "you have time to verify whether the request is genuine."
                ),
                evidence=urgency_matches,
                language=script_hint,
            )
        )

    # 5. Offline URL indicators
    if url_summary.has_apk:
        indicators.append(
            Indicator(
                id="url_apk_download",
                category="suspicious_url",
                title="Direct APK app download link",
                severity=Severity.CRITICAL,
                weight=35,
                description=(
                    "The message links to an Android APK file. Unofficial APKs sent over SMS "
                    "or WhatsApp often contain malware that steals OTPs and banking data."
                ),
                evidence=url_summary.apk_evidence[:3],
            )
        )

    if url_summary.has_phishing_structure:
        indicators.append(
            Indicator(
                id="url_phishing_structure",
                category="suspicious_url",
                title="Suspicious link structure",
                severity=Severity.HIGH,
                weight=26,
                description=(
                    "An extracted link shows structural red flags such as suspicious keywords "
                    "in the domain, brand mismatch, high-risk TLD, raw IP host, or obfuscation. "
                    "ScamShield did not visit this URL."
                ),
                evidence=url_summary.phishing_evidence[:3],
            )
        )

    if url_summary.has_shortener:
        indicators.append(
            Indicator(
                id="url_shortener_detected",
                category="suspicious_url",
                title="Shortened URL hides true destination",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "Shortened links disguise the real website domain and are commonly abused "
                    "in phishing campaigns."
                ),
                evidence=url_summary.shortener_evidence[:3],
            )
        )

    if url_summary.has_insecure_http and not url_summary.has_phishing_structure:
        indicators.append(
            Indicator(
                id="url_insecure_http",
                category="suspicious_url",
                title="Unencrypted HTTP link",
                severity=Severity.LOW,
                weight=10,
                description=(
                    "The link uses plain HTTP instead of HTTPS. Legitimate banking and payment "
                    "portals use encrypted HTTPS connections."
                ),
                evidence=url_summary.http_evidence[:3],
            )
        )

    # 6. Investment fraud lures
    investment_matches = _extract_matches(_INVESTMENT_GUARANTEE_RE, normalized)
    if investment_matches:
        indicators.append(
            Indicator(
                id="unrealistic_guaranteed_returns",
                category="investment_fraud",
                title="Unrealistic or guaranteed return claims",
                severity=Severity.HIGH,
                weight=30,
                description=(
                    "Promising guaranteed, fixed, or rapidly multiplied returns is a major "
                    "warning sign of investment scams and Ponzi schemes."
                ),
                evidence=investment_matches,
                language=script_hint,
            )
        )

    scarcity_matches = _extract_matches(_SCARCITY_RE, normalized)
    if scarcity_matches:
        indicators.append(
            Indicator(
                id="investment_scarcity_pressure",
                category="investment_fraud",
                title="Artificial scarcity or exclusive group pressure",
                severity=Severity.MEDIUM,
                weight=16,
                description=(
                    "Claims of limited slots, VIP groups, or exclusive tips are often used to "
                    "pressure victims into paying without checking SEBI registration."
                ),
                evidence=scarcity_matches,
                language=script_hint,
            )
        )

    # 7. Payment / UPI / refund traps
    upi_trap_matches = _extract_matches(_UPI_REFUND_TRAP_RE, normalized)
    if upi_trap_matches:
        indicators.append(
            Indicator(
                id="upi_pin_refund_trap",
                category="payment_request",
                title="Possible UPI PIN or QR refund trap",
                severity=Severity.CRITICAL,
                weight=38,
                description=(
                    "Entering a UPI PIN, scanning a QR code, or approving a collect request "
                    "authorizes sending money—never receiving refunds, cashback, or prizes."
                ),
                evidence=upi_trap_matches,
                language=script_hint,
            )
        )

    fee_matches = _extract_matches(_UPFRONT_FEE_RE, normalized)
    if fee_matches:
        indicators.append(
            Indicator(
                id="upfront_fee_payment",
                category="payment_request",
                title="Request for upfront fee or deposit",
                severity=Severity.HIGH,
                weight=24,
                description=(
                    "Advance-fee requests (processing, tax, customs, or release fees) are "
                    "frequently used to extract money before disappearing."
                ),
                evidence=fee_matches,
                language=script_hint,
            )
        )

    # 8. Lottery / prize / task-job lures
    lottery_matches = _extract_matches(_LOTTERY_PRIZE_RE, normalized)
    if lottery_matches:
        indicators.append(
            Indicator(
                id="lottery_prize_lure",
                category="reward_job_lure",
                title="Unexpected lottery or prize claim",
                severity=Severity.HIGH,
                weight=24,
                description=(
                    "Unsolicited lottery, KBC, or lucky-draw prize claims are common lures to "
                    "collect personal data or advance fees."
                ),
                evidence=lottery_matches,
                language=script_hint,
            )
        )

    job_matches = _extract_matches(_JOB_TASK_RE, normalized)
    if job_matches:
        indicators.append(
            Indicator(
                id="task_job_scam_lure",
                category="reward_job_lure",
                title="Suspicious online task or easy-income job offer",
                severity=Severity.HIGH,
                weight=24,
                description=(
                    "Part-time offers paying high daily amounts for simple tasks (likes, reviews, "
                    "ratings) are a widespread prepaid-task scam pattern in India."
                ),
                evidence=job_matches,
                language=script_hint,
            )
        )

    # 9. Remote access apps
    remote_matches = _extract_matches(_REMOTE_ACCESS_RE, normalized)
    if remote_matches:
        indicators.append(
            Indicator(
                id="remote_access_app_request",
                category="remote_access",
                title="Remote screen-sharing app mentioned",
                severity=Severity.CRITICAL,
                weight=36,
                description=(
                    "Scammers often ask victims to install remote-access apps like AnyDesk or "
                    "TeamViewer to view OTPs and control banking apps."
                ),
                evidence=remote_matches,
                language=script_hint,
            )
        )

    # 10. Digital arrest / law-enforcement threat
    legal_matches = _extract_matches(_DIGITAL_ARREST_RE, normalized)
    if legal_matches:
        indicators.append(
            Indicator(
                id="digital_arrest_threat",
                category="legal_threat",
                title="Law-enforcement or 'digital arrest' threat",
                severity=Severity.CRITICAL,
                weight=38,
                description=(
                    "Indian law enforcement agencies do not conduct 'digital arrests' or demand "
                    "transfers to avoid warrants over calls or messages."
                ),
                evidence=legal_matches,
                language=script_hint,
            )
        )

    # 11. Unofficial messaging redirect
    messaging_text_matches = _extract_matches(_MESSAGING_GROUP_TEXT_RE, normalized)
    if url_summary.has_messaging_redirect or messaging_text_matches:
        evidence = (url_summary.messaging_evidence + messaging_text_matches)[:3]
        indicators.append(
            Indicator(
                id="unofficial_messaging_lure",
                category="contact_channel",
                title="Redirect to WhatsApp or Telegram group",
                severity=Severity.MEDIUM,
                weight=16,
                description=(
                    "Moving conversations to private Telegram or WhatsApp groups is commonly "
                    "used in investment, task, and fake support scams."
                ),
                evidence=evidence,
                language=script_hint,
            )
        )

    # Context check before adding low-weight contextual indicators
    has_other_risk = bool(indicators)

    # 12. Financial/government entity impersonation (only when paired with other cues)
    impersonation_matches = _extract_matches(_IMPERSONATION_ENTITY_RE, normalized)
    if impersonation_matches and has_other_risk:
        indicators.append(
            Indicator(
                id="financial_org_impersonation",
                category="impersonation",
                title="Possible bank, brand, or authority impersonation",
                severity=Severity.MEDIUM,
                weight=18,
                description=(
                    "The message references a known bank, payment app, utility, or authority "
                    "alongside other suspicious signals. Scammers routinely imitate trusted names."
                ),
                evidence=impersonation_matches,
                language=script_hint,
            )
        )

    # 13. External link accompanying risky content when no higher-severity URL rule fired
    has_specific_url_rule = any(
        ind.category == "suspicious_url" for ind in indicators
    )
    if url_summary.extracted and has_other_risk and not has_specific_url_rule:
        indicators.append(
            Indicator(
                id="url_external_link_in_alert",
                category="suspicious_url",
                title="External link included with alert or offer",
                severity=Severity.LOW,
                weight=10,
                description=(
                    "Even if a link appears normal at a glance, avoid opening links from "
                    "unsolicited financial alerts or offers. Visit the official app directly."
                ),
                evidence=[item.defanged_url for item in url_summary.extracted[:3]],
            )
        )

    # 14. Phone number accompanying suspicious context (never flag number by familiarity alone)
    if phone_numbers and has_other_risk:
        indicators.append(
            Indicator(
                id="unverified_phone_in_alert",
                category="contact_channel",
                title="Contact phone number in suspicious message",
                severity=Severity.LOW,
                weight=10,
                description=(
                    "Unfamiliar phone numbers are not inherently fraudulent, but calling numbers "
                    "embedded in urgent or financial alerts can connect you to fake support desks."
                ),
                evidence=[num.display for num in phone_numbers[:3]],
            )
        )

    scoring = score_indicators(indicators)
    summary = build_summary(
        risk_level=scoring.risk_level,
        risk_score=scoring.risk_score,
        indicators=scoring.indicators,
    )

    _ = channel  # Reserved for future channel-specific calibration

    return AnalysisResponse(
        risk_score=scoring.risk_score,
        risk_level=scoring.risk_level,
        summary=summary,
        indicators=scoring.indicators,
        recommendations=scoring.recommendations,
        analysis_method=ANALYSIS_METHOD,
        extracted_urls=url_summary.extracted,
        extracted_phone_numbers=phone_numbers,
        score_breakdown=scoring.breakdown,
    )
