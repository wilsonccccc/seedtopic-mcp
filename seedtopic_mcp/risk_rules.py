"""Self-contained deterministic L1 content risk precheck (advisory only).

Mirrors SeedTopic's ReDoS-safe L1 content risk rules so `seedtopic_preview_order`
can surface a 3-tier (`low` / `medium` / `high`) deletion-risk summary alongside
the authoritative server quote and subreddit rules without inventing any extra
blocking locks or making extra network calls.
"""
from __future__ import annotations

import re
from typing import Any

RULES_VERSION = "l1-20261213-v1"

INVISIBLE_CHARS = frozenset({
    0x00AD,
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x2066, 0x2067, 0x2068, 0x2069,
    0xFEFF,
})

SHORTENER_RE = re.compile(
    r"(?:^|[\s(/\[])(?:https?://)?(?:www\.)?"
    r"(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|rb\.gy|cutt\.ly|is\.gd|ow\.ly|"
    r"shorturl\.at|rebrand\.ly|tiny\.cc|buff\.ly|amzn\.to|linktr\.ee|beacons\.ai|bio\.link|carrd\.co)"
    r"(?:/|\b)",
    re.I,
)
OFFPLATFORM_RE = re.compile(
    r"(?:(?:https?://)?(?:www\.)?(?:t\.me|telegram\.me|wa\.me|chat\.whatsapp\.com|discord\.gg|line\.me)/|"
    r"\b(?:dm\s+me\s+(?:for|on|to\s+buy)|whatsapp\s+me|telegram\s+me|add\s+my\s+we[c]hat)\b|"
    r"(?:加(?:我)?(?:微信|vx|v信)|私信(?:我)?(?:购买|下单|领取)))",
    re.I,
)
EXTERNAL_LINK_RE = re.compile(
    r"(?:https?://[^\s<>\"']+|(?:^|[\s(])www\.[a-z0-9-]+(?:\.[a-z0-9-]+)+)",
    re.I,
)
PROMO_CTA_RE = re.compile(
    r"(?:\b(?:promo\s+code|discount\s+code|coupon\s+code|use\s+code|buy\s+now|"
    r"limited[\s-]+time\s+offer|order\s+now|click\s+here\s+to\s+buy|guaranteed\s+roi|"
    r"100%\s+guaranteed)\b|(?:优惠码|折扣码|限时特惠|立即购买|点击购买|全网最低))",
    re.I,
)
POLICY_SCAM_RE = re.compile(
    r"\b(?:crypto\s+doubler|guaranteed\s+profit|hacked\s+accounts?|stolen\s+cards?|"
    r"buy\s+fake\s+ids?|phishing\s+kit)\b",
    re.I,
)
CAPS_EXEMPT = frozenset({
    "AI", "API", "SAAS", "UI", "UX", "USA", "UK", "DIY", "AMA", "TIL", "ELI5",
    "SEO", "GEO", "B2B", "B2C", "CRM", "ERP", "GPU", "CPU", "LLM", "FAQ", "MVP",
    "ROI", "SQL", "CSS", "HTML", "URL", "OP", "DTC", "USD", "VAT", "EIN", "PDF",
})
UPPER_WORD_RE = re.compile(r"\b[A-Z]{3,}\b")
LATIN_WORD_RE = re.compile(r"\b[A-Za-z]{2,}\b")

RULE_SPECS: dict[str, tuple[str, str]] = {
    "OBFUSCATION_INVISIBLE_CHARS": ("high", "Detected invisible or formatting control characters in copy."),
    "POLICY_SCAM": ("high", "Detected high-risk policy wording that is likely to be removed."),
    "LINK_SHORTENER": ("high", "URL shorteners are blocked by most subreddits."),
    "OFFPLATFORM_CONTACT": ("medium", "Off-platform DM or messaging links trigger subreddit spam filters."),
    "LINK_EXTERNAL": ("medium", "External links are restricted in many subreddits."),
    "PROMO_COUPON_CTA": ("medium", "Direct promotional CTA or coupon wording increases removal risk."),
    "QUALITY_TOO_SHORT": ("low", "Copy is under 20 characters; add concrete details or experience."),
    "QUALITY_ALL_CAPS": ("low", "Excessive ALL-CAPS wording often triggers automated moderation."),
}

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def _finding(code: str) -> dict[str, str]:
    severity, summary = RULE_SPECS[code]
    return {"code": code, "severity": severity, "summary": summary}


def evaluate_item_risk(title: str, body: str) -> dict[str, Any]:
    """Return 3-tier advisory risk level (`low` / `medium` / `high`) and findings."""
    title_str = (title or "").strip()
    body_str = (body or "").strip()
    combined = f"{title_str}\n{body_str}".strip() if title_str and body_str else (title_str or body_str)
    findings: list[dict[str, str]] = []
    if combined:
        if any(ord(ch) in INVISIBLE_CHARS for ch in combined):
            findings.append(_finding("OBFUSCATION_INVISIBLE_CHARS"))
        if POLICY_SCAM_RE.search(combined):
            findings.append(_finding("POLICY_SCAM"))
        if SHORTENER_RE.search(combined):
            findings.append(_finding("LINK_SHORTENER"))
        if OFFPLATFORM_RE.search(combined):
            findings.append(_finding("OFFPLATFORM_CONTACT"))
        if EXTERNAL_LINK_RE.search(combined):
            findings.append(_finding("LINK_EXTERNAL"))
        if PROMO_CTA_RE.search(combined):
            findings.append(_finding("PROMO_COUPON_CTA"))
        if len(combined) < 20:
            findings.append(_finding("QUALITY_TOO_SHORT"))
        latin_words = LATIN_WORD_RE.findall(combined)
        if len(latin_words) >= 4:
            shout_words = [w for w in UPPER_WORD_RE.findall(combined) if w not in CAPS_EXEMPT]
            if len(shout_words) >= 3 and (len(shout_words) / len(latin_words)) >= 0.5:
                findings.append(_finding("QUALITY_ALL_CAPS"))

    level = "low"
    for item in findings:
        if _SEVERITY_RANK[item["severity"]] > _SEVERITY_RANK[level]:
            level = item["severity"]
    return {
        "risk_level": level,
        "findings": findings,
    }


def assess_preview_items(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Assess all items in a preview request and return an overall 3-tier advisory."""
    item_reports: list[dict[str, Any]] = []
    overall = "low"
    for idx, item in enumerate(items, 1):
        report = evaluate_item_risk(
            str(item.get("title") or ""),
            str(item.get("body") or ""),
        )
        if _SEVERITY_RANK[report["risk_level"]] > _SEVERITY_RANK[overall]:
            overall = report["risk_level"]
        item_reports.append({
            "seq": idx,
            "risk_level": report["risk_level"],
            "findings": report["findings"],
        })
    return {
        "advisory_only": True,
        "rules_version": RULES_VERSION,
        "overall_risk_level": overall,
        "items": item_reports,
    }
