import re
import ipaddress
from urllib.parse import urlparse
from typing import Dict, Any

# Commonly abused suspicious TLDs frequently seen in phishing campaigns
SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "work", "click", "monster", "cc", 
    "cf", "ga", "gq", "ml", "tk", "fit", "rest", "buzz", "country"
}

# High-risk security and authentication keywords
SENSITIVE_KEYWORDS = {
    "login", "signin", "verify", "verification", "secure", "account", 
    "update", "banking", "auth", "wallet", "support", "service", "pay"
}

def analyze_url_structure(url: str) -> Dict[str, Any]:
    """
    Performs deterministic, rule-based structural analysis on a given URL.
    
    Returns a dictionary containing boolean flags and a formatted string 
    summary to feed into Agent 1's LLM prompt.
    """
    parsed = urlparse(url if "://" in url else f"http://{url}")
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_path = f"{hostname}{path}?{query}"

    # 1. Check for raw IP address in host
    has_ip_in_url = False
    try:
        ipaddress.ip_address(hostname)
        has_ip_in_url = True
    except ValueError:
        has_ip_in_url = False

    # 2. Extract TLD and check if it is high-risk
    domain_parts = hostname.split(".")
    tld = domain_parts[-1].lower() if len(domain_parts) > 1 else ""
    suspicious_tld = tld in SUSPICIOUS_TLDS

    # 3. Check for Typosquatting / Structural Anomalies
    has_at_symbol = "@" in url
    subdomain_count = len(domain_parts) - 2 if len(domain_parts) > 2 else 0
    excessive_hyphens = hostname.count("-") > 2
    
    # Check for keyword spoofing inside subdomains or paths
    found_keywords = [kw for kw in SENSITIVE_KEYWORDS if kw in full_path.lower()]
    has_typosquatting = excessive_hyphens or (subdomain_count > 2) or has_at_symbol or bool(found_keywords)

    # 4. Format a concise summary string for LLM Context
    summary_lines = [
        f"- Target Hostname: {hostname}",
        f"- Host is Raw IP Address: {has_ip_in_url}",
        f"- Top-Level Domain (TLD): .{tld} (Suspicious TLD Flag: {suspicious_tld})",
        f"- Subdomain Depth: {subdomain_count}",
        f"- Excessive Hyphens in Host: {excessive_hyphens}",
        f"- Contains '@' Symbol (URL Redirection Risk): {has_at_symbol}",
        f"- Detected Sensitive Keywords: {', '.join(found_keywords) if found_keywords else 'None'}"
    ]
    analysis_summary = "\n".join(summary_lines)

    return {
        "has_ip_in_url": has_ip_in_url,
        "suspicious_tld": suspicious_tld,
        "has_typosquatting": has_typosquatting,
        "analysis_summary": analysis_summary
    }