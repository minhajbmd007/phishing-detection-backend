from urllib.parse import urlparse

# --------------------------------------------------
# Known Brands → Official Domains
# --------------------------------------------------
KNOWN_BRANDS = {
    "google": ["google.com"],
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "flipkart": ["flipkart.com"],
    "microsoft": ["microsoft.com", "live.com", "microsoftonline.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com"],
    "sbi": ["sbi.co.in"],
}

# Suspicious TLDs commonly abused in phishing
SUSPICIOUS_TLDS = {
    "xyz", "top", "ru", "tk", "ml", "ga", "cf"
}

# --------------------------------------------------
# Helpers
# --------------------------------------------------
def extract_domain(url: str) -> str:
    try:
        domain = urlparse(url).netloc.lower()
        return domain.split(":")[0]
    except Exception:
        return ""

def extract_tld(domain: str) -> str:
    parts = domain.split(".")
    return parts[-1] if len(parts) > 1 else ""

# --------------------------------------------------
# Brand & Domain Analysis
# --------------------------------------------------
def analyze_brand_and_domain(url: str) -> dict:
    domain = extract_domain(url)
    path = urlparse(url).path.lower()

    result = {
        "brand_detected": False,
        "brand_name": None,
        "brand_mismatch": False,
        "suspicious_tld": False
    }

    # ------------------------------
    # TLD Risk Check
    # ------------------------------
    tld = extract_tld(domain)
    if tld in SUSPICIOUS_TLDS:
        result["suspicious_tld"] = True

    # ------------------------------
    # Brand Impersonation Detection
    # ------------------------------
    for brand, official_domains in KNOWN_BRANDS.items():
        # Look for brand in domain OR path
        if brand in domain or brand in path:
            result["brand_detected"] = True
            result["brand_name"] = brand

            if not any(
                domain == od or domain.endswith("." + od)
                for od in official_domains
            ):
                result["brand_mismatch"] = True

            break

    return result
