import os
import joblib
from typing import Tuple, Dict
from urllib.parse import urlparse

# --------------------------------------------------
# Paths
# --------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, "..", "models")
TRUSTED_DIR = os.path.join(BASE_DIR, "..", "data", "trusted")

DOMAINS_FILE = os.path.join(TRUSTED_DIR, "trusted_domains.txt")
BRANDS_FILE = os.path.join(TRUSTED_DIR, "trusted_brands.txt")
TLDS_FILE = os.path.join(TRUSTED_DIR, "trusted_tlds.txt")

# --------------------------------------------------
# Load Models
# --------------------------------------------------
text_model = joblib.load(os.path.join(MODEL_DIR, "text_phishing_lr.pkl"))
url_model = joblib.load(os.path.join(MODEL_DIR, "url_phishing_rf.pkl"))
vectorizer = joblib.load(os.path.join(MODEL_DIR, "text_vectorizer.pkl"))

# --------------------------------------------------
# Load Trusted Intelligence
# --------------------------------------------------
def load_file(path: str) -> set:
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        return set(line.strip().lower() for line in f if line.strip())

TRUSTED_DOMAINS = load_file(DOMAINS_FILE)
TRUSTED_BRANDS = load_file(BRANDS_FILE)
TRUSTED_TLDS = load_file(TLDS_FILE)

print(
    f"✅ Trusted domains: {len(TRUSTED_DOMAINS):,} | "
    f"brands: {len(TRUSTED_BRANDS):,} | "
    f"TLDs: {len(TRUSTED_TLDS):,}"
)

# --------------------------------------------------
# Safe Imports
# --------------------------------------------------
try:
    from .url_feature_extractor import extract_url_features
    from .live_url_analyzer import analyze_live_url
    from .brand_intelligence import analyze_brand_and_domain
except ImportError:
    from url_feature_extractor import extract_url_features
    from live_url_analyzer import analyze_live_url
    from brand_intelligence import analyze_brand_and_domain

# --------------------------------------------------
# Helpers
# --------------------------------------------------
def get_domain(url: str) -> str:
    try:
        domain = urlparse(url).netloc.lower()
        return domain.split(":")[0]  # remove port
    except Exception:
        return ""

def get_tld(domain: str) -> str:
    return domain.split(".")[-1] if "." in domain else ""

def is_trusted_domain(domain: str) -> bool:
    return any(
        domain == td or domain.endswith("." + td)
        for td in TRUSTED_DOMAINS
    )

def is_trusted_tld(domain: str) -> bool:
    return get_tld(domain) in TRUSTED_TLDS

# --------------------------------------------------
# Risk Scoring
# --------------------------------------------------
def score_text(text: str) -> float:
    if not isinstance(text, str) or not text.strip():
        return 0.0
    vec = vectorizer.transform([text])
    return float(text_model.predict_proba(vec)[0][1])

def score_url(url: str) -> float:
    if not isinstance(url, str) or not url.strip():
        return 0.0
    try:
        features = extract_url_features(url)
        return float(url_model.predict_proba(features)[0][0])
    except Exception:
        return 0.0

# --------------------------------------------------
# Unified Decision Engine
# --------------------------------------------------
def unified_decision(text: str, url: str) -> Tuple[str, Dict]:
    domain = get_domain(url)

    text_score = score_text(text)
    url_score = score_url(url)

    # ------------------------------
    # Phase 3: Live URL Signals
    # ------------------------------
    try:
        live = analyze_live_url(url)
    except Exception:
        live = {}

    if (
        live.get("has_login_form")
        and live.get("has_password_field")
        and not is_trusted_domain(domain)
    ):
        url_score += 0.30

    if not live.get("reachable", True):
        url_score += 0.20
    if live.get("external_js"):
        url_score += 0.10
    if live.get("iframe_count", 0) > 0:
        url_score += 0.10

    # ------------------------------
    # Phase 4: Brand Intelligence
    # ------------------------------
    brand_info = analyze_brand_and_domain(url)

    brand_impersonation = (
        brand_info.get("brand_detected")
        and brand_info.get("brand_mismatch")
    )

    if brand_impersonation:
        url_score += 0.50

    if brand_info.get("suspicious_tld"):
        url_score += 0.20

    url_score = min(url_score, 1.0)

    # ------------------------------
    # Final Fusion
    # ------------------------------
    final_score = (0.4 * text_score) + (0.6 * url_score)

    # ------------------------------
    # Trust Overrides
    # ------------------------------
    if brand_impersonation:
        final_score = max(final_score, 0.80)
        reason = "Brand impersonation detected"

    elif is_trusted_domain(domain):
        final_score = min(final_score, 0.15)
        reason = "Trusted domain"

    elif is_trusted_tld(domain):
        final_score = min(final_score, 0.35)
        reason = "Trusted TLD"

    else:
        reason = "ML + heuristic detection"

    decision = "PHISHING" if final_score >= 0.5 else "LEGITIMATE"

    risk_level = (
        "HIGH" if final_score >= 0.75 else
        "MEDIUM" if final_score >= 0.4 else
        "LOW"
    )

    explanation = {
        "final_risk": round(final_score, 3),
        "risk_level": risk_level,
        "decision_reason": reason,
        "text_risk": round(text_score, 3),
        "url_risk": round(url_score, 3),
        "live_signals": live,
        "brand_intelligence": brand_info,
        "brand_impersonation": brand_impersonation,
    }

    return decision, explanation

# --------------------------------------------------
# Local Tests
# --------------------------------------------------
if __name__ == "__main__":
    tests = [
        ("Order delivered successfully", "https://www.flipkart.com"),
        ("Security alert", "https://accounts.google.com"),
        ("Verify immediately", "https://secure-login-google-support.xyz"),
    ]

    for text, url in tests:
        d, e = unified_decision(text, url)
        print("\nURL:", url)
        print("Decision:", d)
        print("Risk:", e["final_risk"], e["risk_level"], "|", e["decision_reason"])
