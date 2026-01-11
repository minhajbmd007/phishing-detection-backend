import re
import numpy as np
from urllib.parse import urlparse

# --------------------------------------------------
# URL Feature Extraction
# MUST match training-time feature order
# Output: (1, 50), float32
# --------------------------------------------------

def extract_url_features(url: str) -> np.ndarray:
    if not isinstance(url, str) or not url.strip():
        return np.zeros((1, 50), dtype=np.float32)

    parsed = urlparse(url)
    domain = parsed.netloc.lower().split(":")[0]  # strip port
    path = parsed.path or ""

    features = []

    # --------------------------------------------------
    # 1. Length-based features (ORDER IS CRITICAL)
    # --------------------------------------------------
    features.extend([
        len(url),                      # 0 URLLength
        len(domain),                   # 1 DomainLength
        len(path),                     # 2 PathLength
        max(len(domain.split(".")) - 2, 0),  # 3 SubdomainCount
    ])

    # --------------------------------------------------
    # 2. Character distribution
    # --------------------------------------------------
    features.extend([
        sum(c.isdigit() for c in url),     # 4 DigitCount
        sum(c.isalpha() for c in url),     # 5 LetterCount
        url.count('-'),                    # 6 HyphenCount
        url.count('@'),                    # 7 AtSymbolCount
        url.count('?'),                    # 8 QueryCount
        url.count('='),                    # 9 EqualsCount
        url.count('%'),                    # 10 PercentCount
        url.count('&'),                    # 11 AmpersandCount
        url.count('#'),                    # 12 HashCount
    ])

    # --------------------------------------------------
    # 3. Suspicious keyword indicators
    # (DO NOT add/remove without retraining)
    # --------------------------------------------------
    suspicious_words = [
        "login", "secure", "update",
        "verify", "account", "signin",
        "payment"
    ]

    for word in suspicious_words:
        features.append(int(word in url.lower()))

    # --------------------------------------------------
    # 4. Protocol & structure checks
    # --------------------------------------------------
    features.extend([
        int(parsed.scheme != "https"),     # IsNotHTTPS
        int(parsed.scheme == "http"),      # IsHTTP
        int(len(domain.split(".")) > 3),   # ManySubdomains
    ])

    # --------------------------------------------------
    # 5. IP-based URL detection
    # --------------------------------------------------
    ip_pattern = r"^(?:\d{1,3}\.){3}\d{1,3}$"
    features.append(int(bool(re.match(ip_pattern, domain))))

    # --------------------------------------------------
    # 6. Entropy proxy features
    # --------------------------------------------------
    features.extend([
        len(set(url)),       # UniqueCharCount
        len(set(domain)),    # DomainCharDiversity
    ])

    # --------------------------------------------------
    # 7. Padding to exactly 50 features
    # --------------------------------------------------
    while len(features) < 50:
        features.append(0)

    # Safety clamp
    features = features[:50]

    return np.array(features, dtype=np.float32).reshape(1, -1)
