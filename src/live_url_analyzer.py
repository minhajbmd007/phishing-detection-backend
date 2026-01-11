import requests
from bs4 import BeautifulSoup
from urllib.parse import urlparse
import re

# ------------------------------
# Live URL Content Analysis
# ------------------------------
def analyze_live_url(url: str) -> dict:
    """
    Scrapes live webpage and extracts phishing-related content signals
    """

    result = {
        "reachable": False,
        "has_login_form": False,
        "has_password_field": False,
        "external_js": False,
        "iframe_count": 0,
        "suspicious_words": 0,
        "redirected": False,
    }

    try:
        response = requests.get(
            url,
            timeout=6,
            allow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0"},
        )

        result["reachable"] = True

        # ------------------------------
        # Redirect analysis
        # ------------------------------
        original_domain = urlparse(url).netloc.lower()
        final_domain = urlparse(response.url).netloc.lower()

        if original_domain and final_domain and original_domain != final_domain:
            result["redirected"] = True

        soup = BeautifulSoup(response.text, "html.parser")

        # ------------------------------
        # Forms & password fields
        # ------------------------------
        password_inputs = soup.find_all("input", {"type": "password"})
        result["has_password_field"] = len(password_inputs) > 0

        login_indicators = ["login", "signin", "sign-in", "username", "email"]
        forms = soup.find_all("form")

        for form in forms:
            form_text = form.get_text(" ").lower()
            if any(k in form_text for k in login_indicators):
                result["has_login_form"] = True
                break

        # ------------------------------
        # External JavaScript detection
        # ------------------------------
        page_domain = final_domain
        scripts = soup.find_all("script", src=True)

        for s in scripts:
            src = s["src"]
            parsed_src = urlparse(src)

            # Relative scripts are safe
            if not parsed_src.netloc:
                continue

            if page_domain not in parsed_src.netloc:
                result["external_js"] = True
                break

        # ------------------------------
        # iFrames
        # ------------------------------
        result["iframe_count"] = len(soup.find_all("iframe"))

        # ------------------------------
        # Suspicious keywords (lightweight)
        # ------------------------------
        text = soup.get_text(" ").lower()
        keywords = ["verify", "login", "update", "secure", "account"]

        result["suspicious_words"] = sum(
            1 for k in keywords if k in text
        )

    except Exception:
        pass  # unreachable pages are common in phishing

    return result
