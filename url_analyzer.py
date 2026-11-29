import re
import ipaddress
from urllib.parse import urlparse, unquote


SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "confirm", "signin", "wallet"
}

SHORTENING_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "rb.gy"
}


def analyze_urls(text):
    pattern = r'https?://[^\s<>"\']+'
    urls = re.findall(pattern, text, re.IGNORECASE)

    results = []

    for original_url in urls:
        url = original_url.rstrip(".,;:!?)\"]}")
        decoded_url = unquote(url)

        findings = []
        risk_score = 0

        try:
            parsed = urlparse(url)
            hostname = parsed.hostname or ""
            domain = hostname.lower()

            if parsed.scheme == "http":
                findings.append("Uses unencrypted HTTP")
                risk_score += 15

            if not hostname:
                findings.append("Missing hostname")
                risk_score += 30

            try:
                ipaddress.ip_address(hostname)
                findings.append("Uses an IP address instead of a domain")
                risk_score += 30
            except ValueError:
                pass

            if domain in SHORTENING_DOMAINS:
                findings.append("Uses a URL shortening service")
                risk_score += 20

            if "@" in parsed.netloc:
                findings.append("Contains an @ symbol in the URL authority")
                risk_score += 25

            if hostname.startswith("xn--") or ".xn--" in hostname:
                findings.append("Contains an internationalized domain label")
                risk_score += 20

            if re.search(r"%[0-9a-fA-F]{2}", url):
                findings.append("Contains URL percent encoding")
                risk_score += 10

            if len(url) > 100:
                findings.append("Unusually long URL")
                risk_score += 10

            if hostname.count(".") >= 4:
                findings.append("Contains many subdomains")
                risk_score += 10

            if any(keyword in decoded_url.lower()
                   for keyword in SUSPICIOUS_KEYWORDS):
                findings.append("Contains suspicious keyword patterns")
                risk_score += 15

            if parsed.username or parsed.password:
                findings.append("Contains embedded user credentials")
                risk_score += 30

            risk_score = min(risk_score, 100)

            if risk_score >= 60:
                risk = "High"
            elif risk_score >= 25:
                risk = "Medium"
            else:
                risk = "Low"

            results.append({
                "url": url,
                "domain": hostname,
                "risk_score": risk_score,
                "risk": risk,
                "findings": findings,
                "status": "Suspicious" if risk != "Low" else "No obvious warning"
            })

        except Exception as error:
            results.append({
                "url": url,
                "domain": "Unknown",
                "risk_score": 0,
                "risk": "Unknown",
                "findings": [f"URL parsing failed: {str(error)}"],
                "status": "Could not analyze"
            })

    return results