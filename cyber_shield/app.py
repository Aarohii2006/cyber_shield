from flask import Flask, render_template, request
import urllib.parse
import re
import whois
from datetime import datetime
import requests

app = Flask(__name__)

# Popular brands for Typosquatting check
POPULAR_BRANDS = ["google", "facebook", "amazon", "paypal", "netflix", "apple", "microsoft", "instagram", "sbi", "hdfc"]

def levenshtein_distance(s1, s2):
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]

def analyze_url(url):
    reasons = []
    score = 0
    redirect_history = []

    # Ensure schema exists for parsing
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    try:
        parsed_url = urllib.parse.urlparse(url)
        domain = parsed_url.netloc.lower()
        protocol = parsed_url.scheme
    except Exception:
        return 100, ["Invalid URL format."], []

    # 1. HTTPS Check
    if protocol != "https":
        score += 25
        reasons.append("⚠️ Insecure Protocol: Website is using unencrypted HTTP.")
    else:
        reasons.append("✅ Secure Protocol: Connection uses HTTPS.")

    # 2. IP Address in Hostname
    ip_pattern = r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    clean_domain = domain.split(':')[0]
    if re.match(ip_pattern, clean_domain):
        score += 40
        reasons.append("🚨 Suspicious Host: URL uses a raw IP address instead of a domain name.")

    # 3. Suspicious Characters & Length
    if "@" in url:
        score += 30
        reasons.append("🚨 Phishing Trick: URL contains '@' symbol (often used to obscure destination).")
    
    if len(url) > 75:
        score += 15
        reasons.append("⚠️ Long URL: Length exceeds 75 characters (often used to hide actual path).")

    # 4. Typosquatting / Brand Impersonation Check
    domain_root = clean_domain.split('.')[0]
    for brand in POPULAR_BRANDS:
        dist = levenshtein_distance(domain_root, brand)
        if dist in [1, 2] and domain_root != brand:
            score += 45
            reasons.append(f"🚨 Typosquatting Detected: Domain closely resembles popular target '{brand.capitalize()}'.")
            break

    # 5. Live Redirect Chain Tracer
    try:
        response = requests.get(url, timeout=5, allow_redirects=True, headers={'User-Agent': 'Mozilla/5.0'})
        if response.history:
            for resp in response.history:
                redirect_history.append(resp.url)
            redirect_history.append(response.url)
            if len(response.history) >= 2:
                score += 20
                reasons.append(f"⚠️ Multi-Hop Redirect: URL redirects {len(response.history)} times before resolving.")
        else:
            redirect_history.append(response.url)
    except Exception:
        reasons.append("ℹ️ Connection Notice: Could not actively reach the live destination server.")

    # 6. WHOIS Domain Age Analysis
    try:
        domain_info = whois.whois(clean_domain)
        creation_date = domain_info.creation_date
        
        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age_days = (datetime.now() - creation_date).days
            if age_days < 30:
                score += 50
                reasons.append(f"🚨 Newly Registered Domain: Registered only {age_days} days ago (typical for throwaway phishing sites).")
            else:
                reasons.append(f"✅ Domain Age: Active for {age_days} days.")
        else:
            reasons.append("ℹ️ Domain Age: Registry date not publicly disclosed.")
    except Exception:
        reasons.append("ℹ️ WHOIS Lookup: Registration details private or unreachable.")

    # Clamp final risk score to 100
    final_score = min(score, 100)
    return final_score, reasons, redirect_history

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        input_url = request.form.get("url", "").strip()
        if input_url:
            score, reasons, redirects = analyze_url(input_url)
            
            if score >= 60:
                risk_level = "High Risk (Likely Phishing)"
                badge_class = "danger"
            elif score >= 25:
                risk_level = "Medium Risk (Caution Advised)"
                badge_class = "warning"
            else:
                risk_level = "Low Risk (Likely Safe)"
                badge_class = "safe"

            result = {
                "url": input_url,
                "score": score,
                "risk_level": risk_level,
                "badge_class": badge_class,
                "reasons": reasons,
                "redirects": redirects
            }

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(port=6009, debug=True)