#!/usr/bin/env python3
"""Phishing URL Analyzer — defensive educational tool by Cyber with Saif.

Scores a URL for common phishing indicators. It never visits the URL.
Usage: python3 phishing_url_analyzer.py <url> [more urls...]
"""
import ipaddress
import re
import sys
from urllib.parse import urlparse

BRANDS = ["paypal", "microsoft", "apple", "google", "amazon", "netflix",
          "facebook", "instagram", "whatsapp", "hdfc", "sbi", "icici",
          "axis", "chase", "binance", "coinbase"]
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "click", "loan", "work",
                   "gq", "tk", "ml", "cf", "ga", "buzz", "rest", "icu"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
              "is.gd", "buff.ly", "rb.gy", "cutt.ly"}
KEYWORDS = ["login", "verify", "secure", "update", "confirm", "account",
            "password", "otp", "kyc", "unlock", "suspended", "free"]


def analyze(url):
    if "://" not in url:
        url = "http://" + url
    p = urlparse(url)
    host = (p.hostname or "").lower()
    findings, score = [], 0

    def add(points, msg):
        nonlocal score
        score += points
        findings.append(f"[+{points}] {msg}")

    if p.scheme != "https":
        add(15, "Not HTTPS — traffic is not encrypted")
    if "@" in p.netloc:
        add(25, "'@' trick: browser goes to the host AFTER the @")
    try:
        ipaddress.ip_address(host)
        add(25, "Host is a raw IP address, not a domain name")
    except ValueError:
        pass
    if host.startswith("xn--") or ".xn--" in host:
        add(25, "Punycode host — possible lookalike/homograph domain")
    labels = host.split(".") if host else []
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    if len(labels) > 3 and not is_ip:
        add(10, f"Many subdomains ({len(labels) - 2}) — real brand may be hidden")
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        add(15, f"Suspicious top-level domain: .{tld}")
    if host in SHORTENERS:
        add(15, "URL shortener — real destination is hidden")
    registered = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for brand in BRANDS:
        if brand in host and not registered.startswith(brand + "."):
            add(30, f"Brand '{brand}' in host but domain is {registered} — impersonation sign")
            break
        if brand in (p.path or "").lower():
            add(15, f"Brand '{brand}' appears in the path, not the domain")
            break
    if host.count("-") >= 2:
        add(10, "Multiple hyphens in host — common in fake domains")
    if any(ch.isdigit() for ch in host) and re.search(r"[a-z]\d|\d[a-z]", host):
        add(10, "Letters mixed with digits in host (e.g. paypa1, g00gle)")
    kw = [k for k in KEYWORDS if k in (p.path + "?" + p.query).lower()]
    if kw:
        add(min(5 * len(kw), 15), f"Urgency keywords in path/query: {', '.join(kw)}")
    if len(url) > 100:
        add(5, "Very long URL — details may be buried")
    if p.port and p.port not in (80, 443):
        add(10, f"Non-standard port: {p.port}")

    score = min(score, 100)
    verdict = ("LOW RISK" if score < 20 else "SUSPICIOUS" if score < 50
               else "HIGH RISK — likely phishing")
    return score, verdict, findings


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    for url in argv[1:]:
        score, verdict, findings = analyze(url)
        print(f"\nURL: {url}\nRisk score: {score}/100 — {verdict}")
        for f in findings:
            print(" ", f)
        if not findings:
            print("  No common phishing indicators found. Still verify the sender.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
