# Phishing URL Analyzer

**Cyber with Saif** — by Saif Khan, cybersecurity educator.
Instagram: [@cyberwithsaif](https://www.instagram.com/cyberwithsaif/) · DM **SOC** for training enquiries.

A defensive, educational Python tool that scores a URL for common phishing
indicators — **without visiting the URL**. Use it to learn how analysts triage
suspicious links from emails, SMS and WhatsApp messages.

## What it checks
- Not HTTPS, `@` trick, raw-IP host, punycode lookalike domains
- Brand impersonation (brand in subdomain/path, wrong registered domain)
- Suspicious TLDs, URL shorteners, excessive subdomains/hyphens
- Letter/digit lookalikes (`paypa1`, `g00gle`), urgency keywords
  (`login`, `verify`, `otp`, `kyc`...), non-standard ports, very long URLs

## Usage
```bash
python3 phishing_url_analyzer.py "https://paypal-login.verify-account.xyz/otp"
python3 phishing_url_analyzer.py "https://www.google.com" "http://192.168.1.1/login"
```

## Example output
```
URL: https://paypal-login.verify-account.xyz/otp
Risk score: 60/100 — HIGH RISK — likely phishing
  [+15] Suspicious top-level domain: .xyz
  [+30] Brand 'paypal' in host but domain is verify-account.xyz — impersonation sign
  [+10] Multiple hyphens in host — common in fake domains
  [+5] Urgency keywords in path/query: otp
```

## Important
A low score does **not** prove a link is safe. Always verify the sender
through an official channel, and never enter passwords or OTPs from a link
someone sent you. Defensive/educational use only.

MIT License.
