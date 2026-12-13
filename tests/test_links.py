import sys, os, json, base64, datetime as dt
import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import link_analyzer as la

def run(url):
    r = la.Report(la.refang(url)); la.analyze_structure(r); return r

def titles(r): return " | ".join(f.title for f in r.findings)

cases = {
  # url: (min_score, max_score, must-contain substrings)
  "hxxps://random-words[.]brandx-qwzt[.]top/fog": (45, 100, ["Random-looking part", "Generated subdomain", ".top"]),
  "https://login.microsoft.com.secure-verify.co.uk/auth": (30, 100, ["'microsoft' in the subdomain"]),
  "https://paypa1.com/signin": (30, 100, ["Lookalike of 'paypal'"]),
  "https://rnicrosoft.com/": (30, 100, ["Lookalike of 'microsoft'"]),
  "https://paypal-secure.xyz/login": (45, 100, ["Brand name 'paypal'"]),
  "https://chasebank-alerts.click/": (30, 100, ["Brand name 'chase'"]),
  "http://192.168.4.20/office365/login.php": (30, 100, ["IP address", "No HTTPS"]),
  "https://www.google.com@evil.example/": (30, 100, ["'@' trick"]),
  "https://xn--pypal-4ve.com/": (30, 100, ["Punycode"]),
  "https://www.google.com/url?q=https://evil.example/phish": (30, 100, ["Redirect parameter 'q'"]),
  "https://t.example/r?d=" + base64.urlsafe_b64encode(b"https://evil.example/x").decode(): (15, 100, ["Hidden destination"]),
  "https://bit.ly/3xYz": (15, 100, ["URL shortener"]),
  "https://cdn.example.com/invoice_2026.html": (30, 100, [".html' file"]),
  "https://evil.pages.dev/?email=david%40gmail.com": (5, 100, ["Free hosting", "Email address embedded"]),
  # Should stay quiet
  "https://www.paypal.com/signin": (0, 9, []),
  "https://login.microsoftonline.com/common/oauth2": (0, 9, []),
  "https://www.purchase.edu/": (0, 9, []),
  "https://pineapple-recipes.com/cakes": (0, 9, []),
  "https://github.com/Rifter00/cyber-digest": (0, 9, []),
  "https://my-shop.com/products": (0, 9, []),
  "https://www.bbc.co.uk/news/technology": (0, 9, []),
}
fails = 0
for url, (lo, hi, must) in cases.items():
    r = run(url); t = titles(r)
    ok = lo <= r.score <= hi and all(m in t for m in must)
    if not ok:
        fails += 1
        print(f"FAIL {r.score:3d} {url}\n     {t}")
    else:
        print(f"ok   {r.score:3d} {url}")

# Mocked passive lookups
today = dt.date.today()
class R:
    def __init__(s, code, js=None, text=None): s.status_code, s._js, s.ok = code, js, code < 400; s.text = text if text is not None else json.dumps(js)
    def json(s): return s._js
calls = []
def fake_get(url, params=None, headers=None, timeout=None):
    calls.append(url)
    if "rdap.org" in url:
        return R(200, {"events": [{"eventAction": "registration", "eventDate": (today - dt.timedelta(days=9)).isoformat() + "T00:00:00Z"},
                                  {"eventAction": "expiration", "eventDate": "2027-12-01T00:00:00Z"}],
                       "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Cheap Registrar Ltd"]]]}],
                       "status": ["client transfer prohibited"]})
    if "crt.sh" in url:
        return R(200, [{"not_before": "2026-12-04T00:00:00", "name_value": "*.brandx-qwzt.top\nbrandx-qwzt.top", "issuer_name": "C=US, O=Let's Encrypt, CN=E6"}])
    if "virustotal.com/api/v3/urls" in url: return R(404, {})
    if "virustotal.com/api/v3/domains" in url:
        return R(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60}, "categories": {"a": "gambling"}}}})
    if "urlscan.io/api/v1/result" in url:
        return R(200, {"page": {"url": "https://casino-landing.example/ru", "domain": "casino-landing.example", "title": "Admiral X", "ip": "1.2.3.4", "country": "NL"},
                       "verdicts": {"overall": {"malicious": True, "brands": []}}, "data": {"requests": [1, 2, 3]}})
    raise AssertionError("unexpected GET " + url)
def fake_post(url, headers=None, json=None, timeout=None):
    assert json["visibility"] == "private"
    return R(200, {"uuid": "abc-123"})
la.HTTP.get, la.HTTP.post = fake_get, fake_post
la.time.sleep = lambda s: None
os.environ["VT_API_KEY"] = "x"; os.environ["URLSCAN_API_KEY"] = "y"

r = run("hxxps://random-words[.]brandx-qwzt[.]top/fog")
la.rdap_lookup(r); la.crtsh_lookup(r); la.virustotal_lookup(r); la.urlscan_scan(r)
t = titles(r)
for m in ["registered 9 days ago", "Wildcard certificate", "VirusTotal: 5 vendors", "Redirects to a different domain", "urlscan.io verdict"]:
    assert m in t, (m, t)
assert all("random-words" not in c for c in calls if "urlscan" not in c), "leaked the unique hostname to a lookup!"
assert r.lookups["rdap"]["registrar"] == "Cheap Registrar Ltd"
assert r.score == 100
la.print_report(r)
print("\nFAILS:", fails)
