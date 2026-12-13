import sys, datetime as dt, json, requests
import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import link_analyzer as la
la.time.sleep = lambda s: None
today = dt.date.today()
class R:
    def __init__(s, code, js=None): s.status_code, s._js, s.ok = code, js, code < 400; s.text = json.dumps(js)
    def json(s): return s._js
RDAP = {"events": [{"eventAction": "registration", "eventDate": (today - dt.timedelta(days=12)).isoformat()}], "entities": [], "status": []}

# 1) rdap.org resets the connection -> IANA bootstrap -> registry RDAP works
seen = []
def get1(url, params=None, headers=None, timeout=None):
    seen.append(url)
    if "rdap.org" in url: raise requests.ConnectionError("reset 10054")
    if "data.iana.org" in url: return R(200, {"services": [[["top"], ["https://rdap.nic.top/"]]]})
    if "rdap.nic.top/domain/brandx-qwzt.top" in url: return R(200, RDAP)
    if "crt.sh" in url:
        return R(200, [] if params["q"] == "brandx-qwzt.top" else [{"id": 7, "not_before": (today - dt.timedelta(days=5)).isoformat(), "name_value": "*.brandx-qwzt.top", "issuer_name": "O=Google Trust Services"}])
    raise AssertionError(url)
la.HTTP.get = get1
r = la.Report(la.refang("hxxps://random-words[.]brandx-qwzt[.]top/fog")); la.analyze_structure(r)
la.rdap_lookup(r); la.crtsh_lookup(r)
t = " | ".join(f.title for f in r.findings)
assert "registered 12 days ago" in t and "Wildcard certificate" in t, t
assert r.lookups["rdap"]["source"] == "https://rdap.nic.top/" and r.lookups["crtsh"]["certificates"] == 1
assert not any("random-words" in u for u in seen)
print("fallback to registry RDAP: ok")

# 2) all RDAP fails -> WHOIS
def get2(url, **kw): raise requests.ConnectionError("blocked")
la.HTTP.get = get2
def fake_whois(server, q):
    if server == "whois.iana.org": return "refer:        whois.nic.top\n"
    assert server == "whois.nic.top" and q == "brandx-qwzt.top"
    return f"Domain Name: brandx-qwzt.top\nRegistrar: Example Registrar Ltd\nCreation Date: {(today - dt.timedelta(days=3)).isoformat()}T01:02:03Z\nRegistry Expiry Date: 2027-12-10T00:00:00Z\nDomain Status: clientHold https://icann.org/epp#clientHold\n"
la._whois_query = fake_whois
r = la.Report(la.refang("https://random-words.brandx-qwzt.top/fog")); la.analyze_structure(r); la.rdap_lookup(r); la.crtsh_lookup(r)
t = " | ".join(f.title for f in r.findings)
assert "registered 3 days ago" in t and "on hold" in t, (t, r.lookups)
assert r.lookups["rdap"]["registrar"] == "Example Registrar Ltd"
assert "error" in r.lookups["crtsh"]
print("fallback to WHOIS: ok", r.lookups["rdap"])

# 3) everything fails -> friendly tip
def bad(server, q): raise OSError("port 43 blocked")
la._whois_query = bad
r = la.Report("https://x.brandx-qwzt.top/"); la.analyze_structure(r); la.rdap_lookup(r)
assert "who.is" in r.lookups["rdap"]["tip"]; print("all fail: ok", r.lookups["rdap"]["error"])
