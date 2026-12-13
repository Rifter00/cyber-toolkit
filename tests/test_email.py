import sys, io, json
import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
E = lambda n: os.path.join(os.path.dirname(os.path.abspath(__file__)), "emails", n)
import email_analyzer as ea, link_analyzer as la
class R:
    def __init__(s, js): s._js, s.status_code, s.ok = js, 200, True
    def json(s): return s._js
def fake_get(url, params=None, **kw):
    assert "dns.google" in url, url
    n = params["name"]
    if n == "_dmarc.paypal.com": return R({"Answer": [{"data": '"v=DMARC1; p=reject; rua=mailto:x@paypal.com"'}]})
    return R({"Status": 3})
la.HTTP.get = fake_get
def titles(r): return " | ".join(f.title for f in r.findings)

r = ea.analyze(ea.load_message(E("phish.eml")), lookups=True, deep=False, vt=False)
t = titles(r); print("PHISH", r.score, "\n  " + t.replace(" | ", "\n  "))
for must in ["DMARC failed", "SPF softfail", "Display name claims 'Paypal'", "Lookalike of 'paypal'", "Replies go to a different address",
             "Link text shows one site", "Double", "Pressure words", "PHPMailer", "publishes no DMARC"]:
    assert any(must.lower() in f.title.lower() for f in r.findings), must
assert r.lookups["origin_ip"] == "45.133.1.77", r.lookups["origin_ip"]
assert r.lookups["auth"]["dmarc"] == "fail"  # topmost header used, forged lower one ignored
assert r.score == 100
ea.print_report(r)

r = ea.analyze(ea.load_message(E("legit.eml")), lookups=True, deep=False, vt=False)
print("\nLEGIT", r.score, titles(r)); assert r.score <= 5, titles(r)

r = ea.analyze(ea.load_message(E("headers_only.txt")), lookups=True, deep=False, vt=False)
t = titles(r); print("\nHEADERS", r.score, t)
assert "Display name contains a different email address" in t and "DMARC failed" in t and "Display name claims 'Wellsfargo'" in t
print("\nEMAIL TESTS PASSED")
