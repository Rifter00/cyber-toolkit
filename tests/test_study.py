import sys, os, json, types, tempfile, datetime as dt
import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
d = tempfile.mkdtemp(); os.environ["CYBER_DIGEST_DIR"] = d
os.environ["ANTHROPIC_API_KEY"] = "sk-test"
import cyber_digest as cd
import study_companion as sc

today = dt.date.today()
KEV = {"vulnerabilities": [
  {"cveID": "CVE-2026-1111", "dateAdded": today.isoformat(), "vendorProject": "Acme", "product": "VPN", "vulnerabilityName": "Acme VPN auth bypass",
   "shortDescription": "Auth bypass.", "requiredAction": "Apply updates.", "knownRansomwareCampaignUse": "Known"},
  {"cveID": "CVE-2026-2222", "dateAdded": today.isoformat(), "vendorProject": "Foo", "product": "CMS", "vulnerabilityName": "Foo XSS",
   "shortDescription": "XSS.", "requiredAction": "Apply updates.", "knownRansomwareCampaignUse": "Unknown"},
  {"cveID": "CVE-2019-0001", "dateAdded": "2020-01-01", "vendorProject": "Old", "product": "Old"},
]}
class R:
    def __init__(s, js): s._js = js
    def json(s): return s._js
def fake_get(url, params=None, headers=None, timeout=None):
    if url == cd.KEV_URL: return R(KEV)
    if url == cd.EPSS_URL: return R({"data": [{"cve": c, "epss": "0.2" if c.endswith("2222") else "0.1"} for c in params["cve"].split(",")]})
    if url == cd.NVD_URL: return R({"vulnerabilities": [{"cve": {"published": "2026-12-01T00:00:00", "descriptions": [{"lang": "en", "value": "An auth bypass."}],
        "weaknesses": [{"description": [{"value": "CWE-287"}]}], "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}}]},
        "references": [{"url": "https://vendor/advisory"}]}}]})
cd.HTTP.get = fake_get

captured = {}
SHEET = {"title": "Auth bypass in <Acme> VPN", "tl_dr": "x", "product_background": "VPN", "bug_class": {"cwe": "CWE-287", "name": "Improper Authentication", "plain_explanation": "like a bouncer"},
 "how_it_works": ["a", "b"], "why_it_matters": "m", "attack_mapping": [{"technique_id": "T1078.001", "name": "Default Accounts", "why": "w"}],
 "detection": [{"source": "VPN logs", "look_for": "logins without MFA"}], "mitigation": ["patch"], "not_publicly_known": ["actor"],
 "key_terms": [{"term": "MFA", "definition": "d"}], "practice": ["p"], "quiz": [{"question": "q?", "options": ["w", "x", "y", "z"], "answer": 2, "explanation": "because"}]}
class Msgs:
    def create(self, **kw):
        captured.update(kw)
        return types.SimpleNamespace(content=[types.SimpleNamespace(type="text", text="```json\n" + json.dumps(SHEET) + "\n```")])
sys.modules["anthropic"] = types.SimpleNamespace(Anthropic=lambda: types.SimpleNamespace(messages=Msgs()))

# Run 1: ransomware bonus should pick 1111 despite lower EPSS
sys.argv = ["study_companion.py"]; sc.main()
h = json.load(open(os.path.join(d, "study", "history.json")))
assert h[0]["cve"] == "CVE-2026-1111", h
prompt = captured["messages"][0]["content"]
assert "CWE-287" in prompt and "9.8" in prompt and "Known ransomware use: Known" in prompt
page = open(os.path.join(d, "study", h[0]["file"])).read()
assert "&lt;Acme&gt;" in page and "cwe.mitre.org/data/definitions/287.html" in page
assert "attack.mitre.org/techniques/T1078/001/" in page and "C. y" in page and "<details>" in page

# Run 2: no repeat
sc.main(); h = json.load(open(os.path.join(d, "study", "history.json")))
assert [x["cve"] for x in h] == ["CVE-2026-1111", "CVE-2026-2222"], h
# Run 3: widens window to the old one
sc.main(); h = json.load(open(os.path.join(d, "study", "history.json")))
assert h[-1]["cve"] == "CVE-2019-0001"
# Run 4: nothing left
try: sc.main(); raise AssertionError("should exit")
except SystemExit as ex: print("exit msg:", ex)
# Manual --cve
sys.argv = ["x", "--cve", "cve-2026-1111"]; sc.main()
import shutil; pass
print("STUDY TESTS PASSED")
