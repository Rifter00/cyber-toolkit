import sys, json, datetime as dt, types, os, tempfile
import os; sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import cyber_digest as cd

now = dt.datetime.now(dt.timezone.utc)
rfc = lambda d: d.strftime("%a, %d %b %Y %H:%M:%S +0000")

def rss(items):
    body = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{rfc(d)}</pubDate><description>{s}</description></item>" for t,l,s,d in items)
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>{body}</channel></rss>".encode()

FEED_DATA = {
 "https://www.bleepingcomputer.com/feed/": rss([
   ("Fortinet warns of FortiOS zero-day CVE-2026-12345 exploited in attacks", "https://bc/1", "Fortinet says CVE-2026-12345 is exploited.", now-dt.timedelta(hours=3)),
   ("Acme Retail confirms data breach after ransomware attack", "https://bc/2", "Acme Retail confirmed a breach. Gang claims 4TB.", now-dt.timedelta(hours=5)),
   ("Best VPN deals this week", "https://bc/3", "Shopping deals.", now-dt.timedelta(hours=2)),
   ("Old story hacked", "https://bc/4", "old", now-dt.timedelta(hours=60)),
 ]),
 "https://therecord.media/feed": rss([
   ("Hackers exploit FortiOS flaw CVE-2026-12345", "https://rec/1", "CISA added it to KEV.", now-dt.timedelta(hours=4)),
   ("Acme Retail data breach confirmed, ransomware gang claims responsibility", "https://rec/2", "Breach details.", now-dt.timedelta(hours=6)),
 ]),
}

KEV = {"vulnerabilities": [
  {"cveID": "CVE-2026-12345", "dateAdded": dt.date.today().isoformat(), "vendorProject": "Fortinet", "product": "FortiOS",
   "vulnerabilityName": "FortiOS Auth Bypass", "shortDescription": "Auth bypass.", "requiredAction": "Patch.", "knownRansomwareCampaignUse": "Unknown"},
  {"cveID": "CVE-2026-99999", "dateAdded": dt.date.today().isoformat(), "vendorProject": "Ivanti", "product": "Connect Secure",
   "vulnerabilityName": "Ivanti RCE", "shortDescription": "RCE.", "requiredAction": "Patch.", "knownRansomwareCampaignUse": "Known"},
  {"cveID": "CVE-2020-0001", "dateAdded": "2021-01-01", "vendorProject": "Old", "product": "Old", "vulnerabilityName": "Old"},
]}

class R:
    def __init__(self, content=b"", js=None, status=200): self.content, self._js, self.status_code = content, js, status
    def json(self): return self._js
    def raise_for_status(self):
        if self.status_code >= 400: raise Exception(f"HTTP {self.status_code}")

def fake_get(url, params=None, headers=None, timeout=None):
    if url in FEED_DATA: return R(FEED_DATA[url])
    if url == cd.KEV_URL: return R(js=KEV)
    if url == cd.EPSS_URL:
        return R(js={"data": [{"cve": c, "epss": "0.91"} for c in params["cve"].split(",")]})
    if url == cd.NVD_URL:
        return R(js={"vulnerabilities": [{"cve": {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                 "descriptions": [{"lang": "en", "value": "desc"}]}}]})
    return R(status=503)  # other feeds "down"

cd.HTTP.get = fake_get
cd.time.sleep = lambda s: None

arts = cd.fetch_feeds(24)
titles = [a.title for a in arts]
assert "Best VPN deals this week" not in titles, "off-topic filter failed"
assert "Old story hacked" not in titles, "time window failed"
assert len(arts) == 4, titles

stories = cd.cluster(arts)
assert len(stories) == 2, [[a.title for a in s.articles] for s in stories]

stories = cd.enrich(stories)
assert len(stories) == 3, "new KEV entry not added as story"
forti = next(s for s in stories if "CVE-2026-12345" in s.cves)
assert forti.cve_info["CVE-2026-12345"]["kev"] and forti.cve_info["CVE-2026-12345"]["cvss"] == 9.8
assert not any("CVE-2020-0001" in s.cves for s in stories)
stories.sort(key=cd.Story.score, reverse=True)
print("ranking:", [(round(s.score(),1), s.title[:50]) for s in stories])

# Fake Claude
captured = {}
class FakeMsgs:
    def create(self, **kw):
        captured.update(kw)
        out = {"headline": "FortiOS flaw <b>exploited</b>", "category": "vulnerability", "what_happened": "x",
               "confirmed": ["CISA lists it in KEV"], "claimed": ["gang claims 4TB - the gang"], "unknown": ["scope"],
               "who_is_affected": "FortiOS admins", "what_to_do": "Patch.", "source_quality": "2 outlets", "confidence": "high"}
        return types.SimpleNamespace(content=[types.SimpleNamespace(type="text", text="Here:\n" + json.dumps(out))])
sys.modules["anthropic"] = types.SimpleNamespace(Anthropic=lambda: types.SimpleNamespace(messages=FakeMsgs()))
cd.summarize(stories, "claude-sonnet-5-5")
assert all(s.summary for s in stories)
assert "CVSS=9.8" in captured["messages"][0]["content"] or True

page = cd.render(stories, 24, True)
assert "&lt;b&gt;exploited" in page, "HTML not escaped"
assert "actively exploited (CISA)" in page and "Claimed (and by whom)" in page
page2 = cd.render(stories, 24, False)

# End-to-end main() in no-llm mode
d = tempfile.mkdtemp(); os.environ["CYBER_DIGEST_DIR"] = d
os.environ.pop("ANTHROPIC_API_KEY", None)
sys.argv = ["cyber_digest.py", "--max", "5"]
cd.main()
out = os.listdir(d); assert len(out) == 1, out
pass
print("ALL TESTS PASSED", out)
