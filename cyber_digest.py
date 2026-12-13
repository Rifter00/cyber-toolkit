#!/usr/bin/env python3
"""
cyber_digest.py - a morning digest of hacks, breaches and vulnerabilities.

What it does
  1. Pulls the last ~24h of stories from several news outlets and primary sources (CISA).
  2. Merges articles about the same event (shared CVE IDs or similar headlines), so ten
     outlets rewriting one press release count as one story, with the outlet count shown.
  3. Adds objective severity data for any CVE mentioned:
       - CISA KEV  (is it known to be exploited in the wild?)
       - EPSS      (estimated probability of exploitation in the next 30 days)
       - NVD CVSS  (base severity score)
  4. Has Claude write a neutral summary per story that separates what is confirmed from
     what is only claimed (and by whom), and flags vendor self-interest and unverified numbers.
  5. Saves an HTML digest (and optionally emails it).

Usage
  python cyber_digest.py                 # normal run
  python cyber_digest.py --hours 48      # look back further
  python cyber_digest.py --no-llm        # skip AI summaries (no API key needed)
  python cyber_digest.py --open          # open the digest in your browser when done

Config (environment variables)
  ANTHROPIC_API_KEY      required unless --no-llm
  CYBER_DIGEST_MODEL     default: claude-sonnet-5-5
  CYBER_DIGEST_DIR       where digests are saved, default: ~/CyberDigest
  NVD_API_KEY            optional, raises NVD rate limits
  SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, DIGEST_EMAIL_TO   optional, to email the digest
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import smtplib
import sys
import time
import webbrowser
from dataclasses import dataclass, field
from email.mime.text import MIMEText
from pathlib import Path

import feedparser
import requests

# --------------------------------------------------------------------------------------
# Sources. "kind" matters for the neutrality logic:
#   primary = the authority itself (government / CVE program); news = journalism.
# Add or remove feeds freely.
# --------------------------------------------------------------------------------------
FEEDS = [
    {"name": "CISA Advisories",   "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "kind": "primary"},
    {"name": "BleepingComputer",  "url": "https://www.bleepingcomputer.com/feed/",                 "kind": "news"},
    {"name": "The Record",        "url": "https://therecord.media/feed",                           "kind": "news"},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/",                      "kind": "news"},
    {"name": "SecurityWeek",      "url": "https://www.securityweek.com/feed/",                     "kind": "news"},
    {"name": "The Hacker News",   "url": "https://feeds.feedburner.com/TheHackersNews",            "kind": "news"},
    {"name": "Dark Reading",      "url": "https://www.darkreading.com/rss.xml",                    "kind": "news"},
    {"name": "DataBreaches.net",  "url": "https://databreaches.net/feed/",                         "kind": "news"},
]

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Keep only stories about hacks, breaches and vulnerabilities.
TOPIC_RE = re.compile(
    r"\b(breach|breached|hack|hacked|hacker|ransomware|vulnerab|exploit|zero[- ]day|0-day|"
    r"CVE-\d{4}-\d+|patch|leak|leaked|stolen|compromis|malware|backdoor|attack|intrusion|"
    r"exposed|data theft|extortion|botnet|phishing|supply[- ]chain|RCE|remote code)\w*",
    re.IGNORECASE,
)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

USER_AGENT = "cyber-digest/1.0 (personal news digest)"
HTTP = requests.Session()
HTTP.headers["User-Agent"] = USER_AGENT

MAX_STORIES = 15          # how many stories get an AI summary
ARTICLE_CHARS = 3000      # text per article sent to the model


# --------------------------------------------------------------------------------------
# Data
# --------------------------------------------------------------------------------------
@dataclass
class Article:
    source: str
    kind: str
    title: str
    link: str
    published: dt.datetime
    text: str
    cves: set[str] = field(default_factory=set)


@dataclass
class Story:
    articles: list[Article]
    cves: set[str] = field(default_factory=set)
    cve_info: dict[str, dict] = field(default_factory=dict)
    summary: dict | None = None

    @property
    def outlets(self) -> list[str]:
        return sorted({a.source for a in self.articles})

    @property
    def has_primary(self) -> bool:
        return any(a.kind == "primary" for a in self.articles)

    @property
    def title(self) -> str:
        # Prefer the primary source's headline (less sensational), else the earliest.
        prim = [a for a in self.articles if a.kind == "primary"]
        pick = prim[0] if prim else min(self.articles, key=lambda a: a.published)
        return pick.title

    def score(self) -> float:
        """Rank stories by corroboration and objective severity, not by headline heat."""
        s = len(self.outlets) * 2.0
        if self.has_primary:
            s += 2
        for info in self.cve_info.values():
            if info.get("kev"):
                s += 4
            s += 4 * (info.get("epss") or 0)
            cvss = info.get("cvss") or 0
            s += max(0.0, cvss - 6.0)
        return s


# --------------------------------------------------------------------------------------
# Fetching
# --------------------------------------------------------------------------------------
def strip_html(raw: str) -> str:
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", raw or "")
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def entry_time(entry) -> dt.datetime | None:
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            return dt.datetime.fromtimestamp(time.mktime(t), tz=dt.timezone.utc)
    return None


def fetch_feeds(hours: int) -> list[Article]:
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    articles: list[Article] = []
    for feed in FEEDS:
        try:
            resp = HTTP.get(feed["url"], timeout=20)
            resp.raise_for_status()
            parsed = feedparser.parse(resp.content)
        except Exception as e:  # one bad feed shouldn't kill the digest
            log(f"  ! {feed['name']}: {e}")
            continue
        n = 0
        for e in parsed.entries:
            when = entry_time(e)
            if not when or when < cutoff:
                continue
            body = ""
            if e.get("content"):
                body = e.content[0].get("value", "")
            body = strip_html(body or e.get("summary", ""))
            title = strip_html(e.get("title", ""))
            if feed["kind"] == "news" and not TOPIC_RE.search(f"{title} {body}"):
                continue
            art = Article(feed["name"], feed["kind"], title, e.get("link", ""), when, body[:ARTICLE_CHARS])
            art.cves = {c.upper() for c in CVE_RE.findall(f"{title} {body}")}
            articles.append(art)
            n += 1
        log(f"  {feed['name']}: {n} relevant")
    return articles


# --------------------------------------------------------------------------------------
# Clustering: same CVE, or headlines that share enough distinctive words
# --------------------------------------------------------------------------------------
STOP = set("""a an the and or of to in on for with by from at as is are was were be been it its this that
new over after into via how why what who says say said report reports reported warns warn amid
attack attacks hackers hacker data breach security cyber flaw flaws vulnerability vulnerabilities
exploited exploit patch patches update updates million users customers""".split())


def keywords(title: str) -> set[str]:
    words = re.findall(r"[a-z0-9][a-z0-9\-\.]+", title.lower())
    return {w for w in words if w not in STOP and len(w) > 2}


def similar(a: Article, b: Article) -> bool:
    if a.cves & b.cves:
        return True
    ka, kb = keywords(a.title), keywords(b.title)
    if not ka or not kb:
        return False
    overlap = len(ka & kb)
    return overlap >= 2 and overlap / min(len(ka), len(kb)) >= 0.5


def cluster(articles: list[Article]) -> list[Story]:
    # Simple union-find over pairwise similarity (fine for a few hundred articles).
    parent = list(range(len(articles)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(articles)):
        for j in range(i + 1, len(articles)):
            if similar(articles[i], articles[j]):
                parent[find(i)] = find(j)

    groups: dict[int, list[Article]] = {}
    for i, a in enumerate(articles):
        groups.setdefault(find(i), []).append(a)
    stories = []
    for arts in groups.values():
        st = Story(arts)
        for a in arts:
            st.cves |= a.cves
        stories.append(st)
    return stories


# --------------------------------------------------------------------------------------
# Enrichment: KEV, EPSS, NVD CVSS
# --------------------------------------------------------------------------------------
def load_kev() -> dict[str, dict]:
    try:
        data = HTTP.get(KEV_URL, timeout=30).json()
        return {v["cveID"].upper(): v for v in data.get("vulnerabilities", [])}
    except Exception as e:
        log(f"  ! KEV: {e}")
        return {}


def load_epss(cves: list[str]) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in range(0, len(cves), 50):
        chunk = cves[i:i + 50]
        try:
            r = HTTP.get(EPSS_URL, params={"cve": ",".join(chunk)}, timeout=20).json()
            for row in r.get("data", []):
                out[row["cve"].upper()] = float(row["epss"])
        except Exception as e:
            log(f"  ! EPSS: {e}")
    return out


def load_cvss(cve: str) -> tuple[float | None, str]:
    headers = {}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    try:
        r = HTTP.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=20).json()
        vulns = r.get("vulnerabilities") or []
        if not vulns:
            return None, ""
        cve_obj = vulns[0]["cve"]
        metrics = cve_obj.get("metrics", {})
        score = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                score = metrics[key][0]["cvssData"]["baseScore"]
                break
        desc = next((d["value"] for d in cve_obj.get("descriptions", []) if d.get("lang") == "en"), "")
        return score, desc
    except Exception as e:
        log(f"  ! NVD {cve}: {e}")
        return None, ""


def enrich(stories: list[Story], kev_recent_days: int = 2) -> list[Story]:
    kev = load_kev()
    all_cves = sorted({c for s in stories for c in s.cves})

    # Newly added KEV entries are news in themselves, even if no outlet covered them.
    cutoff = (dt.date.today() - dt.timedelta(days=kev_recent_days)).isoformat()
    covered = set(all_cves)
    for cve, v in kev.items():
        if v.get("dateAdded", "") >= cutoff and cve not in covered:
            art = Article(
                "CISA KEV", "primary",
                f"{cve}: {v.get('vendorProject')} {v.get('product')} - {v.get('vulnerabilityName')}",
                f"https://nvd.nist.gov/vuln/detail/{cve}",
                dt.datetime.now(dt.timezone.utc),
                f"CISA added {cve} to the Known Exploited Vulnerabilities catalog on {v.get('dateAdded')}. "
                f"{v.get('shortDescription', '')} Required action: {v.get('requiredAction', '')} "
                f"Known ransomware use: {v.get('knownRansomwareCampaignUse', 'Unknown')}.",
                {cve},
            )
            stories.append(Story([art], {cve}))
            all_cves.append(cve)

    epss = load_epss(all_cves)
    nvd_delay = 0.7 if os.getenv("NVD_API_KEY") else 6.5   # NVD public rate limits
    nvd_budget = 40                                          # keep the run reasonably fast
    for s in stories:
        for cve in sorted(s.cves):
            info = {"kev": cve in kev, "epss": epss.get(cve)}
            if cve in kev:
                info["kev_added"] = kev[cve].get("dateAdded")
                info["ransomware"] = kev[cve].get("knownRansomwareCampaignUse")
            if nvd_budget > 0:
                info["cvss"], info["nvd_desc"] = load_cvss(cve)
                nvd_budget -= 1
                time.sleep(nvd_delay)
            s.cve_info[cve] = info
    return stories


# --------------------------------------------------------------------------------------
# Neutral summaries
# --------------------------------------------------------------------------------------
SYSTEM_PROMPT = """You are a neutral security news analyst writing a private morning briefing.
Your job is to report what is actually known, not to amplify hype or fear.

Rules:
- Separate CONFIRMED facts from CLAIMS. A fact is confirmed only if it comes from a primary
  source (the affected organization, a government agency such as CISA, the CVE record / vendor
  advisory, a court filing) or from multiple outlets reporting independently.
- Several outlets repeating the same press release or the same researcher is ONE source, not
  several. Say so when that is the case.
- For every claim, name WHO is making it (e.g. "according to security firm X", "the gang claims on
  its leak site"). Never state an attribution to a country or group as fact unless an
  authority has formally attributed it; otherwise report it as an assessment by a named party.
- Flag self-interest: research published by a vendor that sells a fix for the problem, ransomware
  gangs' own claims, sellers on breach forums.
- Treat record counts, dollar figures and "millions affected" numbers as unverified unless the
  affected organization or a regulator confirmed them.
- Neutral wording. No adjectives like "massive", "devastating", "critical" unless quoting a
  severity rating (e.g. "CVSS 9.8, rated critical by NVD").
- Use only the material provided. If something important is unknown, say it is unknown.

Reply with ONLY a JSON object, no prose around it:
{
  "headline": "plain, factual headline, max 14 words",
  "category": "breach | hack/intrusion | vulnerability | ransomware | other",
  "what_happened": "2-3 neutral sentences",
  "confirmed": ["facts with their source"],
  "claimed": ["claim - who claims it"],
  "unknown": ["important open questions"],
  "who_is_affected": "one sentence",
  "what_to_do": "practical action for an individual or admin, or 'Nothing for most people.'",
  "source_quality": "one sentence: independent sources vs echoes, vendor interest, etc.",
  "confidence": "high | medium | low"
}"""


def story_prompt(s: Story) -> str:
    parts = [f"Outlets covering this: {', '.join(s.outlets)}"]
    if s.cve_info:
        parts.append("Objective CVE data (from CISA KEV, FIRST EPSS, NIST NVD):")
        for cve, i in s.cve_info.items():
            parts.append(
                f"  {cve}: in CISA KEV={i.get('kev')}"
                f"{' (added ' + i['kev_added'] + ')' if i.get('kev_added') else ''}, "
                f"EPSS={i.get('epss')}, CVSS={i.get('cvss')}. NVD: {(i.get('nvd_desc') or '')[:400]}"
            )
    for n, a in enumerate(s.articles[:6], 1):
        parts.append(
            f"\n--- Article {n} | {a.source} ({a.kind} source) | {a.published:%Y-%m-%d %H:%M} UTC\n"
            f"Title: {a.title}\n{a.text}"
        )
    return "\n".join(parts)


def summarize(stories: list[Story], model: str) -> None:
    import anthropic  # imported here so --no-llm works without the package

    client = anthropic.Anthropic()
    for n, s in enumerate(stories, 1):
        log(f"  summarizing {n}/{len(stories)}: {s.title[:70]}")
        try:
            msg = client.messages.create(
                model=model,
                max_tokens=1500,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": story_prompt(s)}],
            )
            text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
            m = re.search(r"\{.*\}", text, re.S)
            s.summary = json.loads(m.group(0)) if m else None
        except Exception as e:
            log(f"  ! summary failed: {e}")
            s.summary = None


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
CSS = """
body{font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif;max-width:780px;margin:32px auto;padding:0 18px;color:#1d1d1f;background:#fafafa}
h1{font-size:22px;margin-bottom:2px}.sub{color:#666;margin-top:0}
.story{background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:16px 20px;margin:18px 0}
.story h2{font-size:17px;margin:0 0 6px}
.tags span{display:inline-block;font-size:12px;padding:2px 8px;border-radius:10px;margin:0 6px 6px 0;background:#eee}
.kev{background:#ffe1de!important;color:#9b1c11}.conf-high{background:#dff3e4!important}
.conf-medium{background:#fff4d6!important}.conf-low{background:#f3e0e0!important}
h3{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#666;margin:12px 0 2px}
ul{margin:2px 0 4px;padding-left:20px}.links{font-size:13px;color:#666}a{color:#0a58ca}
.note{font-size:13px;color:#555;font-style:italic}
"""


def esc(x) -> str:
    return html.escape(str(x or ""))


def render(stories: list[Story], hours: int, llm: bool) -> str:
    today = dt.datetime.now().strftime("%A, %B %d, %Y")
    out = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Cyber digest {esc(today)}</title>"
           f"<style>{CSS}</style></head><body>",
           f"<h1>Hacks, breaches &amp; vulnerabilities</h1>",
           f"<p class='sub'>{esc(today)} · last {hours}h · {len(stories)} stories · "
           f"ranked by corroboration and measured severity, not by headline</p>"]
    for s in stories:
        sm = s.summary or {}
        out.append("<div class='story'>")
        out.append(f"<h2>{esc(sm.get('headline') or s.title)}</h2><div class='tags'>")
        if sm.get("category"):
            out.append(f"<span>{esc(sm['category'])}</span>")
        out.append(f"<span>{len(s.outlets)} outlet{'s' if len(s.outlets) != 1 else ''}</span>")
        if s.has_primary:
            out.append("<span>primary source</span>")
        for cve, i in s.cve_info.items():
            bits = [cve]
            if i.get("cvss") is not None:
                bits.append(f"CVSS {i['cvss']}")
            if i.get("epss") is not None:
                bits.append(f"EPSS {i['epss']:.0%}")
            cls = " class='kev'" if i.get("kev") else ""
            if i.get("kev"):
                bits.append("actively exploited (CISA)")
            out.append(f"<span{cls}>{esc(' · '.join(bits))}</span>")
        if sm.get("confidence"):
            out.append(f"<span class='conf-{esc(sm['confidence'])}'>confidence: {esc(sm['confidence'])}</span>")
        out.append("</div>")
        if sm:
            out.append(f"<p>{esc(sm.get('what_happened'))}</p>")
            for key, label in (("confirmed", "Confirmed"), ("claimed", "Claimed (and by whom)"),
                               ("unknown", "Still unknown")):
                items = sm.get(key) or []
                if items:
                    out.append(f"<h3>{label}</h3><ul>" + "".join(f"<li>{esc(x)}</li>" for x in items) + "</ul>")
            out.append(f"<h3>Who is affected</h3><p>{esc(sm.get('who_is_affected'))}</p>")
            out.append(f"<h3>What to do</h3><p>{esc(sm.get('what_to_do'))}</p>")
            out.append(f"<p class='note'>Sources: {esc(sm.get('source_quality'))}</p>")
        elif llm:
            out.append("<p class='note'>Summary unavailable - see the original articles.</p>")
        else:
            snippet = s.articles[0].text[:400]
            out.append(f"<p>{esc(snippet)}…</p>")
        links = " · ".join(f"<a href='{esc(a.link)}'>{esc(a.source)}</a>" for a in s.articles[:8])
        out.append(f"<p class='links'>{links}</p></div>")
    out.append("</body></html>")
    return "\n".join(out)


def send_email(html_body: str, subject: str) -> None:
    host, to = os.getenv("SMTP_HOST"), os.getenv("DIGEST_EMAIL_TO")
    if not (host and to):
        return
    msg = MIMEText(html_body, "html", "utf-8")
    msg["Subject"], msg["To"] = subject, to
    msg["From"] = os.getenv("SMTP_USER", to)
    with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=30) as smtp:
        smtp.starttls()
        if os.getenv("SMTP_USER"):
            smtp.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
        smtp.send_message(msg)
    log(f"  emailed to {to}")


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------------------
def load_env_file() -> None:
    """Scheduled jobs don't load your shell profile, so read settings from a file too.
    Looks for .env next to this script, then ~/.cyber_digest.env. Lines: KEY=value"""
    for p in (Path(__file__).with_name(".env"), Path.home() / ".cyber_digest.env"):
        if p.is_file():
            for line in p.read_text(encoding="utf-8-sig").splitlines():  # -sig: tolerate Windows BOM
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def main() -> None:
    load_env_file()
    ap = argparse.ArgumentParser(description="Morning digest of hacks, breaches and vulnerabilities.")
    ap.add_argument("--hours", type=int, default=24, help="look-back window (default 24)")
    ap.add_argument("--max", type=int, default=MAX_STORIES, help="stories to include (default 15)")
    ap.add_argument("--no-llm", action="store_true", help="skip AI summaries")
    ap.add_argument("--open", action="store_true", help="open the digest in a browser")
    args = ap.parse_args()

    use_llm = not args.no_llm
    if use_llm and not os.getenv("ANTHROPIC_API_KEY"):
        log("ANTHROPIC_API_KEY is not set - running without AI summaries (--no-llm).")
        use_llm = False

    log("Fetching feeds…")
    articles = fetch_feeds(args.hours)
    log(f"Clustering {len(articles)} articles…")
    stories = cluster(articles)
    log(f"Enriching {len(stories)} stories with KEV / EPSS / NVD…")
    stories = enrich(stories)
    stories.sort(key=Story.score, reverse=True)
    stories = stories[: args.max]

    if use_llm:
        log("Writing neutral summaries…")
        summarize(stories, os.getenv("CYBER_DIGEST_MODEL", "claude-sonnet-5-5"))

    page = render(stories, args.hours, use_llm)
    out_dir = Path(os.getenv("CYBER_DIGEST_DIR", Path.home() / "CyberDigest"))
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"digest-{dt.date.today().isoformat()}.html"
    path.write_text(page, encoding="utf-8")
    log(f"Saved {path}")

    try:
        send_email(page, f"Cyber digest - {dt.date.today():%b %d}")
    except Exception as e:
        log(f"  ! email failed: {e}")
    if args.open:
        webbrowser.open(path.as_uri())


if __name__ == "__main__":
    main()
