#!/usr/bin/env python3
"""
study_companion.py - a weekly study sheet on one actively exploited vulnerability.

Once a week it picks one CVE that CISA has confirmed is being exploited in the wild
(the KEV catalog), gathers the official facts (NVD description, CWE weakness type, CVSS,
EPSS exploitation probability, references), and has Claude turn it into a study sheet:

  - what the product is and why attackers care about it
  - the bug class (CWE) explained in plain language
  - how the attack works, conceptually (no exploit code)
  - MITRE ATT&CK mapping
  - how defenders detect it (log sources and what to look for)
  - how to fix and mitigate it
  - key terms, safe practice ideas, and a quiz with hidden answers

It remembers which CVEs it has already covered, so you never get the same one twice.

Usage
  python study_companion.py                    # pick this week's CVE
  python study_companion.py --cve CVE-2024-3400   # study a specific CVE
  python study_companion.py --open             # open the sheet in your browser

Uses the same .env file as cyber_digest.py (ANTHROPIC_API_KEY required).
Optional: CYBER_STUDY_MODEL (default claude-sonnet-5-5).
Sheets are saved to ~/CyberDigest/study/ (or $CYBER_DIGEST_DIR/study/).
"""

from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import sys
import webbrowser
from pathlib import Path

# Reuse the digest's fetching helpers (same folder).
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cyber_digest import HTTP, NVD_URL, load_env_file, load_epss, load_kev, log  # noqa: E402


# --------------------------------------------------------------------------------------
# Picking this week's CVE
# --------------------------------------------------------------------------------------
def study_dir() -> Path:
    base = Path(os.getenv("CYBER_DIGEST_DIR", Path.home() / "CyberDigest"))
    d = base / "study"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_history() -> list[dict]:
    p = study_dir() / "history.json"
    if p.is_file():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            pass
    return []


def save_history(history: list[dict]) -> None:
    (study_dir() / "history.json").write_text(json.dumps(history, indent=2), encoding="utf-8")


def pick_cve(kev: dict[str, dict], done: set[str]) -> str | None:
    """Prefer recent KEV additions; among them, the most likely to matter
    (high EPSS, known ransomware use). Widen the window if nothing new."""
    today = dt.date.today()
    for days in (7, 30, 90, 365, None):
        cutoff = (today - dt.timedelta(days=days)).isoformat() if days else ""
        pool = [c for c, v in kev.items() if v.get("dateAdded", "") >= cutoff and c not in done]
        if not pool:
            continue
        epss = load_epss(pool)

        def score(c):
            s = epss.get(c, 0.0)
            if kev[c].get("knownRansomwareCampaignUse", "").lower() == "known":
                s += 0.5
            return s

        return max(pool, key=score)
    return None


# --------------------------------------------------------------------------------------
# Gathering the facts
# --------------------------------------------------------------------------------------
def nvd_details(cve: str) -> dict:
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.getenv("NVD_API_KEY") else {}
    out = {"description": "", "cwes": [], "cvss": None, "vector": "", "severity": "", "references": [], "published": ""}
    try:
        r = HTTP.get(NVD_URL, params={"cveId": cve}, headers=headers, timeout=30).json()
        vulns = r.get("vulnerabilities") or []
        if not vulns:
            return out
        c = vulns[0]["cve"]
        out["published"] = (c.get("published") or "")[:10]
        out["description"] = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        for w in c.get("weaknesses", []):
            for d in w.get("description", []):
                v = d.get("value", "")
                if v.startswith("CWE-") and v not in out["cwes"]:
                    out["cwes"].append(v)
        m = c.get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m.get(key):
                data = m[key][0]["cvssData"]
                out["cvss"] = data.get("baseScore")
                out["vector"] = data.get("vectorString", "")
                out["severity"] = data.get("baseSeverity") or m[key][0].get("baseSeverity", "")
                break
        out["references"] = [ref["url"] for ref in c.get("references", [])][:12]
    except Exception as e:
        log(f"  ! NVD: {e}")
    return out


# --------------------------------------------------------------------------------------
# Writing the study sheet
# --------------------------------------------------------------------------------------
SYSTEM_PROMPT = """You are a patient cybersecurity instructor writing a one-page study sheet for a
student learning defensive security (blue team), using one real, actively exploited vulnerability
as the case study.

Rules:
- Teach concepts, not exploitation. Explain how the attack works at the level of a textbook or a
  vendor advisory: the flawed logic, what the attacker controls, what they gain. Do NOT include
  exploit code, working payloads, exact request strings or step-by-step weaponization.
- Ground every specific claim in the facts provided. If a detail (affected versions, the threat
  actor, the root cause) is not in the material, say it is not publicly confirmed rather than
  guessing. Keep known facts and general background clearly apart.
- Detection guidance should be practical: which log source or telemetry, and what pattern or
  behavior to look for. Generic but concrete is fine.
- For practice ideas, suggest safe, legal options (intentionally vulnerable training apps,
  lab setups, search terms for TryHackMe or Hack The Box). Do not invent specific room names.
- MITRE ATT&CK technique IDs must be real IDs you are confident of.
- Write for a motivated beginner: define jargon the first time it appears.

Reply with ONLY a JSON object:
{
  "title": "short title, e.g. 'Auth bypass in <product>'",
  "tl_dr": "2 sentences",
  "product_background": "what the product is, who uses it, why attackers target this kind of product",
  "bug_class": {"cwe": "CWE-xxx", "name": "official CWE name", "plain_explanation": "2-4 sentences with an everyday analogy"},
  "how_it_works": ["conceptual step 1", "step 2", "..."],
  "why_it_matters": "exposure, what an attacker gains, what is confirmed about real-world exploitation",
  "attack_mapping": [{"technique_id": "T1190", "name": "Exploit Public-Facing Application", "why": "one line"}],
  "detection": [{"source": "log or telemetry source", "look_for": "what pattern or behavior"}],
  "mitigation": ["patch / workaround / hardening item"],
  "not_publicly_known": ["important open questions"],
  "key_terms": [{"term": "...", "definition": "..."}],
  "practice": ["safe lab or study idea"],
  "quiz": [{"question": "...", "options": ["A", "B", "C", "D"], "answer": 0, "explanation": "..."}]
}
Give 4-5 quiz questions, 4-6 key terms."""


def build_prompt(cve: str, kev_entry: dict, nvd: dict, epss: float | None) -> str:
    return "\n".join([
        f"CVE: {cve}",
        f"Vendor / product: {kev_entry.get('vendorProject')} {kev_entry.get('product')}",
        f"CISA name: {kev_entry.get('vulnerabilityName')}",
        f"CISA summary: {kev_entry.get('shortDescription')}",
        f"Added to CISA KEV (confirmed exploited): {kev_entry.get('dateAdded')}",
        f"Known ransomware use: {kev_entry.get('knownRansomwareCampaignUse', 'Unknown')}",
        f"CISA required action: {kev_entry.get('requiredAction')}",
        f"CISA notes: {kev_entry.get('notes', '')}",
        f"NVD description: {nvd.get('description')}",
        f"NVD published: {nvd.get('published')}",
        f"CWE: {', '.join(nvd.get('cwes') or kev_entry.get('cwes') or []) or 'not listed'}",
        f"CVSS: {nvd.get('cvss')} {nvd.get('severity')} {nvd.get('vector')}",
        f"EPSS (probability of exploitation in next 30 days): {epss}",
        "References: " + " | ".join(nvd.get("references", [])),
    ])


def write_sheet(prompt: str, model: str) -> dict:
    import anthropic

    msg = anthropic.Anthropic().messages.create(
        model=model,
        max_tokens=5000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise ValueError("model did not return JSON")
    return json.loads(m.group(0))


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
CSS = """
body{font:15px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;max-width:800px;margin:32px auto;padding:0 18px;color:#1d1d1f;background:#fafafa}
h1{font-size:24px;margin-bottom:4px}.sub{color:#666;margin-top:0}
h2{font-size:17px;margin:26px 0 6px;padding-bottom:4px;border-bottom:1px solid #e3e3e3}
.facts{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:14px 18px;font-size:14px}
.facts b{color:#555;font-weight:600}.tldr{background:#eef4ff;border-radius:10px;padding:12px 16px}
.kev{color:#9b1c11;font-weight:600}table{border-collapse:collapse;width:100%;font-size:14px;background:#fff}
td,th{border:1px solid #e3e3e3;padding:6px 10px;text-align:left;vertical-align:top}th{background:#f3f3f3}
.q{background:#fff;border:1px solid #e3e3e3;border-radius:10px;padding:12px 16px;margin:10px 0}
details summary{cursor:pointer;color:#0a58ca;margin-top:6px}code{background:#f0f0f0;padding:1px 5px;border-radius:4px}
a{color:#0a58ca;word-break:break-all}.refs{font-size:13px}
"""


def e(x) -> str:
    return html.escape(str(x or ""))


def ul(items) -> str:
    return "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items or []) + "</ul>"


def render(cve: str, kev_entry: dict, nvd: dict, epss: float | None, s: dict) -> str:
    cwe = (s.get("bug_class") or {})
    cwe_num = re.sub(r"\D", "", cwe.get("cwe", "") or "")
    cwe_link = f"https://cwe.mitre.org/data/definitions/{cwe_num}.html" if cwe_num else ""
    o = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{e(cve)} study sheet</title><style>{CSS}</style></head><body>",
         f"<h1>{e(s.get('title') or cve)}</h1>",
         f"<p class='sub'>Weekly study sheet · {e(cve)} · {dt.date.today():%B %d, %Y}</p>",
         f"<p class='tldr'>{e(s.get('tl_dr'))}</p>",
         "<div class='facts'>",
         f"<b>Product</b><span>{e(kev_entry.get('vendorProject'))} {e(kev_entry.get('product'))}</span>",
         f"<b>Status</b><span class='kev'>Confirmed exploited in the wild (CISA KEV, added {e(kev_entry.get('dateAdded'))})</span>",
         f"<b>Ransomware use</b><span>{e(kev_entry.get('knownRansomwareCampaignUse', 'Unknown'))}</span>",
         f"<b>CVSS</b><span>{e(nvd.get('cvss'))} {e(nvd.get('severity'))} <code>{e(nvd.get('vector'))}</code></span>",
         f"<b>EPSS</b><span>{'' if epss is None else f'{epss:.1%} chance of exploitation in the next 30 days'}</span>",
         f"<b>Weakness</b><span>{e(cwe.get('cwe'))} {e(cwe.get('name'))}"
         + (f" · <a href='{cwe_link}'>MITRE CWE</a>" if cwe_link else "") + "</span>",
         f"<b>Fix</b><span>{e(kev_entry.get('requiredAction'))}</span>",
         "</div>",
         "<h2>The product</h2>", f"<p>{e(s.get('product_background'))}</p>",
         "<h2>The bug class</h2>", f"<p>{e(cwe.get('plain_explanation'))}</p>",
         "<h2>How the attack works (conceptually)</h2>",
         "<ol>" + "".join(f"<li>{e(x)}</li>" for x in s.get("how_it_works") or []) + "</ol>",
         "<h2>Why it matters</h2>", f"<p>{e(s.get('why_it_matters'))}</p>"]
    if s.get("attack_mapping"):
        o.append("<h2>MITRE ATT&amp;CK</h2><table><tr><th>Technique</th><th>Why</th></tr>")
        for t in s["attack_mapping"]:
            tid = e(t.get("technique_id"))
            path = tid.replace(".", "/")
            o.append(f"<tr><td><a href='https://attack.mitre.org/techniques/{path}/'>{tid}</a> {e(t.get('name'))}</td>"
                     f"<td>{e(t.get('why'))}</td></tr>")
        o.append("</table>")
    if s.get("detection"):
        o.append("<h2>How defenders detect it</h2><table><tr><th>Where to look</th><th>What to look for</th></tr>")
        for d in s["detection"]:
            o.append(f"<tr><td>{e(d.get('source'))}</td><td>{e(d.get('look_for'))}</td></tr>")
        o.append("</table>")
    o += ["<h2>Fix and mitigation</h2>", ul(s.get("mitigation"))]
    if s.get("not_publicly_known"):
        o += ["<h2>Not publicly known yet</h2>", ul(s["not_publicly_known"])]
    if s.get("key_terms"):
        o.append("<h2>Key terms</h2><table>")
        for k in s["key_terms"]:
            o.append(f"<tr><td><b>{e(k.get('term'))}</b></td><td>{e(k.get('definition'))}</td></tr>")
        o.append("</table>")
    o += ["<h2>Practice ideas</h2>", ul(s.get("practice"))]
    if s.get("quiz"):
        o.append("<h2>Quiz</h2>")
        for n, q in enumerate(s["quiz"], 1):
            opts = q.get("options") or []
            letters = "ABCDEFG"
            ans = q.get("answer")
            ans_txt = f"{letters[ans]}. {opts[ans]}" if isinstance(ans, int) and 0 <= ans < len(opts) else str(ans)
            o.append(f"<div class='q'><b>{n}. {e(q.get('question'))}</b><br>"
                     + "<br>".join(f"{letters[i]}. {e(x)}" for i, x in enumerate(opts))
                     + f"<details><summary>Show answer</summary><p><b>{e(ans_txt)}</b> — {e(q.get('explanation'))}</p></details></div>")
    refs = [f"https://nvd.nist.gov/vuln/detail/{cve}"] + nvd.get("references", [])
    o.append("<h2>Sources</h2><ul class='refs'>" + "".join(f"<li><a href='{e(r)}'>{e(r)}</a></li>" for r in refs) + "</ul>")
    o.append("</body></html>")
    return "\n".join(o)


# --------------------------------------------------------------------------------------
def main() -> None:
    load_env_file()
    ap = argparse.ArgumentParser(description="Weekly study sheet on one actively exploited CVE.")
    ap.add_argument("--cve", help="study this CVE instead of picking one")
    ap.add_argument("--open", action="store_true", help="open the sheet in a browser")
    args = ap.parse_args()

    if not os.getenv("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set (add it to the .env file next to this script).")

    log("Loading CISA KEV catalog…")
    kev = load_kev()
    if not kev:
        sys.exit("Could not load the CISA KEV catalog - check your internet connection.")

    history = load_history()
    if args.cve:
        cve = args.cve.upper()
        if cve not in kev:
            log(f"Note: {cve} is not in CISA KEV; the sheet will rely on NVD data only.")
    else:
        cve = pick_cve(kev, {h["cve"] for h in history})
        if not cve:
            sys.exit("No new CVEs to study - you've covered them all!")
    kev_entry = kev.get(cve, {"vendorProject": "", "product": "", "knownRansomwareCampaignUse": "Not in KEV"})
    log(f"This week: {cve} ({kev_entry.get('vendorProject')} {kev_entry.get('product')})")

    log("Fetching NVD and EPSS data…")
    nvd = nvd_details(cve)
    epss = load_epss([cve]).get(cve)

    log("Writing the study sheet…")
    sheet = write_sheet(build_prompt(cve, kev_entry, nvd, epss), os.getenv("CYBER_STUDY_MODEL", "claude-sonnet-5-5"))

    path = study_dir() / f"{dt.date.today().isoformat()}-{cve}.html"
    path.write_text(render(cve, kev_entry, nvd, epss, sheet), encoding="utf-8")
    history.append({"cve": cve, "date": dt.date.today().isoformat(), "title": sheet.get("title", ""), "file": path.name})
    save_history(history)
    log(f"Saved {path}")
    if args.open:
        webbrowser.open(path.as_uri())


if __name__ == "__main__":
    main()
