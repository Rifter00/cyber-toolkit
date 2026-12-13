#!/usr/bin/env python3
"""
email_analyzer.py - triage a suspicious email from its headers (and body, if you have it).

What it checks
  Route          every server the email passed through, in order, with delays, and the
                 originating IP (the first outside server)
  Authentication SPF, DKIM and DMARC results as recorded by YOUR mail provider, and whether
                 the domains involved line up ("alignment")
  Disguises      display names that claim a brand ("PayPal Support" <x@gmail.com>), display
                 names containing a different address, lookalike sender domains, Reply-To
                 pointing somewhere else, mismatched Return-Path / Message-ID domains
  Domain policy  does the sender's domain publish a DMARC policy (could anyone spoof it?)
  Links          every link in the body goes through link_analyzer.py's checks, and links
                 whose visible text shows a different site than they really go to are flagged
  Attachments    names, types, sizes, SHA-256 fingerprints, risky types and double extensions;
                 --vt looks the fingerprint up on VirusTotal (it never uploads the file)

Nothing here opens links or attachments.

Input
  python email_analyzer.py message.eml          # Gmail: Show original -> Download original
  python email_analyzer.py message.msg          # Outlook desktop (needs: pip install extract-msg)
  python email_analyzer.py headers.txt          # just the headers, pasted into a text file
  python email_analyzer.py                      # paste headers, then Ctrl+Z and Enter (Windows)
                                                #                 or Ctrl+D (Mac/Linux)
Options
  --vt        look up attachment hashes on VirusTotal (VT_API_KEY in .env)
  --deep      also run domain-age lookups for the sender and link domains
  --offline   no lookups at all
  --json      machine-readable output
"""

from __future__ import annotations

import argparse
import datetime as dt
import email
import hashlib
import ipaddress
import json
import os
import re
import sys
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import link_analyzer as la  # noqa: E402

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "ymail.com", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com", "gmx.net",
    "gmx.de", "mail.com", "mail.ru", "yandex.ru", "yandex.com", "zoho.com", "tutanota.com", "qq.com",
    "163.com", "inbox.ru", "bk.ru", "list.ru", "web.de", "rambler.ru",
}
URGENCY = re.compile(r"(?i)\b(urgent|immediately|action required|suspend|suspended|locked|verify|unusual|"
                     r"final notice|expire|expires|expired|overdue|payment failed|confirm|security alert|"
                     r"within 24|password|invoice|refund|winner|congratulations)\b")
SUSPICIOUS_MAILERS = re.compile(r"(?i)phpmailer|swiftmailer|mass ?mail|bulk|sendblaster|atomic mail|gammadyne")


# --------------------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------------------
def load_message(path: str | None) -> email.message.EmailMessage:
    if path and path.lower().endswith(".msg"):
        try:
            import extract_msg
        except ImportError:
            sys.exit("Reading Outlook .msg files needs: pip install extract-msg\n"
                     "Or in Outlook: File -> Properties, copy 'Internet headers' into a .txt file.")
        m = extract_msg.Message(path)
        raw = str(m.header)
        msg = email.message_from_string(raw, policy=policy.default)
        # Rebuild a simple multipart message so the rest of the code can treat it like .eml.
        from email.message import EmailMessage
        em = EmailMessage(policy=policy.default)
        for k, v in msg.items():
            if k.lower() not in ("content-type", "content-transfer-encoding", "mime-version"):
                em[k] = v
        em.set_content(m.body or "")
        if getattr(m, "htmlBody", None):
            body = m.htmlBody.decode("utf-8", "replace") if isinstance(m.htmlBody, bytes) else m.htmlBody
            em.add_alternative(body, subtype="html")
        for att in m.attachments:
            data = getattr(att, "data", b"") or b""
            if isinstance(data, bytes):
                em.add_attachment(data, maintype="application", subtype="octet-stream",
                                  filename=getattr(att, "longFilename", None) or getattr(att, "shortFilename", "attachment"))
        return em
    if path:
        p = Path(path).expanduser()
        if not p.is_file():
            near = sorted([*p.parent.glob("*.eml"), *p.parent.glob("*.msg")] if p.parent.is_dir() else [],
                          key=lambda f: f.stat().st_mtime, reverse=True)[:5]
            hint = ("\nEmail files in that folder (newest first):\n" + "\n".join(f"  {f}" for f in near)) if near else \
                   ("\nNo .eml or .msg files there. Save the email first: Gmail -> ⋮ -> Download message, "
                    "Outlook on the web -> ... -> Download.")
            sys.exit(f"File not found: {p}{hint}")
        data = p.read_bytes()
    else:
        print("Paste the email headers (or the whole raw email), then press Ctrl+Z and Enter "
              "(Windows) or Ctrl+D (Mac/Linux):", file=sys.stderr)
        data = sys.stdin.buffer.read()
    # Tolerate pasted headers with leading blank lines or Windows line endings.
    data = data.lstrip(b"\r\n").replace(b"\r\n", b"\n")
    return email.message_from_bytes(data, policy=policy.default)


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
def domain_of(addr: str) -> str:
    addr = (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[-1] if "@" in addr else ""


def org(domain: str) -> str:
    """mail.paypal.com -> paypal.com (the organizational domain)."""
    return la.reg_domain(domain) if domain else ""


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)
    except ValueError:
        return False


IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3})\]?|\[(?:IPv6:)?([0-9a-fA-F:]{6,})\]")


def parse_received(value: str) -> dict:
    v = " ".join(str(value).split())
    hop = {"raw": v}
    m = re.search(r"\bfrom\s+(.+?)\s+by\s+", v, re.I)
    hop["from"] = m.group(1) if m else ""
    m = re.search(r"\bby\s+(\S+)", v, re.I)
    hop["by"] = m.group(1) if m else ""
    m = re.search(r"\bwith\s+(\S+)", v, re.I)
    hop["with"] = m.group(1) if m else ""
    ips = []
    for a, b in IP_RE.findall(hop["from"]):
        ips.append(a or b)
    hop["ips"] = [i for i in ips if i]
    hop["time"] = None
    if ";" in v:
        try:
            hop["time"] = parsedate_to_datetime(v.rsplit(";", 1)[1].strip())
        except Exception:
            pass
    return hop


def parse_auth_results(value: str) -> dict:
    v = " ".join(str(value).split())
    out = {"raw": v}
    for mech in ("spf", "dkim", "dmarc", "arc", "compauth"):
        m = re.search(rf"\b{mech}=(\w+)", v, re.I)
        if m:
            out[mech] = m.group(1).lower()
    for key in ("header.d", "header.i", "smtp.mailfrom", "header.from", "envelope-from"):
        m = re.search(rf"\b{re.escape(key)}=([^\s;]+)", v, re.I)
        if m:
            out[key] = m.group(1).strip('"').lower()
    return out


class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[tuple[str, str]] = []
        self._href = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._text).split())))
            self._href = None


URL_RE = re.compile(r"""(?i)\bhttps?://[^\s<>"')\]]+""")


def dmarc_policy(domain: str) -> dict:
    """DNS-over-HTTPS lookup of _dmarc.<domain> via Google's resolver."""
    try:
        r = la.HTTP.get("https://dns.google/resolve", params={"name": f"_dmarc.{domain}", "type": "TXT"}, timeout=15).json()
    except Exception as e:
        return {"error": type(e).__name__}
    for ans in r.get("Answer", []) or []:
        txt = ans.get("data", "").replace('" "', "").strip('"')
        if txt.lower().startswith("v=dmarc1"):
            m = re.search(r"\bp=(\w+)", txt, re.I)
            return {"record": txt, "policy": (m.group(1).lower() if m else "none")}
    return {"record": None, "policy": None}


# --------------------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------------------
class EmailReport(la.Report):
    pass


def analyze(msg, lookups: bool, deep: bool, vt: bool) -> EmailReport:
    r = EmailReport(url="")
    info: dict = {}

    # ---- Basic identity
    disp, from_addr = parseaddr(str(msg.get("From", "")))
    from_dom = domain_of(from_addr)
    reply = [a for _, a in getaddresses([str(x) for x in msg.get_all("Reply-To", [])])]
    rpath = parseaddr(str(msg.get("Return-Path", "")))[1]
    msgid = str(msg.get("Message-ID", ""))
    info.update({
        "subject": str(msg.get("Subject", "")), "date": str(msg.get("Date", "")),
        "from_display": disp, "from_address": from_addr, "reply_to": reply, "return_path": rpath,
        "to": str(msg.get("To", "")), "message_id": msgid, "x_mailer": str(msg.get("X-Mailer", "") or msg.get("User-Agent", "")),
    })

    # ---- Route (Received headers are added top-down, so reverse for chronological order)
    hops = [parse_received(h) for h in msg.get_all("Received", [])][::-1]
    info["route"] = hops
    origin = next((ip for h in hops for ip in h["ips"] if is_public_ip(ip)), None)
    info["origin_ip"] = origin
    for a, b in zip(hops, hops[1:]):
        if a["time"] and b["time"]:
            delay = (b["time"] - a["time"]).total_seconds()
            if delay > 3600:
                r.add("low", f"{delay / 3600:.1f}-hour delay between two servers",
                      "Large gaps can mean the message sat in a queue (bulk sending) or that a header was forged.")
            if delay < -300:
                r.add("medium", "A server's timestamp is earlier than the previous one",
                      "Time going backwards in the route often means fake Received headers were added "
                      "to make the email look like it came from somewhere else.")
    if hops and hops[0]["time"]:
        try:
            sent = parsedate_to_datetime(str(msg.get("Date")))
            gap = abs((hops[0]["time"] - sent).total_seconds())
            if gap > 86400:
                r.add("low", "Date header far from the first server timestamp",
                      f"Off by {gap / 3600:.0f} hours. The Date header is written by the sender and is easy to fake.")
        except Exception:
            pass

    # ---- Authentication results (trust only the topmost header: added by YOUR provider)
    ar_headers = msg.get_all("Authentication-Results", []) or msg.get_all("ARC-Authentication-Results", [])
    auth = parse_auth_results(ar_headers[0]) if ar_headers else {}
    if not auth.get("spf"):
        rspf = msg.get("Received-SPF")
        if rspf:
            auth["spf"] = str(rspf).split()[0].lower()
    info["auth"] = {k: v for k, v in auth.items() if k != "raw"}
    if not ar_headers:
        r.add("info", "No Authentication-Results header",
              "Your mail provider records SPF/DKIM/DMARC results here. Without it, those checks cannot be "
              "read from the headers (this is normal if you only pasted part of them).")
    spf, dkim, dmarc = auth.get("spf"), auth.get("dkim"), auth.get("dmarc")
    if dmarc == "fail":
        r.add("high", "DMARC failed",
              f"The email claims to be from {from_dom} but could not prove it. This is how spoofed emails look.")
    elif dmarc == "pass":
        r.add("info", "DMARC passed",
              f"The sender really controls {from_dom}. That proves who sent it, not that they are trustworthy: "
              "phishers pass DMARC on domains they registered themselves.")
    if spf in ("fail", "softfail"):
        r.add("high" if spf == "fail" else "medium", f"SPF {spf}",
              "The sending server is not on the list of servers allowed to send for that domain.")
    elif spf in ("none", "neutral", "permerror", "temperror"):
        r.add("low", f"SPF {spf}", "The sender's domain has no usable SPF record, or it could not be checked.")
    if dkim in ("fail", "permerror"):
        r.add("medium", "DKIM signature failed", "The message was altered in transit, or the signature is forged.")
    elif dkim in ("none", None) and ar_headers:
        r.add("low", "No DKIM signature", "Legitimate companies almost always sign their mail with DKIM.")
    if auth.get("compauth") == "fail":
        r.add("high", "Microsoft composite authentication failed",
              "Microsoft 365's combined verdict on whether the sender is who they claim to be.")

    # Alignment: do the authenticated domains match the visible From domain?
    dkim_d = auth.get("header.d", "")
    if dkim == "pass" and dkim_d and org(dkim_d) != org(from_dom):
        r.add("low", f"DKIM signed by a different domain ({dkim_d})",
              "Normal when a company uses an email service (e.g. SendGrid, Mailchimp), but worth noting.")

    # ---- Display-name and address disguises
    disp_l = disp.lower()
    hidden = re.search(r"[\w.+-]+@[\w-]+\.[\w.-]+", disp)
    if hidden and hidden.group(0).lower() != from_addr.lower():
        r.add("high", "Display name contains a different email address",
              f"Shows '{hidden.group(0)}' but was really sent from {from_addr}. Many mail apps only show the display name.")
    for brand, legit in la.BRANDS.items():
        # 'PayPal Support', 'Wells Fargo Alerts' -> 'wellsfargo'; but not 'Pineapple' for 'apple'.
        if re.search(rf"\b{brand}\b", disp_l) or (len(brand) >= 8 and brand in disp_l.replace(" ", "")):
            if org(from_dom) not in legit:
                sev = "high" if (from_dom in FREEMAIL or dmarc != "pass") else "medium"
                r.add(sev, f"Display name claims '{brand.title()}' but the sender is {from_dom or 'unknown'}",
                      f"{brand.title()} sends from {', '.join(sorted(legit))}.")
                break
    if from_dom in FREEMAIL and re.search(r"(?i)\b(support|security|team|billing|admin|service|help ?desk|it department|payroll|hr)\b", disp):
        r.add("medium", "Free email account posing as a department",
              f"'{disp}' sending from a personal {from_dom} account. Real companies use their own domain.")

    # Sender domain itself (lookalikes, random names, risky TLDs) - reuse link_analyzer
    if from_dom:
        lr = la.Report(f"http://{from_dom}/")
        la.analyze_structure(lr)
        for f in lr.findings:
            if f.severity in ("high", "medium") and "subdomain" not in f.title.lower():
                r.add(f.severity, f"Sender domain: {f.title}", f.detail)

    for addr in reply:
        rd = domain_of(addr)
        if rd and org(rd) != org(from_dom):
            sev = "high" if rd in FREEMAIL else "medium"
            r.add(sev, "Replies go to a different address",
                  f"Reply-To is {addr}, not {from_addr}. A classic trick in invoice and CEO fraud: "
                  "the reply goes to the attacker.")
    if rpath and from_dom and org(domain_of(rpath)) != org(from_dom):
        r.add("low", f"Return-Path domain differs ({domain_of(rpath)})",
              "Bounces go elsewhere. Common with email services, more suspicious if authentication also failed.")
    mid_dom = domain_of(msgid)
    if mid_dom and from_dom and org(mid_dom) != org(from_dom) and not mid_dom.endswith(("outlook.com", "google.com",
                                                                                      "gmail.com", "amazonses.com", "prod.outlook.com")):
        r.add("low", f"Message-ID created by {mid_dom}", "The software that created the email is not on the sender's domain.")
    if SUSPICIOUS_MAILERS.search(info["x_mailer"]):
        r.add("low", f"Sent with bulk-mail software ({info['x_mailer'][:40]})", "Commonly used for spam and phishing runs.")
    urgent = sorted({w.lower() for w in URGENCY.findall(info["subject"])})
    if urgent:
        r.add("low", "Pressure words in the subject", f"{', '.join(urgent)}. Urgency is designed to make you skip checking.")

    # ---- DMARC policy of the sender's domain
    if lookups and from_dom:
        pol = dmarc_policy(org(from_dom))
        info["dmarc_policy"] = pol
        if pol.get("record") is None and "error" not in pol:
            r.add("medium" if dmarc != "pass" else "low", f"{org(from_dom)} publishes no DMARC policy",
                  "Anyone can send email pretending to be this domain and receiving servers have no instructions to block it.")
        elif pol.get("policy") == "none":
            r.add("low", f"{org(from_dom)} DMARC policy is 'none' (monitor only)",
                  "Spoofed mail claiming this domain is reported but not blocked.")
    if deep and from_dom:
        lr = la.Report(f"http://{from_dom}/")
        la.analyze_structure(lr)
        la.rdap_lookup(lr)
        info["sender_domain_registration"] = lr.lookups.get("rdap")
        for f in lr.findings:
            if "days" in f.title or "hold" in f.title:
                r.add(f.severity, f"Sender domain: {f.title}", f.detail)

    # ---- Body links
    links: dict[str, str] = {}
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.is_attachment() or ctype not in ("text/plain", "text/html"):
            continue
        try:
            body = part.get_content()
        except Exception:
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/html":
            p = LinkParser()
            try:
                p.feed(body)
            except Exception:
                pass
            for href, text in p.links:
                if not href or not href.lower().startswith(("http", "//")):
                    continue
                links.setdefault(href, text)
                shown = URL_RE.search(text) or re.search(r"(?i)\b(?:www\.)?[\w-]+(?:\.[\w-]+)+\.[a-z]{2,}\b", text)
                if shown:
                    shown_dom = org(la.urlsplit(la.refang(shown.group(0))).hostname or "")
                    real_dom = org(la.urlsplit(la.refang(href)).hostname or "")
                    if shown_dom and real_dom and shown_dom != real_dom:
                        r.add("high", "Link text shows one site but goes to another",
                              f"Displays '{la.defang(shown.group(0))}' but really opens {la.defang(real_dom)}.")
        for u in URL_RE.findall(body):
            links.setdefault(u.rstrip(".,;"), "")
    link_results = []
    for u in list(links)[:40]:
        lr = la.Report(la.refang(u))
        la.analyze_structure(lr)
        if deep:
            la.rdap_lookup(lr)
        link_results.append({"url": la.defang(u), "real_domain": lr.parts.get("registered_domain"), "score": lr.score,
                             "flags": [f.title for f in lr.findings if f.severity in ("high", "medium")]})
    link_results.sort(key=lambda x: -x["score"])
    info["links"] = link_results
    worst = link_results[0] if link_results else None
    if worst and worst["score"] >= 30:
        r.add("high" if worst["score"] >= 60 else "medium", f"Suspicious link in the body (score {worst['score']})",
              f"{worst['url'][:120]}: {', '.join(worst['flags'][:3])}")
    link_domains = {l["real_domain"] for l in link_results if l["real_domain"]}
    if from_dom and link_domains and org(from_dom) not in link_domains and len(link_domains) == 1:
        r.add("low", "All links go to a domain unrelated to the sender",
              f"Sender {org(from_dom)}, links to {la.defang(next(iter(link_domains)))}.")

    # ---- Attachments
    atts = []
    for part in msg.iter_attachments() if hasattr(msg, "iter_attachments") else []:
        name = part.get_filename() or "(no name)"
        try:
            data = part.get_payload(decode=True) or b""
        except Exception:
            data = b""
        sha = hashlib.sha256(data).hexdigest()
        atts.append({"name": name, "type": part.get_content_type(), "size": len(data), "sha256": sha})
        lower = name.lower()
        ext = os.path.splitext(lower)[1]
        dbl = re.search(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp3|mp4)\.([a-z0-9]{2,4})$", lower)
        if dbl:
            r.add("high", f"Double file extension: {name}",
                  f"Looks like a .{dbl.group(1)} but is really a .{dbl.group(2)} file."
                  + (" HTML attachments usually open a fake login page." if dbl.group(2) in ("html", "htm", "svg") else ""))
        elif ext in {".html", ".htm", ".shtml", ".svg"}:
            r.add("high", f"HTML/SVG attachment: {name}",
                  "Opens a local web page, usually a fake login form. A very common credential-phishing technique.")
        elif ext in la.RISKY_EXTENSIONS:
            r.add("high", f"Risky attachment type: {name}", "Can run code or hide other files. Do not open.")
        elif ext in {".docm", ".xlsm", ".pptm"}:
            r.add("high", f"Macro-enabled Office file: {name}", "Macros are a classic malware delivery method.")
    if atts and re.search(r"(?i)password", msg.get_body(("plain", "html")).get_content() if msg.get_body(("plain", "html")) else ""):
        if any(a["name"].lower().endswith((".zip", ".rar", ".7z")) for a in atts):
            r.add("high", "Password-protected archive",
                  "The password is in the email so security scanners can't look inside the archive.")
    if vt and atts:
        key = os.getenv("VT_API_KEY")
        for a in atts:
            if not key:
                a["virustotal"] = "set VT_API_KEY in .env"
                continue
            try:
                resp = la.HTTP.get(f"https://www.virustotal.com/api/v3/files/{a['sha256']}", headers={"x-apikey": key}, timeout=20)
                if resp.status_code == 404:
                    a["virustotal"] = "unknown to VirusTotal"
                    continue
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                a["virustotal"] = f"{stats.get('malicious', 0)} malicious / {stats.get('suspicious', 0)} suspicious"
                if stats.get("malicious", 0) >= 3:
                    r.add("high", f"VirusTotal flags attachment {a['name']}", a["virustotal"])
            except Exception as e:
                a["virustotal"] = f"error: {type(e).__name__}"
    info["attachments"] = atts
    r.lookups = info
    return r


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
def print_report(r: EmailReport) -> None:
    i = r.lookups
    line = "=" * 76
    print(line)
    print(f"SUBJECT   {i['subject']}")
    print(f"FROM      {i['from_display']} <{i['from_address']}>")
    if i["reply_to"]:
        print(f"REPLY-TO  {', '.join(i['reply_to'])}")
    if i["return_path"]:
        print(f"RETURN    {i['return_path']}")
    print(f"DATE      {i['date']}")
    a = i.get("auth", {})
    if a:
        print("AUTH      " + "   ".join(f"{k.upper()}: {a[k]}" for k in ("spf", "dkim", "dmarc") if a.get(k))
              + (f"   (DKIM signer: {a['header.d']})" if a.get("header.d") else ""))
    if i.get("dmarc_policy", {}).get("record"):
        print(f"POLICY    {i['dmarc_policy']['record'][:90]}")
    print(line)
    print(f"RISK SCORE {r.score}/100  ->  {r.verdict}")
    print(line)
    order = ["high", "medium", "low", "info"]
    for f in sorted(r.findings, key=lambda f: order.index(f.severity)):
        print(f"{la.ICON[f.severity]} {f.title}")
        print(f"       {f.detail}")
    if i["route"]:
        print(line)
        print("ROUTE (oldest first)")
        prev = None
        for n, h in enumerate(i["route"], 1):
            t = h["time"].strftime("%Y-%m-%d %H:%M:%S %z") if h["time"] else "?"
            delay = f" (+{(h['time'] - prev).total_seconds():.0f}s)" if prev and h["time"] else ""
            ips = f" [{', '.join(h['ips'])}]" if h["ips"] else ""
            print(f"  {n}. {t}{delay}")
            extra = [ip for ip in h["ips"] if ip not in h["from"][:70]]
            print(f"     from {h['from'][:70] or '?'}" + (f" [{', '.join(extra)}]" if extra else ""))
            print(f"     by   {h['by'][:70]}  {h['with']}")
            prev = h["time"] or prev
        if i.get("origin_ip"):
            print(f"  Originating IP (first public address): {i['origin_ip']}")
            print(f"  Look it up: https://www.abuseipdb.com/check/{i['origin_ip']}")
    if i["links"]:
        print(line)
        print(f"LINKS ({len(i['links'])}, riskiest first - none were opened)")
        for l in i["links"][:10]:
            print(f"  {l['score']:3d}  {l['url'][:100]}")
            if l["flags"]:
                print(f"       {'; '.join(l['flags'][:3])}")
    if i["attachments"]:
        print(line)
        print("ATTACHMENTS (not opened)")
        for att in i["attachments"]:
            print(f"  {att['name']}  ({att['type']}, {att['size']:,} bytes)")
            print(f"     SHA-256 {att['sha256']}")
            if att.get("virustotal"):
                print(f"     VirusTotal: {att['virustotal']}")
    print(line)
    print("Report phishing: forward it to reportphishing@apwg.org, and use your mail app's 'Report phishing' button.")


def main() -> None:
    la.load_env_file()
    ap = argparse.ArgumentParser(description="Triage a suspicious email from its headers and body.")
    ap.add_argument("file", nargs="?", help=".eml, .msg or .txt with headers (omit to paste)")
    ap.add_argument("--vt", action="store_true", help="look up attachment hashes on VirusTotal")
    ap.add_argument("--deep", action="store_true", help="domain-age lookups for sender and link domains")
    ap.add_argument("--offline", action="store_true", help="no lookups at all")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args()

    msg = load_message(args.file)
    if not msg.keys():
        sys.exit("No email headers found in the input.")
    r = analyze(msg, lookups=not args.offline, deep=args.deep and not args.offline, vt=args.vt and not args.offline)
    if args.json:
        out = dict(r.lookups)
        for h in out.get("route", []):
            h["time"] = h["time"].isoformat() if h["time"] else None
        print(json.dumps({"score": r.score, "verdict": r.verdict, "findings": [f.__dict__ for f in r.findings], **out},
                         indent=2, default=str))
    else:
        print_report(r)


if __name__ == "__main__":
    main()
