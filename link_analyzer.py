#!/usr/bin/env python3
"""
link_analyzer.py - analyze a suspicious link WITHOUT visiting it.

The script never connects to the suspicious site. It looks at:
  1. The link's structure: the real registered domain vs. what it pretends to be, lookalike
     spellings and homoglyphs, punycode, random-looking or per-victim subdomains, redirect
     parameters, encoded destinations, shorteners, IP-address hosts, risky TLDs, download files.
  2. Public records about the registered domain (these do not touch the attacker's servers):
       - RDAP (modern WHOIS): when was the domain registered, and by which registrar?
       - Certificate Transparency (crt.sh): when was its first TLS certificate issued?
  3. Optional, with free API keys:
       - VirusTotal: what do ~90 security vendors say? (lookup only, does not submit)
       - urlscan.io: a PRIVATE sandbox scan that visits the page for you and reports the
         final destination, redirects, hosting and a screenshot link.

Why it only looks up the registered domain (brandx-qwzt.top) and never the full hostname
(random-words.brandx-qwzt.top): spammers often give every message a unique subdomain.
Even a DNS lookup of that exact hostname can reach the attacker's DNS server and tell them
the link was opened.

Usage
  python link_analyzer.py "hxxps://random-words[.]brandx-qwzt[.]top/fog"
  python link_analyzer.py URL --vt --urlscan      # add VirusTotal and a private urlscan
  python link_analyzer.py URL --offline           # structure only, no lookups at all
  python link_analyzer.py URL --json              # machine-readable output

Defanged links (hxxp, [.], (.), [:]) are accepted and refanged automatically.
Optional keys in .env: VT_API_KEY, URLSCAN_API_KEY
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import ipaddress
import json
import math
import os
import re
import sys
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, unquote, urlsplit

import requests
import tldextract

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from cyber_digest import load_env_file
except Exception:  # analyzer still works on its own
    def load_env_file():
        pass

# Use the bundled public-suffix list; never download it at runtime.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
HTTP = requests.Session()
HTTP.headers["User-Agent"] = "link-analyzer/1.0 (personal security research)"

# --------------------------------------------------------------------------------------
# Reference data (edit freely)
# --------------------------------------------------------------------------------------
# TLDs that are cheap and disproportionately used for abuse (per Spamhaus/Interisle-style reports).
RISKY_TLDS = {
    "top", "xyz", "click", "link", "buzz", "rest", "cyou", "icu", "sbs", "cfd", "monster", "quest",
    "bond", "work", "fit", "gq", "ml", "cf", "tk", "ga", "zip", "mov", "country", "kim", "loan",
    "win", "bid", "date", "stream", "racing", "download", "review", "party", "support", "live",
    "shop", "online", "site", "store", "fun", "space", "lol", "mom", "beauty", "hair", "skin",
}

# Brands commonly impersonated, mapped to their legitimate registered domains.
BRANDS = {
    "microsoft": {"microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "sharepoint.com"},
    "office365": {"office.com", "microsoft.com"}, "outlook": {"outlook.com", "live.com", "office.com"},
    "onedrive": {"live.com", "microsoft.com"}, "sharepoint": {"sharepoint.com"},
    "paypal": {"paypal.com", "paypal.me"}, "apple": {"apple.com"}, "icloud": {"icloud.com", "apple.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca"}, "netflix": {"netflix.com"},
    "google": {"google.com", "goo.gl", "g.co"}, "gmail": {"google.com", "gmail.com"},
    "facebook": {"facebook.com", "fb.com", "fb.me"}, "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "wa.me"}, "linkedin": {"linkedin.com", "lnkd.in"},
    "dhl": {"dhl.com", "dhl.de"}, "fedex": {"fedex.com"}, "ups": {"ups.com"}, "usps": {"usps.com"},
    "chase": {"chase.com"}, "wellsfargo": {"wellsfargo.com"}, "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"}, "capitalone": {"capitalone.com"},
    "coinbase": {"coinbase.com"}, "binance": {"binance.com"}, "metamask": {"metamask.io"},
    "docusign": {"docusign.com", "docusign.net"}, "dropbox": {"dropbox.com"}, "adobe": {"adobe.com"},
    "steam": {"steampowered.com", "steamcommunity.com"}, "irs": {"irs.gov"}, "venmo": {"venmo.com"},
    "zelle": {"zellepay.com"}, "walmart": {"walmart.com"}, "costco": {"costco.com"},
    "spotify": {"spotify.com"}, "discord": {"discord.com", "discord.gg"}, "roblox": {"roblox.com"},
    "github": {"github.com"}, "okta": {"okta.com"}, "zoom": {"zoom.us"}, "ebay": {"ebay.com"},
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "bl.ink", "short.io", "lnkd.in", "qrco.de",
}

# Legit services abused for hosting phishing pages or redirects.
ABUSED_HOSTS = {
    "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "github.io", "glitch.me", "repl.co", "weebly.com", "wixsite.com", "blogspot.com", "sites.google.com",
    "forms.gle", "docs.google.com", "storage.googleapis.com", "r2.dev", "azurewebsites.net",
    "blob.core.windows.net", "s3.amazonaws.com", "ipfs.io", "dweb.link", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "webflow.io", "square.site", "mailchimpsites.com", "typeform.com",
}

REDIRECT_PARAMS = {"url", "u", "redirect", "redirect_uri", "redirect_url", "redir", "next", "target", "dest",
                   "destination", "goto", "go", "out", "link", "to", "continue", "return", "returnurl", "r", "q"}

LURE_WORDS = {"login", "signin", "sign-in", "verify", "verification", "secure", "account", "update", "confirm",
              "password", "wallet", "invoice", "payment", "billing", "suspend", "unlock", "recover", "support",
              "helpdesk", "auth", "sso", "webmail", "bonus", "prize", "gift", "reward", "claim", "delivery",
              "parcel", "package", "refund", "tax", "casino", "bet", "free", "airdrop", "kyc"}

RISKY_EXTENSIONS = {".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".lnk",
                    ".iso", ".img", ".zip", ".rar", ".7z", ".apk", ".dmg", ".pkg", ".html", ".htm", ".svg",
                    ".docm", ".xlsm", ".one", ".jar"}

# Characters attackers swap in for lookalike domains.
HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("7", "t"),
              ("@", "a"), ("4", "a"), ("8", "b"), ("9", "g"), ("cl", "d"), ("ii", "u")]

COMMON_SHORT_WORDS = {"shop", "web", "app", "net", "pay", "bet", "club", "mail", "help", "info", "team", "tech",
                      "pro", "hub", "lab", "box", "law", "art", "dev", "go", "my", "us", "uk", "ca", "nyc", "tv",
                      "fm", "inc", "llc", "ltd", "co", "biz", "plus", "group", "world", "stl", "atx", "bros",
                      "best", "fast", "first", "smart", "fresh", "craft", "print", "sport", "sports", "fit", "run",
                      "zen", "pets", "kids", "bank", "card", "cash", "gold", "chat", "talk", "wiki", "blog", "news"}

SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}


# --------------------------------------------------------------------------------------
@dataclass
class Finding:
    severity: str      # high | medium | low | info
    title: str
    detail: str


@dataclass
class Report:
    url: str
    parts: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    lookups: dict = field(default_factory=dict)

    def add(self, severity, title, detail):
        self.findings.append(Finding(severity, title, detail))

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_POINTS[f.severity] for f in self.findings))

    @property
    def verdict(self) -> str:
        s = self.score
        if s >= 60:
            return "HIGH RISK - treat as malicious"
        if s >= 30:
            return "SUSPICIOUS - do not open"
        if s >= 10:
            return "SOME WARNING SIGNS - verify before trusting"
        return "NO OBVIOUS RED FLAGS - which does not prove it is safe"


# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
def refang(s: str) -> str:
    s = s.strip().strip("<>\"'")
    s = re.sub(r"(?i)^hxxp", "http", s)
    s = re.sub(r"(?i)^h\*\*p", "http", s)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".")
    s = s.replace("[:]", ":").replace("[://]", "://")
    if not re.match(r"(?i)^[a-z][a-z0-9+.-]*://", s):
        s = "http://" + s
    return s


def reg_domain(host: str) -> str:
    ex = EXTRACT(host or "")
    d = getattr(ex, "top_domain_under_public_suffix", None)
    if d is None:
        d = ex.registered_domain
    return d or (host or "")


BRAND_SUFFIXES = {"bank", "store", "shop", "help", "service", "services", "online", "app", "pay", "mail",
                  "team", "center", "centre", "prime", "id", "sec", "security", "web", "portal", "my", "us", "usa"}


def brand_in_label(brand: str, label: str, parts: list[str]) -> bool:
    """'paypal-secure', 'paypalsecure', 'chasebank', 'mymicrosoft' -> yes; 'purchase', 'pineapple' -> no."""
    if brand in parts:
        return True
    if len(brand) < 5 or brand not in label:
        return False
    for chunk in [label] + parts:
        if brand in chunk:
            rest = chunk.replace(brand, "", 1).strip("-")
            if rest == "" or rest.isdigit() or rest in LURE_WORDS or rest in BRAND_SUFFIXES:
                return True
    return False


def defang(s: str) -> str:
    s = re.sub(r"(?i)^http", "hxxp", s)
    return s.replace(".", "[.]")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def looks_random(token: str) -> bool:
    """Heuristic for machine-generated strings like 'fcep', 'x7k2qz', 'a9f3b1c0'."""
    t = token.lower()
    if len(t) < 3 or t.isdigit():
        return False
    letters = re.sub(r"[^a-z]", "", t)
    vowels = sum(c in "aeiouy" for c in letters)
    if len(t) >= 4 and letters and vowels / max(1, len(letters)) < 0.2:
        return True
    if re.search(r"[bcdfghjklmnpqrstvwxz]{4,}", t):
        return True
    if len(t) >= 8 and re.search(r"\d", t) and re.search(r"[a-z]", t) and entropy(t) > 3.0:
        return True
    return False


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def deglyph(s: str) -> str:
    for fake, real in HOMOGLYPHS:
        s = s.replace(fake, real)
    return s


EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def try_decode(value: str) -> str | None:
    """Try to reveal a URL hidden in base64 / hex / percent-encoding."""
    v = unquote(unquote(value))
    if re.match(r"(?i)^(https?:)?//", v):
        return v
    for candidate in (v, v + "=" * (-len(v) % 4)):
        try:
            dec = base64.urlsafe_b64decode(candidate).decode("utf-8", "strict")
            if re.search(r"(?i)https?://|\w+\.\w{2,}/", dec) or EMAIL_RE.fullmatch(dec.strip()):
                return dec
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass
    if re.fullmatch(r"[0-9a-fA-F]{16,}", v):
        try:
            dec = bytes.fromhex(v).decode("utf-8")
            if "http" in dec:
                return dec
        except (ValueError, UnicodeDecodeError):
            pass
    return None


# --------------------------------------------------------------------------------------
# Structural analysis
# --------------------------------------------------------------------------------------
def analyze_structure(r: Report) -> None:
    sp = urlsplit(r.url)
    host = (sp.hostname or "").lower()
    ex = EXTRACT(host)
    registered = reg_domain(host)
    r.parts = {
        "scheme": sp.scheme, "host": host, "registered_domain": registered or host,
        "subdomain": ex.subdomain, "domain_label": ex.domain, "tld": ex.suffix,
        "port": sp.port, "path": sp.path, "query": sp.query, "fragment": sp.fragment,
    }

    # --- Host basics
    try:
        ipaddress.ip_address(host.strip("[]"))
        r.add("high", "IP address instead of a domain name",
              f"The link points straight at {host}. Legitimate services almost always use a name.")
    except ValueError:
        pass
    if "@" in (sp.netloc or ""):
        r.add("high", "'@' trick in the address",
              "Everything before '@' is ignored by the browser. It is used to make a link look like it goes somewhere else.")
    if sp.scheme == "http":
        r.add("low", "No HTTPS", "The connection would not be encrypted. Rare for legitimate login or payment pages.")
    if sp.port and sp.port not in (80, 443):
        r.add("medium", "Unusual port", f"Port {sp.port} is not a normal web port.")

    # --- Punycode / non-ASCII (homograph attacks)
    if "xn--" in host:
        try:
            shown = host.encode("ascii").decode("idna")
        except Exception:
            shown = host
        r.add("high", "Punycode (internationalized) domain",
              f"Displays as '{shown}'. Attackers use look-alike letters from other alphabets, e.g. Cyrillic 'а' for Latin 'a'.")
    elif any(ord(c) > 127 for c in host):
        scripts = {unicodedata.name(c, "?").split()[0] for c in host if c.isalpha()}
        r.add("high", "Non-Latin characters in the domain", f"Mixed scripts: {', '.join(sorted(scripts))}.")

    # --- TLD
    if ex.suffix.split(".")[-1] in RISKY_TLDS:
        r.add("medium", f"High-abuse top-level domain (.{ex.suffix})",
              "Cheap TLDs like this are heavily used for spam and phishing. Not proof on its own.")

    # --- Shorteners and abused hosting
    if registered in SHORTENERS:
        r.add("medium", "URL shortener", "The real destination is hidden. Expand it safely, e.g. with urlscan.io.")
    for h in ABUSED_HOSTS:
        if host == h or host.endswith("." + h):
            r.add("low", f"Free hosting platform ({h})",
                  "Legitimate service, but often abused to host phishing pages because it inherits a trusted name.")
            break

    # --- Brand impersonation and lookalikes
    label = ex.domain.lower()
    label_parts = re.split(r"[-_]", label)
    sub_parts = [p for p in re.split(r"[.\-_]", ex.subdomain.lower()) if p]
    path_text = f"{sp.path} {sp.query}".lower()
    for brand, legit in BRANDS.items():
        if registered in legit:
            continue
        if brand in sub_parts or any(brand == p for p in sub_parts):
            r.add("high", f"'{brand}' in the subdomain, but the real domain is {registered}",
                  f"The subdomain is chosen freely by whoever owns {registered}. This is a classic disguise.")
        elif brand_in_label(brand, label, label_parts):
            r.add("high", f"Brand name '{brand}' inside an unrelated domain",
                  f"{registered} is not owned by {brand.title()} (its real domains: {', '.join(sorted(legit))}).")
        elif len(brand) >= 5 and any(c != brand and (levenshtein(deglyph(c), brand) <= 1 or deglyph(c) == brand)
                                     for c in [label] + label_parts if len(c) >= 4):
            r.add("high", f"Lookalike of '{brand}'",
                  f"'{label}' contains a near-copy of '{brand}' (one character or a look-alike swap away).")
        elif len(brand) >= 5 and re.search(rf"\b{brand}\b", path_text):
            r.add("medium", f"'{brand}' mentioned in the path",
                  f"The page claims to be {brand.title()} but is hosted on {registered}.")

    # --- Random-looking / generated names
    rnd_label = [p for p in label_parts if looks_random(p)]
    # 'brandx-qwzt', 'admiralx-nry': a name plus a short junk suffix, typical of rotating mirror domains.
    if len(label_parts) >= 2 and not rnd_label:
        last = label_parts[-1]
        vowels = sum(c in "aeiou" for c in last)
        if 2 <= len(last) <= 5 and last.isalpha() and vowels <= 1 and last not in COMMON_SHORT_WORDS:
            rnd_label = [last]
    if rnd_label:
        r.add("medium", "Random-looking part in the domain name",
              f"'{'/'.join(rnd_label)}' looks machine-generated. Spam operations register many domains "
              f"as 'brand + random suffix' and rotate them as they get blocked.")
    if ex.subdomain:
        if any(looks_random(p) for p in sub_parts) or re.fullmatch(r"[a-z]{4,}-[a-z]{4,}", ex.subdomain):
            r.add("medium", "Generated subdomain (possibly unique per message)",
                  f"'{ex.subdomain}' looks auto-generated. Domains that accept any subdomain let senders "
                  "give each message its own link, to dodge blocklists and see who clicked.")
        if host.count(".") >= 4:
            r.add("medium", "Many levels of subdomains",
                  "Long hostnames push the real domain out of view, especially on phones.")

    # --- Path, query, fragment
    if len(r.url) > 150:
        r.add("low", "Very long URL", f"{len(r.url)} characters. Long links hide their true shape.")
    official = next((b for b, legit in BRANDS.items() if registered in legit), None)
    if official:
        r.add("info", f"Official {official.title()} domain",
              f"{registered} belongs to {official.title()}. Still check the full link matches what you expected.")
    words = set(re.findall(r"[a-z]+", f"{host} {path_text}"))
    lures = sorted(words & LURE_WORDS)
    if lures and not official:
        r.add("low", "Lure words", f"Contains: {', '.join(lures)}.")
    ext = os.path.splitext(sp.path.lower())[1]
    if ext in RISKY_EXTENSIONS:
        r.add("high", f"Links to a '{ext}' file",
              "Direct downloads of this type are a common way to deliver malware or a local phishing page.")
    short = sp.path.lower().strip("/")
    if (re.fullmatch(r"[a-z0-9]{1,5}", short) and not sp.query and not official
            and short not in LURE_WORDS and short not in COMMON_SHORT_WORDS and short not in {"en", "us", "home", "index"}):
        r.add("low", "Short, meaningless path",
              f"'{sp.path}' is typical of redirect and traffic-distribution systems, which decide where to send "
              "each visitor (by country, device, or whether they look like a scanner).")

    # Redirect parameters and hidden destinations
    params = parse_qsl(sp.query, keep_blank_values=True)
    if sp.fragment and "=" in sp.fragment:
        params += parse_qsl(sp.fragment, keep_blank_values=True)
    for k, v in params:
        decoded = try_decode(v)
        if decoded and EMAIL_RE.fullmatch(decoded.strip()) and decoded.strip() != unquote(v):
            r.add("medium", f"Email address hidden (encoded) in '{k}'",
                  f"Decodes to '{decoded.strip()}'. Phishing links often carry the target's address so the fake page "
                  "can pre-fill it, and so the sender knows exactly who clicked.")
            continue
        if k.lower() in REDIRECT_PARAMS and decoded:
            r.add("high", f"Redirect parameter '{k}'",
                  f"Sends you on to: {defang(decoded)[:200]}. Phishers abuse legitimate redirectors this way.")
        elif decoded and decoded != v:
            r.add("medium", f"Hidden destination encoded in '{k}'", f"Decodes to: {defang(decoded)[:200]}")
        elif re.fullmatch(r"[A-Za-z0-9+/=_\-]{20,}", v) and entropy(v) > 3.5:
            r.add("low", f"Possible tracking token in '{k}'",
                  "A long random value often identifies the recipient. Opening the link may confirm your address is active.")
        if re.search(r"(?i)[\w.+-]+(%40|@)[\w-]+\.[\w.]+", v) or (decoded and "@" in decoded and "." in decoded and " " not in decoded and len(decoded) < 80):
            r.add("medium", f"Email address embedded in '{k}'",
                  "Common in credential phishing: the fake login page pre-fills your address to look convincing.")


# --------------------------------------------------------------------------------------
# Passive lookups (never touch the suspicious site)
# --------------------------------------------------------------------------------------
def _get_with_retry(url, tries=3, **kw):
    last = None
    for i in range(tries):
        try:
            resp = HTTP.get(url, timeout=kw.pop("timeout", 25), **kw)
            if resp.status_code in (429, 500, 502, 503, 504):
                last = Exception(f"HTTP {resp.status_code}")
            else:
                return resp
        except requests.RequestException as e:
            last = e
        time.sleep(2 * (i + 1))
    raise last


def _rdap_json(dom: str) -> tuple[dict | None, str]:
    """Try rdap.org, then the registry's own RDAP server from IANA's list. Returns (data, source)."""
    errors = []
    try:
        resp = _get_with_retry(f"https://rdap.org/domain/{dom}", tries=2)
        if resp.status_code == 404:
            return None, "not found"
        if resp.ok:
            return resp.json(), "rdap.org"
        errors.append(f"rdap.org HTTP {resp.status_code}")
    except Exception as e:
        errors.append(f"rdap.org: {type(e).__name__}")
    try:
        tld = dom.rsplit(".", 1)[-1]
        boot = _get_with_retry("https://data.iana.org/rdap/dns.json", tries=2).json()
        base = next((urls[0] for tlds, urls in boot.get("services", []) if tld in tlds), None)
        if base:
            resp = _get_with_retry(base.rstrip("/") + f"/domain/{dom}", tries=2)
            if resp.status_code == 404:
                return None, "not found"
            if resp.ok:
                return resp.json(), base
            errors.append(f"registry RDAP HTTP {resp.status_code}")
        else:
            errors.append(f"no RDAP server listed for .{tld}")
    except Exception as e:
        errors.append(f"registry RDAP: {type(e).__name__}")
    raise RuntimeError("; ".join(errors))


def _whois_query(server: str, query: str) -> str:
    import socket
    with socket.create_connection((server, 43), timeout=15) as sock:
        sock.sendall((query + "\r\n").encode())
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


def _whois(dom: str) -> dict:
    """Classic WHOIS (port 43) at the registry. Talks to the registry only, never to the domain."""
    tld = dom.rsplit(".", 1)[-1]
    iana = _whois_query("whois.iana.org", tld)
    m = re.search(r"(?im)^(?:refer|whois):\s*(\S+)", iana)
    if not m:
        raise RuntimeError(f"no WHOIS server for .{tld}")
    text = _whois_query(m.group(1), dom)
    if re.search(r"(?i)no match|not found|no data found|no entries found|status:\s*free", text):
        return {"not_found": True}

    def field(*names):
        for n in names:
            mm = re.search(rf"(?im)^\s*{n}\s*:\s*(.+)$", text)
            if mm:
                return mm.group(1).strip()
        return ""
    created = field("Creation Date", "Created On", "Registered on", "Registration Time", "created")
    dm = re.search(r"\d{4}-\d{2}-\d{2}", created)
    return {"registered": dm.group(0) if dm else created, "registrar": field("Registrar", "Sponsoring Registrar"),
            "expires": (re.search(r"\d{4}-\d{2}-\d{2}", field("Registry Expiry Date", "Expiration Date", "Expiry Date")) or [""])[0],
            "status": re.findall(r"(?im)^\s*Domain Status:\s*(\S+)", text), "source": f"WHOIS {m.group(1)}"}


def rdap_lookup(r: Report) -> None:
    dom = r.parts.get("registered_domain")
    if not dom or re.fullmatch(r"[\d.:\[\]]+", dom):
        return
    info: dict = {}
    try:
        data, source = _rdap_json(dom)
        if data is None:
            info = {"not_found": True}
        else:
            events = {ev.get("eventAction"): ev.get("eventDate", "")[:10] for ev in data.get("events", [])}
            registrar = ""
            for ent in data.get("entities", []):
                if "registrar" in ent.get("roles", []):
                    for item in (ent.get("vcardArray") or [None, []])[1]:
                        if item and item[0] == "fn":
                            registrar = item[3]
            info = {"registered": events.get("registration"), "expires": events.get("expiration"),
                    "registrar": registrar, "status": data.get("status", []), "source": source}
    except Exception as rdap_err:
        try:
            info = _whois(dom)
        except Exception as whois_err:
            r.lookups["rdap"] = {"error": f"RDAP failed ({rdap_err}); WHOIS failed ({whois_err})",
                                 "tip": f"try a web lookup, e.g. https://who.is/whois/{dom}"}
            return

    if info.get("not_found"):
        r.lookups["rdap"] = {"status": "not found"}
        r.add("medium", "Domain not found in registration records",
              "It may already have been taken down (common for spam domains), or it was never registered.")
        return
    r.lookups["rdap"] = {k: v for k, v in info.items() if v}
    created = info.get("registered")
    if created and re.fullmatch(r"\d{4}-\d{2}-\d{2}", created):
        age = (dt.date.today() - dt.date.fromisoformat(created)).days
        r.lookups["rdap"]["age_days"] = age
        if age < 30:
            r.add("high", f"Domain registered {age} days ago",
                  "Very new domains are a strong phishing and spam signal. Legitimate businesses rarely send links from them.")
        elif age < 180:
            r.add("medium", f"Domain is only {age} days old", "Young domains deserve extra suspicion.")
        elif age > 3 * 365:
            r.add("info", f"Domain is {age // 365} years old",
                  "An older domain lowers the risk somewhat, but compromised old sites are used too.")
    if any("hold" in str(s).lower() for s in info.get("status", [])):
        r.add("high", "Registry has put the domain on hold",
              "A 'hold' status usually means the registry or registrar suspended it, often for abuse.")


def crtsh_lookup(r: Report) -> None:
    dom = r.parts.get("registered_domain")
    if not dom:
        return
    certs, errors = {}, []
    # Exact name AND every subdomain/wildcard ('%.' is crt.sh's wildcard syntax).
    for q in (dom, f"%.{dom}"):
        try:
            resp = _get_with_retry("https://crt.sh/", params={"q": q, "output": "json"}, timeout=45)
            if resp.text.strip().startswith("["):
                for c in resp.json():
                    certs[c.get("id")] = c
            else:
                errors.append(f"{q}: HTTP {resp.status_code}")
        except Exception as e:
            errors.append(f"{q}: {type(e).__name__}")
    certs = list(certs.values())
    if not certs:
        r.lookups["crtsh"] = {"certificates": 0, **({"error": "; ".join(errors)} if errors else
                              {"note": "none logged - the site may not use HTTPS, or the domain is brand new"})}
        return
    first = min(c.get("not_before", "")[:10] for c in certs)
    names = set()
    for c in certs:
        names.update(n.strip().lower() for n in c.get("name_value", "").split("\n"))
    issuers = sorted({re.sub(r".*O=([^,]+).*", r"\1", c.get("issuer_name", "")) for c in certs})[:4]
    r.lookups["crtsh"] = {"certificates": len(certs), "first_seen": first,
                          "wildcard": any(n.startswith("*.") for n in names),
                          "issuers": issuers, "sample_names": sorted(names)[:10]}
    if any(n.startswith("*.") for n in names) and r.parts.get("subdomain"):
        r.add("low", "Wildcard certificate covers every subdomain",
              "Consistent with a domain set up to answer any random subdomain.")
    try:
        age = (dt.date.today() - dt.date.fromisoformat(first)).days
        if age < 30 and "age_days" not in r.lookups.get("rdap", {}):
            r.add("medium", f"First certificate issued only {age} days ago",
                  "Suggests the domain was set up very recently.")
    except ValueError:
        pass


def virustotal_lookup(r: Report) -> None:
    key = os.getenv("VT_API_KEY")
    if not key:
        r.lookups["virustotal"] = {"skipped": "set VT_API_KEY in .env"}
        return
    url_id = base64.urlsafe_b64encode(r.url.encode()).decode().rstrip("=")
    try:
        resp = HTTP.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers={"x-apikey": key}, timeout=20)
        if resp.status_code == 404:
            # Fall back to the domain report: does not reveal the exact (possibly unique) link.
            resp = HTTP.get(f"https://www.virustotal.com/api/v3/domains/{r.parts['registered_domain']}",
                            headers={"x-apikey": key}, timeout=20)
            scope = "domain"
        else:
            scope = "url"
        if resp.status_code != 200:
            r.lookups["virustotal"] = {"status": f"not known to VirusTotal (HTTP {resp.status_code})"}
            return
        attrs = resp.json()["data"]["attributes"]
    except Exception as e:
        r.lookups["virustotal"] = {"error": str(e)}
        return
    stats = attrs.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    cats = sorted(set((attrs.get("categories") or {}).values()))
    r.lookups["virustotal"] = {"scope": scope, "malicious": mal, "suspicious": sus,
                               "harmless": stats.get("harmless", 0), "categories": cats}
    if mal >= 3:
        r.add("high", f"VirusTotal: {mal} vendors flag this {scope} as malicious", ", ".join(cats))
    elif mal or sus:
        r.add("medium", f"VirusTotal: {mal} malicious / {sus} suspicious ({scope})", ", ".join(cats))


def urlscan_scan(r: Report) -> None:
    key = os.getenv("URLSCAN_API_KEY")
    if not key:
        r.lookups["urlscan"] = {"skipped": "set URLSCAN_API_KEY in .env"}
        return
    headers = {"API-Key": key, "Content-Type": "application/json"}
    try:
        sub = HTTP.post("https://urlscan.io/api/v1/scan/", headers=headers,
                        json={"url": r.url, "visibility": "private"}, timeout=30)
        if sub.status_code != 200:
            r.lookups["urlscan"] = {"error": f"submit failed: HTTP {sub.status_code} {sub.text[:200]}"}
            return
        uuid = sub.json()["uuid"]
        print("  urlscan: scanning privately, this takes ~30-60s…", file=sys.stderr)
        time.sleep(15)
        for _ in range(12):
            res = HTTP.get(f"https://urlscan.io/api/v1/result/{uuid}/", headers=headers, timeout=30)
            if res.status_code == 200:
                break
            time.sleep(5)
        else:
            r.lookups["urlscan"] = {"report": f"https://urlscan.io/result/{uuid}/", "status": "still running"}
            return
        data = res.json()
    except Exception as e:
        r.lookups["urlscan"] = {"error": str(e)}
        return
    page = data.get("page", {})
    verdict = data.get("verdicts", {}).get("overall", {})
    final = page.get("url", "")
    r.lookups["urlscan"] = {
        "report": f"https://urlscan.io/result/{uuid}/",
        "screenshot": f"https://urlscan.io/screenshots/{uuid}.png",
        "final_url": defang(final), "final_domain": page.get("domain"), "title": page.get("title"),
        "ip": page.get("ip"), "country": page.get("country"), "server": page.get("server"),
        "asn": page.get("asnname"), "malicious": verdict.get("malicious"),
        "brands": [b.get("name") for b in verdict.get("brands", []) if isinstance(b, dict)],
        "requests": len(data.get("data", {}).get("requests", [])),
    }
    final_reg = reg_domain(page.get("domain") or "") if page.get("domain") else ""
    if final_reg and final_reg != r.parts["registered_domain"]:
        r.add("medium", "Redirects to a different domain", f"Ends up on {defang(final_reg)}.")
    if verdict.get("malicious"):
        r.add("high", "urlscan.io verdict: malicious",
              "Targeted brands: " + (", ".join(r.lookups["urlscan"]["brands"]) or "unknown"))


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
ICON = {"high": "[!!!]", "medium": "[!! ]", "low": "[!  ]", "info": "[ i ]"}


def print_report(r: Report) -> None:
    p = r.parts
    line = "=" * 72
    print(line)
    print(f"LINK      {defang(r.url)}")
    print(f"REAL SITE {defang(p['registered_domain'])}   (this is who actually controls the link)")
    if p["subdomain"]:
        print(f"SUBDOMAIN {p['subdomain']}   (chosen freely by the domain owner)")
    print(f"PATH      {p['path'] or '/'}" + (f"   QUERY {p['query'][:80]}" if p["query"] else ""))
    print(line)
    print(f"RISK SCORE {r.score}/100  ->  {r.verdict}")
    print(line)
    order = ["high", "medium", "low", "info"]
    for f in sorted(r.findings, key=lambda f: order.index(f.severity)):
        print(f"{ICON[f.severity]} {f.title}")
        print(f"       {f.detail}")
    if not r.findings:
        print("No structural red flags found.")
    if r.lookups:
        print(line)
        print("LOOKUPS (public records - the suspicious site itself was not contacted)")
        for name, vals in r.lookups.items():
            print(f"  {name}:")
            for k, v in vals.items():
                if v not in (None, "", [], {}):
                    print(f"     {k}: {v}")
    print(line)
    print("Next steps: scan it privately at urlscan.io (or run with --urlscan), check it on VirusTotal,")
    print("and never open it in your everyday browser. Report phishing to reportphishing@apwg.org.")


def main() -> None:
    load_env_file()
    ap = argparse.ArgumentParser(description="Analyze a suspicious link without visiting it.")
    ap.add_argument("url", help="the link (defanged is fine: hxxps://evil[.]com)")
    ap.add_argument("--offline", action="store_true", help="structure only, no lookups")
    ap.add_argument("--vt", action="store_true", help="also check VirusTotal (needs VT_API_KEY)")
    ap.add_argument("--urlscan", action="store_true", help="also run a PRIVATE urlscan.io scan (needs URLSCAN_API_KEY)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a report")
    args = ap.parse_args()

    r = Report(refang(args.url))
    analyze_structure(r)
    if not args.offline:
        rdap_lookup(r)
        crtsh_lookup(r)
        if args.vt:
            virustotal_lookup(r)
        if args.urlscan:
            urlscan_scan(r)

    if args.json:
        print(json.dumps({"url": defang(r.url), "score": r.score, "verdict": r.verdict, "parts": r.parts,
                          "findings": [f.__dict__ for f in r.findings], "lookups": r.lookups}, indent=2, default=str))
    else:
        print_report(r)


if __name__ == "__main__":
    main()
