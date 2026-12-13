#!/usr/bin/env python3
"""
log_hunter.py - hunt through Windows event logs for signs of attack.

It reads your own Windows logs (read-only) with the built-in `wevtutil` tool and looks for
the events defenders care about, each mapped to a MITRE ATT&CK technique:

  Credential attacks   brute force, password spraying, username guessing          T1110
                       a successful logon right after many failures               T1110
  Remote access        RDP / network logons from internet addresses               T1021.001, T1078
  Accounts             new local accounts, accounts added to Administrators,
                       built-in Administrator/Guest enabled                       T1136.001, T1098
  Persistence          new services and scheduled tasks, with suspicious
                       command lines highlighted                                  T1543.003, T1053.005
  Defense evasion      security / system log cleared, Defender real-time
                       protection disabled, Defender exclusions added             T1070.001, T1562.001
  Execution            PowerShell script blocks Windows itself flagged as
                       suspicious, download-and-run patterns                      T1059.001
  Malware              Microsoft Defender detections

Usage (run PowerShell as Administrator - the Security log requires it)
  python log_hunter.py                     # last 7 days
  python log_hunter.py --hours 24
  python log_hunter.py --file attack.evtx  # hunt in an exported or sample .evtx file
  python log_hunter.py --json

Practice: public sample logs of real attack techniques, e.g. the EVTX-ATTACK-SAMPLES
project on GitHub, can be fed in with --file to see what each attack looks like.
Reports are saved to ~/CyberDigest/hunts/.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# --------------------------------------------------------------------------------------
# What to collect. (channel, event-id XPath, extra XPath condition or None)
# --------------------------------------------------------------------------------------
QUERIES = [
    ("Security", "EventID=4625", None),
    ("Security", "EventID=4624", "EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='3']"),
    ("Security", "EventID=4720 or EventID=4722 or EventID=4726 or EventID=4728 or EventID=4732 "
                 "or EventID=4756 or EventID=1102 or EventID=4697 or EventID=4698", None),
    ("System", "EventID=7045 or EventID=104", None),
    ("Microsoft-Windows-TaskScheduler/Operational", "EventID=106", None),
    ("Microsoft-Windows-Windows Defender/Operational",
     "EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012", None),
    ("Microsoft-Windows-PowerShell/Operational", "EventID=4104", None),
    ("Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", "EventID=1149", None),
]

LOGON_TYPES = {"2": "interactive (at the keyboard)", "3": "network (file share, etc.)", "4": "batch",
               "5": "service", "7": "unlock", "8": "network cleartext", "9": "new credentials",
               "10": "remote desktop (RDP)", "11": "cached credentials"}
FAIL_REASONS = {
    "0xc000006a": "wrong password", "0xc0000064": "user name does not exist", "0xc0000234": "account locked out",
    "0xc0000072": "account disabled", "0xc000006f": "outside allowed hours", "0xc0000070": "workstation not allowed",
    "0xc0000071": "password expired", "0xc0000193": "account expired", "0xc0000224": "must change password",
    "0xc000015b": "logon type not granted", "0xc0000133": "clock out of sync",
}
SUSPICIOUS_CMD = re.compile(
    r"(?i)(\\appdata\\|\\temp\\|\\users\\public\\|\\perflogs\\|\\windows\\tasks\\|powershell|pwsh|cmd(\.exe)?\s+/c|"
    r"mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|-enc(odedcommand)?\b|frombase64string|"
    r"https?://|\\\\[\w.-]+\\|\.ps1\b|\.vbs\b|\.hta\b|\.bat\b)")
PS_DANGER = re.compile(
    r"(?i)(invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|"
    r"start-bitstransfer|frombase64string|-encodedcommand|reflection\.assembly|virtualalloc|amsiutils|"
    r"amsiinitfailed|invoke-mimikatz|sekurlsa|add-mppreference\s+-exclusion|set-mppreference\s+-disable|"
    r"-windowstyle\s+hidden|-w\s+hidden|-nop\b|bypass)")
ATTACK = "https://attack.mitre.org/techniques/{}/"
SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    technique: str = ""
    evidence: list[str] = field(default_factory=list)


@dataclass
class Hunt:
    findings: list[Finding] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)

    def add(self, *a, **k):
        self.findings.append(Finding(*a, **k))

    @property
    def score(self):
        return min(100, sum(SEVERITY_POINTS[f.severity] for f in self.findings))


# --------------------------------------------------------------------------------------
# Reading events
# --------------------------------------------------------------------------------------
def decode(b: bytes) -> str:
    if b.startswith(b"\xff\xfe") or b.startswith(b"\xfe\xff"):
        return b.decode("utf-16")
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return b.decode("mbcs" if os.name == "nt" else "latin-1", "replace")


def run_wevtutil(args: list[str]) -> tuple[str, str]:
    """Returns (xml, error). Separate function so it can be swapped out in tests."""
    try:
        p = subprocess.run(["wevtutil"] + args, capture_output=True, timeout=120)
    except FileNotFoundError:
        return "", "wevtutil not found (this tool needs Windows)"
    except subprocess.TimeoutExpired:
        return "", "timed out"
    if p.returncode != 0:
        return "", decode(p.stderr).strip() or f"exit code {p.returncode}"
    return decode(p.stdout), ""


def build_xpath(channel, ids, extra, hours, file_mode) -> str:
    sys_parts = [f"({ids})"]
    if file_mode:
        sys_parts.append(f"Channel='{channel}'")
    elif hours:
        sys_parts.append(f"TimeCreated[timediff(@SystemTime) <= {int(hours * 3600 * 1000)}]")
    xp = f"*[System[{' and '.join(sys_parts)}]"
    if extra:
        xp += f" and {extra}"
    return xp + "]"


def parse_events(xml_text: str) -> list[dict]:
    if not xml_text.strip():
        return []
    xml_text = re.sub(r"""\sxmlns(:\w+)?=("[^"]*"|'[^']*')""", "", xml_text)
    xml_text = re.sub(r"<\?xml[^>]*\?>", "", xml_text)
    try:
        root = ET.fromstring(f"<Events>{xml_text}</Events>")
    except ET.ParseError:
        return []
    events = []
    for ev in root.iter("Event"):
        s = ev.find("System")
        if s is None:
            continue
        t = s.find("TimeCreated")
        data = {}
        ed = ev.find("EventData")
        if ed is not None:
            for n, d in enumerate(ed.findall("Data")):
                data[d.get("Name") or f"param{n + 1}"] = (d.text or "").strip()
        ud = ev.find("UserData")
        if ud is not None:
            for el in ud.iter():
                if len(el) == 0 and el.text and el.text.strip():
                    data[el.tag.split("}")[-1]] = el.text.strip()
        events.append({
            "id": int((s.findtext("EventID") or "0").strip()),
            "channel": s.findtext("Channel") or "",
            "time": (t.get("SystemTime") if t is not None else "")[:19].replace("T", " "),
            "level": s.findtext("Level") or "",
            "computer": s.findtext("Computer") or "",
            "data": data,
        })
    return events


def collect(hours: float, evtx: str | None, max_events: int, hunt: Hunt) -> list[dict]:
    events = []
    for channel, ids, extra in QUERIES:
        xp = build_xpath(channel, ids, extra, hours, bool(evtx))
        target = [evtx, "/lf:true"] if evtx else [channel]
        xml, err = run_wevtutil(["qe", *target, f"/q:{xp}", "/f:xml", "/rd:true", f"/c:{max_events}"])
        if err:
            low = err.lower()
            if "access is denied" in low or "access denied" in low:
                hunt.notes.append(f"No access to the {channel} log - run PowerShell as Administrator.")
            elif "could not be found" in low or "not found" in low and "wevtutil" not in low:
                hunt.notes.append(f"{channel} log not present on this computer (skipped).")
            else:
                hunt.notes.append(f"{channel}: {err[:160]}")
            if "wevtutil not found" in err:
                break
            continue
        evs = parse_events(xml)
        events.extend(evs)
        if len(evs) >= max_events:
            hunt.notes.append(f"{channel}: hit the {max_events}-event limit for '{ids[:40]}'; "
                              "older events were not checked (use --max or --hours).")
    return events


# --------------------------------------------------------------------------------------
# Hunts
# --------------------------------------------------------------------------------------
def is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_unspecified)
    except ValueError:
        return False


def hunt_logons(evs: list[dict], h: Hunt) -> None:
    fails = [e for e in evs if e["channel"] == "Security" and e["id"] == 4625]
    succ = [e for e in evs if e["channel"] == "Security" and e["id"] == 4624]
    h.counts["failed logons (4625)"] = len(fails)
    h.counts["remote/network logons (4624)"] = len(succ)

    by_src = defaultdict(list)
    for e in fails:
        src = e["data"].get("IpAddress") or "-"
        by_src[src].append(e)
    for src, group in sorted(by_src.items(), key=lambda kv: -len(kv[1])):
        users = Counter(e["data"].get("TargetUserName", "?") for e in group)
        reasons = Counter(FAIL_REASONS.get((e["data"].get("SubStatus") if e["data"].get("Status", "").lower() == "0xc000006d"
                                            else e["data"].get("Status", "")).lower(), e["data"].get("Status", "?"))
                          for e in group)
        ltypes = Counter(LOGON_TYPES.get(e["data"].get("LogonType", ""), e["data"].get("LogonType", "?")) for e in group)
        where = f"from {src}" + (" (internet address)" if is_public(src) else " (local network / this PC)" if src not in ("-", "") else " (local)")
        times = sorted(e["time"] for e in group)
        ev = [f"{len(group)} failures {where}, {times[0]} to {times[-1]}",
              "accounts tried: " + ", ".join(f"{u} x{n}" for u, n in users.most_common(8)),
              "reasons: " + ", ".join(f"{r} x{n}" for r, n in reasons.most_common(4)),
              "logon type: " + ", ".join(f"{t} x{n}" for t, n in ltypes.most_common(3))]
        if len(users) >= 5 and len(group) >= 5:
            h.add("high", f"Password spraying {where}",
                  f"{len(users)} different accounts tried from one source. Attackers try a few common passwords "
                  "against many accounts to avoid lockouts.", "T1110.003", ev)
        elif len(group) >= 10:
            h.add("high" if is_public(src) else "medium", f"Brute-force attempt {where}",
                  f"{len(group)} failed logons. Many guesses against the same account(s).", "T1110.001", ev)
        elif len(group) >= 3:
            h.add("low", f"Repeated failed logons {where}",
                  "Could be you mistyping a password, a saved old password, or a slow guessing attempt.", "T1110", ev)
        nonexistent = sum(n for r, n in reasons.items() if r == "user name does not exist")
        if nonexistent >= 5:
            h.add("medium", f"Guessing user names {where}",
                  f"{nonexistent} attempts with accounts that do not exist (e.g. admin, administrator, test).", "T1110", ev[:2])

    # Success after failures, and remote logons from the internet
    fail_ips = {src for src, g in by_src.items() if len(g) >= 5 and src not in ("-", "", "127.0.0.1", "::1")}
    for e in succ:
        d = e["data"]
        ip, user, lt = d.get("IpAddress", "-"), d.get("TargetUserName", "?"), d.get("LogonType", "")
        if ip in fail_ips:
            h.add("high", f"Successful logon after repeated failures from {ip}",
                  f"Account '{user}' logged on ({LOGON_TYPES.get(lt, lt)}) at {e['time']} from a source that had "
                  "been failing. This is what a successful brute force looks like. Verify it was you.", "T1110",
                  [f"{e['time']} {user} type {lt} from {ip}"])
        elif is_public(ip) and lt in ("10", "3"):
            h.add("medium", f"{LOGON_TYPES.get(lt, lt).split(' (')[0].title()} logon from internet address {ip}",
                  f"Account '{user}' at {e['time']}. If you did not expect remote access from outside your network, "
                  "this machine may be exposed to the internet.", "T1021.001" if lt == "10" else "T1078",
                  [f"https://www.abuseipdb.com/check/{ip}"])

    for e in [e for e in evs if e["id"] == 1149 and "TerminalServices" in e["channel"]]:
        d = e["data"]
        ip = d.get("Param3", "")
        h.counts["RDP authentications (1149)"] += 1
        if is_public(ip):
            h.add("medium", f"RDP login from internet address {ip}",
                  f"User '{d.get('Param1', '?')}' at {e['time']}. Remote Desktop exposed to the internet is a top "
                  "ransomware entry point.", "T1021.001", [f"https://www.abuseipdb.com/check/{ip}"])


def hunt_accounts(evs, h: Hunt) -> None:
    for e in evs:
        if e["channel"] != "Security":
            continue
        d, t = e["data"], e["time"]
        actor = d.get("SubjectUserName", "?")
        if e["id"] == 4720:
            h.counts["accounts created (4720)"] += 1
            h.add("medium", f"New user account created: {d.get('TargetUserName', '?')}",
                  f"Created by {actor} at {t}. Attackers add accounts to keep access. Expected?", "T1136.001")
        elif e["id"] == 4722:
            name = d.get("TargetUserName", "?")
            if name.lower() in ("administrator", "guest", "defaultaccount"):
                h.add("high", f"Built-in '{name}' account was enabled",
                      f"By {actor} at {t}. These are disabled by default and rarely need turning on.", "T1098")
        elif e["id"] in (4728, 4732, 4756):
            group = d.get("TargetUserName", "?")
            member = d.get("MemberName") if d.get("MemberName") not in (None, "-") else d.get("MemberSid", "?")
            h.counts["group membership changes"] += 1
            sev = "high" if re.search(r"(?i)admin|remote desktop|backup operators", group) else "low"
            h.add(sev, f"Account added to group '{group}'",
                  f"{member} added by {actor} at {t}. Membership in admin groups gives full control.", "T1098")
        elif e["id"] == 4726:
            h.add("low", f"User account deleted: {d.get('TargetUserName', '?')}", f"By {actor} at {t}.", "T1531")


def hunt_persistence(evs, h: Hunt) -> None:
    for e in evs:
        d, t = e["data"], e["time"]
        if (e["channel"] == "System" and e["id"] == 7045) or (e["channel"] == "Security" and e["id"] == 4697):
            name = d.get("ServiceName", "?")
            path = d.get("ImagePath") or d.get("ServiceFileName", "")
            h.counts["services installed"] += 1
            hit = SUSPICIOUS_CMD.search(path)
            if hit:
                h.add("high", f"New service with a suspicious command: {name}",
                      f"Runs '{path[:200]}' (matched '{hit.group(0)}'). Services run at startup with SYSTEM rights, "
                      "a favourite way for malware to survive reboots.", "T1543.003", [t])
            else:
                h.add("info", f"New service installed: {name}", f"{path[:160]} at {t}. Usually software installs or updates.",
                      "T1543.003")
        elif e["channel"] == "Security" and e["id"] == 4698:
            content = d.get("TaskContent", "")
            cmd = " ".join(filter(None, [*re.findall(r"<Command>(.*?)</Command>", content, re.S),
                                          *re.findall(r"<Arguments>(.*?)</Arguments>", content, re.S)]))
            name = d.get("TaskName", "?")
            h.counts["scheduled tasks created"] += 1
            if SUSPICIOUS_CMD.search(cmd):
                h.add("high", f"Scheduled task with a suspicious command: {name}",
                      f"Runs '{cmd[:200]}'. Created by {d.get('SubjectUserName', '?')} at {t}.", "T1053.005")
            else:
                h.add("info", f"Scheduled task created: {name}", f"Runs '{cmd[:160]}' at {t}.", "T1053.005")
        elif "TaskScheduler" in e["channel"] and e["id"] == 106:
            name = d.get("TaskName", "?")
            h.counts["scheduled tasks registered"] += 1
            h.add("info", f"Scheduled task registered: {name}",
                  f"By {d.get('UserContext', '?')} at {t}. If you don't recognize it, open Task Scheduler "
                  "(taskschd.msc) and check what it runs: malware often borrows names of real software.", "T1053.005")


def hunt_evasion(evs, h: Hunt) -> None:
    for e in evs:
        d, t = e["data"], e["time"]
        if (e["channel"] == "Security" and e["id"] == 1102) or (e["channel"] == "System" and e["id"] == 104):
            who = d.get("SubjectUserName") or d.get("param1") or "?"
            which = "Security" if e["id"] == 1102 else (d.get("Channel") or "a system")
            h.add("high", f"{which} event log was cleared",
                  f"By {who} at {t}. Attackers clear logs to hide what they did. Rarely done by normal users.", "T1070.001")
        if "Windows Defender" not in e["channel"]:
            continue
        if e["id"] in (1116, 1117):
            h.counts["Defender detections"] += 1
            threat = d.get("Threat Name", "?")
            action = d.get("Action Name", "")
            h.add("high" if e["id"] == 1116 else "medium",
                  f"Defender {'detected' if e['id'] == 1116 else 'acted on'}: {threat}",
                  f"{d.get('Severity Name', '')} severity. Path: {d.get('Path', '?')[:160]}. "
                  f"Process: {d.get('Process Name', '?')}. {('Action: ' + action) if action else ''}", "", [t])
        elif e["id"] in (5001, 5010, 5012):
            h.add("high", "Defender protection was turned off",
                  f"Event {e['id']} at {t}. Malware and attackers disable antivirus first.", "T1562.001")
        elif e["id"] == 5007:
            new = d.get("New Value", "")
            if re.search(r"(?i)exclusions", new):
                h.add("high", "Defender exclusion added",
                      f"'{new[:200]}' at {t}. Excluded paths are not scanned; malware adds itself here.", "T1562.001")
            elif re.search(r"(?i)disable\w*\s*=\s*0x1|realtime.*0x1", new):
                h.add("medium", "Defender setting weakened", f"'{new[:200]}' at {t}.", "T1562.001")


def hunt_powershell(evs, h: Hunt) -> None:
    seen = set()
    for e in evs:
        if "PowerShell" not in e["channel"] or e["id"] != 4104:
            continue
        d = e["data"]
        sid = d.get("ScriptBlockId", "") + d.get("MessageNumber", "")
        if sid in seen:
            continue
        seen.add(sid)
        h.counts["PowerShell script blocks checked"] += 1
        text = d.get("ScriptBlockText", "")
        hits = sorted({m.group(0).lower() for m in PS_DANGER.finditer(text)})
        flagged_by_windows = e["level"] == "3"
        if not hits and not flagged_by_windows:
            continue
        snippet = re.sub(r"\s+", " ", text)[:220]
        snippet = re.sub(r"(?i)http(s?)://", r"hxxp\1://", snippet)
        download_run = any(x in hits for x in ("downloadstring", "downloadfile", "net.webclient", "invoke-webrequest", "iwr")) \
            and any(x in hits for x in ("iex", "invoke-expression"))
        sev = "high" if download_run or any(x in hits for x in ("amsiutils", "amsiinitfailed", "invoke-mimikatz", "sekurlsa")) \
            else "medium" if flagged_by_windows or len(hits) >= 2 else "low"
        why = "Windows itself marked this script block as suspicious. " if flagged_by_windows else ""
        if download_run:
            why += "Downloads code from the internet and runs it in memory (a 'download cradle'). "
        h.add(sev, "Suspicious PowerShell" + (" - download and run" if download_run else ""),
              why + f"Matched: {', '.join(hits) or '(Windows warning)'}. Script: {d.get('Path') or 'typed/in-memory'} at {e['time']}.",
              "T1059.001", [snippet])


# --------------------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------------------
ICON = {"high": "[!!!]", "medium": "[!! ]", "low": "[!  ]", "info": "[ i ]"}


def verdict(score):
    if score >= 60:
        return "INVESTIGATE NOW - signs of a possible attack"
    if score >= 30:
        return "REVIEW - some events need an explanation"
    if score >= 5:
        return "MOSTLY NORMAL - a few things to glance at"
    return "NOTHING NOTABLE FOUND"


def render(h: Hunt, hours, evtx) -> str:
    line = "=" * 76
    order = ["high", "medium", "low", "info"]
    out = [line, f"WINDOWS LOG HUNT  {dt.datetime.now():%Y-%m-%d %H:%M}  "
                 f"({'file: ' + evtx if evtx else f'last {hours:g} hours'})", line,
           f"SCORE {h.score}/100  ->  {verdict(h.score)}", line]
    shown_info = 0
    for f in sorted(h.findings, key=lambda f: order.index(f.severity)):
        if f.severity == "info":
            shown_info += 1
            if shown_info > 12:
                continue
        tech = f"  [{f.technique}]" if f.technique else ""
        out.append(f"{ICON[f.severity]} {f.title}{tech}")
        out.append(f"       {f.detail}")
        for ev in f.evidence[:5]:
            out.append(f"         - {ev}")
    if shown_info > 12:
        out.append(f"[ i ] ...and {shown_info - 12} more informational items (see --json)")
    if not h.findings:
        out.append("No notable events in this window.")
    out += [line, "EVENTS CHECKED"]
    for k, v in h.counts.items():
        out.append(f"  {k:40s} {v}")
    if h.notes:
        out += [line, "NOTES"] + [f"  - {n}" for n in h.notes]
    techs = sorted({f.technique for f in h.findings if f.technique and f.severity != "info"})
    if techs:
        out += [line, "ATT&CK techniques to read up on:"]
        out += [f"  {t}  {ATTACK.format(t.replace('.', '/'))}" for t in techs]
    out += [line, "An alert is a lead, not a verdict: check each one against what you actually did on this PC."]
    return "\n".join(out)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def main() -> None:
    ap = argparse.ArgumentParser(description="Hunt Windows event logs for signs of attack.")
    ap.add_argument("--hours", type=float, default=168, help="how far back to look (default 168 = 7 days)")
    ap.add_argument("--file", help="hunt inside an exported .evtx file instead of the live logs")
    ap.add_argument("--max", type=int, default=3000, help="max events per query (default 3000)")
    ap.add_argument("--json", action="store_true", help="JSON output")
    args = ap.parse_args()

    if os.name != "nt":
        sys.exit("log_hunter.py reads Windows event logs, so it needs to run on Windows.")
    h = Hunt()
    if not args.file and not is_admin():
        h.notes.append("Not running as Administrator: the Security log (logons, accounts, log clearing) "
                       "cannot be read. Right-click PowerShell -> Run as administrator.")
    events = collect(args.hours, args.file, args.max, h)
    for fn in (hunt_logons, hunt_accounts, hunt_persistence, hunt_evasion, hunt_powershell):
        fn(events, h)

    if args.json:
        print(json.dumps({"score": h.score, "verdict": verdict(h.score), "counts": h.counts, "notes": h.notes,
                          "findings": [f.__dict__ for f in h.findings]}, indent=2))
        return
    report = render(h, args.hours, args.file)
    print(report)
    out_dir = Path(os.getenv("CYBER_DIGEST_DIR", Path.home() / "CyberDigest")) / "hunts"
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"hunt-{dt.datetime.now():%Y-%m-%d-%H%M}.txt"
    path.write_text(report, encoding="utf-8")
    print(f"Saved {path}")


if __name__ == "__main__":
    main()
