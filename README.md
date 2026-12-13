# Cyber Toolkit

Personal automations for keeping up with and learning security.

| Tool | Runs | What it does |
|------|------|--------------|
| `cyber_digest.py` | Every morning | Neutral briefing on hacks, breaches and vulnerabilities |
| `study_companion.py` | Every Sunday | Study sheet on one actively exploited vulnerability, with a quiz |
| `link_analyzer.py` | On demand | Analyze a suspicious link **without visiting it** |

## Daily digest

A morning briefing on hacks, breaches and vulnerabilities, written to be neutral: it separates what's **confirmed** from what's **claimed** (and says who claims it), counts outlets that only repeat one press release as one source, and ranks stories by measured severity (CISA exploited list, EPSS, CVSS), not by how dramatic the headline is.

## Setup (about 5 minutes)

1. Put `cyber_digest.py` in a folder, e.g. `~/cyber_digest/`.
2. Install the libraries:
   ```
   pip install feedparser requests anthropic
   ```
3. Get an API key at https://console.anthropic.com and create a file named `.env` next to the script:
   ```
   ANTHROPIC_API_KEY=sk-ant-...
   # optional:
   # NVD_API_KEY=...            free at https://nvd.nist.gov/developers/request-an-api-key (faster CVSS lookups)
   # CYBER_DIGEST_DIR=/path/to/save/digests
   ```
   Running a full digest uses about 15 short API calls, typically a few cents a day.
4. Try it:
   ```
   python cyber_digest.py --open
   ```
   With no key it still runs (`--no-llm`), but you get headlines and severity data without the neutral summaries.

Digests are saved as `~/CyberDigest/digest-YYYY-MM-DD.html`.

## Run it every morning

**Mac / Linux (cron)**: run `crontab -e` and add (7:00 AM daily; use your real paths, `which python3` shows the Python path):
```
0 7 * * * /usr/bin/python3 /Users/you/cyber_digest/cyber_digest.py >> /Users/you/CyberDigest/log.txt 2>&1
```
On a Mac, cron skips the run if the laptop is asleep at 7:00. If that's a problem, use a time when it's usually awake, or a launchd job, which catches up on wake.

**Windows (Task Scheduler)**: Create Basic Task → Daily, 7:00 AM → Start a program:
- Program: `python` (or the full path to python.exe)
- Arguments: `C:\path\to\cyber_digest.py`

Tick "Run task as soon as possible after a scheduled start is missed" in the task's Settings tab.

**Email instead of a file**: add these to `.env` (with Gmail, use an app password):
```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=your-app-password
DIGEST_EMAIL_TO=you@gmail.com
```

## Weekly study companion

`study_companion.py` picks one vulnerability a week that CISA has confirmed is being exploited, and writes a study sheet on it:
- what the product is, and the bug class explained in plain language
- how the attack works, conceptually (no exploit code)
- the MITRE ATT&CK mapping
- how defenders detect it, and how to fix it
- key terms, practice ideas, and a quiz with hidden answers

It prefers recent additions with a high chance of exploitation or known ransomware use, and never repeats a bug it has already covered.

```
python study_companion.py --open                  # this week's pick
python study_companion.py --cve CVE-2024-3400     # a specific CVE
```
Sheets are saved to `~/CyberDigest/study/`. It uses the same `.env` file as the digest.

To schedule it for **Sunday mornings** on Windows (PowerShell):
```powershell
$py = (Get-Command pythonw).Source
$action = New-ScheduledTaskAction -Execute $py -Argument "`"$HOME\cyber_digest\study_companion.py`"" -WorkingDirectory "$HOME\cyber_digest"
$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At 9:00AM
Register-ScheduledTask -TaskName "Cyber Study Companion" -Action $action -Trigger $trigger -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable)
```
On Mac or Linux, use cron: `0 9 * * 0 /usr/bin/python3 /path/to/study_companion.py`

## Link analyzer

Checks a suspicious link without ever connecting to it:
```
python link_analyzer.py "hxxps://healing-exhibition[.]admiralx-fcep[.]top/fog"
```
Defanged links (`hxxp`, `[.]`) are fine, and are the safer way to copy them around.

**What it checks**
- **Structure:** the real registered domain versus the disguise; brand names in subdomains; lookalikes (`paypa1`, `rnicrosoft`); punycode and homoglyphs; the `@` trick; IP-address hosts; random or generated names; redirect parameters and base64-hidden destinations; shorteners; abused free hosting; risky TLDs and file types; tracking tokens; embedded email addresses.
- **Public records** (the attacker's servers are not contacted):
  - RDAP: registration date and registrar
  - Certificate Transparency: first certificate seen, wildcard certificates
- **Optional:**
  - `--vt` checks VirusTotal. It only looks the link up and never submits it.
  - `--urlscan` runs a **private** urlscan.io sandbox scan that shows the final destination, hosting, verdict and a screenshot link.

  Both need free API keys in `.env`:
  ```
  VT_API_KEY=...        # virustotal.com -> profile -> API key
  URLSCAN_API_KEY=...   # urlscan.io -> settings -> API keys
  ```

It never looks up the full hostname, only the registered domain, because spammers often give each message a unique subdomain. Even a DNS lookup of that subdomain can tell them the link was opened.

Other options: `--offline` (structure only), `--json` (machine-readable output).

## Tweaking

- **Sources**: edit the `FEEDS` list at the top. Mark government or vendor-advisory feeds `"kind": "primary"`.
- **How strict the neutrality is**: edit `SYSTEM_PROMPT`.
- **Number of stories**: `--max 20`. **Look-back window**: `--hours 72` (handy on Mondays).
