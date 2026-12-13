# Cyber Digest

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

## Tweaking

- **Sources**: edit the `FEEDS` list at the top. Mark government or vendor-advisory feeds `"kind": "primary"`.
- **How strict the neutrality is**: edit `SYSTEM_PROMPT`.
- **Number of stories**: `--max 20`. **Look-back window**: `--hours 72` (handy on Mondays).
