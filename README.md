# Cross-Browser Digital Forensics & Unified Timeline Analyzer
**Group RAGE** - Priyam Chauhan, Mayank Dhayani, Aditya Khanna

A Python forensic tool that extracts browsing history, searches and downloads from
**Chrome, Edge and Firefox**, merges them into **one unified timeline**, automatically
**correlates and flags suspicious activity**, and produces an **investigation report**.

* Python 3.8+ - **no external libraries** (only `sqlite3`, `argparse`, ... from the standard library)
* Works on Windows / Linux / macOS

## Quick start (for the demo)
```
python main.py --demo --open
```
(or double-click `run_demo.bat` on Windows). This creates realistic sample Chrome, Edge and
Firefox databases (real schemas), analyses them and opens `output/forensic_report.html`.

Use `--tz-offset 5.5` to show times in IST. Default is UTC (forensic standard).

## For Actual Use
↓↓↓↓↓↓↓↓↓↓↓↓↓↓↓↓↓↓(use below command for actual use)↓↓↓↓↓↓↓↓↓↓↓↓↓↓↓
```
python main.py --auto --tz-offset 5.5 --open
```
↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑↑

## Analyse real browsers
```
python main.py --auto                      # detect this PC's Chrome / Edge / Firefox profiles
python main.py --chrome "C:\Users\X\AppData\Local\Google\Chrome\User Data\Default\History" ^
               --edge   "C:\Users\X\AppData\Local\Microsoft\Edge\User Data\Default\History" ^
               --firefox "C:\Users\X\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default-release\places.sqlite"
```
You can also pass a *profile folder* instead of the file. Close the browsers first if possible
(the tool copies the DB + WAL files, so locked databases are normally still readable).
Other options: `--window 10` (minutes for grouping), `--chain 15` (search->download window),
`-o outdir`, `--case "Case name"`, `--examiner "Name"`.

## New in v1.1
* **Insecure website (HTTP) detection** - every page opened over plain `http://` is flagged (orange) in a
  dedicated dashboard section, the summary cards, an alert banner and the timeline. HTTP visits that the browser
  immediately upgraded to HTTPS, and `localhost`, are ignored to avoid false alarms.
* **Virus / malware download detection** - downloads that the browser's Safe-Browsing/antivirus check marked as
  malware (Chrome/Edge `danger_type` + "virus infected" interrupt reason, Firefox reputation verdict / virus-blocked
  state), the **EICAR** virus-test file, and malware-style file names are flagged in **red** with a
  "VIRUS FILE DOWNLOADED" label, a red alert banner and their own section.
* Timeline filter "Everything / Virus / Insecure HTTP", and two new CSV/JSON columns.

**Live demo idea:** download the harmless EICAR test file from eicar.org in Chrome (your antivirus may react - it is a
standard safe test file), close Chrome, then run `python main.py --auto --open` - it will appear red in section 3.
Visiting any `http://` site such as `http://neverssl.com` will appear in section 4.

## Outputs (`output/`)
| File | Content |
|---|---|
| `forensic_report.html` | Investigation report: summary, suspicious sequences, top findings, charts, filterable unified timeline, evidence hashes |
| `unified_timeline.csv` | Timeline for Excel |
| `unified_timeline.json` | Machine-readable export |

## How it works
1. **Acquisition** - SHA-256/MD5 of each source DB are computed, the DB is copied to a temp
   working folder (original never opened -> evidence not altered); hashes are re-checked afterwards.
2. **Extraction** (`extractors.py`)
   * Chrome/Edge (Chromium): tables `urls`, `visits`, `keyword_search_terms`, `downloads`, `downloads_url_chains`; time = WebKit (microseconds since 1601).
   * Firefox: `moz_places`, `moz_historyvisits`, `moz_annotations` (downloads); time = PRTime (microseconds since 1970).
   * Search phrases are taken from the browser's search table and from search-engine URLs (Google, Bing, DuckDuckGo, Yahoo, YouTube, ...).
3. **Unified timeline** - all timestamps normalised to UTC, merged and sorted.
4. **Detection** (`analyzer.py`) - each event gets a risk score from rules:
   suspicious keywords (hacking, anti-forensics, data theft, anonymity, piracy), risky domains
   (paste sites, file-sharing, tunnels, exploit sites, anti-forensic tools), executable/script
   downloads, double extensions (`invoice.pdf.exe`), raw-IP or HTTP sources, browser
   "dangerous download" warnings, off-hours activity.
5. **Correlation** - events close in time are grouped; extra points for
   *search -> download chains* (also across browsers) and *flagged activity spanning several browsers*.
   Groups with multiple flagged events become "Suspicious Activity Sequences" with a generated narrative.
6. **Reporting** (`report.py`) - HTML + CSV + JSON.

Severity: High >= 60, Medium >= 30, Low >= 10, else Info.

## Demo scenario (built-in sample data)
Normal daytime browsing (including a few `http://` sites) in all three browsers, then a late-night session (01:05-01:47 UTC) where
the "suspect" searches for hacking tools in **Chrome**, downloads a keylogger from a raw IP,
installs Tor in **Firefox**, uses a paste site and an evidence-wiping tool in **Edge**, visits a
file-sharing site and downloads a disguised `invoice_october.pdf.exe`. The tool links these into
one cross-browser sequence rated High.

## Tests
```
python -m unittest discover tests
```

## Limitations (mention in viva)
* Rule-based: keyword matches can cause false positives; findings need investigator verification.
* Incognito/Private sessions and cleared history are not stored in these databases.
* Cookies, cache, passwords and saved logins are out of scope (history, searches, downloads only).
* Other Chromium browsers (Brave, Opera) use the same schema and can be analysed with `--chrome <path>`.

## Project layout
```
main.py                  command-line entry point
forensic_tool/
  utils.py               timestamp conversion, hashing, safe DB copy, URL helpers
  models.py              Event / Cluster / EvidenceFile data classes
  extractors.py          Chromium + Firefox artifact extraction, profile discovery
  analyzer.py            scoring rules, correlation, sequence detection
  report.py              HTML / CSV / JSON generation
  demo_data.py           sample evidence generator
  pipeline.py            ties acquisition -> extraction -> analysis together
tests/test_basic.py      unit tests
```
