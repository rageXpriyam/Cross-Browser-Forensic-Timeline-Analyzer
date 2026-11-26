#!/usr/bin/env python3
"""
Cross-Browser Digital Forensics and Unified Timeline Analyzer
Group RAGE: Priyam Chauhan, Mayank Dhayani, Aditya Khanna

Examples
  python main.py --demo                       # run on built-in sample evidence
  python main.py --auto                       # analyse this PC's Chrome/Edge/Firefox
  python main.py --chrome "C:/.../Default/History" --firefox "C:/.../places.sqlite"
"""
import argparse
import os
import sys
import webbrowser

from forensic_tool import __version__
from forensic_tool.demo_data import build_demo
from forensic_tool.extractors import discover_local_profiles, resolve_db_path
from forensic_tool.pipeline import run_analysis
from forensic_tool.report import write_csv, write_html, write_json
from forensic_tool.utils import make_tz, tz_label

BANNER = r"""
 ============================================================
   CROSS-BROWSER FORENSIC TIMELINE ANALYZER  v%s
   Chrome  |  Edge  |  Firefox        Group RAGE
 ============================================================""" % __version__


def parse_args():
    p = argparse.ArgumentParser(description="Cross-browser forensic timeline analyzer")
    p.add_argument("--demo", action="store_true", help="generate & analyse sample evidence")
    p.add_argument("--auto", action="store_true", help="auto-detect browsers of the current user")
    p.add_argument("--chrome", action="append", metavar="PATH", help="Chrome 'History' file or profile folder")
    p.add_argument("--edge", action="append", metavar="PATH", help="Edge 'History' file or profile folder")
    p.add_argument("--firefox", action="append", metavar="PATH", help="Firefox places.sqlite or profile folder")
    p.add_argument("-o", "--output", default="output", help="output folder (default: output)")
    p.add_argument("--window", type=int, default=10, help="correlation window in minutes (default 10)")
    p.add_argument("--chain", type=int, default=15, help="search->download chain window in minutes (default 15)")
    p.add_argument("--tz-offset", type=float, default=0.0,
                   help="display timezone offset from UTC in hours, e.g. 5.5 for India (default 0 = UTC)")
    p.add_argument("--case", default="Browser Forensics Case 001", help="case name for the report")
    p.add_argument("--examiner", default="Group RAGE", help="examiner name for the report")
    p.add_argument("--open", action="store_true", help="open the HTML report in the browser when done")
    return p.parse_args()


def main():
    args = parse_args()
    print(BANNER)
    tz = make_tz(args.tz_offset)
    sources = []

    if args.demo:
        demo_dir = os.path.join(args.output, "demo_evidence")
        print(f"[*] Generating sample evidence in {demo_dir}")
        sources += build_demo(demo_dir)
    if args.auto:
        found = discover_local_profiles()
        print(f"[*] Auto-detected {len(found)} browser database(s)")
        sources += found
    for browser, key, kind in (("Chrome", args.chrome, "chromium"),
                               ("Edge", args.edge, "chromium"),
                               ("Firefox", args.firefox, "firefox")):
        for path in key or []:
            try:
                sources.append((browser, resolve_db_path(path, kind)))
            except FileNotFoundError as exc:
                print(f"[!] {exc}")

    if not sources:
        print("\nNo evidence supplied. Try:  python main.py --demo   (or --help)")
        return 1

    print(f"\n[*] Extracting artifacts (display timezone {tz_label(tz)})")
    events, clusters, evidence, warnings = run_analysis(sources, tz, args.window, args.chain)
    if not events:
        print("[!] No artifacts extracted. If the browser is open, close it and retry.")
        return 2

    os.makedirs(args.output, exist_ok=True)
    html_path = os.path.join(args.output, "forensic_report.html")
    csv_path = os.path.join(args.output, "unified_timeline.csv")
    json_path = os.path.join(args.output, "unified_timeline.json")
    meta = {"case": args.case, "examiner": args.examiner,
            "group": "RAGE (Priyam Chauhan, Mayank Dhayani, Aditya Khanna)"}
    write_html(html_path, events, clusters, evidence, warnings, tz, meta)
    write_csv(csv_path, events, tz)
    write_json(json_path, events, clusters, evidence, tz)

    flagged = [e for e in events if e.score >= 20]
    print(f"\n[*] Unified timeline: {len(events)} events from "
          f"{len({e.browser for e in events})} browsers; {len(flagged)} flagged; "
          f"{len(clusters)} suspicious sequence(s)")
    for c in clusters[:5]:
        print(f"    - Sequence #{c.cid} [{c.severity} {c.score}/100] "
              f"{c.start.astimezone(tz):%d %b %H:%M}-{c.end.astimezone(tz):%H:%M} "
              f"({', '.join(c.browsers)})")
    print("\n[*] Top flagged events:")
    for e in sorted(events, key=lambda x: -x.score)[:8]:
        if e.score >= 30:
            print(f"    {e.timestamp.astimezone(tz):%H:%M:%S} {e.browser:8s} {e.etype:8s} "
                  f"[{e.score:3d}] {e.summary()[:70]}")
    viruses = [e for e in events if e.is_virus]
    malicious = [e for e in events if e.is_malicious_download]
    insecure = [e for e in events if e.is_insecure]
    print(f"\n[*] MALICIOUS DOWNLOADS : {len(malicious)} ({len(viruses)} virus/malware detected)")
    for e in malicious:
        tag = "VIRUS    " if e.is_virus else "DANGEROUS"
        print(f"    [{tag}] {e.timestamp.astimezone(tz):%H:%M:%S} {e.browser:8s} "
              f"{e.extra.get('filename') or e.url}")
    print(f"[*] INSECURE HTTP EVENTS: {len(insecure)} to {len({e.domain for e in insecure})} site(s)")
    for e in insecure[:10]:
        print(f"    [HTTP] {e.timestamp.astimezone(tz):%H:%M:%S} {e.browser:8s} {e.url[:70]}")
    ok = all(ev.verified for ev in evidence if not ev.note)
    print(f"\n[*] Evidence integrity (SHA-256 before/after): {'ALL UNCHANGED' if ok else 'MISMATCH!'}")
    print(f"\n[+] HTML report : {os.path.abspath(html_path)}")
    print(f"[+] CSV timeline: {os.path.abspath(csv_path)}")
    print(f"[+] JSON export : {os.path.abspath(json_path)}")
    if args.open:
        webbrowser.open("file://" + os.path.abspath(html_path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
