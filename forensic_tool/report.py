"""Report generation: self-contained HTML, CSV and JSON."""
import csv
import html
import json
from collections import Counter
from datetime import datetime, timezone

from . import __version__
from .utils import human_size, tz_label

BROWSER_COLORS = {"Chrome": "#34a853", "Edge": "#0078d4", "Firefox": "#e66000"}
SEV_COLORS = {"High": "#d93025", "Medium": "#f29900", "Low": "#1a73e8", "Info": "#80868b"}


def esc(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def short(s, n=95):
    s = str(s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


def fmt(dt, tz, with_date=True):
    return dt.astimezone(tz).strftime("%Y-%m-%d %H:%M:%S" if with_date else "%H:%M:%S")


# ------------------------------------------------------------------- CSV/JSON
def write_csv(path, events, tz):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["Timestamp (" + tz_label(tz) + ")", "Timestamp (UTC)", "Browser", "Type",
                    "Severity", "Score", "Title/Summary", "URL", "Search Term",
                    "Download File", "Download State", "Insecure HTTP", "Virus/Malicious Download",
                    "Flags", "Cluster"])
        for e in events:
            w.writerow([fmt(e.timestamp, tz), fmt(e.timestamp, timezone.utc), e.browser, e.etype,
                        e.severity, e.score, e.title, e.url, e.search_term,
                        e.extra.get("filename", ""), e.extra.get("state", ""),
                        "YES" if e.is_insecure else "", "YES" if e.is_malicious_download else "",
                        " | ".join(f.description for f in e.flags), e.cluster_id or ""])


def write_json(path, events, clusters, evidence, tz):
    data = {
        "tool": "Cross-Browser Forensic Timeline Analyzer", "version": __version__,
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "display_timezone": tz_label(tz),
        "evidence": [dict(vars(ev), verified=ev.verified) for ev in evidence],
        "clusters": [{"id": c.cid, "score": c.score, "severity": c.severity,
                      "start_utc": c.start.isoformat(), "end_utc": c.end.isoformat(),
                      "browsers": c.browsers, "patterns": c.patterns,
                      "narrative": c.narrative} for c in clusters],
        "events": [{"timestamp_utc": e.timestamp.isoformat(), "browser": e.browser,
                    "type": e.etype, "url": e.url, "title": e.title,
                    "search_term": e.search_term, "score": e.score, "severity": e.severity,
                    "flags": [f.description for f in e.flags], "cluster": e.cluster_id,
                    "insecure_http": e.is_insecure, "malicious_download": e.is_malicious_download,
                    "virus_detected": e.is_virus,
                    "download": {k: (v.isoformat() if hasattr(v, "isoformat") else v)
                                 for k, v in e.extra.items()} if e.etype == "DOWNLOAD" else None}
                   for e in events],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, default=str)


# ----------------------------------------------------------------------- HTML
def _badge(text, color):
    return f'<span class="badge" style="background:{color}">{esc(text)}</span>'


def _event_text(e):
    if e.etype == "SEARCH":
        return (f'<b>Search:</b> “{esc(e.search_term)}”<div class="sub" title="{esc(e.url)}">'
                f'{esc(e.domain)}</div>')
    if e.etype == "DOWNLOAD":
        x = e.extra
        meta = f'{esc(human_size(x.get("size")))} · {esc(x.get("state", ""))}'
        if x.get("danger"):
            meta += f' · <span class="warn">{esc(x["danger"])}</span>'
        return (f'<b>Download:</b> {esc(x.get("filename") or "(unknown)")}'
                f'<div class="sub">{meta}</div>'
                f'<div class="sub" title="{esc(e.url)}">from {esc(short(e.url, 80))}</div>')
    return (f'{esc(short(e.title or e.domain, 80))}'
            f'<div class="sub" title="{esc(e.url)}">{esc(short(e.url, 90))}</div>')


def _hour_chart(events, tz):
    total, flagged = [0] * 24, [0] * 24
    for e in events:
        h = e.timestamp.astimezone(tz).hour
        total[h] += 1
        if e.score >= 20:
            flagged[h] += 1
    mx = max(total) or 1
    bars = []
    for h in range(24):
        x = 10 + h * 27
        ht = int(110 * total[h] / mx)
        fh = int(110 * flagged[h] / mx)
        bars.append(f'<rect x="{x}" y="{125 - ht}" width="20" height="{ht}" fill="#9aa0a6">'
                    f'<title>{h:02d}:00 - {total[h]} events</title></rect>')
        if fh:
            bars.append(f'<rect x="{x}" y="{125 - fh}" width="20" height="{fh}" fill="#d93025">'
                        f'<title>{h:02d}:00 - {flagged[h]} flagged</title></rect>')
        bars.append(f'<text x="{x + 10}" y="142" font-size="9" text-anchor="middle" fill="#5f6368">{h:02d}</text>')
    return ('<svg viewBox="0 0 670 150" class="chart">' + "".join(bars) + "</svg>")


def write_html(path, events, clusters, evidence, warnings, tz, meta):
    tzl = tz_label(tz)
    by_browser = Counter(e.browser for e in events)
    by_type = Counter(e.etype for e in events)
    flagged = [e for e in events if e.score >= 20]
    high = [e for e in events if e.severity == "High"]
    domains = Counter(e.domain for e in events if e.domain)
    if events:
        span = f"{fmt(events[0].timestamp, tz)} → {fmt(events[-1].timestamp, tz)}"
    else:
        span = "n/a"

    # ---- summary cards
    cards = [("Total events", len(events)), ("Browsers", len(by_browser)),
             ("Searches", by_type.get("SEARCH", 0)), ("Downloads", by_type.get("DOWNLOAD", 0)),
             ("Flagged events", len(flagged)), ("High severity", len(high)),
             ("Suspicious sequences", len(clusters))]
    cards_html = "".join(f'<div class="card"><div class="num">{v}</div><div class="lbl">{k}</div></div>'
                         for k, v in cards)
    malicious = [e for e in events if e.is_malicious_download]
    viruses = [e for e in events if e.is_virus]
    insecure = [e for e in events if e.is_insecure]
    http_sites = {e.domain for e in insecure}
    cards_html += (
        f'<div class="card {"redcard" if malicious else ""}"><div class="num">{len(malicious)}</div>'
        f'<div class="lbl">🦠 Malicious / virus downloads</div></div>'
        f'<div class="card {"orangecard" if insecure else ""}"><div class="num">{len(insecure)}</div>'
        f'<div class="lbl">🔓 Insecure HTTP events</div></div>')

    # ---- alert banners (top of dashboard)
    alerts = ""
    if viruses:
        names = ", ".join(esc(e.extra.get("filename") or e.url) for e in viruses[:4])
        alerts += (f'<div class="alert red">🚨 <b>VIRUS ALERT:</b> {len(viruses)} file(s) detected as '
                   f'virus/malware were downloaded - {names}. See section 3.</div>')
    other = len(malicious) - len(viruses)
    if other > 0:
        alerts += (f'<div class="alert red">⚠ <b>{other} more download(s)</b> were flagged as '
                   f'dangerous / malicious by the browser. See section 3.</div>')
    if insecure:
        alerts += (f'<div class="alert orange">🔓 <b>INSECURE WEBSITES:</b> {len(insecure)} event(s) over '
                   f'unencrypted HTTP to {len(http_sites)} site(s) (e.g. '
                   f'{", ".join(esc(s) for s in sorted(http_sites)[:4])}). See section 4.</div>')

    # ---- malicious / virus downloads table
    mal_rows = ""
    for e in malicious:
        x = e.extra
        label = (_badge("🦠 VIRUS / MALWARE", "#b3261e") if e.is_virus
                 else _badge("⚠ DANGEROUS FILE", "#e8710a"))
        why = "<br>".join(esc(f.description) for f in e.flags
                          if f.code in ("VIRUS", "BROWSER_DANGER", "MALWARE_NAME", "EXECUTABLE",
                                        "DOUBLE_EXT", "INSECURE", "RAW_IP", "TLD"))
        mal_rows += (
            f'<tr class="{"virusrow" if e.is_virus else "dangerrow"}"><td class="nw">{fmt(e.timestamp, tz)}</td>'
            f'<td>{_badge(e.browser, BROWSER_COLORS.get(e.browser, "#555"))}</td>'
            f'<td><b>{esc(x.get("filename") or "(unknown)")}</b>'
            f'<div class="sub">{esc(x.get("target_path", ""))}</div></td>'
            f'<td class="sub" title="{esc(e.url)}">{esc(short(e.url, 60))}</td>'
            f'<td>{esc(human_size(x.get("size")))}<br>{esc(x.get("state", ""))}</td>'
            f'<td>{label}<div class="flag">{why}</div></td></tr>')
    if not mal_rows:
        mal_rows = ('<tr><td colspan="6" class="ok">✔ No malicious or virus-flagged downloads '
                    'were found in the supplied browser history.</td></tr>')

    # ---- insecure HTTP table
    http_rows = ""
    for e in insecure[:300]:
        kind = "Download" if e.etype == "DOWNLOAD" else "Visit"
        http_rows += (
            f'<tr class="httprow"><td class="nw">{fmt(e.timestamp, tz)}</td>'
            f'<td>{_badge(e.browser, BROWSER_COLORS.get(e.browser, "#555"))}</td>'
            f'<td>{_badge("🔓 HTTP", "#e8710a")} {kind}</td>'
            f'<td><b>{esc(e.domain)}</b><div class="sub">{esc(short(e.title, 70))}</div></td>'
            f'<td class="sub" title="{esc(e.url)}">{esc(short(e.url, 70))}</td></tr>')
    if not http_rows:
        http_rows = ('<tr><td colspan="5" class="ok">✔ No insecure (HTTP) websites were visited.</td></tr>')

    # ---- browser bars
    mx = max(by_browser.values()) if by_browser else 1
    bb = "".join(
        f'<div class="hbar"><span class="hl">{esc(b)}</span>'
        f'<span class="hb"><i style="width:{100 * n / mx:.0f}%;background:{BROWSER_COLORS.get(b, "#555")}"></i></span>'
        f'<span class="hn">{n}</span></div>' for b, n in by_browser.most_common())

    top_dom = "".join(f"<tr><td>{esc(d)}</td><td>{n}</td></tr>" for d, n in domains.most_common(8))

    # ---- correlated sequences
    seq_html = ""
    for c in clusters:
        rows = ""
        for e in c.events:
            cls = "hit" if e.score >= 20 else "dim"
            rows += (f'<tr class="{cls}"><td>{fmt(e.timestamp, tz, False)}</td>'
                     f'<td>{_badge(e.browser, BROWSER_COLORS.get(e.browser, "#555"))}</td>'
                     f'<td>{esc(e.etype)}</td><td>{esc(short(e.summary(), 85))}</td>'
                     f'<td>{e.score}</td></tr>')
        pats = "".join(f"<li>{esc(p)}</li>" for p in c.patterns)
        seq_html += (
            f'<div class="seq"><div class="seqh">{_badge(c.severity, SEV_COLORS[c.severity])} '
            f'<b>Sequence #{c.cid}</b> &nbsp; risk score <b>{c.score}/100</b> &nbsp; '
            f'{esc(fmt(c.start, tz))} → {esc(fmt(c.end, tz, False))} ({tzl}) &nbsp; '
            + " ".join(_badge(b, BROWSER_COLORS.get(b, "#555")) for b in c.browsers) +
            f'</div><p>{esc(c.narrative)}</p><ul>{pats}</ul>'
            f'<table class="mini"><tr><th>Time</th><th>Browser</th><th>Type</th><th>Activity</th><th>Score</th></tr>'
            f'{rows}</table></div>')
    if not seq_html:
        seq_html = '<p class="muted">No correlated suspicious sequences were detected.</p>'

    # ---- top findings
    top = sorted([e for e in events if e.score >= 30], key=lambda e: (-e.score, e.timestamp))[:25]
    find_rows = "".join(
        f'<tr><td>{fmt(e.timestamp, tz)}</td><td>{_badge(e.browser, BROWSER_COLORS.get(e.browser, "#555"))}</td>'
        f'<td>{esc(e.etype)}</td><td>{esc(short(e.summary(), 70))}</td>'
        f'<td>{"<br>".join(esc(f.description) for f in e.flags)}</td>'
        f'<td>{_badge(str(e.score), SEV_COLORS[e.severity])}</td></tr>' for e in top)
    if not find_rows:
        find_rows = '<tr><td colspan="6" class="muted">No medium/high findings.</td></tr>'

    # ---- full timeline
    tl = []
    for e in events:
        flags = "".join(f'<div class="flag">⚑ {esc(f.description)}</div>' for f in e.flags)
        special = ("virus" if e.is_malicious_download else "") + (" http" if e.is_insecure else "")
        rowcls = "virusrow" if e.is_virus else ("dangerrow" if e.is_malicious_download
                                                 else ("httprow" if e.is_insecure else ""))
        tags = ""
        if e.is_virus:
            tags += _badge("🦠 VIRUS FILE DOWNLOADED", "#b3261e") + " "
        elif e.is_malicious_download:
            tags += _badge("⚠ DANGEROUS DOWNLOAD", "#e8710a") + " "
        if e.is_insecure:
            tags += _badge("🔓 INSECURE HTTP", "#e8710a") + " "
        search_blob = esc(f"{e.title} {e.url} {e.search_term} {e.extra.get('filename', '')}".lower())
        tl.append(
            f'<tr class="{rowcls}" data-b="{esc(e.browser)}" data-t="{e.etype}" data-s="{e.severity}" '
            f'data-x="{special}" data-q="{search_blob}">'
            f'<td class="nw">{fmt(e.timestamp, tz)}</td>'
            f'<td>{_badge(e.browser, BROWSER_COLORS.get(e.browser, "#555"))}</td>'
            f'<td>{e.etype}</td><td>{tags}{_event_text(e)}{flags}</td>'
            f'<td>{_badge(e.severity + " " + str(e.score) if e.score else "Info", SEV_COLORS[e.severity])}</td></tr>')

    # ---- evidence integrity
    ev_rows = "".join(
        f'<tr><td>{esc(ev.browser)}</td><td class="mono">{esc(ev.path)}</td>'
        f'<td>{esc(human_size(ev.size))}</td><td>{ev.events}</td>'
        f'<td class="mono">{esc(ev.sha256)}</td><td class="mono">{esc(ev.md5)}</td>'
        f'<td>{"✔ unchanged" if ev.verified else "✖ CHANGED"}</td></tr>' for ev in evidence)
    warn_html = "".join(f"<li>{esc(w)}</li>" for w in warnings)
    warn_block = f'<h3>Warnings</h3><ul>{warn_html}</ul>' if warnings else ""

    page = PAGE.replace("%%CASE%%", esc(meta["case"])) \
        .replace("%%EXAMINER%%", esc(meta["examiner"])) \
        .replace("%%GROUP%%", esc(meta["group"])) \
        .replace("%%GENERATED%%", esc(datetime.now().strftime("%d %b %Y %H:%M:%S"))) \
        .replace("%%TZ%%", esc(tzl)) \
        .replace("%%SPAN%%", esc(span)) \
        .replace("%%CARDS%%", cards_html) \
        .replace("%%BROWSERBARS%%", bb) \
        .replace("%%HOURCHART%%", _hour_chart(events, tz)) \
        .replace("%%TOPDOM%%", top_dom) \
        .replace("%%ALERTS%%", alerts) \
        .replace("%%MALWARE%%", mal_rows) \
        .replace("%%HTTPROWS%%", http_rows) \
        .replace("%%SEQUENCES%%", seq_html) \
        .replace("%%FINDINGS%%", find_rows) \
        .replace("%%TIMELINE%%", "".join(tl)) \
        .replace("%%EVIDENCE%%", ev_rows) \
        .replace("%%WARNINGS%%", warn_block) \
        .replace("%%VERSION%%", __version__)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Forensic Investigation Report - %%CASE%%</title>
<style>
*{box-sizing:border-box}
body{font-family:'Segoe UI',Roboto,Arial,sans-serif;margin:0;background:#f1f3f4;color:#202124;font-size:14px}
header{background:linear-gradient(135deg,#1a237e,#283593 60%,#3949ab);color:#fff;padding:26px 36px}
header h1{margin:0 0 6px;font-size:24px}
header .meta{opacity:.9;font-size:13px;line-height:1.7}
main{max-width:1250px;margin:0 auto;padding:22px}
section{background:#fff;border-radius:10px;padding:20px 24px;margin-bottom:20px;box-shadow:0 1px 3px rgba(0,0,0,.12)}
h2{margin:0 0 14px;font-size:18px;color:#1a237e;border-bottom:2px solid #e8eaf6;padding-bottom:8px}
h3{margin:14px 0 6px}
.cards{display:flex;flex-wrap:wrap;gap:12px}
.card{flex:1 1 140px;background:#e8eaf6;border-radius:8px;padding:14px;text-align:center}
.card .num{font-size:28px;font-weight:700;color:#1a237e}.card .lbl{font-size:12px;color:#5f6368;margin-top:2px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:20px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
table{border-collapse:collapse;width:100%}
th{background:#e8eaf6;text-align:left;padding:8px;font-size:12px;position:sticky;top:0}
td{padding:7px 8px;border-bottom:1px solid #eee;vertical-align:top}
tr:hover td{background:#fafafa}
.badge{color:#fff;border-radius:10px;padding:2px 9px;font-size:11px;font-weight:600;white-space:nowrap}
.sub{color:#5f6368;font-size:12px;word-break:break-all}.flag{color:#b3261e;font-size:12px;margin-top:2px}
.warn{color:#b3261e;font-weight:600}.muted{color:#80868b}.nw{white-space:nowrap}
.mono{font-family:Consolas,monospace;font-size:11px;word-break:break-all}
.hbar{display:flex;align-items:center;margin:6px 0}.hl{width:80px}.hn{width:50px;text-align:right}
.hb{flex:1;background:#eee;height:16px;border-radius:8px;overflow:hidden}.hb i{display:block;height:100%}
.chart{width:100%;max-height:170px}
.seq{border:1px solid #f5c6c2;border-left:6px solid #d93025;border-radius:6px;padding:12px 16px;margin-bottom:14px;background:#fffafa}
.seqh{font-size:14px;margin-bottom:6px}.seq ul{margin:4px 0 10px;color:#b3261e}
table.mini td,table.mini th{padding:4px 8px;font-size:12px}
tr.hit td{background:#fff3e0;font-weight:600}tr.dim td{color:#80868b}
.filters{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:12px}
.filters select,.filters input{padding:7px 10px;border:1px solid #c4c7c5;border-radius:6px;font-size:13px}
.filters input{flex:1;min-width:220px}
.scroll{max-height:640px;overflow:auto;border:1px solid #eee;border-radius:6px}
.legend span{margin-right:14px;font-size:12px}
.alert{border-radius:8px;padding:12px 18px;margin-bottom:12px;font-size:14px;line-height:1.5}
.alert.red{background:#fce8e6;border:2px solid #d93025;color:#a50e0e}
.alert.orange{background:#fff4e5;border:2px solid #f29900;color:#8a4b00}
.card.redcard{background:#fce8e6}.card.redcard .num{color:#d93025}
.card.orangecard{background:#fff4e5}.card.orangecard .num{color:#e8710a}
tr.virusrow td{background:#fde7e5}tr.virusrow td:first-child{border-left:5px solid #d93025}
tr.dangerrow td{background:#fff1e0}tr.dangerrow td:first-child{border-left:5px solid #e8710a}
tr.httprow td{background:#fffaf0}tr.httprow td:first-child{border-left:5px solid #f29900}
.ok{color:#137333;font-weight:600;padding:14px}
.redh{color:#b3261e!important;border-bottom-color:#f5c6c2!important}
.orangeh{color:#b35c00!important;border-bottom-color:#fde1b3!important}
footer{text-align:center;color:#80868b;font-size:12px;padding:10px 0 30px}
@media print{.filters{display:none}.scroll{max-height:none;overflow:visible}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
</style></head><body>
<header><h1>🔍 Digital Forensic Investigation Report</h1>
<div class="meta"><b>Case:</b> %%CASE%% &nbsp;|&nbsp; <b>Examiner:</b> %%EXAMINER%% &nbsp;|&nbsp; <b>Team:</b> %%GROUP%%<br>
<b>Generated:</b> %%GENERATED%% &nbsp;|&nbsp; <b>Display timezone:</b> %%TZ%% &nbsp;|&nbsp; <b>Evidence period:</b> %%SPAN%%</div></header>
<main>
%%ALERTS%%
<section><h2>1. Executive Summary</h2><div class="cards">%%CARDS%%</div></section>

<section><h2>2. Suspicious Activity Sequences (Cross-Browser Correlation)</h2>
<p class="muted">Events from all browsers are merged and grouped when they occur close together in time. Groups containing multiple flagged events are shown below, highest risk first.</p>
%%SEQUENCES%%</section>

<section><h2 class="redh">3. 🦠 Malicious / Virus-Flagged Downloads</h2>
<p class="muted">Downloads that the browser's Safe-Browsing / antivirus check marked as malware or dangerous, virus test files (EICAR), and files whose name indicates malware. <b style="color:#b3261e">Red = virus/malware detected.</b></p>
<div style="overflow:auto"><table><tr><th>Time</th><th>Browser</th><th>File</th><th>Source URL</th><th>Size / State</th><th>Verdict</th></tr>%%MALWARE%%</table></div></section>

<section><h2 class="orangeh">4. 🔓 Insecure Websites Visited (HTTP - no encryption)</h2>
<p class="muted">Pages opened over plain <b>http://</b>, where traffic can be read or altered by anyone on the network. Visits that the browser immediately upgraded to HTTPS and localhost are not listed.</p>
<div class="scroll" style="max-height:380px"><table><tr><th>Time</th><th>Browser</th><th>Type</th><th>Website</th><th>Full URL</th></tr>%%HTTPROWS%%</table></div></section>

<section><h2>5. Top Findings</h2>
<div class="scroll" style="max-height:420px"><table><tr><th>Time</th><th>Browser</th><th>Type</th><th>Activity</th><th>Why flagged</th><th>Score</th></tr>%%FINDINGS%%</table></div></section>

<section><h2>6. Activity Overview</h2><div class="grid">
<div><h3>Events per browser</h3>%%BROWSERBARS%%<h3>Most visited domains</h3><table><tr><th>Domain</th><th>Events</th></tr>%%TOPDOM%%</table></div>
<div><h3>Activity by hour <span class="muted">(grey = all, red = flagged)</span></h3>%%HOURCHART%%</div></div></section>

<section><h2>7. Unified Forensic Timeline</h2>
<div class="filters">
<select id="fb"><option value="">All browsers</option><option>Chrome</option><option>Edge</option><option>Firefox</option></select>
<select id="ft"><option value="">All types</option><option value="VISIT">Visits</option><option value="SEARCH">Searches</option><option value="DOWNLOAD">Downloads</option></select>
<select id="fs"><option value="">All severities</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
<select id="fx"><option value="">Everything</option><option value="virus">🦠 Virus / malicious downloads</option><option value="http">🔓 Insecure HTTP</option></select>
<input id="fq" placeholder="Search URL, title, search term, file name..."></div>
<div class="muted" id="cnt"></div>
<div class="scroll"><table id="tl"><tr><th>Time</th><th>Browser</th><th>Type</th><th>Activity</th><th>Severity</th></tr>%%TIMELINE%%</table></div></section>

<section><h2>8. Evidence Integrity</h2>
<p class="muted">Each source database is hashed before and after analysis. Analysis is performed on a working copy; the original evidence is never opened or modified.</p>
<div style="overflow:auto"><table><tr><th>Browser</th><th>Source file</th><th>Size</th><th>Events</th><th>SHA-256</th><th>MD5</th><th>Integrity</th></tr>%%EVIDENCE%%</table></div>%%WARNINGS%%</section>

<section><h2>9. Methodology &amp; Limitations</h2>
<ul><li>Chrome/Edge timestamps are WebKit time (µs since 1601-01-01 UTC); Firefox timestamps are PRTime (µs since 1970-01-01 UTC). All are normalised to UTC.</li>
<li>Scoring is rule-based: suspicious keywords, risky domains, executable/disguised downloads, raw-IP or insecure sources, browser safe-browsing warnings, off-hours activity, and time-based correlation (search → download chains, activity spanning several browsers).</li>
<li><b>Insecure websites:</b> any page visited over <code>http://</code> (not HTTPS) is flagged; HTTP visits that the browser auto-upgraded to HTTPS within 5 seconds and localhost addresses are ignored.</li>
<li><b>Virus / malware downloads:</b> flagged from the browser's own verdicts (Chrome/Edge Safe-Browsing danger type and "virus infected" interrupt reason; Firefox reputation verdict / antivirus-blocked state), the EICAR virus-test file, and malware-style file names. This is the browser's/antivirus's detection recorded in history, not a scan of the file itself.</li>
<li>Severity: High ≥ 60, Medium ≥ 30, Low ≥ 10. A flag indicates <i>potentially</i> suspicious activity and must be verified by the investigator — keyword matches can produce false positives.</li>
<li>Private/Incognito browsing and cleared history are not recorded in these databases.</li></ul></section>
</main>
<footer>Generated by Cross-Browser Forensic Timeline Analyzer v%%VERSION%% · Group RAGE</footer>
<script>
const rows=[...document.querySelectorAll('#tl tr[data-b]')];
const f={b:document.getElementById('fb'),t:document.getElementById('ft'),s:document.getElementById('fs'),x:document.getElementById('fx'),q:document.getElementById('fq')};
function apply(){let n=0;const q=f.q.value.toLowerCase();
rows.forEach(r=>{const ok=(!f.b.value||r.dataset.b===f.b.value)&&(!f.t.value||r.dataset.t===f.t.value)&&(!f.s.value||r.dataset.s===f.s.value)&&(!f.x.value||r.dataset.x.includes(f.x.value))&&(!q||r.dataset.q.includes(q));
r.style.display=ok?'':'none';if(ok)n++;});document.getElementById('cnt').textContent='Showing '+n+' of '+rows.length+' events';}
Object.values(f).forEach(e=>e.addEventListener('input',apply));apply();
</script></body></html>"""
