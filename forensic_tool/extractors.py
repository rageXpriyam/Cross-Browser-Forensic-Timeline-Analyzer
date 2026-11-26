"""Artifact extractors for Chromium-based browsers (Chrome, Edge) and Firefox."""
import glob
import json
import os
import platform

from .models import Event
from .utils import (copy_for_analysis, file_uri_to_path, filename_from_path,
                    open_db, parse_search_term, prtime_to_dt, table_exists,
                    webkit_to_dt)

# Chromium download state / danger codes
CHROMIUM_DL_STATE = {0: "In progress", 1: "Complete", 2: "Cancelled",
                     3: "Interrupted", 4: "Interrupted"}
FIREFOX_DL_STATE = {0: "In progress", 1: "Complete", 2: "Failed", 3: "Cancelled",
                    4: "Paused", 5: "Queued", 6: "Blocked (parental)", 7: "Scanning",
                    8: "Blocked (virus detected)", 9: "Blocked (policy)"}

# Chromium download danger_type -> (verdict, explanation)
CHROMIUM_DANGER = {
    1: ("dangerous", "Dangerous file type"),
    2: ("malware", "Malicious URL (Safe Browsing)"),
    3: ("malware", "Dangerous content - malware detected"),
    4: ("dangerous", "Possibly dangerous content"),
    5: ("uncommon", "Uncommon file"),
    6: ("dangerous", "User kept a file flagged as dangerous"),
    7: ("malware", "Dangerous host (known malware source)"),
    8: ("unwanted", "Potentially unwanted software"),
    16: ("malware", "Deep scan found dangerous file"),
    19: ("dangerous", "Account-compromise warning"),
}
# Chromium interrupt_reason values that matter for forensics
CHROMIUM_INTERRUPT = {
    7: ("malware", "File reported as VIRUS INFECTED"),
    11: ("dangerous", "File blocked"),
    12: ("dangerous", "Security check failed"),
}
FIREFOX_VERDICT = {"malware": ("malware", "Firefox reputation check: Malware"),
                   "potentiallyunwanted": ("unwanted", "Firefox reputation check: Potentially unwanted"),
                   "uncommon": ("uncommon", "Firefox reputation check: Uncommon file")}
_RANK = {"": 0, "uncommon": 1, "unwanted": 2, "dangerous": 3, "malware": 4}


def _combine(findings):
    """findings: list of (verdict, text) -> (worst verdict, joined text)."""
    findings = [f for f in findings if f]
    if not findings:
        return "", ""
    worst = max(findings, key=lambda f: _RANK[f[0]])[0]
    return worst, "; ".join(dict.fromkeys(t for _, t in findings))

# Chromium transitions that are page-internal noise (sub-frames)
_SKIP_TRANSITIONS = {3, 4}


# ================================================================ Chromium
def extract_chromium(db_path, browser, workdir):
    """Return (events, warnings) for a Chrome / Edge 'History' database."""
    warnings, events = [], []
    work = copy_for_analysis(db_path, workdir, browser.lower())
    conn = open_db(work)
    try:
        if not table_exists(conn, "urls"):
            return [], [f"{browser}: no 'urls' table - not a Chromium History DB"]

        # search terms recorded by the browser's omnibox / default engine
        terms = {}
        if table_exists(conn, "keyword_search_terms"):
            for r in conn.execute("SELECT url_id, term FROM keyword_search_terms"):
                terms[r["url_id"]] = r["term"]

        # ---- visits + searches
        if table_exists(conn, "visits"):
            q = ("SELECT v.visit_time, v.transition, v.url AS url_id, u.url, u.title "
                 "FROM visits v JOIN urls u ON u.id = v.url")
            for r in conn.execute(q):
                ts = webkit_to_dt(r["visit_time"])
                core = (r["transition"] or 0) & 0xFF
                if not ts or core in _SKIP_TRANSITIONS:
                    continue
                term = terms.get(r["url_id"]) or parse_search_term(r["url"] or "")
                events.append(Event(
                    timestamp=ts, browser=browser,
                    etype="SEARCH" if term else "VISIT",
                    url=r["url"] or "", title=r["title"] or "",
                    search_term=term or "", source_file=db_path,
                    extra={"transition": core}))
        else:
            warnings.append(f"{browser}: 'visits' table missing, using last_visit_time only")
            for r in conn.execute("SELECT id, url, title, last_visit_time FROM urls"):
                ts = webkit_to_dt(r["last_visit_time"])
                if ts:
                    term = terms.get(r["id"]) or parse_search_term(r["url"] or "")
                    events.append(Event(ts, browser, "SEARCH" if term else "VISIT",
                                        r["url"] or "", r["title"] or "", term or "",
                                        source_file=db_path))

        # ---- downloads
        if table_exists(conn, "downloads"):
            chains = {}
            if table_exists(conn, "downloads_url_chains"):
                for r in conn.execute("SELECT id, chain_index, url FROM downloads_url_chains "
                                      "ORDER BY id, chain_index"):
                    chains.setdefault(r["id"], []).append(r["url"])
            for row in conn.execute("SELECT * FROM downloads"):
                d = dict(row)
                ts = webkit_to_dt(d.get("start_time"))
                if not ts:
                    continue
                source = (chains.get(d["id"]) or [d.get("tab_url") or ""])[-1]
                target = d.get("target_path") or d.get("current_path") or ""
                interrupt = d.get("interrupt_reason") or 0
                verdict, danger = _combine([CHROMIUM_DANGER.get(d.get("danger_type") or 0),
                                            CHROMIUM_INTERRUPT.get(interrupt)])
                state = CHROMIUM_DL_STATE.get(d.get("state"), str(d.get("state")))
                if interrupt == 7:
                    state = "Blocked (virus detected)"
                events.append(Event(
                    timestamp=ts, browser=browser, etype="DOWNLOAD",
                    url=source, title="", source_file=db_path,
                    extra={
                        "filename": filename_from_path(target),
                        "target_path": target,
                        "size": d.get("total_bytes") or d.get("received_bytes") or 0,
                        "state": state, "danger": danger, "verdict": verdict,
                        "mime": d.get("mime_type") or "",
                        "referrer": d.get("referrer") or d.get("tab_url") or "",
                        "end_time": webkit_to_dt(d.get("end_time")),
                    }))
        else:
            warnings.append(f"{browser}: 'downloads' table missing")
    finally:
        conn.close()
    return events, warnings


# ================================================================= Firefox
def extract_firefox(db_path, browser, workdir):
    """Return (events, warnings) for a Firefox 'places.sqlite' database."""
    warnings, events = [], []
    work = copy_for_analysis(db_path, workdir, browser.lower())
    conn = open_db(work)
    try:
        if not (table_exists(conn, "moz_places") and table_exists(conn, "moz_historyvisits")):
            return [], [f"{browser}: moz_places/moz_historyvisits missing - not a Firefox DB"]

        # ---- downloads (stored as annotations on the source URL)
        downloads = []
        if table_exists(conn, "moz_annotations") and table_exists(conn, "moz_anno_attributes"):
            q = ("SELECT a.place_id, a.dateAdded, a.content, n.name, p.url, p.title "
                 "FROM moz_annotations a "
                 "JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id "
                 "JOIN moz_places p ON p.id = a.place_id "
                 "WHERE n.name LIKE 'downloads/%'")
            grouped = {}
            for r in conn.execute(q):
                g = grouped.setdefault(r["place_id"], {"url": r["url"], "title": r["title"],
                                                      "date": r["dateAdded"]})
                if r["name"] == "downloads/destinationFileURI":
                    g["dest"] = r["content"] or ""
                    g["date"] = r["dateAdded"] or g["date"]
                elif r["name"] == "downloads/metaData":
                    try:
                        g["meta"] = json.loads(r["content"] or "{}")
                    except ValueError:
                        g["meta"] = {}
            downloads = list(grouped.values())
        for g in downloads:
            ts = prtime_to_dt(g.get("date"))
            if not ts:
                continue
            meta = g.get("meta", {})
            dest = file_uri_to_path(g.get("dest", ""))
            fx_state = meta.get("state")
            found = [FIREFOX_VERDICT.get(str(meta.get("reputationCheckVerdict", "")).lower())]
            if fx_state == 8:
                found.append(("malware", "Antivirus marked the download as infected"))
            elif fx_state in (6, 9):
                found.append(("dangerous", "Download blocked by Firefox"))
            verdict, danger = _combine(found)
            end = None
            if meta.get("endTime"):
                end = prtime_to_dt(int(meta["endTime"]) * 1000)
            events.append(Event(
                timestamp=ts, browser=browser, etype="DOWNLOAD",
                url=g.get("url") or "", title=g.get("title") or "", source_file=db_path,
                extra={"filename": filename_from_path(dest), "target_path": dest,
                       "size": meta.get("fileSize", 0),
                       "state": FIREFOX_DL_STATE.get(fx_state, "Unknown"),
                       "danger": danger, "verdict": verdict,
                       "mime": "", "referrer": "", "end_time": end}))

        # ---- visits + searches
        q = ("SELECT h.visit_date, h.visit_type, p.url, p.title "
             "FROM moz_historyvisits h JOIN moz_places p ON p.id = h.place_id")
        for r in conn.execute(q):
            ts = prtime_to_dt(r["visit_date"])
            vt = r["visit_type"] or 0
            if not ts or vt in (4, 8):          # embedded / framed link = noise
                continue
            if vt == 7:                          # download visit
                if downloads:                    # already captured via annotations
                    continue
                events.append(Event(ts, browser, "DOWNLOAD", r["url"] or "", r["title"] or "",
                                    source_file=db_path,
                                    extra={"filename": filename_from_path(r["url"] or ""),
                                           "state": "Unknown", "size": 0}))
                continue
            term = parse_search_term(r["url"] or "")
            events.append(Event(
                timestamp=ts, browser=browser,
                etype="SEARCH" if term else "VISIT",
                url=r["url"] or "", title=r["title"] or "", search_term=term,
                source_file=db_path, extra={"transition": vt}))
    finally:
        conn.close()
    return events, warnings


# ================================================== evidence discovery helpers
def resolve_db_path(path, kind):
    """Accept a DB file or a profile folder and return the DB file path."""
    if os.path.isfile(path):
        return path
    names = ["History"] if kind == "chromium" else ["places.sqlite"]
    for n in names:
        for cand in (os.path.join(path, n), os.path.join(path, "Default", n)):
            if os.path.isfile(cand):
                return cand
    if kind == "firefox":
        hits = glob.glob(os.path.join(path, "*", "places.sqlite"))
        if hits:
            return hits[0]
    raise FileNotFoundError(f"Could not find a {names[0]} database in: {path}")


def discover_local_profiles():
    """Find Chrome / Edge / Firefox databases of the current user."""
    system = platform.system()
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA", os.path.join(home, "AppData", "Local"))
    roaming = os.environ.get("APPDATA", os.path.join(home, "AppData", "Roaming"))

    if system == "Windows":
        chrome = os.path.join(local, "Google", "Chrome", "User Data")
        edge = os.path.join(local, "Microsoft", "Edge", "User Data")
        firefox = os.path.join(roaming, "Mozilla", "Firefox", "Profiles")
    elif system == "Darwin":
        base = os.path.join(home, "Library", "Application Support")
        chrome = os.path.join(base, "Google", "Chrome")
        edge = os.path.join(base, "Microsoft Edge")
        firefox = os.path.join(base, "Firefox", "Profiles")
    else:
        chrome = os.path.join(home, ".config", "google-chrome")
        edge = os.path.join(home, ".config", "microsoft-edge")
        firefox = os.path.join(home, ".mozilla", "firefox")

    found = []
    for browser, base in (("Chrome", chrome), ("Edge", edge)):
        for prof in ("Default", "Profile *"):
            for hit in glob.glob(os.path.join(base, prof, "History")):
                found.append((browser, hit))
    for hit in glob.glob(os.path.join(firefox, "*", "places.sqlite")):
        found.append(("Firefox", hit))
    # Firefox snap/flatpak locations on Linux
    if system == "Linux":
        for extra in (os.path.join(home, "snap", "firefox", "common", ".mozilla", "firefox"),
                      os.path.join(home, ".var", "app", "org.mozilla.firefox", ".mozilla", "firefox")):
            for hit in glob.glob(os.path.join(extra, "*", "places.sqlite")):
                found.append(("Firefox", hit))
    return found


def extract_browser(browser, db_path, workdir):
    if browser.lower() == "firefox":
        return extract_firefox(db_path, browser, workdir)
    return extract_chromium(db_path, browser, workdir)
