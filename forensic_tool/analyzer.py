"""Rule-based suspicious-activity detection and cross-browser correlation."""
import re
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import timedelta
from urllib.parse import unquote_plus

from .models import Cluster, Flag
from .utils import domain_matches, get_domain

_L, _R = r"(?<![a-z0-9])", r"(?![a-z0-9])"


def _compile(parts):
    return re.compile(_L + "(?:" + "|".join(parts) + ")" + _R, re.I)


# category -> (weight, compiled regex).  Text is normalised first (-,_ -> space)
KEYWORD_RULES = {
    "Hacking / exploitation": (35, _compile([
        r"hack\w*", r"exploit\w*", r"keylogger\w*", r"ransomware", r"malware",
        r"phishing", r"sql\s*injection", r"reverse\s*shell", r"metasploit",
        r"brute\s*force", r"ddos", r"botnet", r"rootkit", r"backdoor\w*",
        r"password\s*(?:cracker|dump\w*|stealer)", r"nmap", r"payload\s*generator"])),
    "Anti-forensics / evidence destruction": (40, _compile([
        r"(?:delete|clear|erase|wipe|remove)\s+(?:\w+\s+){0,3}(?:history|logs?|evidence|traces)",
        r"anti\s*forensics?", r"bleachbit", r"ccleaner", r"secure\s*delet\w*",
        r"cover\s+(?:my\s+|your\s+)?tracks", r"shred\s+files?"])),
    "Data theft / exfiltration": (35, _compile([
        r"steal\w*", r"exfiltrat\w*", r"data\s*(?:leak|breach|dump)",
        r"dump\s+(?:the\s+)?database", r"confidential", r"leak\w*\s+(?:data|documents|files)"])),
    "Anonymity / evasion": (20, _compile([
        r"tor\s*browser", r"dark\s*web", r"darknet", r"\.onion", r"vpn",
        r"anonymous\w*", r"proxy\s*server", r"hide\s+(?:my\s+)?ip"])),
    "Piracy / cracked software": (20, _compile([
        r"keygen", r"warez", r"torrent\w*", r"cracked", r"pirat\w*",
        r"crack(?:ed)?\s+(?:software|version|download)"])),
}

# (domain, category, weight)
SUSPICIOUS_DOMAINS = [
    ("exploit-db.com", "Exploit / hacking resource", 35),
    ("packetstormsecurity.com", "Exploit / hacking resource", 35),
    ("pastebin.com", "Anonymous paste site", 20),
    ("hastebin.com", "Anonymous paste site", 20),
    ("ghostbin.com", "Anonymous paste site", 20),
    ("mega.nz", "File-sharing / possible exfiltration", 25),
    ("anonfiles.com", "File-sharing / possible exfiltration", 25),
    ("transfer.sh", "File-sharing / possible exfiltration", 25),
    ("file.io", "File-sharing / possible exfiltration", 25),
    ("gofile.io", "File-sharing / possible exfiltration", 25),
    ("wetransfer.com", "File-sharing / possible exfiltration", 20),
    ("ngrok.io", "Tunnelling service", 25),
    ("ngrok-free.app", "Tunnelling service", 25),
    ("serveo.net", "Tunnelling service", 25),
    ("temp-mail.org", "Disposable e-mail", 20),
    ("guerrillamail.com", "Disposable e-mail", 20),
    ("10minutemail.com", "Disposable e-mail", 20),
    ("torproject.org", "Anonymity network", 20),
    ("nordvpn.com", "VPN service", 15),
    ("protonvpn.com", "VPN service", 15),
    ("bleachbit.org", "Anti-forensics tool", 30),
    ("ccleaner.com", "Anti-forensics tool", 30),
]
SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".onion")

EXECUTABLE_EXT = {".exe": 40, ".msi": 40, ".bat": 40, ".cmd": 40, ".ps1": 40,
                  ".vbs": 40, ".scr": 40, ".jar": 35, ".apk": 35, ".dll": 35,
                  ".sh": 30, ".js": 25, ".iso": 20, ".dmg": 20}
ARCHIVE_EXT = {".zip": 10, ".rar": 10, ".7z": 10}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|mp4|mp3)\.(exe|scr|bat|cmd|vbs|js|com)$", re.I)
IP_HOST = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
MALWARE_FILENAME = re.compile(
    r"(?<![a-z0-9])(?:trojan|virus|worm|spyware|stealer|ransomware|rootkit|botnet|backdoor)(?![a-z])", re.I)
EICAR = re.compile(r"eicar", re.I)
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _norm(text):
    return re.sub(r"[_\-+]", " ", unquote_plus(text or ""))


# ------------------------------------------------------------ event scoring
def _is_local(domain):
    return domain in LOCAL_HOSTS or domain.endswith((".local", ".localhost", ".lan"))


def score_event(ev, tz, off_hours=(0, 5)):
    flags = []

    # insecure website (plain HTTP) -------------------------------------------
    if (ev.etype == "VISIT" and ev.url.lower().startswith("http://")
            and not _is_local(ev.domain) and not ev.extra.get("https_upgrade")):
        flags.append(Flag("HTTP_VISIT",
                          f"INSECURE website visited over HTTP (no encryption): {ev.domain}", 15))

    # keywords --------------------------------------------------------------
    if ev.etype == "SEARCH":
        text, mult = ev.search_term, 1.0
    elif ev.etype == "DOWNLOAD":
        text, mult = f"{ev.extra.get('filename', '')} {ev.title}", 0.9
    else:
        text, mult = f"{ev.url} {ev.title}", 0.6
    text = _norm(text)
    for category, (weight, rx) in KEYWORD_RULES.items():
        m = rx.search(text)
        if m:
            flags.append(Flag("KEYWORD", f"{category}: matched \"{m.group(0).strip()}\"",
                              round(weight * mult)))

    # domains ---------------------------------------------------------------
    domain = ev.domain
    for dom, category, weight in SUSPICIOUS_DOMAINS:
        if domain_matches(domain, dom):
            flags.append(Flag("DOMAIN", f"{category}: {dom}", weight))
            break
    if domain.endswith(SUSPICIOUS_TLDS) and ev.etype in ("DOWNLOAD", "VISIT"):
        flags.append(Flag("TLD", f"Low-reputation top-level domain ({domain})",
                          20 if ev.etype == "DOWNLOAD" else 10))

    # downloads -------------------------------------------------------------
    if ev.etype == "DOWNLOAD":
        fname = (ev.extra.get("filename") or "").lower()
        ext = "." + fname.rsplit(".", 1)[-1] if "." in fname else ""
        if DOUBLE_EXT.search(fname):
            flags.append(Flag("DOUBLE_EXT", f"Double extension disguise: {fname}", 30))
        if ext in EXECUTABLE_EXT:
            flags.append(Flag("EXECUTABLE", f"Executable / script download ({ext})",
                              EXECUTABLE_EXT[ext]))
        elif ext in ARCHIVE_EXT:
            flags.append(Flag("ARCHIVE", f"Archive download ({ext})", ARCHIVE_EXT[ext]))
        if IP_HOST.match(domain):
            flags.append(Flag("RAW_IP", f"Downloaded from raw IP address {domain}", 25))
        if ev.url.lower().startswith("http://"):
            flags.append(Flag("INSECURE", "Downloaded over unencrypted HTTP", 10))
        verdict = ev.extra.get("verdict", "")
        danger = ev.extra.get("danger", "")
        if verdict == "malware":
            flags.append(Flag("VIRUS", f"VIRUS / MALWARE DETECTED: {danger}", 70))
        elif verdict in ("dangerous", "unwanted"):
            flags.append(Flag("BROWSER_DANGER",
                              f"Browser flagged file as dangerous: {danger}",
                              45 if verdict == "dangerous" else 35))
        elif verdict == "uncommon":
            flags.append(Flag("BROWSER_DANGER", f"Browser warning: {danger}", 15))
        has_virus = any(f.code == "VIRUS" for f in flags)
        if (EICAR.search(fname) or domain_matches(domain, "eicar.org")) and not has_virus:
            flags.append(Flag("VIRUS", "VIRUS TEST FILE (EICAR standard antivirus test signature)", 70))
        elif MALWARE_FILENAME.search(_norm(fname)):
            flags.append(Flag("MALWARE_NAME", "File name indicates malware (trojan/virus/stealer...)", 40))
    elif ev.etype == "VISIT" and IP_HOST.match(domain):
        flags.append(Flag("RAW_IP", f"Visit to raw IP address {domain}", 15))

    ev.flags = flags
    ev.base_score = min(100, sum(f.weight for f in flags))
    ev.score = ev.base_score


def finalize_event_scores(events, tz, off_hours=(0, 5)):
    """Second pass after correlation bonuses: off-hours uplift + cap."""
    for ev in events:
        if ev.score > 0:
            hour = ev.timestamp.astimezone(tz).hour
            if off_hours[0] <= hour < off_hours[1]:
                ev.flags.append(Flag("OFF_HOURS",
                                     f"Activity at unusual hour ({hour:02d}:00 local)", 8))
                ev.score += 8
        ev.score = min(100, ev.score)


# ------------------------------------------------------------- correlation
def correlate_chains(events, window):
    """Search/visit of suspicious content followed by a download = chain."""
    for i, ev in enumerate(events):
        if ev.etype != "DOWNLOAD":
            continue
        for j in range(i - 1, -1, -1):
            prev = events[j]
            gap = ev.timestamp - prev.timestamp
            if gap > window:
                break
            if prev.etype in ("SEARCH", "VISIT") and prev.base_score >= 30:
                minutes = max(1, int(gap.total_seconds() // 60))
                what = (f"search \"{prev.search_term}\"" if prev.etype == "SEARCH"
                        else f"visit to {prev.domain}")
                ev.flags.append(Flag(
                    "CHAIN",
                    f"Download follows suspicious {what} by {minutes} min "
                    f"({prev.browser})"
                    + (" - cross-browser" if prev.browser != ev.browser else ""), 25))
                ev.score += 25
                break


def build_clusters(events, window, min_flagged_score=20):
    clusters, current = [], []
    for ev in events:
        if current and ev.timestamp - current[-1].timestamp > window:
            clusters.append(current)
            current = []
        current.append(ev)
    if current:
        clusters.append(current)

    result = []
    for cid, evs in enumerate(clusters, 1):
        for e in evs:
            e.cluster_id = cid
        flagged = [e for e in evs if e.score >= min_flagged_score]
        if not flagged:
            continue
        top = max(e.score for e in evs)
        score = top + min(25, 5 * (len(flagged) - 1))
        patterns = []

        browsers_flagged = {e.browser for e in flagged}
        if len(browsers_flagged) >= 2:
            score += 15
            patterns.append("Suspicious activity spans multiple browsers ("
                            + ", ".join(sorted(browsers_flagged))
                            + ") - possible browser-switching / evasion")
        if any(f.code == "CHAIN" for e in evs for f in e.flags):
            score += 10
            patterns.append("Search/visit -> download chain (user looked for a tool and fetched it)")
        cats = {f.code for e in flagged for f in e.flags}
        if any("Anti-forensics" in f.description for e in flagged for f in e.flags):
            patterns.append("Evidence-destruction / history-cleaning behaviour")
        if any("exfiltration" in f.description for e in flagged for f in e.flags):
            patterns.append("File-sharing / possible data exfiltration")
        if "VIRUS" in cats:
            patterns.append("VIRUS / malware-flagged file downloaded")
        if "EXECUTABLE" in cats or "DOUBLE_EXT" in cats:
            patterns.append("Executable or disguised file downloaded")
        if "OFF_HOURS" in cats:
            patterns.append("Activity during unusual hours")

        score = min(100, score)
        if len(flagged) >= 2 or score >= 60:
            result.append(Cluster(cid, evs, score, patterns))
    return result


def write_narrative(cluster, tz):
    evs = cluster.events
    n = Counter(e.etype for e in evs)
    fl = [e for e in evs if e.score >= 20]
    nf = Counter(e.etype for e in fl)
    t0 = cluster.start.astimezone(tz).strftime("%H:%M")
    t1 = cluster.end.astimezone(tz).strftime("%H:%M")
    day = cluster.start.astimezone(tz).strftime("%d %b %Y")
    cluster.narrative = (
        f"On {day} between {t0} and {t1} the user generated {len(evs)} events "
        f"({n.get('SEARCH', 0)} searches, {n.get('VISIT', 0)} page visits, "
        f"{n.get('DOWNLOAD', 0)} downloads) across {', '.join(cluster.browsers)}. "
        f"{len(fl)} of them were flagged "
        f"({nf.get('SEARCH', 0)} searches, {nf.get('VISIT', 0)} visits, "
        f"{nf.get('DOWNLOAD', 0)} downloads).")


def mark_https_upgrades(events, seconds=5):
    """An http:// visit immediately followed by an https:// visit of the same site is
    just the browser upgrading the connection - do not report it as insecure."""
    https = {}
    for ev in events:                       # events are sorted by time
        if ev.url.lower().startswith("https://"):
            https.setdefault(ev.domain, []).append(ev.timestamp)
    for ev in events:
        if ev.etype == "VISIT" and ev.url.lower().startswith("http://"):
            times = https.get(ev.domain, [])
            lo = bisect_left(times, ev.timestamp)
            hi = bisect_right(times, ev.timestamp + timedelta(seconds=seconds))
            if hi > lo:
                ev.extra["https_upgrade"] = True


def analyze(events, tz, window_minutes=10, chain_minutes=15):
    events.sort(key=lambda e: (e.timestamp, e.browser))
    mark_https_upgrades(events)
    for ev in events:
        score_event(ev, tz)
    correlate_chains(events, timedelta(minutes=chain_minutes))
    finalize_event_scores(events, tz)
    clusters = build_clusters(events, timedelta(minutes=window_minutes))
    # cluster score should reflect final event scores (after chain/off-hours)
    for c in clusters:
        write_narrative(c, tz)
    clusters.sort(key=lambda c: -c.score)
    return clusters
