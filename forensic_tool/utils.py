import hashlib
import os
import re
import shutil
import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, unquote, urlparse

UTC = timezone.utc
_WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


# ---------------------------------------------------------------- timestamps
def _valid(dt):
    return dt if dt and 1995 <= dt.year <= 2100 else None


def webkit_to_dt(value):
    """Chrome/Edge: microseconds since 1601-01-01 UTC."""
    try:
        value = int(value)
        if value <= 0:
            return None
        return _valid(_WEBKIT_EPOCH + timedelta(microseconds=value))
    except (TypeError, ValueError, OverflowError):
        return None


def prtime_to_dt(value):
    """Firefox: microseconds since 1970-01-01 UTC (PRTime)."""
    try:
        value = int(value)
        if value <= 0:
            return None
        return _valid(_UNIX_EPOCH + timedelta(microseconds=value))
    except (TypeError, ValueError, OverflowError):
        return None


def dt_to_webkit(dt):
    d = dt - _WEBKIT_EPOCH
    return (d.days * 86400 + d.seconds) * 1_000_000 + d.microseconds


def dt_to_prtime(dt):
    d = dt - _UNIX_EPOCH
    return (d.days * 86400 + d.seconds) * 1_000_000 + d.microseconds


def make_tz(offset_hours):
    return timezone(timedelta(hours=offset_hours)) if offset_hours else UTC


def tz_label(tz):
    off = tz.utcoffset(None)
    if not off:
        return "UTC"
    total = int(off.total_seconds() // 60)
    sign = "+" if total >= 0 else "-"
    total = abs(total)
    return f"UTC{sign}{total // 60:02d}:{total % 60:02d}"


# ------------------------------------------------------------------- hashing
def hash_file(path):
    sha, md5 = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest(), md5.hexdigest()


# --------------------------------------------------------- safe DB handling
def copy_for_analysis(src, workdir, label):
    """Copy the evidence DB (and its -wal/-shm/-journal files) into a working
    folder. The original evidence is never opened by SQLite, so it is never
    modified and locked (running-browser) databases can still be read."""
    dest_dir = os.path.join(workdir, label)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, os.path.basename(src))
    shutil.copy2(src, dest)
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.exists(src + suffix):
            shutil.copy2(src + suffix, dest + suffix)
    return dest


def open_db(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
    return conn


def table_exists(conn, name):
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


# ------------------------------------------------------------ URL utilities
def get_domain(url):
    try:
        host = urlparse(url).hostname or ""
    except ValueError:
        return ""
    host = host.lower()
    return host[4:] if host.startswith("www.") else host


def domain_matches(domain, target):
    return domain == target or domain.endswith("." + target)


_SEARCH_ENGINES = [
    # (host contains, query parameter, allowed path prefixes)
    ("google.", "q", ("/search",)),
    ("bing.com", "q", ("/search",)),
    ("duckduckgo.com", "q", ("/",)),
    ("search.yahoo.com", "p", ("/search",)),
    ("yandex.", "text", ("/search",)),
    ("baidu.com", "wd", ("/s",)),
    ("ecosia.org", "q", ("/search",)),
    ("search.brave.com", "q", ("/search",)),
    ("youtube.com", "search_query", ("/results",)),
]


def parse_search_term(url):
    """Return the search phrase if the URL is a search-engine results page."""
    try:
        p = urlparse(url)
    except ValueError:
        return ""
    host = (p.hostname or "").lower()
    for needle, param, paths in _SEARCH_ENGINES:
        if needle in host and p.path.startswith(paths):
            vals = parse_qs(p.query).get(param)
            if vals and vals[0].strip():
                return vals[0].strip()
    return ""


def filename_from_path(path):
    return re.split(r"[\\/]", path or "")[-1]


def human_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "unknown"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def file_uri_to_path(uri):
    if uri.startswith("file:///"):
        path = unquote(uri[8:])
        if re.match(r"^[A-Za-z]:", path):
            return path.replace("/", "\\")
        return "/" + path
    return unquote(uri)
