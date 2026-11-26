"""Builds realistic sample Chrome / Edge / Firefox databases (real schemas) so the
tool can be demonstrated without touching anyone's real browsing history."""
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from urllib.parse import quote_plus

from .utils import dt_to_prtime, dt_to_webkit

UTC = timezone.utc
DAY = datetime(2026, 10, 27, tzinfo=UTC)

CHROMIUM_SCHEMA = """
CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT, url LONGVARCHAR, title LONGVARCHAR,
  visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
  last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER NOT NULL, visit_time INTEGER NOT NULL,
  from_visit INTEGER, transition INTEGER DEFAULT 0 NOT NULL, segment_id INTEGER,
  visit_duration INTEGER DEFAULT 0 NOT NULL);
CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
  term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL);
CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL,
  target_path LONGVARCHAR NOT NULL, start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL,
  total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL,
  interrupt_reason INTEGER NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL,
  last_access_time INTEGER NOT NULL, transient INTEGER NOT NULL, referrer VARCHAR NOT NULL,
  site_url VARCHAR NOT NULL, tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL,
  mime_type VARCHAR(255) NOT NULL, original_mime_type VARCHAR(255) NOT NULL);
CREATE TABLE downloads_url_chains(id INTEGER NOT NULL, chain_index INTEGER NOT NULL,
  url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));
"""

FIREFOX_SCHEMA = """
CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
  rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL,
  typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL,
  last_visit_date INTEGER, guid TEXT);
CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER,
  visit_date INTEGER, visit_type INTEGER, session INTEGER);
CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name VARCHAR(32) UNIQUE NOT NULL);
CREATE TABLE moz_annotations(id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL,
  anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0,
  expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0,
  lastModified INTEGER DEFAULT 0);
"""


def at(hh, mm, ss=0):
    return DAY + timedelta(hours=hh, minutes=mm, seconds=ss)


def google(q):
    return "https://www.google.com/search?q=" + quote_plus(q)


def bing(q):
    return "https://www.bing.com/search?q=" + quote_plus(q)


def ddg(q):
    return "https://duckduckgo.com/?q=" + quote_plus(q)


class ChromiumWriter:
    def __init__(self, path):
        if os.path.exists(path):
            os.remove(path)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(CHROMIUM_SCHEMA)
        self.urls, self.dl_id = {}, 0

    def visit(self, when, url, title, transition=1, term=None):
        wk = dt_to_webkit(when)
        if url not in self.urls:
            cur = self.conn.execute(
                "INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES(?,?,?,?)",
                (url, title, 1, wk))
            self.urls[url] = cur.lastrowid
            if term:
                self.conn.execute("INSERT INTO keyword_search_terms VALUES(2,?,?,?)",
                                  (cur.lastrowid, term, term.lower()))
        self.conn.execute("INSERT INTO visits(url,visit_time,transition) VALUES(?,?,?)",
                          (self.urls[url], wk, transition))

    def download(self, when, url, path, size, danger=0, state=1, mime="application/octet-stream",
                 interrupt=0):
        self.dl_id += 1
        wk = dt_to_webkit(when)
        end = dt_to_webkit(when + timedelta(seconds=40))
        self.conn.execute(
            "INSERT INTO downloads VALUES(?,?,?,?,?,?,?,?,?,?,?,0,?,0,?,?,?,?,?,?)",
            (self.dl_id, f"guid-{self.dl_id}", path, path, wk, size, size, state, danger, interrupt,
             end, end, url, url, url, "", mime, mime))
        self.conn.execute("INSERT INTO downloads_url_chains VALUES(?,0,?)", (self.dl_id, url))

    def close(self):
        self.conn.commit()
        self.conn.close()


class FirefoxWriter:
    def __init__(self, path):
        if os.path.exists(path):
            os.remove(path)
        self.conn = sqlite3.connect(path)
        self.conn.executescript(FIREFOX_SCHEMA)
        self.conn.execute("INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI')")
        self.conn.execute("INSERT INTO moz_anno_attributes VALUES(2,'downloads/metaData')")
        self.places = {}

    def _place(self, url, title, when):
        if url not in self.places:
            cur = self.conn.execute(
                "INSERT INTO moz_places(url,title,visit_count,last_visit_date,guid) VALUES(?,?,?,?,?)",
                (url, title, 1, dt_to_prtime(when), f"g{len(self.places)}"))
            self.places[url] = cur.lastrowid
        return self.places[url]

    def visit(self, when, url, title, vtype=2):
        pid = self._place(url, title, when)
        self.conn.execute(
            "INSERT INTO moz_historyvisits(place_id,visit_date,visit_type) VALUES(?,?,?)",
            (pid, dt_to_prtime(when), vtype))

    def download(self, when, url, title, dest_uri, size, state=1, verdict=""):
        pid = self._place(url, title, when)
        self.conn.execute(
            "INSERT INTO moz_historyvisits(place_id,visit_date,visit_type) VALUES(?,?,7)",
            (pid, dt_to_prtime(when)))
        ms = int((when + timedelta(seconds=30)).timestamp() * 1000)
        self.conn.execute(
            "INSERT INTO moz_annotations(place_id,anno_attribute_id,content,dateAdded) VALUES(?,?,?,?)",
            (pid, 1, dest_uri, dt_to_prtime(when)))
        self.conn.execute(
            "INSERT INTO moz_annotations(place_id,anno_attribute_id,content,dateAdded) VALUES(?,?,?,?)",
            (pid, 2, json.dumps({"state": state, "endTime": ms, "fileSize": size,
                                 **({"reputationCheckVerdict": verdict} if verdict else {})}),
             dt_to_prtime(when)))

    def close(self):
        self.conn.commit()
        self.conn.close()


def build_demo(base_dir):
    """Create demo evidence and return [(browser, db_path), ...]."""
    paths = {}
    for name in ("Chrome", "Edge", "Firefox"):
        os.makedirs(os.path.join(base_dir, name), exist_ok=True)
    cp = os.path.join(base_dir, "Chrome", "History")
    ep = os.path.join(base_dir, "Edge", "History")
    fp = os.path.join(base_dir, "Firefox", "places.sqlite")

    # ------------------------------------------------------------- Chrome
    c = ChromiumWriter(cp)
    c.visit(at(9, 2), "https://mail.google.com/mail/u/0/", "Inbox - Gmail")
    c.visit(at(9, 10), google("python sqlite3 tutorial"), "python sqlite3 tutorial - Google Search",
            transition=7, term="python sqlite3 tutorial")
    c.visit(at(9, 12), "https://docs.python.org/3/library/sqlite3.html", "sqlite3 - Python docs", 0)
    c.visit(at(9, 40), "https://stackoverflow.com/questions/1234/sqlite-python", "Stack Overflow", 0)
    c.visit(at(11, 5), "https://www.youtube.com/watch?v=abc123", "Lo-fi study music - YouTube")
    c.visit(at(11, 30), "http://testphp.vulnweb.com/login.php", "login page", 0)       # HTTP site
    c.visit(at(14, 29, 58), "http://github.com/", "Redirecting...", 0)                  # upgraded -> not flagged
    c.visit(at(14, 30), "https://github.com/", "GitHub")
    c.visit(at(14, 35), "https://www.coursera.org/learn/digital-forensics", "Digital Forensics - Coursera")
    # --- suspicious late-night session
    c.visit(at(1, 5), google("how to hack wifi password"), "how to hack wifi password - Google Search",
            transition=7, term="how to hack wifi password")
    c.visit(at(1, 7, 30), "https://www.exploit-db.com/exploits/51234", "Exploit Database - Remote Code Execution", 0)
    c.visit(at(1, 9), google("keylogger download free"), "keylogger download free - Google Search",
            transition=7, term="keylogger download free")
    c.visit(at(1, 11), "http://185.220.101.45/files/", "Index of /files", 0)
    c.download(at(1, 12), "http://185.220.101.45/files/keylogger_pro_setup.exe",
               "C:\\Users\\suspect\\Downloads\\keylogger_pro_setup.exe", 4_820_113, danger=1,
               mime="application/x-msdownload")
    # virus / malware downloads (browser Safe-Browsing / antivirus verdicts)
    c.download(at(1, 20), "https://secure.eicar.org/eicar_com.zip",
               "C:\\Users\\suspect\\Downloads\\eicar_com.zip", 184, danger=3, state=3, interrupt=7,
               mime="application/zip")
    c.download(at(1, 22), "http://warez-hub.top/dl/photoshop_crack_keygen.exe",
               "C:\\Users\\suspect\\Downloads\\photoshop_crack_keygen.exe", 7_650_004, danger=3,
               mime="application/x-msdownload")
    c.visit(at(1, 47), google("how to clear windows event logs"), "how to clear windows event logs - Google Search",
            transition=7, term="how to clear windows event logs")
    c.visit(at(18, 20), "https://www.youtube.com/watch?v=xyz789", "Cooking pasta - YouTube")
    c.close()

    # --------------------------------------------------------------- Edge
    e = ChromiumWriter(ep)
    e.visit(at(8, 45), "https://www.bbc.com/news", "BBC News")
    e.visit(at(10, 15), bing("digital forensics tools open source"),
            "digital forensics tools open source - Bing", transition=7,
            term="digital forensics tools open source")
    e.visit(at(10, 18), "https://www.sans.org/digital-forensics-incident-response/", "SANS DFIR", 0)
    e.visit(at(16, 0), "https://www.office.com/", "Microsoft 365")
    e.visit(at(16, 20), "http://old-college-portal.example.org/student/login", "College Portal - Login", 0)
    # --- suspicious
    e.visit(at(1, 26), "https://pastebin.com/raw/Xk29sLpQ", "Untitled - Pastebin.com")
    e.visit(at(1, 29), bing("how to delete browsing history permanently"),
            "how to delete browsing history permanently - Bing", transition=7,
            term="how to delete browsing history permanently")
    e.visit(at(1, 31), "https://www.bleachbit.org/download", "Download BleachBit", 0)
    e.download(at(1, 33), "https://download.bleachbit.org/BleachBit-4.6.0-setup.exe",
               "C:\\Users\\suspect\\Downloads\\BleachBit-4.6.0-setup.exe", 12_300_555,
               mime="application/x-msdownload")
    e.visit(at(1, 38), "https://www.google.com/search?q=" + quote_plus("what is dns"), "what is dns", 0,
            term="what is dns")
    e.close()

    # ------------------------------------------------------------ Firefox
    f = FirefoxWriter(fp)
    f.visit(at(9, 55), "https://en.wikipedia.org/wiki/Digital_forensics", "Digital forensics - Wikipedia")
    f.visit(at(13, 10), "https://www.reddit.com/r/learnpython/", "r/learnpython - Reddit")
    f.visit(at(13, 22), "https://github.com/sleuthkit/autopsy", "sleuthkit/autopsy - GitHub")
    f.visit(at(13, 40), "http://neverssl.com/", "NeverSSL - Connecting...")
    # --- suspicious
    f.visit(at(1, 15), ddg("tor browser download"), "tor browser download at DuckDuckGo")
    f.visit(at(1, 16), "https://www.torproject.org/download/", "Download Tor Browser")
    f.download(at(1, 18), "https://dist.torproject.org/torbrowser/tor-browser-windows-x86_64-portable.exe",
               "Download Tor Browser", "file:///C:/Users/suspect/Downloads/tor-browser-setup.exe", 98_400_221)
    f.visit(at(1, 36), "https://mega.nz/start", "MEGA - Secure Cloud Storage")
    f.visit(at(1, 40), ddg("send confidential employee data anonymously"),
            "send confidential employee data anonymously at DuckDuckGo")
    f.download(at(1, 44), "http://free-files.xyz/dl/invoice_october.pdf.exe",
               "Free Files", "file:///C:/Users/suspect/Downloads/invoice_october.pdf.exe", 703_488,
               verdict="Malware")
    f.visit(at(19, 30), "https://en.wikipedia.org/wiki/Cricket", "Cricket - Wikipedia")
    f.close()

    return [("Chrome", cp), ("Edge", ep), ("Firefox", fp)]
