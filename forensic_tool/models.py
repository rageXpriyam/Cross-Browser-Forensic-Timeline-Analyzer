from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from .utils import get_domain


@dataclass
class Flag:
    code: str
    description: str
    weight: int


@dataclass
class Event:
    timestamp: datetime            # always timezone-aware UTC
    browser: str                   # Chrome / Edge / Firefox
    etype: str                     # VISIT / SEARCH / DOWNLOAD
    url: str = ""
    title: str = ""
    search_term: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)
    source_file: str = ""
    flags: List[Flag] = field(default_factory=list)
    base_score: int = 0
    score: int = 0
    cluster_id: Optional[int] = None

    @property
    def domain(self) -> str:
        return get_domain(self.url)

    @property
    def severity(self) -> str:
        return severity_of(self.score)

    @property
    def is_virus(self) -> bool:
        return self.etype == "DOWNLOAD" and any(f.code == "VIRUS" for f in self.flags)

    @property
    def is_malicious_download(self) -> bool:
        return self.etype == "DOWNLOAD" and any(
            f.code in ("VIRUS", "BROWSER_DANGER", "MALWARE_NAME") for f in self.flags)

    @property
    def is_http_visit(self) -> bool:
        return any(f.code == "HTTP_VISIT" for f in self.flags)

    @property
    def is_insecure(self) -> bool:
        """Visited a site over plain HTTP, or downloaded a file over plain HTTP."""
        return any(f.code in ("HTTP_VISIT", "INSECURE") for f in self.flags)

    def summary(self) -> str:
        if self.etype == "SEARCH":
            return f"Searched for \"{self.search_term}\""
        if self.etype == "DOWNLOAD":
            return f"Downloaded {self.extra.get('filename') or self.url}"
        return self.title or self.url


@dataclass
class EvidenceFile:
    browser: str
    path: str
    size: int = 0
    sha256: str = ""
    md5: str = ""
    sha256_after: str = ""
    events: int = 0
    note: str = ""

    @property
    def verified(self) -> bool:
        return bool(self.sha256) and self.sha256 == self.sha256_after


@dataclass
class Cluster:
    cid: int
    events: List[Event]
    score: int = 0
    patterns: List[str] = field(default_factory=list)
    narrative: str = ""

    @property
    def start(self):
        return self.events[0].timestamp

    @property
    def end(self):
        return self.events[-1].timestamp

    @property
    def browsers(self):
        return sorted({e.browser for e in self.events})

    @property
    def severity(self) -> str:
        return severity_of(self.score)


def severity_of(score: int) -> str:
    if score >= 60:
        return "High"
    if score >= 30:
        return "Medium"
    if score >= 10:
        return "Low"
    return "Info"
