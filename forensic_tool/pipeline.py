import os
import tempfile

from .analyzer import analyze
from .extractors import extract_browser
from .models import EvidenceFile
from .utils import hash_file


def run_analysis(sources, tz, window=10, chain=15, log=print):
    """sources: list of (browser, db_path). Returns events, clusters, evidence, warnings."""
    events, evidence, warnings = [], [], []
    with tempfile.TemporaryDirectory(prefix="rage_forensics_") as workdir:
        for browser, path in sources:
            ev = EvidenceFile(browser=browser, path=os.path.abspath(path))
            try:
                ev.size = os.path.getsize(path)
                ev.sha256, ev.md5 = hash_file(path)
                found, warns = extract_browser(browser, path, workdir)
                ev.sha256_after, _ = hash_file(path)
                ev.events = len(found)
                events.extend(found)
                warnings.extend(warns)
                log(f"  [+] {browser:8s} {len(found):5d} artifacts  <- {path}")
            except Exception as exc:                      # keep going with other browsers
                warnings.append(f"{browser}: failed to read {path}: {exc}")
                ev.note = str(exc)
                log(f"  [!] {browser:8s} FAILED: {exc}")
            evidence.append(ev)
    clusters = analyze(events, tz, window_minutes=window, chain_minutes=chain)
    return events, clusters, evidence, warnings
