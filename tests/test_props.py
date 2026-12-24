"""Checks on package/default/props.conf.

    python tests/test_props.py

Every source that the collector writes needs DATETIME_CONFIG = NONE in a source stanza. Without it
Splunk searches the event text for a time and can find one in an IPv6 address. The sourcetypes must
not have it, because file inputs with the same sourcetype take their time from the text."""
import configparser
import importlib.util
import os
import sys
from pathlib import Path

PACKAGE = Path(os.environ.get("ADDON_PATH") or Path(__file__).resolve().parent.parent / "package")
sys.path.insert(0, str(PACKAGE / "bin"))
spec = importlib.util.spec_from_file_location("collector", PACKAGE / "bin" / "input_module_event_collector.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

props = configparser.ConfigParser(strict=True, interpolation=None, delimiters=("=",))
props.optionxform = str
props.read(PACKAGE / "default" / "props.conf", encoding="utf-8")
sources = [c["source"] for c in collector.LOG_TYPE_MAP.values()] + [collector.portal_audit.PORTAL_SOURCE]
ok = True
for s in sources:
    good = props.get(f"source::{s}", "DATETIME_CONFIG", fallback=None) == "NONE"
    print("PASS" if good else "FAIL", f" source {s} keeps the event time that the collector sets")
    ok = ok and good
for st in sorted({c["sourcetype"] for c in collector.LOG_TYPE_MAP.values()} | {collector.portal_audit.SOURCETYPE}):
    good = props.has_section(st) and not props.has_option(st, "DATETIME_CONFIG")
    print("PASS" if good else "FAIL", f" sourcetype {st} is defined and does not switch time recognition off")
    ok = ok and good
sys.exit(0 if ok else 1)
