"""Offline behaviour tests for the collector module (written for 1.0.3, still valid).

Runs against mocked HTTP responses only; no network access.
"""
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

# Override with COLLECTOR_MODULE_PATH to test another copy (for example the UCC build output).
MODULE_PATH = Path(os.environ.get("COLLECTOR_MODULE_PATH") or (
    Path(__file__).resolve().parent.parent / "package" / "bin" / "input_module_event_collector.py"))
sys.path.insert(0, str(Path(MODULE_PATH).parent))      # the collector imports portal_audit (1.1.0) from its folder

spec = importlib.util.spec_from_file_location("collector", MODULE_PATH)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)

WAF_URL = collector.LOG_TYPE_MAP["waf"]["endpoint"]
AUDIT_URL = collector.LOG_TYPE_MAP["audit"]["endpoint"]


class Response:
    status_code = 200
    headers = {}
    text = ""

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class EventWriter:
    def __init__(self):
        self.events = []

    def write_event(self, event):
        self.events.append(event)


class Helper:
    """Minimal stand-in for the Add-on Builder helper object."""

    def __init__(self, routes, log_type="waf", checkpoints=None, initial_lookback_minutes=0):
        self.routes = routes                       # url -> list of rows (served once) or callable
        self.served = set()
        self.checkpoints = dict(checkpoints or {})
        self.args = {
            "log_type": log_type,
            "page_size": None,
            "request_timeout": None,
            "backfill_chunk_minutes": None,
            "max_backfill_minutes": None,
            "initial_lookback_minutes": initial_lookback_minutes,
            "account_id": "account",
            "api_key": "secret",
        }
        self.payloads = []
        self.warnings = []
        self.errors = []

    def get_log_level(self):
        return "INFO"

    def set_log_level(self, _):
        pass

    def get_input_stanza_names(self):
        return ["test"]

    def get_arg(self, name):
        return self.args.get(name)

    def get_interval(self):
        return 60

    def get_check_point(self, name):
        return self.checkpoints.get(name)

    def save_check_point(self, name, value):
        self.checkpoints[name] = value

    def send_http_request(self, url, _method, payload, **_kwargs):
        body = json.loads(payload)
        self.payloads.append((url, body))
        handler = self.routes.get(url)
        if handler is None:
            return Response({})
        if callable(handler):
            return Response(handler(body))
        if url in self.served:                     # only the first page carries rows
            return Response({})
        self.served.add(url)
        return Response(handler)

    def new_event(self, **kwargs):
        return kwargs

    def get_output_index(self):
        return "cwaap"

    def log_info(self, _):
        pass

    def log_warning(self, msg):
        self.warnings.append(msg)

    def log_error(self, msg):
        self.errors.append(msg)


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}{('  -- ' + str(detail)) if detail else ''}")
    return cond


results = []
now_ms = int(time.time() * 1000)
same_ts = now_ms - 1_000

# 1. Three events sharing one receivedTimeStamp must all be indexed.
waf_rows = {"data": [{"row": {"receivedTimeStamp": same_ts, "transId": t}} for t in ("a", "b", "c")]}
helper = Helper({WAF_URL: waf_rows})
writer = EventWriter()
collector.collect_events(helper, writer)
results.append(check("same-timestamp events all indexed", len(writer.events) == 3,
                     [json.loads(e["data"])["transId"] for e in writer.events]))
cp = json.loads(helper.checkpoints["test:waf:last_ts"])
results.append(check("checkpoint stores ts + ids", cp["ts"] == same_ts and sorted(cp["ids"]) == ["a", "b", "c"], cp))

# 2. Re-running with the same data and the saved checkpoint indexes nothing new.
helper2 = Helper({WAF_URL: waf_rows}, checkpoints=helper.checkpoints)
writer2 = EventWriter()
collector.collect_events(helper2, writer2)
results.append(check("re-run with checkpoint indexes 0 duplicates", len(writer2.events) == 0, len(writer2.events)))
results.append(check("re-run query starts at checkpoint ts", helper2.payloads[0][1]["criteria"][0]["lower"] == same_ts))

# 3. A new event at the same timestamp but with a new id IS indexed on the next run.
waf_rows_plus = {"data": waf_rows["data"] + [{"row": {"receivedTimeStamp": same_ts, "transId": "d"}}]}
helper3 = Helper({WAF_URL: waf_rows_plus}, checkpoints=helper.checkpoints)
writer3 = EventWriter()
collector.collect_events(helper3, writer3)
results.append(check("late event at checkpoint ts with new id indexed once", len(writer3.events) == 1
                     and json.loads(writer3.events[0]["data"])["transId"] == "d"))

# 4. Legacy integer checkpoint (1.0.2 format) is still understood.
legacy_cp = now_ms - 20_000
helper4 = Helper({WAF_URL: {"data": []}}, checkpoints={"test:waf:last_ts": str(legacy_cp)})
collector.collect_events(helper4, EventWriter())
results.append(check("legacy int checkpoint accepted", helper4.payloads[0][1]["criteria"][0]["lower"] == legacy_cp))

# 5. initial_lookback_minutes must NOT override an existing checkpoint...
helper5 = Helper({WAF_URL: {"data": []}}, checkpoints={"test:waf:last_ts": str(legacy_cp)}, initial_lookback_minutes=10)
collector.collect_events(helper5, EventWriter())
results.append(check("initial look-back ignored when checkpoint exists",
                     helper5.payloads[0][1]["criteria"][0]["lower"] == legacy_cp))
# ...but applies on the first run.
helper6 = Helper({WAF_URL: {"data": []}}, initial_lookback_minutes=10)
collector.collect_events(helper6, EventWriter())
lower6 = helper6.payloads[0][1]["criteria"][0]["lower"]
results.append(check("initial look-back applied on first run", abs((now_ms - 10 * 60_000) - lower6) < 5_000))

# 6. Audit input: legacy-shaped userActivityLogs envelope, startDate time field.
audit_rows = {"userActivityLogs": [
    {"startDate": same_ts, "trackingId": "t1", "userEmail": "admin@example.com",
     "processTypeText": "Application settings changed", "status": "SUCCEEDED",
     "userIp": "203.0.113.10", "userCountry": "IL", "activityType": "UPDATE", "userAgent": "Mozilla/5.0"},
    {"startDate": same_ts + 1, "trackingId": "t2", "userEmail": "admin@example.com",
     "processTypeText": "User login", "status": "SUCCEEDED",
     "userIp": "203.0.113.10", "userCountry": "IL", "activityType": "LOGIN", "userAgent": "Mozilla/5.0"},
]}
helper7 = Helper({AUDIT_URL: audit_rows}, log_type="audit")
writer7 = EventWriter()
collector.collect_events(helper7, writer7)
urls7 = {u for u, _ in helper7.payloads}
results.append(check("audit-only stanza calls only the audit endpoint", urls7 == {AUDIT_URL}, urls7))
results.append(check("audit events indexed", len(writer7.events) == 2, len(writer7.events)))
results.append(check("audit sourcetype/source", all(e["sourcetype"] == "radware:cwaap:audit"
                     and e["source"] == "radware:cwaap:audit" for e in writer7.events)))
results.append(check("audit _time from startDate", writer7.events[0]["time"] == same_ts / 1000.0))
crit7 = helper7.payloads[0][1]["criteria"][0]
order7 = helper7.payloads[0][1]["order"][0]
results.append(check("audit payload filters on startDate", crit7["field"] == "startDate" and order7["field"] == "startDate"))
results.append(check("audit order has no sortingType", "sortingType" not in order7, order7))
cp7 = json.loads(helper7.checkpoints["test:audit:last_ts"])
results.append(check("audit checkpoint at newest startDate", cp7["ts"] == same_ts + 1 and cp7["ids"] == ["t2"], cp7))

# 7. Unknown type in stanza is skipped with a warning; valid types still run.
helper8 = Helper({WAF_URL: waf_rows}, log_type="waf~bot")
writer8 = EventWriter()
collector.collect_events(helper8, writer8)
results.append(check("unknown log_type skipped, waf still collected",
                     len(writer8.events) == 3 and any("bot" in w for w in helper8.warnings)))

# 8. Validation accepts audit alone, rejects bot.
class Definition:
    def __init__(self, **p):
        self.parameters = p

try:
    collector.validate_input(None, Definition(account_id="a", api_key="k", log_type="audit"))
    ok_audit = True
except ValueError:
    ok_audit = False
try:
    collector.validate_input(None, Definition(account_id="a", api_key="k", log_type="waf~bot"))
    rejected_bot = False
except ValueError:
    rejected_bot = True
results.append(check("validate_input accepts audit alone", ok_audit))
results.append(check("validate_input rejects bot", rejected_bot))

# 9. Rows without any id field fall back to a content hash (no KeyError, no collapse).
noid_rows = {"data": [{"row": {"receivedTimeStamp": same_ts, "x": 1}}, {"row": {"receivedTimeStamp": same_ts, "x": 2}}]}
helper9 = Helper({WAF_URL: noid_rows})
writer9 = EventWriter()
collector.collect_events(helper9, writer9)
results.append(check("id-less rows indexed via content hash", len(writer9.events) == 2))

# 10. Audit uses one-day slices by default: a 3-day first-run look-back must cost 3 requests, not 864.
helper10 = Helper({AUDIT_URL: {"userActivityLogs": []}}, log_type="audit", initial_lookback_minutes=3 * 1440)
helper10.args["max_backfill_minutes"] = 3 * 1440
collector.collect_events(helper10, EventWriter())
results.append(check("audit default chunk is one day (3-day look-back -> 3 calls)", len(helper10.payloads) == 3, len(helper10.payloads)))
# ...while waf keeps 5-minute slices (1 hour -> 12 calls).
helper10b = Helper({WAF_URL: {"data": []}}, log_type="waf", initial_lookback_minutes=60)
collector.collect_events(helper10b, EventWriter())
results.append(check("waf default chunk is 5 minutes (60-min look-back -> 12 calls)", len(helper10b.payloads) == 12, len(helper10b.payloads)))
# explicit backfill_chunk_minutes still overrides the per-type default
helper10c = Helper({AUDIT_URL: {"userActivityLogs": []}}, log_type="audit", initial_lookback_minutes=120)
helper10c.args["backfill_chunk_minutes"] = 60
collector.collect_events(helper10c, EventWriter())
results.append(check("explicit backfill_chunk_minutes overrides the default", len(helper10c.payloads) == 2, len(helper10c.payloads)))

# 11. Audit start is clamped to the API's 100-day horizon (minus a one-hour margin).
helper11 = Helper({AUDIT_URL: {"userActivityLogs": []}}, log_type="audit", initial_lookback_minutes=150 * 1440)
helper11.args["max_backfill_minutes"] = 150 * 1440
collector.collect_events(helper11, EventWriter())
first_lower = helper11.payloads[0][1]["criteria"][0]["lower"]
expected_floor = now_ms - (100 * 1440 - 60) * 60_000
results.append(check("audit look-back clamped to 100-day API horizon", abs(first_lower - expected_floor) < 10_000
                     and any("100 days" in w for w in helper11.warnings), (first_lower - expected_floor)))
# waf has no such clamp: a 150-day look-back is only limited by max_backfill_minutes
helper11b = Helper({WAF_URL: {"data": []}}, log_type="waf", initial_lookback_minutes=150 * 1440)
helper11b.args["max_backfill_minutes"] = 150 * 1440
helper11b.args["backfill_chunk_minutes"] = 150 * 1440
collector.collect_events(helper11b, EventWriter())
results.append(check("waf look-back not clamped by the audit horizon",
                     abs(helper11b.payloads[0][1]["criteria"][0]["lower"] - (now_ms - 150 * 1440 * 60_000)) < 10_000))

# 12. The Add-on Builder helper returns a plain STRING stanza name for a single input.
#     1.0.2 indexed [0] and keyed checkpoints on the first character only.
class StringStanzaHelper(Helper):
    def get_input_stanza_names(self):
        return "audit_live"

helper12 = StringStanzaHelper({AUDIT_URL: audit_rows}, log_type="audit")
collector.collect_events(helper12, EventWriter())
results.append(check("checkpoint keyed on the full stanza name", "audit_live:audit:last_ts" in helper12.checkpoints
                     and "a:audit:last_ts" not in helper12.checkpoints, list(helper12.checkpoints)))
# a 1.0.2 first-character checkpoint is migrated on the first 1.0.3 run
helper12b = StringStanzaHelper({AUDIT_URL: audit_rows}, log_type="audit",
                               checkpoints={"a:audit:last_ts": str(same_ts + 1)})
writer12b = EventWriter()
collector.collect_events(helper12b, writer12b)
results.append(check("1.0.2 first-char checkpoint migrated and honoured",
                     helper12b.payloads[0][1]["criteria"][0]["lower"] == same_ts + 1
                     and "audit_live:audit:last_ts" in helper12b.checkpoints, list(helper12b.checkpoints)))
# scheme-prefixed names are normalised too
class PrefixedStanzaHelper(Helper):
    def get_input_stanza_names(self):
        return ["event_collector://prod_audit"]

helper12c = PrefixedStanzaHelper({AUDIT_URL: audit_rows}, log_type="audit")
collector.collect_events(helper12c, EventWriter())
results.append(check("scheme prefix stripped from stanza name", "prod_audit:audit:last_ts" in helper12c.checkpoints, list(helper12c.checkpoints)))

print()
print(f"{sum(results)}/{len(results)} checks passed")
raise SystemExit(0 if all(results) else 1)
