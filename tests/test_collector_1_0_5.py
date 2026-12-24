"""Offline checks for the 1.0.5 duplicate-check fix (events of one request share transId and timestamp).

    python test_collector_1_0_5.py

Loads the 1.0.5 module (UCC package) and, for the upgrade check, the published 1.0.4 module
(tests/fixtures/input_module_event_collector_1_0_4.py).
"""
import importlib.machinery
import importlib.util
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEW = Path(os.environ.get("COLLECTOR_MODULE_PATH") or
           HERE.parent / "package" / "bin" / "input_module_event_collector.py")
sys.path.insert(0, str(Path(NEW).parent))      # the collector imports portal_audit (1.1.0) from its folder
OLD = HERE / "fixtures" / "input_module_event_collector_1_0_4.py"


def load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


new, old = load(NEW, "c105"), load(OLD, "c104")
WAF_URL = new.LOG_TYPE_MAP["waf"]["endpoint"]


class Response:
    status_code, headers, text = 200, {}, ""

    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data


class Writer:
    def __init__(self):
        self.events = []

    def write_event(self, e):
        self.events.append(e)


class Helper:
    def __init__(self, rows, checkpoints=None):
        self.rows, self.served, self.checkpoints = rows, False, dict(checkpoints or {})
        self.args = {"log_type": "waf", "page_size": None, "request_timeout": None, "backfill_chunk_minutes": None,
                     "max_backfill_minutes": None, "initial_lookback_minutes": 0, "account_id": "a", "api_key": "k"}
        self.errors = []

    def get_log_level(self): return "INFO"
    def set_log_level(self, _): pass
    def get_input_stanza_names(self): return ["test"]
    def get_arg(self, n): return self.args.get(n)
    def get_interval(self): return 60
    def get_check_point(self, n): return self.checkpoints.get(n)
    def save_check_point(self, n, v): self.checkpoints[n] = v
    def new_event(self, **kw): return kw
    def get_output_index(self): return "cwaap"
    def log_info(self, _): pass
    def log_warning(self, _): pass
    def log_error(self, m): self.errors.append(m)

    def send_http_request(self, url, _m, payload, **_kw):
        if url != WAF_URL or self.served:
            return Response({})
        self.served = True
        return Response({"data": [{"row": r} for r in self.rows]})


def run(mod, rows, checkpoints=None):
    h, w = Helper(rows, checkpoints), Writer()
    mod.collect_events(h, w)
    return [json.loads(e["data"])["_id"] for e in w.events], h.checkpoints


def row(i, tx, ts, vt):
    return {"_id": f"id-{i}", "id": f"{i}-{tx}", "transId": tx, "receivedTimeStamp": str(ts), "violationType": vt}


ok = []
def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}  -- {detail}")
    ok.append(cond)


t0 = int(time.time() * 1000) - 120_000
first = [row(1, "tx1", t0, "URL Access Violation"), row(2, "tx1", t0, "Predictable Resource Location"),
         row(3, "tx2", t0 + 500, "URL Access Violation"), row(4, "tx2", t0 + 500, "Predictable Resource Location"),
         row(5, "tx3", t0 + 900, "HTTP RFC Violation")]

ids, cp104 = run(old, first)
check("control: published 1.0.4 drops the second event of each request", ids == ["id-1", "id-3", "id-5"], ids)

ids, cp105 = run(new, first)
check("1.0.5 indexes every event", ids == ["id-1", "id-2", "id-3", "id-4", "id-5"], ids)
c = json.loads(cp105["test:waf:last_ts"])
check("1.0.5 checkpoint keeps the newest timestamp and its _id", c["ts"] == t0 + 900 and c["ids"] == ["id-5"], c)

ids, _ = run(new, first, cp105)
check("1.0.5 re-run with its checkpoint indexes nothing twice", ids == [], ids)

later = first + [row(6, "tx3", t0 + 900, "Predictable Resource Location"),   # same request/ms as the checkpoint
                 row(7, "tx4", t0 + 2000, "URL Access Violation"), row(8, "tx4", t0 + 2000, "Predictable Resource Location")]
ids, cp_up = run(new, later, cp104)
check("upgrade 1.0.4 -> 1.0.5: nothing indexed twice, every new event indexed", ids == ["id-7", "id-8"], ids)
c = json.loads(cp_up["test:waf:last_ts"])
check("upgrade: checkpoint moves to _ids", c["ts"] == t0 + 2000 and sorted(c["ids"]) == ["id-7", "id-8"], c)

no_id = [{"transId": "w1", "receivedTimeStamp": str(t0 + 3000)}, {"transId": "w2", "receivedTimeStamp": str(t0 + 3000)}]
h, w = Helper(no_id), Writer()
new.collect_events(h, w)
check("rows without _id fall back to transId (as before)", len(w.events) == 2
      and sorted(json.loads(h.checkpoints["test:waf:last_ts"])["ids"]) == ["w1", "w2"], len(w.events))


# ---------------- fake API by time window and page, with injected failures ----------------
time.sleep = lambda _s: None          # retries and Retry-After waits are instant in this test


class Api:
    def __init__(self, rows, fail=None):
        self.rows = sorted(rows, key=lambda r: int(r["receivedTimeStamp"]))
        self.fail = fail or (lambda body, n: None)     # returns "429", "500", "exc" or None
        self.n = 0

    def __call__(self, body):
        self.n += 1
        f = self.fail(body, self.n)
        if f == "exc":
            raise ConnectionError("simulated network error")
        if f == "400rl":
            r = Response({})
            r.status_code = 400
            r.text = '{"message":"com.securitydam.sdcc.common.client.ConnectorException: {\\"errorCode\\":\\"E0000047\\",\\"errorSummary\\":\\"API call exceeded rate limit due to too many requests.\\"}"}'
            return r
        if f:
            r = Response({})
            r.status_code = int(f)
            r.headers = {"Retry-After": "0"}
            return r
        c = body["criteria"][0]
        pg = body["pagination"]
        hit = [x for x in self.rows if c["lower"] <= int(x["receivedTimeStamp"]) <= c["upper"]]
        page = hit[pg["page"] * pg["size"]:(pg["page"] + 1) * pg["size"]]
        return Response({"data": [{"row": x} for x in page]})


class ApiHelper(Helper):
    def __init__(self, api, checkpoints=None, lookback=0, page_size=None):
        super().__init__([], checkpoints)
        self.api = api
        self.args["initial_lookback_minutes"] = lookback
        self.args["page_size"] = page_size

    def send_http_request(self, url, _m, payload, **_kw):
        if url != WAF_URL:
            return Response({})
        return self.api(json.loads(payload))


def run_api(mod, api, checkpoints=None, lookback=0, page_size=None):
    h, w = ApiHelper(api, checkpoints, lookback, page_size), Writer()
    mod.collect_events(h, w)
    return [json.loads(e["data"])["_id"] for e in w.events], h.checkpoints, h.errors


now = int(time.time() * 1000)
base = now - 14 * 60_000                       # inside a 15-minute look-back (3 slices of 5 minutes)
data = [row(i, f"t{i // 2}", base + (i // 2) * 30_000, "v") for i in range(40)]   # 40 events, 2 per request
all_ids = sorted(r["_id"] for r in data)


def in_s2(body):                               # the second 5-minute slice of the look-back
    lo = body["criteria"][0]["lower"]
    return now - 11 * 60_000 <= lo < now - 5 * 60_000


for kind in ("429", "500", "exc"):
    def fail_s2(body, n, k=kind):
        return k if in_s2(body) else None
    ids1, cp1, _ = run_api(old, Api(data, fail_s2), lookback=15)
    ids2, _, _ = run_api(old, Api(data), cp1)
    got = sorted(ids1 + ids2)
    check(f"control {kind}: 1.0.4 skips the failed slice and never collects it",
          len(got) < len(all_ids) and len(set(got)) == len(got), f"{len(got)}/{len(all_ids)} after a healthy second run")
    ids1, cp1, err1 = run_api(new, Api(data, fail_s2), lookback=15)
    ids2, cp2, _ = run_api(new, Api(data), cp1)
    got = ids1 + ids2
    check(f"1.0.5 {kind}: run stops at the failed slice, the next run collects the rest once",
          sorted(got) == all_ids and any("stopped at" in e for e in err1),
          f"run1 {len(ids1)} + run2 {len(ids2)} = {len(got)}/{len(all_ids)}")

# failure on the continuation request of a slice (page size 5): the rest of that slice must not be lost
event_ts = {int(r["receivedTimeStamp"]) for r in data}
state = {"failed": 0}
def fail_p2(body, n):   # a continuation request starts at an event timestamp (keyset) or has page > 0 (offset)
    cont = body["criteria"][0]["lower"] in event_ts or body["pagination"]["page"] > 0
    if cont and state["failed"] == 0:
        state["failed"] = 1
        return "exc"
    return "exc" if cont and state["failed"] and state.get("keep") else None
state["keep"] = True
ids1, cp1, err1 = run_api(new, Api(data, fail_p2), lookback=15, page_size=5)
state["keep"] = False
ids2, _, _ = run_api(new, Api(data), cp1, page_size=5)
check("1.0.5 failure on a slice's second request: run stops, next run completes it, no duplicates",
      state["failed"] == 1 and any("stopped at" in e for e in err1) and sorted(ids1 + ids2) == all_ids,
      f"run1 {len(ids1)} + run2 {len(ids2)}")

# many events in one millisecond across page boundaries (page size 5)
same_ms = [row(100 + i, f"b{i // 2}", base + 1000, "v") for i in range(23)]
ids, cp, _ = run_api(new, Api(same_ms), lookback=15, page_size=5)
check("23 events in one millisecond over 5 pages: all indexed once", sorted(ids) == sorted(r["_id"] for r in same_ms), len(ids))
ids, _, _ = run_api(new, Api(same_ms + [row(200, "bx", base + 1000, "late")]), cp, page_size=5)
check("next run, same millisecond: only the new event is added", ids == ["id-200"], ids)

# first run fails completely (no checkpoint yet)
ids1, cp1, _ = run_api(new, Api(data, lambda body, n: "429"), lookback=15)
ids2, _, _ = run_api(new, Api(data), cp1)
check("1.0.5 first run fails completely: next run collects everything", ids1 == [] and sorted(ids2) == all_ids,
      f"{len(ids2)}/{len(all_ids)}")

# permanent errors keep the 1.0.4 behaviour (no endless stop): 400 on one slice is skipped and logged
ids1, _, err = run_api(new, Api(data, lambda body, n: "400" if in_s2(body) else None), lookback=15)
check("400 on one slice: logged and skipped as in 1.0.4 (not retried forever)",
      0 < len(ids1) < len(all_ids) and any("Bad request (400)" in e for e in err), len(ids1))


# ---------------- quiet periods: no re-reading of empty history, late events inside the margin ----------------
class CountingApi(Api):
    def __call__(self, body):
        return super().__call__(body)


now = int(time.time() * 1000)
quiet = [row(300 + i, f"q{i}", now - 6 * 3600_000 + i * 1000, "v") for i in range(4)]   # 4 events 6 h ago, then silence
for name, mod in (("1.0.4", old), ("1.0.5", new)):
    api1 = CountingApi(quiet)
    ids1, cp1, _ = run_api(mod, api1, lookback=7 * 60)
    api2 = CountingApi(quiet)
    ids2, cp2, _ = run_api(mod, api2, cp1)
    c1 = json.loads(cp1["test:waf:last_ts"])
    if name == "1.0.4":
        check("control 1.0.4: after 6 quiet hours the next run re-reads them all",
              len(ids1) == 4 and ids2 == [] and api2.n >= 70, f"next run: {api2.n} API calls")
    else:
        check("1.0.5: after 6 quiet hours the next run reads only the recent margin, nothing twice",
              len(ids1) == 4 and ids2 == [] and api2.n <= 5, f"next run: {api2.n} API calls")
        check("1.0.5: quiet checkpoint is the end of reading minus 15 min, with no ids",
              abs(c1["ts"] - (now - 15 * 60_000)) < 120_000 and c1["ids"] == [], c1)

# late event: it becomes visible only after run 1, with a time 5 minutes before run 1 (inside the margin)
late = row(400, "late1", now - 5 * 60_000, "v")
ids1, cp1, _ = run_api(new, Api(quiet), lookback=7 * 60)
ids2, _, _ = run_api(new, Api(quiet + [late]), cp1)
check("1.0.5: an event that reaches the API 5 min late is collected by the next run", ids2 == ["id-400"], ids2)

# busy account: the checkpoint stays on the newest event, as in 1.0.4
busy = [row(500 + i, f"b{i}", now - 60_000 + i * 100, "v") for i in range(5)]
ids1, cp1, _ = run_api(new, Api(busy), lookback=10)
c1 = json.loads(cp1["test:waf:last_ts"])
check("1.0.5: with recent events the checkpoint is the newest event and its _id", c1["ts"] == now - 60_000 + 400 and c1["ids"] == ["id-504"], c1)
ids2, _, _ = run_api(new, Api(busy + [row(510, "b9", now - 60_000 + 400, "v2")]), cp1)
check("1.0.5: next run adds only the new event of the same millisecond", ids2 == ["id-510"], ids2)

# outage after a quiet period: run stops, the next run still finds the events of the failed slice
mixed = quiet + [row(600 + i, f"m{i}", now - 40 * 60_000 + i, "v") for i in range(3)] + [row(700, "m9", now - 10 * 60_000, "v")]
state = {"on": True}
def fail_mid(body, n):
    lo = body["criteria"][0]["lower"]
    return "exc" if state["on"] and now - 45 * 60_000 <= lo < now - 35 * 60_000 else None
ids1, cp1, _ = run_api(new, Api(mixed, fail_mid), lookback=7 * 60)
state["on"] = False
ids2, _, _ = run_api(new, Api(mixed), cp1)
check("1.0.5: outage after a quiet period, next run collects the failed slice and the rest once",
      sorted(ids1 + ids2) == sorted(r["_id"] for r in mixed), f"run1 {len(ids1)} + run2 {len(ids2)} of {len(mixed)}")


# rate limit wrapped as HTTP 400 (Okta E0000047), seen live on a customer account in December 2026
def fail_rl(body, n):
    return "400rl" if in_s2(body) else None
ids1, cp1, _ = run_api(old, Api(data, fail_rl), lookback=15)
ids2, _, _ = run_api(old, Api(data), cp1)
check("control 400 E0000047: 1.0.4 skips the slice and never collects it", len(set(ids1 + ids2)) < len(all_ids) // 2 + 1 and
      len(set(ids1 + ids2)) < 20, f"{len(set(ids1 + ids2))} of {len(all_ids)} (1.0.4 also keeps one event per request)")
ids1, cp1, err1 = run_api(new, Api(data, fail_rl), lookback=15)
ids2, _, _ = run_api(new, Api(data), cp1)
check("1.0.5 400 E0000047 every time: run stops, next run collects the rest once",
      sorted(ids1 + ids2) == all_ids and any("stopped at" in e for e in err1), f"run1 {len(ids1)} + run2 {len(ids2)}")
once = {"done": False}
def fail_rl_once(body, n):
    if in_s2(body) and not once["done"]:
        once["done"] = True
        return "400rl"
    return None
ids1, _, err1 = run_api(new, Api(data, fail_rl_once), lookback=15)
check("1.0.5 400 E0000047 once: retried in the same run, nothing lost", sorted(ids1) == all_ids and not err1, len(ids1))


# KV store unavailable (seen live 2026-12-06: HTTP 503 "KV Store initialization failed")
class KvDownHelper(ApiHelper):
    def __init__(self, api, checkpoints=None, lookback=0, page_size=None, fail_get=True, fail_save_after=None):
        super().__init__(api, checkpoints, lookback, page_size)
        self.fail_get, self.fail_save_after, self.saves = fail_get, fail_save_after, 0
    def get_check_point(self, n):
        if self.fail_get:
            raise RuntimeError("HTTP 503 Service Unavailable -- KV Store initialization failed")
        return super().get_check_point(n)
    def save_check_point(self, n, v):
        self.saves += 1
        if self.fail_save_after is not None and self.saves > self.fail_save_after:
            raise RuntimeError("HTTP 503 Service Unavailable -- KV Store initialization failed")
        super().save_check_point(n, v)

ids0, cp0, _ = run_api(new, Api(data), lookback=15)                     # healthy first run
api_down = Api(data); h, w = KvDownHelper(api_down, cp0, lookback=15), Writer()
new.collect_events(h, w)
check("1.0.5 KV store down on read: no API call, nothing indexed, error logged",
      api_down.n == 0 and w.events == [] and any("KV store" in e for e in h.errors), f"{api_down.n} calls, {len(w.events)} events")
h2, w2 = ApiHelper(Api(data), dict(h.checkpoints), 15), Writer()
new.collect_events(h2, w2)
check("1.0.5 KV store back: next run adds nothing twice", w2.events == [], len(w2.events))
h, w = KvDownHelper(Api(data), None, lookback=15, page_size=5, fail_get=False, fail_save_after=1), Writer()
old_h = h
new.collect_events(h, w)
first = [json.loads(e["data"])["_id"] for e in w.events]
ids2, _, _ = run_api(new, Api(data), dict(h.checkpoints), page_size=5)
check("1.0.5 KV store fails mid-run: run stops; later run loses nothing, at most one page twice",
      set(first + ids2) == set(all_ids) and len(first + ids2) - len(set(first + ids2)) <= 5 and any("stopping this run" in e for e in h.errors),
      f"run1 {len(first)} + run2 {len(ids2)}, duplicates {len(first + ids2) - len(set(first + ids2))}")


# ---------------- paging: unstable order of equal timestamps (seen live 2026-12-06), 10,000 window ----------------
import random


class ShuffleApi(Api):
    """Offset paging like the reporter API: sorted by time, equal timestamps in a different order on each request;
    rejects page*size+size > 10,000 with the real 400 body."""
    def __init__(self, rows, seed, honor_tie_sort=True):
        super().__init__(rows)
        self.rng = random.Random(seed)
        self.honor = honor_tie_sort

    def __call__(self, body):
        self.n += 1
        c, pg = body["criteria"][0], body["pagination"]
        if pg["page"] * pg["size"] + pg["size"] > 10_000:
            r = Response({}); r.status_code = 400
            r.text = '{"message":"Required request body is missing: public org.springframework.http.ResponseEntity ReportControllerExtended.getReport"}'
            return r
        hit = [x for x in self.rows if c["lower"] <= int(x["receivedTimeStamp"]) <= c["upper"]]
        tie_by_id = self.honor and len(body.get("order", [])) > 1 and body["order"][1].get("field") == "_id"
        keyed = [(int(x["receivedTimeStamp"]), x["_id"] if tie_by_id else self.rng.random(), x) for x in hit]
        keyed.sort(key=lambda k: (k[0], k[1]))
        page = [k[2] for k in keyed][pg["page"] * pg["size"]:(pg["page"] + 1) * pg["size"]]
        return Response({"data": [{"row": x} for x in page], "metaData": {"totalHits": len(hit)}})


now = int(time.time() * 1000)
t0 = now - 10 * 60_000
burst = []                                      # 421 events, unique requests, 1-7 events per millisecond
i = 0
while len(burst) < 421:
    for _ in range(1 + (i * 7919) % 7):
        if len(burst) < 421:
            burst.append(row(1000 + len(burst), f"u{len(burst)}", t0 + i, "v"))
    i += 1
want = sorted(r["_id"] for r in burst)
res = {"1.0.4": [], "1.0.5": [], "1.0.5 no tie sort": []}
dups = 0
for trial in range(30):
    for name, mod, honor in (("1.0.4", old, True), ("1.0.5", new, True), ("1.0.5 no tie sort", new, False)):
        ids, _, _ = run_api(mod, ShuffleApi(burst, trial, honor), lookback=15)
        res[name].append(len(set(ids) & set(want)))
        if mod is new:
            dups += len(ids) - len(set(ids))
bad4 = sum(1 for x in res["1.0.4"] if x < len(want))
check("control 1.0.4: unstable order of equal timestamps loses events at page boundaries",
      bad4 > 0, f"{bad4} of 30 trials incomplete, worst {min(res['1.0.4'])}/{len(want)}")
check("1.0.5 (API sorts ties by _id): every one of 30 trials collects all 421 events", all(x == len(want) for x in res["1.0.5"]),
      f"min {min(res['1.0.5'])}/{len(want)}")
full = sum(1 for x in res["1.0.5 no tie sort"] if x == len(want))
check("1.0.5 fallback (API ignores the tie sort): re-reads complete at least 29 of 30 trials, no duplicates",
      full >= 29 and dups == 0, f"{full} of 30 complete, worst {min(res['1.0.5 no tie sort'])}/{len(want)}, duplicates {dups}")

big = [row(20000 + k, f"g{k}", t0 + k * 20, "v") for k in range(12_000)]          # 12,000 events in 4 minutes
ids4, _, _ = run_api(old, ShuffleApi(big, 1), lookback=15)
ids5, _, err5 = run_api(new, ShuffleApi(big, 1), lookback=15)
warn5 = []
check("control 1.0.4: a slice with more than 10,000 events loses the rest (400 at page 50)", len(set(ids4)) < 12_000, f"{len(set(ids4))} of 12,000")
h5, w5 = ApiHelper(ShuffleApi(big, 1), None, 15), Writer(); h5.warnings = []
h5.log_warning = lambda m: h5.warnings.append(m)
new.collect_events(h5, w5)
check("1.0.5: more than 10,000 events in one slice is a known API limit, logged as a warning (no duplicates)",
      len(w5.events) == len({json.loads(e["data"])["_id"] for e in w5.events}) and any("at most 10,000" in m for m in h5.warnings),
      f"{len(w5.events)} indexed; warning: {[m for m in h5.warnings if '10,000' in m][:1]}")

same = [row(40000 + k, f"s{k}", t0 + 5, "v") for k in range(450)]                # 450 events in one millisecond
class StableApi(ShuffleApi):
    def __init__(self, rows):
        super().__init__(rows, 0); self.rng = type("R", (), {"random": lambda self: 0.0})()
ids, _, _ = run_api(new, StableApi(same), lookback=15)
check("1.0.5: 450 events in one millisecond (more than a page) are all collected once", len(ids) == 450 and len(set(ids)) == 450, len(ids))

print(f"\n{sum(ok)}/{len(ok)} checks passed")
