"""Offline checks for 1.1.0: a request that the API refuses must not lose events, and a checkpoint
store that stops in the middle of a run must not index events twice.

    python tests/test_refused_requests.py

The reporter API (WAF, Web DDoS) also rounds both ends of a time filter down to 15 seconds, which is
simulated in part 5.

1.0.5 took a refused request (401, 403, 400, 404) for an empty period, moved its checkpoint past the
period and never read it again. The published 1.0.5 module runs beside the current one as a control.
Simulated API and clock, no network access."""
import importlib.util
import json
import os
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODULE_PATH = Path(os.environ.get("COLLECTOR_MODULE_PATH") or (
    HERE.parent / "package" / "bin" / "input_module_event_collector.py"))
sys.path.insert(0, str(MODULE_PATH.parent))      # the module imports portal_audit from its own folder


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


new = load(MODULE_PATH, "collector_1_1_0")
old = load(HERE / "fixtures" / "input_module_event_collector_1_0_5.py", "collector_1_0_5")
MIN = 60_000
T0 = 1_797_000_000_000
PAGE = "<!DOCTYPE html>\n<html><head><title>403 Forbidden</title></head><body><h2>403 Forbidden</h2></body></html>"
JSON403 = '{"message":"Invalid token","type":"AuthenticationServiceException"}'


class Clock:
    def __init__(self): self.ms, self.sleeps = T0, []
    def time(self): return self.ms / 1000.0
    def sleep(self, s): self.sleeps.append(s)


class Response:
    def __init__(self, data=None, status=200, text=""):
        self.data, self.status_code, self.text, self.headers = data or {}, status, text, {}

    def json(self): return self.data


class World:
    """One input, its checkpoint store and an API with one event a minute."""

    def __init__(self, mod, log_type, minutes=300):
        self.mod, self.log_type, self.clock = mod, log_type, Clock()
        mod.time = self.clock
        if hasattr(mod, "portal_audit"):
            mod.portal_audit.time = self.clock
        self.field = "startDate" if log_type == "audit" else "receivedTimeStamp"
        self.events = [(T0 + k * MIN, f"e{k}") for k in range(minutes)]
        self.store, self.got, self.requests, self.errors, self.warnings = {}, [], 0, [], []
        self.store_down = lambda n: False        # n = number of the page last read in this run
        self.grid = 1                            # the API rounds a time filter down to this many ms
        self.answer = lambda n: None             # n = request number of this run -> Response or None (normal)

    def get_log_level(self): return "INFO"
    def set_log_level(self, _): pass
    def get_input_stanza_names(self): return ["x"]
    def get_interval(self): return 300
    def get_output_index(self): return "i"
    def new_event(self, **k): return k
    def get_check_point(self, k): return self.store.get(k)
    def save_check_point(self, k, v):
        if self.store_down(self.requests):
            raise RuntimeError("HTTP 503 KV store is shutting down")
        self.store[k] = v

    def log_info(self, _): pass
    def log_debug(self, _): pass
    def log_warning(self, m): self.warnings.append(m)
    def log_error(self, m): self.errors.append(m)

    def get_arg(self, name):
        return {"log_type": self.log_type, "account_id": "a", "api_key": "k", "initial_lookback_minutes": "10"}.get(name)

    def send_http_request(self, url, method, payload, **_):
        self.requests += 1
        r = self.answer(self.requests)
        if r is not None:
            return r
        body = json.loads(payload)
        c, p = body["criteria"][0], body["pagination"]
        rows = [{self.field: t, "_id": i, "trackingId": i} for t, i in self.events
                if (c["lower"] <= t <= c["upper"] if self.grid == 1 else
                    c["lower"] // self.grid * self.grid <= t <= c["upper"] // self.grid * self.grid)
                and t <= self.clock.ms]
        page = [{"row": r} for r in rows[p["page"] * p["size"]:(p["page"] + 1) * p["size"]]]
        return Response({"userActivityLogs": page} if self.log_type == "audit"
                        else {"data": page, "metaData": {"totalHits": len(rows)}})

    def write_event(self, e): self.got.append(json.loads(e["data"])["_id"])

    def run(self, at_min):
        self.clock.ms, self.requests = T0 + at_min * MIN, 0
        self.mod.collect_events(self, self)

    def lost(self, last_min):
        return sorted({f"e{k}" for k in range(last_min + 1)} - set(self.got))

    def twice(self): return len(self.got) - len(set(self.got))


results = []


def check(name, cond, detail=""):
    print(f"{'PASS' if cond else 'FAIL'}  {name}{('  -- ' + str(detail)) if detail != '' else ''}")
    results.append(bool(cond))


# --- 1. every request refused for one hour, then normal again ------------------------------------------------
for log_type in ("waf", "webddos", "audit"):
    for status, text, label in ((401, "", "401"), (403, JSON403, "403 (key disabled or wrong)"),
                                (403, PAGE, "403 page (too many requests)"), (400, "bad", "400"), (404, "", "404")):
        out = {}
        for ver, mod in (("1.0.5", old), ("now", new)):
            w = World(mod, log_type)
            for step in range(41):
                w.answer = (lambda n: Response(None, status, text)) if 10 <= step < 22 else (lambda n: None)
                w.run(step * 5)
            out[ver] = (len(w.lost(199)), w.twice())
        check(f"{log_type}, {label} for one hour: nothing lost, nothing twice (control: 1.0.5 loses events)",
              out["now"] == (0, 0) and out["1.0.5"][0] > 40, out)

# --- 2. how a run handles each answer ------------------------------------------------------------------------
w = World(new, "waf")
w.run(0)
w.answer = lambda n: Response(None, 403, JSON403)
before = dict(w.store)
w.run(30)
check("403 from the API: one request, no wait, an error, and the checkpoint stays",
      w.requests == 1 and not w.clock.sleeps and w.store == before
      and any("Authentication/authorization failure (403)" in m for m in w.errors), (w.requests, w.clock.sleeps))
w = World(new, "waf")
w.run(0)
w.answer = lambda n: Response(None, 403, PAGE) if n == 2 else None
w.run(30)
w.answer = lambda n: None
w.run(31)                                    # an event of the exact moment of a run belongs to the next run
check("403 page once in a run: the run waits 60 seconds, asks again, and collects everything",
      not w.lost(30) and w.twice() == 0 and 60 in w.clock.sleeps and not w.errors, (w.lost(30), w.clock.sleeps, w.errors))
w = World(new, "waf")
w.run(0)
w.answer = lambda n: Response(None, 403, PAGE)
w.run(30)
check("403 page every time: the run stops after four attempts and the log holds no HTML",
      w.requests == 4 and w.errors and not any("<" in m for m in w.errors + w.warnings), (w.requests, w.errors))

# --- 3. random refusals ----------------------------------------------------------------------------------------
for seed in range(1, 6):
    rnd = random.Random(seed)
    w = World(new, rnd.choice(("waf", "webddos", "audit")))
    for step in range(50):
        p = rnd.choice((0, 0, 0.1, 0.5, 1))
        w.answer = lambda n: rnd.choice((Response(None, 401), Response(None, 403, JSON403), Response(None, 403, PAGE),
                                         Response(None, 429), Response(None, 503))) if rnd.random() < p else None
        w.run(step * 5)
    w.answer = lambda n: None
    w.run(255)
    w.run(256)                               # an event of the exact moment of a run belongs to the next run
    check(f"random refusals, seed {seed} ({w.log_type}): nothing lost, nothing twice",
          not w.lost(255) and w.twice() == 0, (w.lost(255), w.twice()))

# --- 4. Splunk stops: the checkpoint store goes away in the middle of a run -------------------------------------
for log_type in ("waf", "webddos", "audit"):
    out = {}
    for ver, mod in (("1.0.5", old), ("now", new)):
        w = World(mod, log_type, minutes=3000)
        w.events = [(T0 + k * 100, f"e{k}") for k in range(6000)]       # ten events a second for ten minutes
        w.run(0)
        w.store_down = lambda n: n >= 3                                  # from the third page on
        w.run(5)
        w.store_down = lambda n: False
        w.run(10)
        w.run(15)
        out[ver] = (len(w.lost(5999)), w.twice())
    check(f"{log_type}: store gone from the third page on: nothing lost, nothing twice (control: 1.0.5 repeats a page)",
          out["now"] == (0, 0) and out["1.0.5"][1] > 0, out)

# --- 5. the API rounds both ends of a time filter down to 15 seconds (measured live, December 2026) ---------
def catch_up(mod, log_type, offset):
    """A checkpoint 21 minutes back that lies offset ms after a 15-second point. Returns (lost, twice)."""
    w = World(mod, log_type)
    w.grid = 15_000
    start = T0 - 21 * MIN + offset
    w.events = [(start + 1 + k * 500, f"e{k}") for k in range(2 * 60 * 21)] + [(start + 5 * MIN, "edge")]
    w.events.sort()
    w.store[f"x:{log_type}:last_ts"] = json.dumps({"ts": start, "ids": []})
    for at in (0, 5, 10):
        w.run(at)
    return len({i for t, i in w.events if t < T0} - set(w.got)), w.twice()


assert T0 % 15_000 == 0
for log_type in ("waf", "webddos"):
    out = {ver: catch_up(mod, log_type, 0) for ver, mod in (("1.0.5", old), ("now", new))}
    check(f"{log_type}: catch-up that starts exactly on a 15-second point: nothing lost, nothing twice "
          f"(control: 1.0.5 loses the last 15 s of each slice)", out["now"] == (0, 0) and out["1.0.5"][0] > 80, out)
    rnd = random.Random(7)
    offsets = [1, 2, 7_499, 14_998, 14_999] + [rnd.randrange(15_000) for _ in range(20)]
    bad = [(o, r) for o in offsets for r in [catch_up(new, log_type, o)] if r != (0, 0)]
    check(f"{log_type}: the same from {len(offsets)} other starting points", not bad, bad)

print()
print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
