# encoding: utf-8
#
# Radware CWAAP Event Collector - portal audit log (1.1.0)
#
# Reads the complete audit log of a Radware Cloud account (the portal's Audit Logs page:
# logins, failed logins, API key changes, changes in every service) through
# POST /api/sdcc/system/core/analytics/object/auditmessages with the Unified Account ID.
#
# The logic is the one of the Radware CWAAP Audit Log Collector 1.1.0 (Splunkbase 9741).
# Keep the two in step.
# ---------------------------------------------------------------------------

from __future__ import annotations

import calendar, hashlib, json, math, re, time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set, Tuple

API_HOST          = "https://api.radwarecloud.app"
SOURCETYPE        = "radware:cwaap:audit"
USER_AGENT        = "TA-radware-cwaap-event-collector/1.1.0"

DEFAULT_TIMEOUT_SEC          = 30
DEFAULT_MAX_BACKFILL_MIN     = 1440     # steady-state catch-up cap after an outage
DEFAULT_INITIAL_LOOKBACK_MIN = 0        # empty look-back: start from now, as the other log types do
CHECKPOINT_FMT               = "{stanza}:audit:last_ts"   # checkpoint of the activity log (audit without Unified Account ID)
MAX_RETRIES                  = 3
BACKOFF_BASE_SEC             = 2

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# ---- portal audit log (1.1.0) ----
PORTAL_ENDPOINT   = f"{API_HOST}/api/sdcc/system/core/analytics/object/auditmessages"
PORTAL_SOURCE     = "radware:cwaap:audit:portal"
PORTAL_TIME_FIELD = "modifiedTimestamp"   # ISO-8601 in the record; the range filter takes epoch ms
# Without a projection the API returns only the record id. "context" is left out on purpose: it
# is the whole configuration before and after a change (up to 3 MB in one record) and can hold
# sensitive settings, which do not belong in a log index. These are the other fields
# of the API guide plus modifiedTimestamp and type.
PORTAL_PROJECTION = ["id", "accountName", "accountId", "address", "countryName", "countryCode",
                     "action", "userName", "timestamp", "modifiedTimestamp", "entityTypeAlias",
                     "entityTypeDescription", "entityName", "serviceType", "entityId", "description",
                     "userAgent", "status", "filePath", "type"]
PORTAL_STATE_FMT             = "{stanza}:portal:state"
PORTAL_MAX_LOOKBACK_MIN      = 1_051_200   # two years
KV_PROBE_FMT                 = "{stanza}:kv_probe"
DEFAULT_PORTAL_PAGE_SIZE     = 500
DEFAULT_PORTAL_CHUNK_MIN     = 10080    # one-week slices
DEFAULT_RECONCILE_MIN        = 1440     # every run reads the last day again (see _collect_portal)
PORTAL_FUTURE_MS             = 86_400_000   # upper bound of the last slice: now + 1 day
MAX_PORTAL_KEYS              = 50_000
MAX_PAGES_PER_SLICE          = 2000
PORTAL_READS             = 3                # passes over a period when the API returns fewer records than it announces
PORTAL_REREAD_WAIT_SEC   = 2
MAX_SANE_MS              = 32_503_680_000_000   # 1 January 3000
SAVE_EVERY_EVENTS            = 200
RATE_LIMIT_MARKERS           = ("e0000047", "exceeded rate limit")

HEX24_RE = re.compile(r"^[0-9a-fA-F]{24}$")
_ISO_RE  = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|[+-]\d{2}:?\d{2})?$")

class RequestFailed(Exception):
    """Raised when a slice cannot be fetched; the run stops so no slice is skipped."""

class CheckpointUnavailable(Exception):
    """Raised by the helper when the checkpoint store (KV store) cannot be read or written.

    A failed read must never be taken for "no checkpoint": that would start a first
    run again and index records twice."""

class _Log:
    """Prefixes every message with the input name; several inputs share one log file."""

    def __init__(self, helper, stanza: str):
        self._h, self._p = helper, f"[{stanza}] "

    def debug(self, m):
        if str(self._h.get_log_level()).lower() == "debug":
            self._h.log_debug(self._p + m)

    def info(self, m):    self._h.log_info(self._p + m)
    def warning(self, m): self._h.log_warning(self._p + m)
    def error(self, m):   self._h.log_error(self._p + m)

def _utc(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

def _int_arg(helper, lg: _Log, name: str, default: int) -> int:
    raw = helper.get_arg(name)
    if raw in (None, ""):
        return default
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        lg.warning(f"{name}={raw!r} is not a whole number; using {default}")
        return default

def _safe_interval_sec(helper) -> int:
    try:
        return max(int(helper.get_interval()), 60)
    except Exception:
        return 300

def _cp_read(helper, key: str):
    """Read one checkpoint. Any failure becomes CheckpointUnavailable."""
    try:
        return helper.get_check_point(key)
    except CheckpointUnavailable:
        raise
    except Exception as exc:
        raise CheckpointUnavailable(f"read of '{key}' failed: {exc}")

def _cp_write(helper, key: str, value: str):
    """Write one checkpoint, three attempts. Any failure becomes CheckpointUnavailable."""
    last: Optional[Exception] = None
    for n in range(3):
        try:
            helper.save_check_point(key, value)
            return
        except Exception as exc:
            last = exc
            if n < 2:
                time.sleep(BACKOFF_BASE_SEC * math.pow(2, n))
    raise CheckpointUnavailable(f"write of '{key}' failed: {last}")

AUTH_HINT_PORTAL   = ("check that the API key is enabled and that the Unified Account ID "
                      "(context header) is the 24-character value from Account ID Details")

def _retry_after(r) -> int:
    try:
        return max(1, min(int(float((getattr(r, "headers", None) or {}).get("Retry-After", "60") or 60)), 900))
    except (TypeError, ValueError):
        return 60

def _post(helper, lg: _Log, hdrs, body, tout, url: str = PORTAL_ENDPOINT,
          auth_hint: str = AUTH_HINT_PORTAL) -> Dict[str, Any]:
    """POST one page. Returns the parsed body; raises RequestFailed when the
    page cannot be fetched (auth error, bad request, or retries exhausted)."""
    for n in range(MAX_RETRIES + 1):
        try:
            r = helper.send_http_request(url, "POST", payload=json.dumps(body),
                                         headers=hdrs, timeout=tout, verify=True, use_proxy=True)
            sc = r.status_code
            lg.debug(f"HTTP {sc} {url}")
            if sc == 200:
                data = r.json()
                return data if isinstance(data, dict) else {}
            if sc in (401, 403):
                raise RequestFailed(f"authentication/authorization failure ({sc}): {r.text[:300]} - {auth_hint}")
            text = str(getattr(r, "text", "") or "")
            # The API sometimes sends its rate limit as HTTP 400 with E0000047. Treat it as a 429.
            if sc == 429 or (sc == 400 and any(m in text.lower() for m in RATE_LIMIT_MARKERS)):
                wait = _retry_after(r)
                lg.warning(f"{sc} rate-limit - waiting {wait}s")
                time.sleep(wait)
                continue
            if sc == 400:
                raise RequestFailed(f"bad request (400): {text[:300]}")
            if sc == 404:
                raise RequestFailed(f"endpoint not found (404): {url}")
            if sc >= 500:
                lg.warning(f"{sc} server error, retry {n + 1}/{MAX_RETRIES}")
            else:
                raise RequestFailed(f"HTTP {sc}: {r.text[:300]}")
        except RequestFailed:
            raise
        except Exception as exc:
            lg.warning(f"request error {exc}, retry {n + 1}/{MAX_RETRIES}")
        if n < MAX_RETRIES:
            time.sleep(BACKOFF_BASE_SEC * math.pow(2, n))
    raise RequestFailed(f"max retries ({MAX_RETRIES}) exceeded")

# ===========================================================================
# Portal audit log (1.1.0)
#
# POST /api/sdcc/system/core/analytics/object/auditmessages, context header =
# Unified Account ID. Tested behaviour (December 2026), see docs/radware-api.md:
#   * a "modifiedTimestamp" range criterion filters by time: [from ms, to ms],
#     "from" inclusive and "to" exclusive. A "timestamp" criterion does not filter.
#   * "sort": "modifiedTimestamp:ASC" is honoured.
#   * "pageInstruction" pages by record id; "pageDescriptor.hasNext" ends a slice.
#   * a record can become visible some time after its modifiedTimestamp (three
#     hours seen once).
#   * Application Protection records are created when an operation starts and
#     carry a later modifiedTimestamp, so the portal stamps a record again.
#
# So a run does not read "from the newest record on". Every run reads again the
# whole reconcile window (default one day) before the previous run, and writes
# only the records it has not written before. The memory of written records is
# the key "<record id>|<modifiedTimestamp>", kept for the same window. A record
# that arrives late is found by a later run. If the portal ever updates a
# record, the new modifiedTimestamp makes it a new key and the updated record is
# written as a second event with the same _id.
# ===========================================================================

def _sane_ms(value) -> Optional[int]:
    """A number of epoch milliseconds between 1970 and 3000, else None (NaN, infinity, nonsense)."""
    try:
        ms = int(float(value))
    except (ValueError, OverflowError, TypeError):
        return None
    return ms if 0 <= ms < MAX_SANE_MS else None

def _iso_ms(value) -> Optional[int]:
    """Epoch milliseconds from an ISO-8601 time, or from a number of milliseconds."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return _sane_ms(value)
    txt = str(value).strip()
    if not txt:
        return None
    if re.match(r"^-?\d+(\.\d+)?$", txt):
        return _sane_ms(txt)
    m = _ISO_RE.match(txt)
    if not m:
        return None
    y, mo, d, hh, mm, ss, frac, tz = m.groups()
    try:
        secs = calendar.timegm((int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0, 0, 0))
    except (ValueError, OverflowError):
        return None
    if tz and tz != "Z":
        sign = -1 if tz[0] == "-" else 1
        digits = tz[1:].replace(":", "")
        secs -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return _sane_ms(secs * 1000 + (int((frac + "000")[:3]) if frac else 0))

def _portal_id(row: Dict[str, Any]) -> str:
    for f in ("_id", "id"):
        v = row.get(f)
        if v not in (None, ""):
            return str(v)
    return hashlib.sha1(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()

def _portal_key(row: Dict[str, Any]) -> str:
    """Identity of one version of a record: its id and its modification time."""
    version = row.get(PORTAL_TIME_FIELD)
    if version in (None, ""):
        version = row.get("timestamp")
    return f"{_portal_id(row)}|{'' if version is None else version}"

def _portal_ms(row: Dict[str, Any]) -> Optional[int]:
    ms = _iso_ms(row.get(PORTAL_TIME_FIELD))
    return ms if ms is not None else _iso_ms(row.get("timestamp"))

def _load_portal_state(helper, lg: _Log, stanza) -> Optional[Dict[str, Any]]:
    """{"read_ms", "floor_ms", "init_done", "keys": {key: ms}} or None when there is none.

    read_ms   - every record with a time before it was read at least once.
    floor_ms  - "keys" is complete from this time on; a run never reads before it.
    init_done - the initial look-back was read to the end at least once."""
    raw = _cp_read(helper, PORTAL_STATE_FMT.format(stanza=stanza))
    if raw in (None, ""):
        return None
    try:
        obj = raw if isinstance(raw, dict) else json.loads(str(raw))
        keys = {str(k): int(v) for k, v in dict(obj.get("keys") or {}).items()}
        read_ms = int(obj["read_ms"])
        return {"read_ms": read_ms, "floor_ms": int(obj.get("floor_ms", read_ms)),
                "init_done": bool(obj.get("init_done", True)), "keys": keys}
    except Exception as exc:
        # A state that cannot be read is not "no state": starting over would index records twice.
        raise CheckpointUnavailable(f"portal audit state of input '{stanza}' is unreadable ({exc}); "
                                    f"delete the KV store record '{PORTAL_STATE_FMT.format(stanza=stanza)}' "
                                    f"to start again from the initial look-back")

def _save_portal_state(helper, lg: _Log, stanza, read_ms: int, floor_ms: int, keys: Dict[str, int],
                       window_ms: int, init_done: bool, strays: Optional[Dict[str, int]] = None,
                       done_ms: Optional[int] = None) -> Tuple[Dict[str, int], int]:
    """Save the state. Returns (keys kept, floor_ms).

    Keys older than the next run can ask for are dropped. The exception is "strays": records
    the API returned for a period that their own time is not in (key -> end of that period).
    Their key is kept as long as the next run can ask for that period again.

    done_ms: every record with an earlier time was handled by this run. When more than
    MAX_PORTAL_KEYS records are remembered, the oldest of them before done_ms are dropped and
    floor_ms moves up to the same point, so the next runs do not read them again. The window
    gets shorter; no record is indexed twice."""
    keep_from = max(read_ms - window_ms, floor_ms)
    kept = {k: v for k, v in keys.items() if v >= keep_from or (strays is not None and strays.get(k, -1) > keep_from)}
    if len(kept) > MAX_PORTAL_KEYS:
        limit = read_ms if done_ms is None else done_ms
        old = sorted(v for v in kept.values() if v < limit)
        if old:
            cut = old[min(len(kept) - MAX_PORTAL_KEYS, len(old)) - 1] + 1
            kept = {k: v for k, v in kept.items() if v >= cut}
            if cut > floor_ms:
                floor_ms = cut
                lg.warning(f"more than {MAX_PORTAL_KEYS} audit records in the reconcile window; this input now "
                           f"reads again only from {_utc(cut)} on. A record with an earlier time that the API "
                           f"shows later is not collected")
    payload = {"v": 1, "read_ms": int(read_ms), "floor_ms": int(floor_ms),
               "init_done": bool(init_done), "keys": kept}
    _cp_write(helper, PORTAL_STATE_FMT.format(stanza=stanza), json.dumps(payload, separators=(",", ":")))
    return kept, floor_ms

def _portal_fetch_once(helper, lg: _Log, hdrs, lo: int, hi: int, size: int,
                       tout: int) -> Tuple[List[Dict[str, Any]], int, Optional[int]]:
    """One pass over lo <= modifiedTimestamp < hi. Returns (records, requests, announced total)."""
    rows: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    cursor: Optional[str] = None
    announced: Optional[int] = None
    requests = 0
    for _ in range(MAX_PAGES_PER_SLICE):
        page_instruction: Dict[str, Any] = {"size": size}
        if cursor:
            page_instruction.update({"id": cursor, "direction": "NEXT"})
        body = {
            "criteria": [{"key": PORTAL_TIME_FIELD, "value": [lo, hi]}],
            "projection": PORTAL_PROJECTION,
            "sort": f"{PORTAL_TIME_FIELD}:ASC",
            "pageInstruction": page_instruction,
        }
        data = _post(helper, lg, hdrs, body, tout, url=PORTAL_ENDPOINT, auth_hint=AUTH_HINT_PORTAL)
        requests += 1
        # The API answers every query, an empty period included, with a "documents" list and a
        # "pageDescriptor" object. Anything else is not "no records": the period is not read.
        if not isinstance(data.get("documents"), list) or not isinstance(data.get("pageDescriptor"), dict):
            raise RequestFailed("unexpected answer from the audit API (no 'documents' list or no "
                                "'pageDescriptor'); the period is read again by the next run")
        docs = [d for d in data["documents"] if isinstance(d, dict)]
        desc = data["pageDescriptor"]
        try:
            announced = int(desc.get("total"))
        except (TypeError, ValueError):
            pass
        fresh = 0
        for d in docs:
            k = _portal_key(d)
            if k in seen:
                continue
            seen.add(k)
            rows.append(d)
            fresh += 1
        more = bool(desc.get("hasNext")) if "hasNext" in desc else len(docs) >= size
        if not docs or not more:
            break
        if fresh == 0:
            raise RequestFailed("the audit API returned the same page again; paging stopped")
        cursor = docs[-1].get("_id") or docs[-1].get("id")
        if not cursor:
            raise RequestFailed("the audit API returned a record without an id; cannot ask for the next page")
        cursor = str(cursor)
    else:
        raise RequestFailed(f"more than {MAX_PAGES_PER_SLICE} pages in one slice; lower portal_chunk_minutes")
    return rows, requests, announced

def _portal_fetch(helper, lg: _Log, hdrs, lo: int, hi: int, size: int, tout: int) -> Tuple[List[Dict[str, Any]], int]:
    """Every record with lo <= modifiedTimestamp < hi. Returns (records, requests).

    When the API returns fewer records than the total it announces, the period is read again
    (PORTAL_READS passes in all) and the passes are merged."""
    merged: Dict[str, Dict[str, Any]] = {}
    requests = 0
    announced: Optional[int] = None
    for attempt in range(1, PORTAL_READS + 1):
        rows, n, announced = _portal_fetch_once(helper, lg, hdrs, lo, hi, size, tout)
        requests += n
        for row in rows:
            merged.setdefault(_portal_key(row), row)
        if announced is None or len(merged) >= announced:
            break
        if attempt < PORTAL_READS:
            lg.info(f"the audit API announced {announced} records for {_utc(lo)} -> {_utc(hi)} and returned "
                    f"{len(merged)}; reading the period again ({attempt + 1}/{PORTAL_READS})")
            time.sleep(PORTAL_REREAD_WAIT_SEC)
    else:
        lg.warning(f"the audit API announced {announced} records for {_utc(lo)} -> {_utc(hi)} and returned "
                   f"{len(merged)} in {PORTAL_READS} reads; what it returned is indexed. The next runs read "
                   f"the reconcile window again; a record of this period that is before that window and was "
                   f"not returned is not collected")
    return list(merged.values()), requests

def _collect_portal(helper, ew, lg: _Log, stanza: str, unified_id: str):
    """Portal audit log of the account: all services (logins, API keys, Application Protection...)."""
    page_size    = max(1, _int_arg(helper, lg, "portal_page_size", DEFAULT_PORTAL_PAGE_SIZE))
    timeout_sec  = _int_arg(helper, lg, "request_timeout", DEFAULT_TIMEOUT_SEC)
    chunk_min    = max(1, _int_arg(helper, lg, "portal_chunk_minutes", DEFAULT_PORTAL_CHUNK_MIN))
    window_min   = max(0, _int_arg(helper, lg, "reconcile_window_minutes", DEFAULT_RECONCILE_MIN))
    max_back_min = max(0, _int_arg(helper, lg, "max_backfill_minutes", DEFAULT_MAX_BACKFILL_MIN))
    init_lb_min  = _int_arg(helper, lg, "initial_lookback_minutes", DEFAULT_INITIAL_LOOKBACK_MIN)
    window_ms    = window_min * 60_000

    api_key = helper.get_arg("api_key")
    if not api_key:
        lg.error("API key missing; nothing to do")
        return
    if not HEX24_RE.match(unified_id):
        lg.warning(f"Unified Account ID '{unified_id[:8]}...' is not 24 hexadecimal characters; "
                   f"the API expects the Unified Account ID shown under Accounts > API Keys > "
                   f"Account ID Details (a wrong value produces HTTP 401)")
    hdrs = {
        "X-API-KEY":    api_key,
        "Context":      unified_id,
        "Content-Type": "application/json",
        "Accept":       "application/json",
        "User-Agent":   USER_AGENT,
    }

    now_ms = int(time.time() * 1000)
    state = _load_portal_state(helper, lg, stanza)
    keys: Dict[str, int] = {}

    if state is None:
        init_done = False
        if init_lb_min > 0:
            cutoff = now_ms - init_lb_min * 60_000
            lg.info(f"portal audit log: first run - initial look-back {init_lb_min} min")
        else:
            cutoff = now_ms - _safe_interval_sec(helper) * 1000
            lg.info(f"portal audit log: first run - starting from now (back-fill {_safe_interval_sec(helper)} s)")
        floor_ms = cutoff
        read_through = cutoff
        # An input that collected the Application Protection activity log before keeps that
        # checkpoint untouched. Nothing is taken from it: the portal audit log is read for the
        # whole look-back, so no record is left out. Application Protection changes of the
        # look-back period that the activity log already delivered are indexed once more, in
        # the portal format (source radware:cwaap:audit:portal).
        if _cp_read(helper, CHECKPOINT_FMT.format(stanza=stanza)) not in (None, ""):
            lg.info("portal audit log: this input collected the Application Protection activity log before; "
                    "Application Protection changes of the look-back period are indexed again in the portal "
                    f"format (source {PORTAL_SOURCE})")
        # Pin the start of the look-back now. A first run that fails (wrong key, no network)
        # is continued by the next run from the same start.
        keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms, init_done)
    else:
        keys = dict(state["keys"])
        init_done = state["init_done"]
        floor_ms = state["floor_ms"]
        read_through = min(state["read_ms"], now_ms)
        # The maximum catch-up limits what is read after an outage. It never applies while the
        # initial look-back is unfinished, and never to the normal distance between two runs.
        cap_ms = max(max_back_min * 60_000, 2 * _safe_interval_sec(helper) * 1000)
        gap_ms = now_ms - read_through
        if init_done and gap_ms > cap_ms and floor_ms < now_ms - cap_ms:
            cutoff = now_ms - cap_ms
            lg.warning(f"the last complete read ended {gap_ms // 60_000} min ago, more than the maximum catch-up "
                       f"of {cap_ms // 60_000} min - audit records between {_utc(read_through)} and {_utc(cutoff)} "
                       f"are skipped. Raise Maximum catch-up (minutes) to collect them")
            floor_ms = cutoff
            read_through = cutoff
        else:
            cutoff = max(read_through - window_ms, floor_ms)

    end_ms = now_ms + PORTAL_FUTURE_MS      # a clock behind the API's must not hide the newest records
    lg.info(f"portal audit log: reading {_utc(cutoff)} -> now ({len(keys)} record(s) remembered)")

    total = skipped = requests = slices = since_save = 0
    strays: Dict[str, int] = {}             # records returned for a period their time is not in
    failed: Optional[str] = None
    lo = cutoff
    slice_hi = cutoff
    while lo < end_ms:
        slice_hi = min(lo + chunk_min * 60_000, end_ms)
        slices += 1
        try:
            rows, n = _portal_fetch(helper, lg, hdrs, lo, slice_hi, page_size, timeout_sec)
            requests += n
        except RequestFailed as exc:
            failed = str(exc)
            break
        timed = []
        for row in rows:
            ms = _portal_ms(row)
            timed.append((ms if ms is not None else now_ms, _portal_key(row), row))
        timed.sort(key=lambda t: (t[0], t[1]))
        strays.update({t[1]: slice_hi for t in timed if not lo <= t[0] < slice_hi})
        for evt_ms, key, row in timed:
            if key in keys:
                skipped += 1
                continue
            ew.write_event(helper.new_event(
                data=json.dumps(row),
                time=evt_ms / 1000.0,
                source=PORTAL_SOURCE,
                sourcetype=SOURCETYPE,
                index=helper.get_output_index(),
            ))
            keys[key] = evt_ms
            total += 1
            since_save += 1
            if since_save >= SAVE_EVERY_EVENTS:
                # records are handled oldest first: everything before this one is done
                keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms,
                                                    init_done, strays, done_ms=min(evt_ms, slice_hi))
                since_save = 0
        read_through = max(read_through, min(slice_hi, now_ms))
        if slice_hi >= end_ms:
            init_done = True
        keys, floor_ms = _save_portal_state(helper, lg, stanza, read_through, floor_ms, keys, window_ms,
                                            init_done, strays, done_ms=slice_hi)
        since_save = 0
        lo = slice_hi

    note = f"{skipped} already indexed"
    if failed:
        lg.error(f"portal audit log: run stopped at slice {slices} ({_utc(lo)} -> {_utc(slice_hi)}): {failed}; "
                 f"{total} event(s) written ({note}); the next run resumes from there")
    else:
        lg.info(f"portal audit log: collected {total} events ({note}) in {slices} slice(s), "
                f"{requests} request(s); read through {_utc(read_through)}")

def collect(helper, ew, stanza: str, unified_id: str):
    """One run of the audit log type for an input that has a Unified Account ID."""
    lg = _Log(helper, f"audit:{stanza}")
    try:
        # Prove that the checkpoint store accepts a write before any event is written.
        # Events written without a saved checkpoint would be indexed again on the next run.
        _cp_write(helper, KV_PROBE_FMT.format(stanza=stanza), json.dumps({"ts": int(time.time() * 1000)}))
        _collect_portal(helper, ew, lg, stanza, unified_id)
    except CheckpointUnavailable as exc:
        lg.error(f"checkpoint store (KV store) unavailable: {exc}; the run stops here so that no "
                 f"record is indexed twice, and the next run continues from the last saved checkpoint")
