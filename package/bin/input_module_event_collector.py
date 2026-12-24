# encoding: utf-8
#
# Radware CWAAP Event Collector - modular-input logic
#
# Author : Sean Ramati
# Updated: 2026-12-24  (1.1.0: complete portal audit log with the Unified Account ID,
#                       see portal_audit.py)
#          2026-09-02  (1.0.3: audit / user-activity input, duplicate-safe
#                       checkpoints, initial look-back applied to first run only)
# ---------------------------------------------------------------------------

from __future__ import annotations

import hashlib, json, math, re, time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Set, Tuple

import portal_audit

# ----------------------- Configuration constants --------------------------
API_HOST    = "https://api.radwarecloud.app"
REPORTS_EXT = f"{API_HOST}/mgmt/monitor/reporter/reports-ext"
USER_AGENT  = "TA-radware-cwaap-event-collector/1.1.0"

# Each log type maps to one API endpoint. All endpoints share the same
# request envelope (criteria / pagination / order) but differ in the time
# field and in the key that carries the rows in the response.
LOG_TYPE_MAP: Dict[str, Dict[str, Any]] = {
    # High-volume security events: the reporter caps the pageable result
    # window (totalHits is reported as 10000), so catch-up is sliced into
    # short chunks to keep every slice well below that limit.
    "waf": {
        "endpoint":     f"{REPORTS_EXT}/APPWALL_REPORTS",
        "source":       "radware:cwaap:waf",
        "sourcetype":   "radware:cwaap:waf",
        "time_field":   "receivedTimeStamp",
        "rows_key":     "data",
        # Each event has its own "_id". One request can raise several events that
        # share transId and timestamp, so transId is only a fallback (1.0.5).
        "id_fields":    ("_id", "transId", "id"),
        "legacy_id_fields": ("transId", "id"),   # ids in checkpoints written by 1.0.3/1.0.4
        "sorting_type": "STRING",
        # Equal timestamps came back in a different order on each request, so offset paging could
        # skip an event at a page boundary. A second sort key makes the order stable (1.0.5).
        "tie_sort_field": "_id",
        "chunk_min":    5,
    },
    "webddos": {
        "endpoint":     f"{REPORTS_EXT}/L7_DDOS_ATTACK_REPORT",
        "source":       "radware:cwaap:webddos",
        "sourcetype":   "radware:cwaap:webddos",
        "time_field":   "receivedTimeStamp",
        "rows_key":     "data",
        # Each event has its own "_id". One request can raise several events that
        # share transId and timestamp, so transId is only a fallback (1.0.5).
        "id_fields":    ("_id", "transId", "id"),
        "legacy_id_fields": ("transId", "id"),   # ids in checkpoints written by 1.0.3/1.0.4
        "sorting_type": "STRING",
        "chunk_min":    5,
    },
    # Audit log of an input without a Unified Account ID: the Application Protection activity
    # log only. With a Unified Account ID the audit log type is read by portal_audit.py (1.1.0).
    # Same endpoint family the legacy
    # "Radware CWAF Event Collector" (Splunkbase 5281) used on portal-ng,
    # now served by api.radwarecloud.app with x-api-key / context headers.
    # Low volume, so one-day slices; the API rejects start dates older than
    # 100 days ("max days: 100"), hence the window clamp.
    "audit": {
        "endpoint":        f"{API_HOST}/v1/userActivityLogs/reports/",
        "source":          "radware:cwaap:audit",
        "sourcetype":      "radware:cwaap:audit",
        "time_field":      "startDate",
        "rows_key":        "userActivityLogs",
        "id_fields":       ("trackingId", "id"),
        "sorting_type":    None,
        "chunk_min":       1440,
        "max_window_days": 100,
    },
}

DEFAULT_PAGE_SIZE        = 200
DEFAULT_TIMEOUT_SEC      = 30
DEFAULT_CHUNK_MIN        = 5
DEFAULT_MAX_BACKFILL_MIN = 1440      # 24 h
CHECKPOINT_FMT           = "{stanza}:{log_type}:last_ts"
MAX_RETRIES              = 3
BACKOFF_BASE_SEC         = 2
MAX_IDS_PER_CHECKPOINT   = 5000
# After a quiet period the checkpoint moves to the end of what was read, minus this margin,
# so a run does not re-read hours of empty history (which triggers HTTP 429) and events that
# reach the API late are still read on the next run (1.0.5).
RESCAN_MARGIN_MIN        = 15
RECONCILE_READS          = 5        # reads of one slice while fewer events than totalHits came back
RESULT_WINDOW            = 10_000   # the reporter API answers at most this many results per query

# ------------------------ helper: log-type parsing ------------------------
def _parse_log_types(raw) -> List[str]:
    """
    Return a list of log-type keys, no matter how the Splunk multiselect
    encodes them (list, JSON list string, or tilde / comma separated string).
    """
    if raw is None:
        return []

    if isinstance(raw, (list, tuple, set)):
        tokens = list(raw)
    else:
        txt = str(raw).strip()
        if txt.startswith("[") and txt.endswith("]"):
            try:
                tokens = json.loads(txt)
            except Exception:
                tokens = [txt]
        else:
            tokens = re.split(r"[^\w]+", txt)

    seen, out = set(), []
    for t in tokens:
        t = str(t).strip().lower()
        if t and t not in seen:
            seen.add(t)
            out.append(t)
    return out

# -------------------------- Validation callback ---------------------------
def validate_input(helper, definition):
    account_id = str(definition.parameters.get("account_id") or "").strip()
    unified_id = str(definition.parameters.get("unified_account_id") or "").strip()
    if not definition.parameters.get("api_key"):
        raise ValueError("API Key must be provided")

    log_types = _parse_log_types(definition.parameters.get("log_type"))

    if not log_types:
        raise ValueError("Select at least one Log Type")

    bad = [v for v in log_types if v not in LOG_TYPE_MAP]
    if bad:
        raise ValueError(
            f"Unsupported log_type(s): {', '.join(bad)} "
            f"(valid: {', '.join(LOG_TYPE_MAP)})"
        )

    if unified_id and not portal_audit.HEX24_RE.match(unified_id):
        raise ValueError("Unified Account ID must be the 24-character Unified Account ID from "
                         "Account ID Details")
    if unified_id and "audit" not in log_types:
        raise ValueError("Unified Account ID is used by the Audit log type only. Select Audit, "
                         "or leave Unified Account ID empty")
    if not account_id and (set(log_types) != {"audit"} or not unified_id):
        raise ValueError("Application Protection ID must be provided. Only an input that collects "
                         "just Audit with a Unified Account ID can leave it empty")

# ----------------------------- Misc. helpers ------------------------------
def _d(helper, msg):
    if helper.get_log_level().lower() == "debug":
        helper.log_debug(msg)

def _utc(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")

def _safe_interval_sec(helper) -> int:
    try:
        if hasattr(helper, "get_interval"):
            return max(int(helper.get_interval()), 300)
    except Exception:
        pass
    return 300

# ------------------------------ Stanza name -------------------------------
def _stanza_name(helper) -> str:
    """
    Return the input name (the part after 'event_collector://').
    The Add-on Builder helper returns a plain string when the process serves
    one stanza and a list otherwise; versions up to 1.0.2 indexed [0] on the
    string and therefore keyed checkpoints on the first character only.
    """
    names = helper.get_input_stanza_names()
    if isinstance(names, (list, tuple, set)):
        names = next(iter(names), "") if names else ""
    name = str(names or "default")
    return name.split("://", 1)[1] if "://" in name else name

# ------------------------------ Checkpoints -------------------------------
# Stored value is JSON: {"ts": <newest event ms>, "ids": [<ids seen at ts>]}.
# Versions up to 1.0.2 stored a bare integer; that is still accepted.
def _load_checkpoint(helper, stanza, log_type) -> Tuple[Optional[int], Set[str]]:
    raw = helper.get_check_point(CHECKPOINT_FMT.format(stanza=stanza, log_type=log_type))
    if raw in (None, "") and stanza:
        # 1.0.2 keyed on the first character of the stanza name; migrate it.
        legacy_raw = helper.get_check_point(CHECKPOINT_FMT.format(stanza=stanza[0], log_type=log_type))
        if legacy_raw not in (None, ""):
            helper.log_info(f"[{log_type}] migrating 1.0.2 checkpoint key '{stanza[0]}' -> '{stanza}'")
            raw = legacy_raw
    if raw in (None, ""):
        return None, set()
    try:
        if isinstance(raw, dict):
            obj = raw
        else:
            txt = str(raw).strip()
            obj = json.loads(txt) if txt.startswith("{") else {"ts": int(float(txt)), "ids": []}
        ts = int(obj.get("ts"))
        ids = set(str(i) for i in obj.get("ids", []))
        return ts, ids
    except Exception as exc:
        helper.log_warning(f"[{log_type}] unreadable checkpoint {raw!r} ({exc}); ignoring it")
        return None, set()

def _save_checkpoint(helper, stanza, log_type, ts_ms: int, ids: Set[str]):
    payload = {"ts": int(ts_ms), "ids": sorted(ids)[:MAX_IDS_PER_CHECKPOINT]}
    helper.save_check_point(
        CHECKPOINT_FMT.format(stanza=stanza, log_type=log_type), json.dumps(payload))

# ---------------------------- Request helpers -----------------------------
def _make_payload(cfg, lower, upper, page, size):
    order: Dict[str, Any] = {"type": "Order", "order": "ASC", "field": cfg["time_field"]}
    if cfg.get("sorting_type"):
        order["sortingType"] = cfg["sorting_type"]
    orders = [order]
    if cfg.get("tie_sort_field"):
        orders.append({"type": "Order", "order": "ASC", "field": cfg["tie_sort_field"], "sortingType": "STRING"})
    return {
        "criteria": [{
            "type": "timeFilter",
            "field": cfg["time_field"],
            "includeLower": True,
            "includeUpper": True,
            "lower": lower,
            "upper": upper,
        }],
        "pagination": {"page": page, "size": size},
        "order": orders,
    }

def _is_rate_limit(text) -> bool:
    t = (text or "")
    return "E0000047" in t or "exceeded rate limit" in t.lower()


class _TransientFailure(Exception):
    """Retries exhausted on 429, 5xx or a network error, or the API refused the request (401, 403).
    The run must stop so the next run resumes from the checkpoint. Skipping the slice would lose
    its events (1.0.5; 401 and 403 since 1.1.0)."""


def _short(text, limit: int = 300) -> str:
    """One line of an answer for the log. The API's edge answers with whole HTML pages."""
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", str(text or ""))).strip()[:limit]


def _is_edge_refusal(resp) -> bool:
    """HTTP 403 as an HTML page comes from the protection in front of the API, seen after about
    100 requests in a few seconds. It is temporary. The API itself answers in JSON."""
    return resp.status_code == 403 and "<html" in str(resp.text or "").lower()


def _post(helper, url, hdrs, body, tout) -> Optional[Dict[str, Any]]:
    for n in range(MAX_RETRIES + 1):
        try:
            r = helper.send_http_request(
                url, "POST",
                payload=json.dumps(body),
                headers=hdrs,
                timeout=tout,
                verify=True,
                use_proxy=True,
            )
            sc = r.status_code
            _d(helper, f"HTTP {sc} {url}")
            if sc == 200:
                return r.json()
            if sc == 404:
                helper.log_warning(f"Endpoint {url} not found (404)")
                return None
            if sc == 400 and _is_rate_limit(r.text):
                # The reporter wraps its identity-provider rate limit (Okta E0000047) in a 400.
                # It is temporary: wait and retry like a 429 (1.0.5).
                helper.log_warning("400 rate-limit (E0000047) - wait 60s")
                time.sleep(60)
            elif sc == 400:
                helper.log_error(f"Bad request (400) for {url}: {_short(r.text)}")
                return None
            elif _is_edge_refusal(r):
                helper.log_warning("403 page from the API (too many requests in a short time) - wait 60s")
                time.sleep(60)
            elif sc in (401, 403):
                helper.log_error(f"Authentication/authorization failure ({sc}) for {url}: "
                                 f"{_short(r.text)} - check API key state, Context and roles")
                raise _TransientFailure()
            elif sc == 429:
                wait = int(r.headers.get("Retry-After", "60"))
                helper.log_warning(f"429 rate-limit - wait {wait}s")
                time.sleep(wait)
            elif sc >= 500:
                helper.log_warning(f"{sc} server error, retry {n+1}")
            else:
                helper.log_error(f"{sc} error, body: {_short(r.text)}")
                return None
        except _TransientFailure:
            raise
        except Exception as exc:
            helper.log_warning(f"Request error {exc}, retry {n+1}")
        time.sleep(BACKOFF_BASE_SEC * math.pow(2, n))
    helper.log_error("Max retries exceeded; stopping this run, the next run resumes from the checkpoint")
    raise _TransientFailure()

def _extract_rows(body, cfg) -> List[Dict[str, Any]]:
    """Return the list of event rows regardless of envelope shape."""
    if not isinstance(body, dict):
        return []
    rows = body.get(cfg["rows_key"])
    if rows is None:
        rows = body.get("data") or body.get("userActivityLogs") or []
    out = []
    for w in rows:
        if isinstance(w, dict) and isinstance(w.get("row"), dict):
            out.append(w["row"])
        elif isinstance(w, dict):
            out.append(w)
    return out

def _event_id(row: Dict[str, Any], cfg, fields_key: str = "id_fields") -> str:
    for f in cfg.get(fields_key) or cfg["id_fields"]:
        v = row.get(f)
        if v not in (None, ""):
            return str(v)
    return hashlib.sha1(json.dumps(row, sort_keys=True, default=str).encode()).hexdigest()

def _total_hits(body) -> Optional[int]:
    md = body.get("metaData") if isinstance(body.get("metaData"), dict) else {}
    v = md.get("totalHits", body.get("totalHits"))
    try:
        return int(v)
    except (TypeError, ValueError):
        return None

def _event_ms(row: Dict[str, Any], cfg, default_ms: int) -> int:
    v = row.get(cfg["time_field"])
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return default_ms

# -------------------------------- Main loop -------------------------------
def collect_events(helper, ew):
    helper.set_log_level(helper.get_log_level())          # honour DEBUG
    stanza = _stanza_name(helper)

    log_types = _parse_log_types(helper.get_arg("log_type"))
    if not log_types:
        helper.log_error("No valid log_type supplied; nothing to do")
        return

    page_size    = int(helper.get_arg("page_size") or DEFAULT_PAGE_SIZE)
    timeout_sec  = int(helper.get_arg("request_timeout") or DEFAULT_TIMEOUT_SEC)
    chunk_arg    = helper.get_arg("backfill_chunk_minutes")
    max_back_min = int(helper.get_arg("max_backfill_minutes") or DEFAULT_MAX_BACKFILL_MIN)
    init_lb_min  = int(helper.get_arg("initial_lookback_minutes") or 0)

    account_id = helper.get_arg("account_id")
    unified_id = str(helper.get_arg("unified_account_id") or "").strip()
    api_key    = helper.get_arg("api_key")
    hdrs = {
        "X-API-KEY":    api_key,
        "Context":      account_id,
        "Content-Type": "application/json",
        "Accept":       "application/json",
        "User-Agent":   USER_AGENT,
    }

    for log_type in log_types:
        cfg = LOG_TYPE_MAP.get(log_type)
        if cfg is None:
            helper.log_warning(f"[{log_type}] unsupported log_type - skipped "
                               f"(valid: {', '.join(LOG_TYPE_MAP)})")
            continue

        if log_type == "audit" and unified_id:
            portal_audit.collect(helper, ew, stanza, unified_id)      # complete portal audit log
            continue

        now_ms = int(time.time() * 1000)
        chunk_min = int(chunk_arg or cfg.get("chunk_min") or DEFAULT_CHUNK_MIN)
        try:
            cp_ts, cp_ids = _load_checkpoint(helper, stanza, log_type)
        except Exception as exc:
            helper.log_error(f"[{log_type}] {exc} - nothing collected this run, so no event is "
                             f"indexed twice; collection resumes when the KV store is available")
            continue

        if cp_ts is not None:
            start_ms = cp_ts                       # resume, inclusive
        elif init_lb_min:
            start_ms = now_ms - init_lb_min * 60_000
            helper.log_info(f"[{log_type}] first run - initial look-back {init_lb_min} min")
        else:
            start_ms = now_ms - _safe_interval_sec(helper) * 1000
            helper.log_info(f"[{log_type}] first run - back-fill {_safe_interval_sec(helper)} s")

        cap_ms = now_ms - max_back_min * 60_000
        if start_ms < cap_ms:
            helper.log_warning(f"[{log_type}] gap > {max_back_min} min - skipping older data")
            start_ms = cap_ms
            cp_ids = set()

        # Some endpoints refuse start dates beyond a fixed retention horizon.
        max_days = cfg.get("max_window_days")
        if max_days:
            api_floor_ms = now_ms - (max_days * 1440 - 60) * 60_000     # one hour of margin
            if start_ms < api_floor_ms:
                helper.log_warning(f"[{log_type}] API only serves the last {max_days} days - "
                                   f"clamping start to {_utc(api_floor_ms)}")
                start_ms = api_floor_ms
                cp_ids = set()

        helper.log_info(f"[{log_type}] catch-up {_utc(start_ms)} -> {_utc(now_ms)} "
                        f"in {chunk_min}-min chunks")

        total, slices = 0, 0
        newest_ts, newest_ids = (cp_ts if cp_ts is not None else start_ms), set(cp_ids)
        floor_ts, floor_ids   = newest_ts, set(cp_ids)     # already indexed before this run

        stopped, scanned_to, cp_failed = False, None, False
        while start_ms < now_ms and not stopped:
            end_ms = min(start_ms + chunk_min * 60_000 - 1, now_ms)
            # The reporter API rounds both ends of a time filter down to 15 seconds. A slice that asked
            # up to one millisecond before such a point missed its last 15 seconds, so a full slice asks
            # up to the start of the next one. An event at that very point is skipped there by its ID (1.1.0).
            upper_ms = end_ms if end_ms == now_ms else end_ms + 1
            slices += 1
            # Every event of the slice is read once even if a page boundary moved: ids seen in this
            # slice are skipped, and the slice is read again (up to RECONCILE_READS times) while fewer
            # distinct events than the API's totalHits came back (1.0.5).
            page, slice_seen, slice_total, reads = 0, set(), None, 1
            refused = False                      # a request of this slice was answered with an error (1.1.0)
            while True:
                try:
                    body = _post(helper, cfg["endpoint"], hdrs,
                                 _make_payload(cfg, start_ms, upper_ms, page, page_size),
                                 timeout_sec)
                except _TransientFailure:
                    helper.log_error(f"[{log_type}] stopped at {_utc(start_ms)} page {page}; "
                                     f"events from there on are collected by the next run")
                    stopped = True
                    break
                refused = refused or body is None
                rows = _extract_rows(body, cfg)
                if page == 0 and isinstance(body, dict):
                    slice_total = _total_hits(body) if slice_total is None else max(slice_total, _total_hits(body) or 0)
                if not rows:
                    if (not stopped and slice_total and len(slice_seen) < slice_total <= RESULT_WINDOW
                            and reads < RECONCILE_READS):
                        reads, page = reads + 1, 0
                        continue
                    break
                # Prove that the checkpoint store still accepts a write before the page is written.
                # When Splunk stops, the KV store goes first. A page written after that was indexed
                # again by the next run (1.1.0).
                try:
                    _save_checkpoint(helper, stanza, log_type, newest_ts, newest_ids)
                except Exception as exc:
                    helper.log_error(f"[{log_type}] {exc} - stopping this run before the next events are written")
                    stopped = cp_failed = True
                    break
                for row in rows:
                    evt_ms = _event_ms(row, cfg, end_ms)
                    evt_id = _event_id(row, cfg)
                    if evt_id in slice_seen:
                        continue                       # read before in this slice
                    slice_seen.add(evt_id)
                    if evt_ms < floor_ts or (evt_ms == floor_ts and (
                            evt_id in floor_ids or _event_id(row, cfg, "legacy_id_fields") in floor_ids)):
                        continue                       # indexed on a previous run
                    if evt_ms == newest_ts and evt_id in newest_ids:
                        continue                       # duplicate within this run
                    ew.write_event(helper.new_event(
                        data=json.dumps(row),
                        time=evt_ms / 1000.0,
                        source=cfg["source"],
                        sourcetype=cfg["sourcetype"],
                        index=helper.get_output_index(),
                    ))
                    total += 1
                    if evt_ms > newest_ts:
                        newest_ts, newest_ids = evt_ms, {evt_id}
                    elif evt_ms == newest_ts:
                        newest_ids.add(evt_id)
                try:
                    _save_checkpoint(helper, stanza, log_type, newest_ts, newest_ids)
                except Exception as exc:
                    helper.log_error(f"[{log_type}] {exc} - stopping this run")
                    stopped = cp_failed = True
                    break
                if len(rows) < page_size:
                    if (slice_total and len(slice_seen) < slice_total <= RESULT_WINDOW
                            and reads < RECONCILE_READS):
                        reads, page = reads + 1, 0      # some event was not returned: read the slice again
                        continue
                    break
                page += 1
            if not stopped and slice_total and len(slice_seen) < slice_total:
                helper.log_warning(f"[{log_type}] slice {_utc(start_ms)}: {len(slice_seen)} of {slice_total} "
                                   f"events returned after {reads} read(s)"
                                   + (" - the API returns at most 10,000 per query" if slice_total > RESULT_WINDOW else ""))
            if not stopped and not refused:
                scanned_to = end_ms             # this slice was read completely
            start_ms = end_ms + 1

        save_ts, save_ids = newest_ts, newest_ids
        if scanned_to is not None:
            quiet_floor = scanned_to + 1 - RESCAN_MARGIN_MIN * 60_000
            if quiet_floor > newest_ts:              # nothing indexed at or after quiet_floor
                save_ts, save_ids = quiet_floor, set()
        if not cp_failed:
            try:
                _save_checkpoint(helper, stanza, log_type, save_ts, save_ids)
            except Exception as exc:
                helper.log_error(f"[{log_type}] {exc}")
        helper.log_info(f"[{log_type}] collected {total} events in {slices} slice(s); "
                        f"checkpoint={_utc(save_ts)}")
