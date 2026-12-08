# Radware CWAAP Event Collector for Splunk

Source code of the Splunk add-on **Radware CWAAP Event Collector** ([Splunkbase app 7857](https://splunkbase.splunk.com/app/7857)).

The add-on collects Radware Cloud WAAP security events through the Radware Cloud API and indexes them in Splunk as JSON events. It can also collect the portal audit log.

Current version: **1.0.5**. Release notes are in [package/README.txt](package/README.txt).

## What it collects

| Log type | Sourcetype and source | Radware Cloud API |
|---|---|---|
| WAF | `radware:cwaap:waf` | `POST /mgmt/monitor/reporter/reports-ext/APPWALL_REPORTS` |
| WebDDoS | `radware:cwaap:webddos` | `POST /mgmt/monitor/reporter/reports-ext/L7_DDOS_ATTACK_REPORT` |
| Audit | `radware:cwaap:audit` | `POST /v1/userActivityLogs/reports/` |

All calls go to `https://api.radwarecloud.app`. The audit log holds Application Protection activity, such as changes to applications, CDN and API protection settings. Console logins and API key changes are not available through the API.

## Install and configure

1. Install the add-on from Splunkbase, or upload the package from the [Releases](https://github.com/SeanGit95/Radware-CWAAP-Splunk-Event-Collector/releases) page.
2. In the add-on, open **Inputs** and create an input:
   - **Application Protection ID**: in the Cloud portal, Accounts > API Keys > Account ID Details.
   - **API Key**: created under Accounts > API Keys. Splunk stores it encrypted.
   - **Log types**: WAF, WebDDoS and Audit.
   - **Interval**: 300 seconds is recommended.
   - **Index**.
   - Optional: the initial look-back and the maximum back-fill, in minutes.
3. Optional: set a proxy and the log level under **Configuration**.

The add-on keeps a checkpoint per input and log type in the Splunk KV store.

## Repository layout

- `globalConfig.json`: the UCC configuration (inputs, configuration pages, version).
- `package/`: the add-on source. The collector is `package/bin/input_module_event_collector.py`. `package/bin/event_collector_helper.py` connects it to the UCC framework.
- `build.py`: builds, cleans, packages and inspects the add-on.
- `tests/`: offline tests against a mocked API.

## Build

You need a Python 3.12 virtual environment with `splunk-add-on-ucc-framework` 6.6.0 and `splunk-appinspect`. By default `build.py` uses `.venv` next to it. Set `UCC_VENV` to use another one.

ucc-gen 6.6.0 upgrades pip before it installs the libraries, and it fails with pip 26. `build.py` therefore sets `PIP_CONSTRAINT` to `pip-constraint.txt`, which keeps pip at 25.2.

Windows (PowerShell):

```
py -3.12 -m venv .venv
.venv\Scripts\python -m pip install pip==25.2 splunk-add-on-ucc-framework==6.6.0 splunk-appinspect
.venv\Scripts\python build.py
```

Linux or macOS:

```
python3.12 -m venv .venv
.venv/bin/python -m pip install pip==25.2 splunk-add-on-ucc-framework==6.6.0 splunk-appinspect
.venv/bin/python build.py
```

The package is written to `dist/`, with the AppInspect reports next to it. Add `--skip-inspect` to skip AppInspect.

## Tests

The tests need Python 3.9 or later with `requests`. They use a mocked API and no network.

```
python tests/test_collector_1_0_5.py
python tests/test_collector_1_0_3.py
```

`test_collector_1_0_5.py` also runs the published 1.0.4 collector (`tests/fixtures/`) as a control, to show each 1.0.5 fix against the old behaviour.

## Legacy collector

The earlier collector for the legacy Cloud WAF portal (email and password sign-in) is kept on the [Radware-CWAF-Splunk-Collector](https://github.com/SeanGit95/Radware-CWAAP-Splunk-Event-Collector/tree/Radware-CWAF-Splunk-Collector) branch.

## License

MIT. See [LICENSE](LICENSE).
