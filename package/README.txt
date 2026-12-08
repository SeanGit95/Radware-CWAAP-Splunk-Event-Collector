Radware CWAAP Event Collector for Splunk
=========================================

Collects Radware Cloud WAAP data through the Radware Cloud API
(https://api.radwarecloud.app) and indexes it as JSON events:

  waf      WAF security events            sourcetype radware:cwaap:waf
  webddos  Web DDoS security events       sourcetype radware:cwaap:webddos
  audit    Portal user-activity (audit)   sourcetype radware:cwaap:audit

Configuration
-------------
1. In the Radware Cloud portal create an API key under Accounts > API Keys and
   note the Application Protection ID shown under "Account ID Details".
2. In Splunk open the add-on, Inputs > Create New Input, and enter the
   Application Protection ID, the API key and the log types to collect.
   Audit can be selected on its own.
3. Optional: "Initial look-back (minutes)" collects history on the first run
   only (for example 43200 for 30 days); raise "Maximum back-fill (minutes)"
   to the same value. The audit API serves at most the last 100 days.
4. Proxy and log level are under Configuration.

Recommended use
---------------
Use this add-on for the portal audit log, which is available through the API
only. For WAF and Web DDoS security events in new deployments Radware
recommends CWAAP Log Exporter (Amazon S3, Azure Blob Storage or SFTP) with the
matching Splunk input instead of API polling; the waf and webddos log types
remain available for existing API-based deployments.

Where to install
----------------
Single instance: on that instance. Distributed Splunk Enterprise: on the heavy
forwarder (or inputs data manager) that runs modular inputs, and on the search
heads so the sourcetype settings and legacy field aliases apply at search time;
indexers do not need it. Splunk Cloud Platform: install from the app browser
(vetted for Victoria and Classic) and create the input there, or run the input
on a customer-managed heavy forwarder that sends to the stack. Requires
Splunk 9.3 or later (Python 3.9) and outbound HTTPS to api.radwarecloud.app,
directly or through the proxy configured under Configuration > Proxy.

Release notes
-------------
1.0.5
- Fixed: WAF events were dropped when one request raised more than one
  event (for example two violations). Those events share the transaction
  ID and the timestamp, and the duplicate check kept only one. The check
  now uses each event's own ID.
- Fixed: the API returns events with the same timestamp in a different order
  on each page request, so an event at a page boundary could be skipped (for
  example 420 of 421 events). The add-on now asks for a stable order, checks
  each 5-minute slice against the total the API reports, and reads the slice
  again if an event is missing. A slice that stays short (for example above
  the API's 10,000 results per query) is logged as a warning.
- Fixed: when the API kept answering with a rate limit (HTTP 429), a server
  error or a network error after all retries, the 5-minute slice was
  skipped and its events were never collected. The run now stops there and
  the next run continues from the same point.
- Fixed: the API sometimes returns its rate limit as HTTP 400 (error
  E0000047). It was treated as a permanent error and the 5-minute slice was
  skipped. It is now retried like HTTP 429.
- Fixed: after a quiet period every run read all the empty time since the
  last event again (for example 70 requests per run after 6 quiet hours),
  which triggered rate limits. A run now continues from the end of what it
  read, minus 15 minutes so that events that reach the API late are still
  collected.
- Fixed: when the Splunk KV store (where the checkpoints are kept) was
  unavailable, every run started again from the initial look-back, which
  indexed events twice and flooded the API. A run now collects nothing and
  logs an error until the KV store is back, then continues from its
  checkpoint.
- Upgrading keeps the inputs and the checkpoint and indexes no event twice.

1.0.4
- Configuration > Proxy now offers the proxy type (HTTP, SOCKS4, SOCKS5),
  username and password, and remote DNS resolution. 1.0.3 exposed only host
  and port.
- Documentation: recommended use, deployment topology and migration guidance
  from the legacy Radware CWAF Event Collector (Splunkbase 5281).

1.0.3
- New "Audit (portal user activity)" log type: the portal Activity Log, the
  data the legacy "Radware CWAF Event Collector" (Splunkbase 5281) collected as
  "user_activity". Legacy field names (user, id, details, activity, userIP,
  country, event_type) are provided as search-time aliases.
- The input field formerly labelled "Account ID" is now "Application Protection
  ID" (Accounts > API Keys > Account ID Details). Using the internal account id
  produced HTTP 401.
- Fixed: events sharing the same timestamp were partially dropped.
- Fixed: "initial look-back" no longer overrides the checkpoint on every run;
  it applies to the first run only and is now configurable in the UI together
  with the maximum back-fill window.
- Fixed: checkpoints were keyed on the first character of the input name;
  they are now keyed on the full name and migrated automatically.
- Removed a test input stanza that shipped enabled in default/inputs.conf.
- Per-type catch-up slicing (5 minutes for WAF/WebDDoS, one day for audit)
  and clear logging of authentication and request errors.
- Explicit sourcetype definitions and Splunk Cloud role access (sc_admin).
- Rebuilt on the Splunk UCC framework (replaces the Add-on Builder 4.4.1
  packaging). Existing inputs, encrypted keys, proxy settings and checkpoints
  are preserved on upgrade.

1.0.2
- Initial public release: WAF and WebDDoS collection.

Support
-------
support@radware.com
