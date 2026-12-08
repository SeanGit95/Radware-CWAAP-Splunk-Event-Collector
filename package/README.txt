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
