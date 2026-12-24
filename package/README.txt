Radware CWAAP Event Collector for Splunk
=========================================

Collects Radware Cloud WAAP data through the Radware Cloud API
(https://api.radwarecloud.app) and indexes it as JSON events:

  waf      WAF security events            sourcetype radware:cwaap:waf
  webddos  Web DDoS security events       sourcetype radware:cwaap:webddos
  audit    Portal audit log               sourcetype radware:cwaap:audit

Configuration
-------------
1. In the Radware Cloud portal create an API key under Accounts > API Keys and
   note the two IDs shown under "Account ID Details":
     Application Protection ID   a UUID. Needed for waf and webddos.
     Unified Account ID          24 characters. Needed for the complete audit
                                 log.
2. In Splunk open the add-on, Inputs > Create New Input, and enter the API key,
   the log types to collect and the IDs they need. Audit can be selected on its
   own, and then the Unified Account ID is enough.
3. Optional: "Initial look-back (minutes)" collects history on the first run
   only (for example 43200 for 30 days); raise "Maximum back-fill (minutes)"
   to the same value. The API keeps about three months of the portal audit log.
4. Proxy and log level are under Configuration.

The audit log
-------------
The IDs of the input decide which audit log it collects.

  With the Unified Account ID   The complete portal audit log: console logins
  (recommended, from 1.1.0)     and logouts, failed logins, user invitations,
                                API key creation, change and deletion, and the
                                configuration changes made in every service.
                                This is the log of the portal's Audit Logs
                                page. Source radware:cwaap:audit:portal.

  Without it (as in 1.0.5)      The Application Protection activity log only.
                                No logins and no API key changes.
                                Source radware:cwaap:audit.

The field names user, details, userIP, country, user_agent, activity, id and
event_type work for both at search time.

Not collected: the configuration before and after a change (the API's context
field). It is large and can hold sensitive settings.

Example searches:
  sourcetype=radware:cwaap:audit activity=LOGIN status=FAILED
      | table _time user userIP country details
  sourcetype=radware:cwaap:audit entityTypeAlias=AccountKey
      | table _time user activity entityName details

Upgrade from 1.0.5
------------------
Install 1.1.0 over 1.0.5. Existing inputs keep collecting exactly what they
collected before, until you edit them.

To get the complete audit log with an existing input, edit it, enter the
Unified Account ID and save. The first run then collects the audit log of the
"Initial look-back" period once. Application Protection changes of that period
which 1.0.5 already indexed are indexed once more, in the portal format. The
source field tells the two apart. The waf and webddos checkpoints do not
change.

Do not collect the same audit log with this add-on and with the Radware CWAAP
Audit Log Collector (Splunkbase 9741) at the same time. Every record would be
indexed twice.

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
1.1.0
- New: the Audit log type can collect the complete portal audit log. Enter the
  new input field Unified Account ID. The input then collects console logins
  and logouts, failed logins, user invitations, API key creation, change and
  deletion, and the changes made in every service. Until now Audit held
  Application Protection changes only.
- Application Protection ID is no longer required for an input that collects
  only Audit with a Unified Account ID.
- The field names user, id, details, activity, userIP and country also work for
  the new records.
- Fixed: when the API refused a request (HTTP 401, 403, 400 or 404), 1.0.5 took
  the period for empty and continued after it. The events of that period were
  not collected, for example while the API key was disabled. The add-on now
  reads the period again until the API answers. The API also sends HTTP 403
  for a short time after too many requests. The add-on then waits and asks
  again.
- Fixed: a restart of Splunk in the middle of a run, for example during an
  upgrade, indexed one page of events (up to 200) twice. Splunk stops the KV
  store first, and the add-on then wrote events without a saved checkpoint.
- Fixed: a catch-up over more than five minutes that started exactly on a
  15-second point (rare, about one in 15,000) missed the last 15 seconds of
  each five-minute slice of WAF and Web DDoS events.
- Fixed: Splunk could read a part of an IPv6 address in an event as the time
  of the event, so the event was indexed with a wrong time (about 1 of 100
  events with an IPv6 address in our test). The event time is now always the
  time that Radware reports. Events indexed before the upgrade do not change.
- Existing inputs, API keys and checkpoints are kept, and an input collects the
  same log types as before the upgrade.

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
