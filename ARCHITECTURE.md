# NETWATCH architecture

## Application flow

```text
PyWebView desktop.launcher
  ├─ Flask/Werkzeug on 127.0.0.1, ephemeral port
  ├─ TrafficMonitor ─ psutil counters ─ bounded in-memory chart buffer
  ├─ DiscoveryManager ─ selected private IPv4 subnet ─ Scapy or Windows neighbor cache
  ├─ DiagnosticsManager ─ bounded job queue ─ ping/nslookup/tracert/HTTP(S)
  ├─ AlertEngine ─ sustained-rate rules and interface/diagnostic events
  ├─ Socket inspection ─ psutil local TCP LISTEN / UDP bound endpoints
  └─ HistoryStore ─ SQLite and rotating logs under %LOCALAPPDATA%\NETWATCH
       ├─ traffic_samples
       ├─ network_events / alert_cooldowns / app_settings
       ├─ discovery_scans / devices / device_observations
       └─ diagnostic_runs
```

`netwatch.app.create_app` builds a testable Flask app and its services. The desktop launcher starts managed workers and Flask on loopback, opens PyWebView, then stops workers/server when the window closes. Frozen builds resolve bundled templates/static resources from the application bundle; writable database, settings, and logs remain in the current user's LocalAppData directory.

## Storage and migrations

HistoryStore uses SQLite schema version 4, indexed timestamp/interface fields, foreign keys, a five-second busy timeout, parameterized filters, and page limits capped at 500. Migrations are additive and preserve prior traffic/event rows. Traffic retention defaults to 14 days; events default to 90 days. Security alert rules are validated and stored in `app_settings`; event dedupe and cooldown state are persisted so restarts do not reset alert suppression. Acknowledgement is an event state update.

## Traffic, discovery, diagnostics

The traffic worker samples psutil counters every second, calculates rates with monotonic time, persists valid samples every five seconds, and keeps a bounded chart ring. Discovery is limited to a selected private IPv4 range of at most 256 usable hosts; ARP is targeted to that subnet, with a bounded Windows neighbor-cache fallback. Diagnostics use argument vectors with `shell=False`, validate all targets/options, cap outputs and runtime, and run in a single managed worker.

## Security observations and alerts

Socket inspection reads local process socket metadata with psutil. A TCP socket is labeled listening only when its status is LISTEN; UDP local endpoints are labeled bound. Access-denied or racing process information is represented as unavailable without suppressing the endpoint observation. The API and UI report these as local observations and make no malware/compromise conclusion.

Discovery emits first-seen and IP-change events based on saved observations; duplicate first-seen events are suppressed. A device absent from a completed scan gets a cautious not-observed event, not an offline assertion. Interface state and failed diagnostic events are persisted. Bandwidth alerts require a configured threshold to remain exceeded for the configured duration and obey a persistent cooldown.

## Windows packaging

`packaging/netwatch.spec` creates a one-folder PyInstaller distribution and includes templates, static assets, PyWebView backend modules, Scapy support, and the application icon. `build.bat` installs the pinned requirements, executes the full test suite, cleans only generated build outputs, and invokes PyInstaller. `clean.bat` preserves `.venv` and `%LOCALAPPDATA%\NETWATCH` data. WebView2 must be present on the target Windows system when that backend is selected. Packet capture depends on compatible Npcap; the packaged application may still use the Windows neighbor cache when libpcap is unavailable.

## Privacy and limits

The local web service binds exclusively to loopback. No cloud lookups are used. Interface throughput is host-wide, not router-wide/per-device bandwidth. Diagnostics contact only explicitly selected targets. A missing discovery observation is not proof of device absence. Security observations are explanatory telemetry, not a security verdict. Packet capture, deep packet inspection, malware detection, and automated security scanning are outside Milestone 7.
