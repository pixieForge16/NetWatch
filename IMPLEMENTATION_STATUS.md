# NETWATCH implementation status

## Milestone 1 — Desktop foundation

Completed. Flask desktop shell, loopback ephemeral server, PyWebView integration, logging/configuration, seven-page navigation and initial tests.

## Milestone 2 — Real interface and traffic monitoring

**Status: Implemented and verified for service, API, and automated tests.**

### Implemented files

- `netwatch/traffic.py`: psutil interface metadata/counters; single managed sampler; monotonic Mbps calculations; baseline/reset/missing-interface/error handling; bounded sample history; lock-protected snapshots; idempotent start and bounded stop.
- `netwatch/app.py`: `GET /api/interfaces`, `POST /api/interfaces/selected`, `GET /api/traffic`.
- `desktop/launcher.py`: starts monitor before serving; stops monitor during application shutdown.
- `static/js/app.js`, `static/css/app.css`: interface selector, live real-counter cards, bounded throughput chart, polling, and clear local-interface scope note.
- `tests/test_traffic.py`: rate calculation, baseline, reset, zero elapsed time, missing interface, bounded history, worker lifecycle, selection and API tests.
- `requirements.txt`: pinned `psutil==7.1.3` (Python 3.14 Windows wheel installed successfully).

### Verification

- `.venv\Scripts\python.exe -m pytest -q`: **8 passed**.
- Live loopback check ran with proxy bypass. Werkzeug reported `GET /api/interfaces` HTTP 200, bound host was `127.0.0.1`, and the JSON included actual host interfaces including Wi-Fi with OS byte counters. Server worker stopped cleanly (`STOPPED True`).
- Installed/imported psutil 7.1.3, Flask 3.1.2 and PyWebView successfully.
- No fake throughput values are generated. The first measurement is explicitly a collecting-baseline state.

### Remaining verification / limits

- Native desktop UI with the new traffic view has not yet been launched after these Milestone 2 changes. Run `start.bat`, switch Overview/Traffic and confirm rates update while network traffic changes.
- psutil counters are host-interface totals, not per-device router bandwidth.
- Device discovery and all subsequent milestones are not implemented.


## Milestone 3 — SQLite and history

**Status: Implemented and verified by automated tests.**

### Implemented

- `netwatch/storage.py`: SQLite initialization with schema version 1; traffic and network event tables; indexed timestamps/interface; foreign keys and busy timeout; parameterized filters; bounded pagination; CSV export in batched database reads; validated retention cleanup (14-day traffic default, 90-day network event retention).
- `config.py`: per-user database path under `%LOCALAPPDATA%\NETWATCH\netwatch.sqlite3`.
- `netwatch/traffic.py`: persist valid-rate traffic samples every five seconds; keep UI sampling at one second; run retention cleanup once daily; persistence errors are recorded in monitor state.
- `netwatch/app.py`: paginated `GET /api/history/traffic` and `/api/history/events`, CSV download `/api/history/traffic.csv`, and validated `POST /api/history/cleanup`.
- `static/js/app.js` and `static/css/app.css`: history table, pagination, and CSV export action.
- `tests/test_storage.py`: restart persistence, schema/foreign key configuration, parameterized filtering, pagination cap, retention cleanup, CSV/API behavior, and monitor persistence.

### Verification

- `.venv\Scripts\python.exe -m pytest -q`: **13 passed**.
- Persistence across database object recreation, pagination, cleanup, export, and API behavior are covered with temporary SQLite databases in tests.
- No user history is deleted except by the configured cleanup policy. No schema/data are discarded during startup.

### Limits

- Traffic samples and events persist locally; event insertion is provided by the store but event-producing alert/device modules belong to later milestones.
- Native desktop UI for the new History page has not been manually relaunched in this environment.
- The CSV endpoint streams database reads in batches internally, while its response body is assembled in memory; unusually large exports may use substantial memory.
- Device discovery and later milestones are not implemented.


## Run 1 — Milestones 4 and 5

**Status: Implemented; full automated suite passes. Desktop process launch was confirmed, but page-by-page visual regression remains pending because the window was minimized in the computer-use session.**

### Milestone 4 — Device discovery

- `netwatch/discovery.py`: selected-interface private IPv4 subnet detection; refuses more than 256 target hosts; Scapy ARP limited to that subnet; Windows `arp -a -N <selected-interface-address>` fallback with 3-second timeout and `shell=False`; subnet-constrained parsing; strict MAC normalization; bounded asynchronous reverse DNS with positive/negative cache; non-overlapping background scans; progress/cancel; explicit opt-in five-minute automatic scan scheduler (off by default).
- `netwatch/vendor.py`: offline local CSV OUI support and Scapy-bundled local manufacturer database fallback. No MAC address leaves the computer. The local database source/version is shown; unknown prefixes remain Unknown.
- `netwatch/storage.py`: schema version 2 migration adds discovery scans, devices, and observations; MAC-first identity, otherwise interface/subnet/IP temporary identity; first/last seen; duplicate observation protection; notes, friendly names, trust state, search/sort/page, and delete.
- `netwatch/app.py`: device list/detail/history, scan/status/cancel, automatic scan toggle, update/delete, CSV routes.
- `static/js/app.js`, `static/css/app.css`: scan and pause/enable controls, discovery method/limitations, searchable/filterable/sortable inventory, detail/history, rename/notes/trust/delete, export.
- Optional Scapy is pinned in `requirements-discovery.txt`; base dependencies do not require it. Scapy 2.6.1 installed successfully on Python 3.14.4. A parser/API test simulates Scapy unavailable and verifies the Windows neighbor-table fallback. No actual LAN scan was run during verification.

### Milestone 5 — Diagnostics

- `netwatch/diagnostics.py`: serialized managed job worker for ping, DNS (`nslookup`), traceroute (`tracert`), and HTTP/HTTPS; strict host/URL/options validation, bounded probe counts/hops/timeouts/output, `shell=False` argument arrays, cancellation for queued and subprocess operations, and clear unavailable/permission/timeout/unreachable results.
- Diagnostic runs are persisted in schema version 3 and exposed through per-test POST routes, job status/cancel routes, and paginated history.
- `static/js/app.js`, `static/css/app.css`: functional diagnostic form, result/loading/cancel display, and saved result table. Results are inserted as text.
- `tests/test_diagnostics.py`: valid/invalid targets and options, subprocess argument safety, output truncation, timeout, missing command, permission/OS errors, DNS failure, HTTP timeout, API validation, and persisted results.

### Verification

- `.venv\Scripts\python.exe -m pytest -q`: **46 passed**.
- `node --check static\js\app.js`: passed (no syntax errors).
- Confirmed installed versions: Python 3.14.4, Flask 3.1.2, PyWebView 6.1, psutil 7.1.3, Scapy 2.6.1, pytest 9.0.2.
- Confirmed local Scapy OUI lookup returns Cisco Systems, Inc. from its bundled offline database.
- Launched `app.py` through the existing virtual environment; Windows app inventory exposed a `NETWATCH` PyWebView window. Computer-use inspection reported the window minimized and accessibility controls unavailable, so Devices, Diagnostics, History, Overview, and Traffic were not manually page-checked in this run.
- Tests exercise neighbor-table fallback with Scapy deliberately unavailable. Npcap/Scapy ARP discovery on a real adapter was not run.

### Remaining limitations

- Visual/UI regression and clean window-close behavior need manual checking after restoring the minimized NETWATCH window.
- Native Scapy ARP behavior depends on Npcap and permissions; fallback only reports cached neighbors, not all LAN devices.
- Reverse DNS uses a bounded asynchronous resolver pool; an operating-system resolver call already in progress cannot be forcibly interrupted.
- HTTP diagnostics honor connection timeout; an in-flight urllib request cannot be interrupted immediately by the cancel button, but timeout is capped at 10 seconds.
- The bundled OUI source is Scapy 2.6.1’s local manufacturer database; exact upstream database build date is not published by that package.
- Run 2 Milestones 6 and 7 are recorded below.


## Run 2 — Milestones 6 and 7

### Milestone 6 — Security observations

**Status: Implemented; automated tests pass.**

- `netwatch/security.py` inspects local sockets with psutil and labels TCP `LISTEN` sockets as listening and UDP local endpoints as bound. Missing/denied process metadata and process races are reported as unavailable details; findings do not claim malware or compromise.
- `netwatch/discovery.py`, `netwatch/traffic.py`, and `netwatch/diagnostics.py` generate persisted first-seen/IP-change/not-observed, interface-state, and diagnostic-failure events from actual service observations. A not-observed scan result is not called offline.
- `netwatch/alerts.py` implements configurable sustained upload/download threshold alerts, duration, and cooldown. Alert settings, event deduplication/cooldowns, and acknowledgement persist through the database.
- `netwatch/storage.py` migrates schema version 3 to version 4 additively; migration tests verify old traffic/event rows survive. `netwatch/app.py` exposes socket, alert, settings, events, and acknowledgement endpoints.
- `static/js/app.js` and `static/css/app.css` show listening/bound sockets, permission/unavailable states, explainable alert history, configuration, and acknowledgement.
- Tests in `tests/test_security.py`, `tests/test_security_api.py`, and storage/discovery tests cover socket states/errors, event deduplication/change, sustained threshold/duration/cooldown, validation, persistence, acknowledgement, and migration.

### Milestone 7 — Packaging and release

**Status: Build completed; Windows packaged process/window launch and fresh user-data initialization observed.**

- Added `packaging/netwatch.spec`, `packaging/windows/netwatch.ico`, `requirements-build.txt`, `build.bat`, `clean.bat`, and `scripts/clean_build.py`. The build is one-folder and includes templates, static resources, PyWebView and Scapy resources. Cleanup targets only generated `build` and `dist\NETWATCH` paths; it preserves `.venv` and per-user data.
- `config.py` stores DB data under `%LOCALAPPDATA%\NETWATCH`; logging uses the same per-user data area. The package initializes a fresh `netwatch.sqlite3` and log directory when run outside the project directory.
- Python 3.14.4 compatibility was verified with installed pinned dependencies: Flask 3.1.2, PyWebView 6.1, psutil 7.1.3, Scapy 2.6.1, pytest 9.0.2, and PyInstaller 6.22.3.
- The `build.bat` command completed successfully. Its pre-build test gate reported **56 passed in 19.11s**. PyInstaller created `dist\NETWATCH\NETWATCH.exe` (11,528,370 bytes) and a 565-file one-folder output (44,209,050 bytes total at verification).
- Final full-suite rerun after documentation updates: `.venv\Scripts\python.exe -m pytest -q` reported **56 passed in 13.80s**.
- Launched the packaged executable with `%TEMP%` as working directory. Windows reported a live `NETWATCH` process and native window title/handle after startup; it remained running during a 30-second observation. Bundled `templates\index.html` and `static\css\app.css` exist. Its first-run user-data directory contained `netwatch.sqlite3` (94,208 bytes) and `netwatch.log` (0 bytes) in the process's LocalAppData location.
- Source Flask live smoke check: served from `127.0.0.1:62623`, `GET /api/interfaces` returned HTTP 200 and JSON. Proxy bypass was required. This shell environment initially blocked socket access; the successful run used elevated execution approval for a localhost-only check.
- Existing data preservation is covered by the v3-to-v4 database migration test. A separate packaged upgrade with a user's real database was not performed.

### Verification limits and warnings

- PyInstaller emitted non-fatal warnings for the optional Android WebView module, optional Scapy `krack` dependency (`cryptography`), generated pycparser tables, and missing `wpcap.dll`/libpcap. The packaged application therefore has no active libpcap provider in this environment; Scapy ARP capture may require Npcap. The Windows neighbor-cache discovery fallback remains available.
- The packaged process/window and bundled asset presence were verified, but the Codex Windows app inventory did not expose this unregistered executable window for visual inspection. The sandbox also denied TCP listener enumeration for the packaged process, so its packaged HTTP response and rendered page were not independently asserted. Source Flask HTTP behavior passed the live smoke check above.
- The current Windows environment is Windows 11. A separate clean Windows 10 machine and an installed-user upgrade scenario were not available for testing.

### Commands

From the project directory in PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\build.bat
.\dist\NETWATCH\NETWATCH.exe
```

To check working-directory independence:

```powershell
$exe = (Resolve-Path .\dist\NETWATCH\NETWATCH.exe).Path
Start-Process -FilePath $exe -WorkingDirectory $env:TEMP
```

**Milestone boundary:** Work in this run ends at Milestone 7. No Version 1.1/1.2/2.0 features or packet-content monitoring were started.
