# NETWATCH

NETWATCH is a local-first Windows desktop application for network visibility. The current implementation covers Milestones 1–7: the desktop shell, host-interface traffic and history, selected-subnet discovery, bounded diagnostics, local security observations and alerts, and one-folder Windows packaging.

## Windows prerequisites

- Windows 10/11 x64.
- Python 3.14.4 or a compatible Python version supported by the pinned dependencies. Python 3.14.4 was used to verify the current requirements.
- Microsoft Edge WebView2 Runtime for the PyWebView Edge Chromium backend. Install the Evergreen Runtime from Microsoft if it is missing. Other PyWebView backends may work but are not verified here.
- Optional: Npcap for active Scapy ARP discovery. Npcap installation mode and permissions may affect packet access. Without Scapy/Npcap, NETWATCH can use the Windows neighbor cache, which may not show every device.

## Create a virtual environment and install dependencies

From a PowerShell prompt in the project directory:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
```

Scapy is optional. To install it for Scapy-based discovery support:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-discovery.txt
```

## Launch from source

From the project directory, run:

```powershell
.\start.bat
```

The launcher starts Flask on `127.0.0.1` using an OS-assigned ephemeral port, opens the PyWebView window, and shuts down managed workers when the window closes. Application configuration keeps the database and rotating logs under `%LOCALAPPDATA%\NETWATCH`, independent of the current working directory.

### WebView2 troubleshooting

If the desktop window fails to open or reports that the Edge Chromium backend is unavailable, install or repair the Microsoft Edge WebView2 Evergreen Runtime, then relaunch `start.bat`. PyWebView may use a different backend on a machine with another supported GUI runtime, but this project’s Windows package was built and launch-checked with the available Windows environment.

## Build the Windows executable

Run the build script from PowerShell:

```powershell
.\build.bat
```

`build.bat` installs the pinned application, optional discovery, test, and packaging dependencies from `requirements.txt`, `requirements-discovery.txt`, `requirements-dev.txt`, and `requirements-build.txt`; runs the test suite; and builds the one-folder app at `dist\NETWATCH\NETWATCH.exe`. The `dist/NETWATCH/` directory is generated output and should not be committed; rebuild it from the source using `build.bat`. `clean.bat` removes generated `build/` and `dist/NETWATCH/` outputs without removing `.venv` or per-user application data.

## Build the Windows installer

First build the application folder as described above. Install Inno Setup 6 or 7 separately, then run:

```powershell
.\build_installer.bat
```

The script does not download or install Inno Setup. If `ISCC.exe` is missing, install Inno Setup 6 or 7 from [jrsoftware.org](https://jrsoftware.org/isinfo.php) and retry. A successful build creates `dist\installer\NETWATCH-Setup.exe`; this installer output is generated and should not be committed.

## Install, launch, and uninstall

Run `dist\installer\NETWATCH-Setup.exe` and follow the per-user setup wizard. NETWATCH installs under `%LOCALAPPDATA%\Programs\NETWATCH`; administrator privileges are not requested. Setup creates a Start Menu shortcut, offers an optional Desktop shortcut, and offers to launch NETWATCH when setup finishes. You can later launch it from either shortcut or Windows Installed Apps.

To remove NETWATCH, open **Settings → Apps → Installed apps**, select NETWATCH, and choose **Uninstall**. Uninstall removes the program files and shortcuts but preserves `%LOCALAPPDATA%\NETWATCH`, including the database, logs, settings, and history. Installing a later version in the same Windows user account reuses that data directory.

## Local data and privacy

NETWATCH stores `netwatch.sqlite3` and rotating `netwatch.log` under `%LOCALAPPDATA%\NETWATCH`. These files are local runtime data and should not be added to source control. The application binds its local web server to loopback only.

## Current capabilities and limits

- Traffic measurements are local interface counters from psutil, not per-device router bandwidth.
- History stores samples and events in a per-user SQLite database. Startup migrations preserve existing rows.
- Discovery is bounded to a selected private IPv4 subnet. A missing observation is not proof that a device is offline.
- Diagnostics are bounded, user-initiated checks and may contact the supplied target.
- Security observations include local TCP listening and UDP bound sockets, interface/discovery/diagnostic events, and sustained bandwidth alerts. These are explainable observations; they do not identify malware or prove compromise.
- Traffic capture, deep packet inspection, automated security scanning, and cloud lookups are not implemented.

See [ARCHITECTURE.md](ARCHITECTURE.md) for service/storage design and [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for tested results and remaining verification notes.
