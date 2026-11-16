"""Real per-interface traffic sampling and rate calculation."""
from collections import deque
import threading
import time
from datetime import datetime, timezone

import psutil


class TrafficMonitor:
    def __init__(self, interval=1.0, history_size=300, counter_reader=None, history_store=None, persist_interval=5.0, alert_engine=None):
        self.interval = interval
        self._read = counter_reader or psutil.net_io_counters
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._selected = None
        self._baseline = {}
        self._latest = None
        self._history = deque(maxlen=history_size)
        self._error = None
        self._history_store = history_store
        self._persist_interval = persist_interval
        self._last_persist = 0.0
        self._last_cleanup = 0.0
        self._alert_engine=alert_engine

    @staticmethod
    def list_interfaces():
        counters = psutil.net_io_counters(pernic=True)
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        return [{"name": name, "is_up": bool(stats.get(name) and stats[name].isup),
                 "speed_mbps": stats[name].speed if name in stats else None,
                 "mtu": stats[name].mtu if name in stats else None,
                 "addresses": [{"family": str(a.family), "address": a.address, "netmask": a.netmask}
                               for a in addrs.get(name, []) if a.address],
                 "bytes_sent": counters[name].bytes_sent, "bytes_received": counters[name].bytes_recv}
                for name in sorted(counters)]

    def select(self, name):
        with self._lock:
            old_name=self._selected
            available = self._read(pernic=True)
            if name not in available:
                raise ValueError("Interface is no longer available")
            self._selected = name
            self._baseline.pop(name, None)
            self._latest = {"interface": name, "state": "collecting_baseline", "download_mbps": None,
                            "upload_mbps": None, "bytes_received": available[name].bytes_recv,
                            "bytes_sent": available[name].bytes_sent, "timestamp": None}
        if self._alert_engine:self._alert_engine.interface_selected(old_name,name)
        return self.snapshot()

    def sample_once(self, now=None):
        now = time.monotonic() if now is None else now
        wall = datetime.now(timezone.utc).isoformat()
        with self._lock:
            name = self._selected
            if not name:
                return None
            try:
                counters = self._read(pernic=True)
                if name not in counters:
                    self._baseline.pop(name, None)
                    self._latest = {"interface": name, "state": "unavailable", "error": "Interface is unavailable",
                                    "download_mbps": None, "upload_mbps": None, "timestamp": wall}
                    return self._latest.copy()
                item = counters[name]
                if self._alert_engine:
                    try:
                        interface_state=psutil.net_if_stats().get(name)
                        if interface_state is not None:self._alert_engine.interface_state(name,interface_state.isup)
                    except Exception:pass
                previous = self._baseline.get(name)
                self._baseline[name] = (now, item.bytes_sent, item.bytes_recv)
                state, up, down = "collecting_baseline", None, None
                if previous:
                    elapsed = now - previous[0]
                    sent_delta, recv_delta = item.bytes_sent - previous[1], item.bytes_recv - previous[2]
                    if elapsed > 0 and sent_delta >= 0 and recv_delta >= 0:
                        state = "available"
                        up = sent_delta * 8 / elapsed / 1_000_000
                        down = recv_delta * 8 / elapsed / 1_000_000
                    else:
                        state = "counter_reset" if sent_delta < 0 or recv_delta < 0 else "collecting_baseline"
                sample = {"interface": name, "state": state, "download_mbps": down, "upload_mbps": up,
                          "bytes_received": item.bytes_recv, "bytes_sent": item.bytes_sent, "timestamp": wall}
                self._latest, self._error = sample, None
                self._history.append(sample)
                if self._alert_engine:
                    try:self._alert_engine.process_traffic(sample,now=now)
                    except Exception as exc:self._error=f"Alert processing failed: {exc}"
                if self._history_store and now - self._last_persist >= self._persist_interval:
                    try:
                        self._history_store.add_traffic(sample)
                        self._last_persist = now
                    except Exception as exc:
                        self._error = f"History storage unavailable: {exc}"
                return sample.copy()
            except Exception as exc:
                self._error = str(exc)
                self._latest = {"interface": name, "state": "error", "error": str(exc), "download_mbps": None,
                                "upload_mbps": None, "timestamp": wall}
                return self._latest.copy()

    def snapshot(self):
        with self._lock:
            return {"running": bool(self._thread and self._thread.is_alive()), "selected_interface": self._selected,
                    "latest": self._latest.copy() if self._latest else None, "samples": list(self._history),
                    "error": self._error}

    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, name="netwatch-traffic", daemon=False)
            self._thread.start()

    def _run(self):
        while not self._stop.is_set():
            self.sample_once()
            if self._history_store and time.monotonic() - self._last_cleanup >= 86400:
                try:
                    self._history_store.cleanup()
                except Exception as exc:
                    with self._lock:
                        self._error = f"History retention cleanup failed: {exc}"
                self._last_cleanup = time.monotonic()
            self._stop.wait(self.interval)

    def stop(self, timeout=5):
        self._stop.set()
        thread = self._thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout)
        return not (thread and thread.is_alive())
