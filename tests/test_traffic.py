from collections import namedtuple

import pytest

from netwatch.app import create_app
from netwatch.traffic import TrafficMonitor

Counter = namedtuple("Counter", "bytes_sent bytes_recv")


class Reader:
    def __init__(self, sent=100, recv=200):
        self.data = {"eth-test": Counter(sent, recv)}
    def __call__(self, pernic=False):
        return dict(self.data)


def test_rate_uses_bytes_and_elapsed_monotonic_seconds():
    reader = Reader()
    monitor = TrafficMonitor(counter_reader=reader)
    monitor.select("eth-test")
    assert monitor.sample_once(now=10)["state"] == "collecting_baseline"
    reader.data["eth-test"] = Counter(1_000_100, 2_000_200)
    sample = monitor.sample_once(now=12)
    assert sample["upload_mbps"] == pytest.approx(4.0)
    assert sample["download_mbps"] == pytest.approx(8.0)


def test_first_sample_counter_reset_and_zero_elapsed_never_negative():
    reader = Reader()
    monitor = TrafficMonitor(counter_reader=reader)
    monitor.select("eth-test")
    monitor.sample_once(now=1)
    reader.data["eth-test"] = Counter(90, 190)
    reset = monitor.sample_once(now=2)
    assert reset["state"] == "counter_reset"
    assert reset["upload_mbps"] is None and reset["download_mbps"] is None
    next_sample = monitor.sample_once(now=2)
    assert next_sample["state"] == "collecting_baseline"


def test_interface_switch_missing_interface_and_bounded_history():
    reader = Reader()
    monitor = TrafficMonitor(counter_reader=reader, history_size=2)
    with pytest.raises(ValueError):
        monitor.select("missing")
    monitor.select("eth-test")
    for tick in range(4):
        monitor.sample_once(now=tick + 1)
    assert len(monitor.snapshot()["samples"]) == 2
    reader.data.pop("eth-test")
    assert monitor.sample_once(now=8)["state"] == "unavailable"


def test_worker_start_is_idempotent_and_stops_cleanly():
    monitor = TrafficMonitor(interval=0.02, counter_reader=Reader())
    monitor.select("eth-test")
    monitor.start()
    original = monitor._thread
    monitor.start()
    assert monitor._thread is original
    assert monitor.stop(timeout=2)
    assert not monitor.snapshot()["running"]


def test_traffic_api_select_and_history():
    monitor = TrafficMonitor(counter_reader=Reader())
    app = create_app({"TESTING": True, "TRAFFIC_MONITOR": monitor})
    client = app.test_client()
    assert client.post("/api/interfaces/selected", json={"name": "eth-test"}).status_code == 200
    assert client.post("/api/interfaces/selected", json={"name": "bad"}).status_code == 400
    assert client.post("/api/interfaces/selected", json={}).status_code == 400
    assert client.get("/api/traffic").json["selected_interface"] == "eth-test"
    assert "interfaces" in client.get("/api/interfaces").json
