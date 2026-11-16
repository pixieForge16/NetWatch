from datetime import datetime, timedelta, timezone

import pytest

from netwatch.app import create_app
from netwatch.storage import HistoryStore


def sample(when, sent=1200, recv=3400):
    return {"state": "available", "interface": "Ethernet", "timestamp": when,
            "bytes_sent": sent, "bytes_received": recv, "upload_mbps": 2.5, "download_mbps": 4.5}


def test_schema_version_and_traffic_survive_reopen(tmp_path):
    path = tmp_path / "history.sqlite3"
    store = HistoryStore(path)
    store.add_traffic(sample("2026-01-01T00:00:00+00:00"))
    reopened = HistoryStore(path)
    result = reopened.traffic_page()
    assert result["total"] == 1
    assert result["items"][0]["upload_bps"] == 2_500_000
    with reopened.connect() as db:
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db.execute("SELECT version FROM schema_version").fetchone()[0] == 4


def test_pagination_filters_and_parameterized_interface(tmp_path):
    store = HistoryStore(tmp_path / "db.sqlite3")
    for n in range(5):
        store.add_traffic(sample(f"2026-01-01T00:00:0{n}+00:00", sent=n, recv=n))
    page = store.traffic_page(limit=2, offset=1, interface="Ethernet")
    assert page["total"] == 5 and len(page["items"]) == 2
    assert store.traffic_page(interface="' OR 1=1 --")["total"] == 0
    assert store.traffic_page(limit=10000)["limit"] == 500


def test_events_and_retention_cleanup(tmp_path):
    store = HistoryStore(tmp_path / "db.sqlite3")
    now = datetime(2026, 1, 20, tzinfo=timezone.utc)
    store.add_traffic(sample((now - timedelta(days=20)).isoformat()))
    store.add_traffic(sample((now - timedelta(days=2)).isoformat()))
    store.add_event("test", "warning", "Stored event", "A test event", created_at=(now-timedelta(days=100)).isoformat())
    store.add_event("test", "info", "Recent event", "Recent message", created_at=(now-timedelta(days=1)).isoformat())
    assert store.events_page()["total"] == 2
    assert store.cleanup(retention_days=14, now=now) == {"traffic_deleted": 1, "events_deleted": 1}
    assert store.traffic_page()["total"] == 1 and store.events_page()["total"] == 1
    with pytest.raises(ValueError):
        store.cleanup(retention_days=0, now=now)


def test_csv_export_and_history_api(tmp_path):
    store = HistoryStore(tmp_path / "db.sqlite3")
    store.add_traffic(sample("2026-01-01T00:00:00+00:00"))
    client = create_app({"TESTING": True, "HISTORY_STORE": store}).test_client()
    response = client.get("/api/history/traffic?limit=1")
    assert response.status_code == 200 and response.json["total"] == 1
    assert client.get("/api/history/events").json["total"] == 0
    csv_response = client.get("/api/history/traffic.csv")
    assert csv_response.mimetype == "text/csv" and b"upload_bps" in csv_response.data
    assert client.post("/api/history/cleanup", json={"retention_days": -2}).status_code == 400


def test_monitor_persists_only_available_samples(tmp_path):
    from collections import namedtuple
    from netwatch.traffic import TrafficMonitor
    Counter = namedtuple("Counter", "bytes_sent bytes_recv")
    counters = {"eth-test": Counter(100, 200)}
    def reader(pernic=False):
        return dict(counters)
    store = HistoryStore(tmp_path / "db.sqlite3")
    monitor = TrafficMonitor(counter_reader=reader, history_store=store, persist_interval=0)
    monitor.select("eth-test")
    assert store.traffic_page()["total"] == 0
    monitor.sample_once(now=1)
    counters["eth-test"] = Counter(1000, 2000)
    monitor.sample_once(now=2)
    assert store.traffic_page()["total"] == 1


def test_device_crud_notes_trust_and_scan_records(tmp_path):
    from datetime import datetime,timezone
    store=HistoryStore(tmp_path/"devices.sqlite")
    scan=store.begin_scan("wifi","192.168.1.0/24","arp")
    observation={"ip_address":"192.168.1.10","mac_address":"aa:bb:cc:dd:ee:10","observed_at":datetime.now(timezone.utc).isoformat()}
    device_id=store.save_device_observation(scan,observation,"wifi","192.168.1.0/24")
    store.finish_scan(scan,"complete")
    assert store.update_device(device_id,friendly_name="Printer",notes="Office",is_trusted=True)
    assert store.device_detail(device_id)["friendly_name"]=="Printer"
    assert store.device_detail(device_id)["is_trusted"]==1
    assert store.scans_page()[0]["status"]=="complete"
    assert store.delete_device(device_id)
    assert store.device_detail(device_id) is None


def test_upgrade_preserves_version_three_records_and_adds_security_columns(tmp_path):
    import sqlite3
    path=tmp_path/"old-version.db"
    db=sqlite3.connect(path)
    db.executescript("CREATE TABLE schema_version(version INTEGER NOT NULL); INSERT INTO schema_version VALUES(3); CREATE TABLE network_events(id INTEGER PRIMARY KEY,event_type TEXT NOT NULL,severity TEXT NOT NULL DEFAULT 'info',title TEXT NOT NULL,message TEXT NOT NULL,interface_name TEXT,created_at TEXT NOT NULL,acknowledged INTEGER NOT NULL DEFAULT 0); INSERT INTO network_events(event_type,severity,title,message,created_at) VALUES('legacy','info','Existing','Keep me','2026-01-01T00:00:00+00:00'); CREATE TABLE traffic_samples(id INTEGER PRIMARY KEY,interface_name TEXT NOT NULL,timestamp TEXT NOT NULL,bytes_sent_total INTEGER NOT NULL,bytes_recv_total INTEGER NOT NULL,upload_bps REAL,download_bps REAL); INSERT INTO traffic_samples(interface_name,timestamp,bytes_sent_total,bytes_recv_total) VALUES('Wi-Fi','2026-01-01T00:00:00+00:00',3,4);")
    db.close()
    upgraded=HistoryStore(path)
    with upgraded.connect() as db:
        assert db.execute("SELECT version FROM schema_version").fetchone()[0]==4
        assert {"device_id","observed_value","threshold_value","dedupe_key"}<={row[1] for row in db.execute("PRAGMA table_info(network_events)")}
    assert upgraded.events_page()["items"][0]["message"]=="Keep me"
    assert upgraded.traffic_page()["total"]==1
