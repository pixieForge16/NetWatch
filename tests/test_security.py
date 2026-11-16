import socket
import threading
from collections import namedtuple

import psutil
import pytest

from netwatch.alerts import AlertEngine
from netwatch.security import listening_sockets
from netwatch.storage import HistoryStore


def test_socket_protocol_labels_and_process_unavailable(monkeypatch):
    Conn=namedtuple("Conn","type status laddr pid")
    Addr=namedtuple("Addr","ip port")
    entries=[Conn(socket.SOCK_STREAM,psutil.CONN_LISTEN,Addr("127.0.0.1",8080),None),Conn(socket.SOCK_DGRAM,psutil.CONN_NONE,Addr("::",53),None),Conn(socket.SOCK_STREAM,psutil.CONN_ESTABLISHED,Addr("1.1.1.1",20),None)]
    result=listening_sockets(lambda:entries)
    assert [(x["protocol"],x["state"],x["local_port"]) for x in result["items"]]==[("TCP","listening",8080),("UDP","bound",53)]
    assert result["available"] and "not evidence" in result["message"]


def test_socket_permission_failure_is_visible():
    result=listening_sockets(lambda:(_ for _ in ()).throw(psutil.AccessDenied()))
    assert not result["available"] and result["permission_limited"] and not result["items"]


def test_alert_threshold_requires_sustained_measurement_and_cools_down(tmp_path):
    store=HistoryStore(tmp_path/"alerts.db");engine=AlertEngine(store)
    engine.update_settings({"bandwidth_threshold_mbps":10.0,"minimum_duration_seconds":5,"cooldown_seconds":10})
    sample={"state":"available","interface":"wifi","upload_mbps":11,"download_mbps":2}
    assert engine.process_traffic(sample,now=1) is None
    event=engine.process_traffic(sample,now=6)
    assert event is not None
    assert engine.process_traffic(sample,now=7) is None
    assert store.events_page()["total"]==1
    below={**sample,"upload_mbps":1}
    engine.process_traffic(below,now=8)
    engine.process_traffic(sample,now=9)
    assert engine.process_traffic(sample,now=15) is None  # cooldown suppresses repeat
    assert store.events_page()["total"]==1


def test_persistent_cooldown_and_acknowledgement(tmp_path):
    store=HistoryStore(tmp_path/"alerts.db")
    from datetime import datetime,timedelta,timezone
    now=datetime(2026,1,1,tzinfo=timezone.utc)
    first=store.add_event("test","warning","First","Observed",dedupe_key="same",cooldown_seconds=60,created_at=now.isoformat())
    assert store.add_event("test","warning","Repeat","Observed",dedupe_key="same",cooldown_seconds=60,created_at=(now+timedelta(seconds=30)).isoformat()) is None
    second=store.add_event("test","warning","Repeat","Observed",dedupe_key="same",cooldown_seconds=60,created_at=(now+timedelta(seconds=61)).isoformat())
    assert second and store.events_page()["total"]==2
    assert store.acknowledge_event(first)
    assert store.events_page()["items"][1]["acknowledged"]==1


def test_device_first_seen_ip_change_and_trust_events_are_explainable(tmp_path):
    store=HistoryStore(tmp_path/"devices.db")
    scan=store.begin_scan("wifi","192.168.1.0/24","test")
    obs={"ip_address":"192.168.1.10","mac_address":"aa:bb:cc:dd:ee:10","observed_at":"2026-01-01T00:00:00+00:00"}
    device=store.save_device_observation(scan,obs,"wifi","192.168.1.0/24")
    store.finish_scan(scan,"complete")
    scan2=store.begin_scan("wifi","192.168.1.0/24","test")
    store.save_device_observation(scan2,{**obs,"ip_address":"192.168.1.11","observed_at":"2026-01-02T00:00:00+00:00"},"wifi","192.168.1.0/24")
    store.finish_scan(scan2,"complete")
    store.update_device(device,is_trusted=True)
    events=store.events_page(limit=20)["items"]
    kinds={e["event_type"] for e in events}
    assert {"device_first_observed","device_ip_changed","device_trust_changed"} <= kinds
    assert sum(1 for e in events if e["event_type"]=="device_first_observed")==1
    assert all(e["message"] for e in events)


def test_alert_settings_validation_and_persistence(tmp_path):
    store=HistoryStore(tmp_path/"settings.db");engine=AlertEngine(store)
    settings=engine.update_settings({"bandwidth_threshold_mbps":25.5,"minimum_duration_seconds":4})
    assert settings["bandwidth_threshold_mbps"]==25.5
    assert AlertEngine(HistoryStore(tmp_path/"settings.db")).settings()["minimum_duration_seconds"]==4
    with pytest.raises(ValueError):engine.update_settings({"minimum_duration_seconds":0})
    with pytest.raises(ValueError):engine.update_settings({"bandwidth_threshold_mbps":True})


def test_interface_change_and_diagnostic_failure_events(tmp_path):
    store=HistoryStore(tmp_path/"events.db");engine=AlertEngine(store)
    engine.interface_selected("ethernet","wifi")
    engine.interface_state("wifi",True);engine.interface_state("wifi",False)
    engine.diagnostic_result("ping","example.org",{"success":False,"status":"timeout","message":"bounded timeout"})
    kinds={e["event_type"] for e in store.events_page(limit=20)["items"]}
    assert {"interface_changed","interface_state_changed","diagnostic_failed"} <= kinds
