from datetime import datetime, timezone
import threading
from types import SimpleNamespace

import pytest

from netwatch.discovery import DiscoveryManager, normalize_mac, parse_arp_answers, parse_windows_arp, selected_subnet
from netwatch.storage import HistoryStore
from netwatch.vendor import VendorDatabase


def test_mac_normalization_and_invalid_addresses():
    assert normalize_mac("aa-bb-cc-dd-ee-01") == "AA:BB:CC:DD:EE:01"
    assert normalize_mac("00:00:00:00:00:00") is None
    assert normalize_mac("01:00:5e:00:00:01") is None
    assert normalize_mac("incomplete") is None


def test_parse_arp_answers_deduplicates_and_rejects_incomplete_or_outside():
    def pair(ip, mac): return (None,SimpleNamespace(psrc=ip,hwsrc=mac))
    result=parse_arp_answers([pair("192.168.1.5","aa:bb:cc:dd:ee:ff"),pair("192.168.1.5","AA:BB:CC:DD:EE:FF"),pair("192.168.2.1","aa:bb:cc:dd:ee:01"),pair("192.168.1.8","bad")],"192.168.1.0/24")
    assert len(result)==1 and result[0]["ip_address"]=="192.168.1.5"


def test_windows_neighbor_parser_limits_to_selected_subnet():
    text="Interface: 192.168.1.20 --- 0x6\n  192.168.1.1  aa-bb-cc-dd-ee-01  dynamic\n  10.0.0.2  aa-bb-cc-dd-ee-02 dynamic"
    result=parse_windows_arp(text,"192.168.1.0/24")
    assert [x["ip_address"] for x in result]==["192.168.1.1"]
    assert result[0]["discovery_method"]=="windows_neighbor_table"


def test_subnet_is_private_and_bounded(monkeypatch):
    monkeypatch.setattr("netwatch.discovery.psutil.net_if_addrs",lambda:{"wifi":[SimpleNamespace(family=2,address="192.168.20.2",netmask="255.255.255.0")]})
    assert str(selected_subnet("wifi"))=="192.168.20.0/24"
    monkeypatch.setattr("netwatch.discovery.psutil.net_if_addrs",lambda:{"wifi":[SimpleNamespace(family=2,address="8.8.8.8",netmask="255.255.255.0")]})
    with pytest.raises(ValueError): selected_subnet("wifi")
    monkeypatch.setattr("netwatch.discovery.psutil.net_if_addrs",lambda:{"wifi":[SimpleNamespace(family=2,address="10.0.0.2",netmask="255.255.0.0")]})
    with pytest.raises(ValueError,match="safe"): selected_subnet("wifi")


def test_device_identity_prefers_mac_and_falls_back_to_contextual_ip():
    mac=HistoryStore.device_identity("aa-bb-cc-dd-ee-01","192.168.1.5","wifi","192.168.1.0/24")
    assert mac==("mac:AA:BB:CC:DD:EE:01","AA:BB:CC:DD:EE:01","high")
    assert HistoryStore.device_identity(None,"192.168.1.5","wifi","192.168.1.0/24")[0]=="ip:wifi:192.168.1.0/24:192.168.1.5"


def test_vendor_lookup_uses_local_scapy_database_without_remote_lookup():
    database=VendorDatabase()
    assert "offline" in database.source.lower()
    assert database.lookup("00:00:0C:11:22:33")=="Cisco Systems, Inc"


def test_duplicate_observations_are_idempotent_and_history_persists(tmp_path):
    store=HistoryStore(tmp_path/"devices.db")
    scan=store.begin_scan("wifi","192.168.1.0/24","windows_neighbor_table")
    observation={"ip_address":"192.168.1.2","mac_address":"aa:bb:cc:dd:ee:01","hostname":None,"vendor":"Unknown","discovery_method":"windows_neighbor_table","observed_at":datetime.now(timezone.utc).isoformat()}
    first=store.save_device_observation(scan,observation,"wifi","192.168.1.0/24")
    second=store.save_device_observation(scan,observation,"wifi","192.168.1.0/24")
    store.finish_scan(scan,"complete")
    reopened=HistoryStore(tmp_path/"devices.db")
    assert first==second and reopened.devices_page()["total"]==1
    assert len(reopened.device_detail(first)["observations"])==1
    assert reopened.devices_page()["items"][0]["latest_ip"]=="192.168.1.2"


def test_scan_manager_prevents_overlap(monkeypatch,tmp_path):
    entered,release=threading.Event(),threading.Event()
    monitor=SimpleNamespace(snapshot=lambda:{"selected_interface":"wifi"})
    manager=DiscoveryManager(monitor,HistoryStore(tmp_path/"db.sqlite"))
    monkeypatch.setattr("netwatch.discovery.selected_subnet",lambda name:__import__('ipaddress').ip_network("192.168.1.0/24"))
    def held_scan(*args): entered.set();release.wait(2)
    manager._run=held_scan
    assert manager.start() and entered.wait(1)
    assert manager.start() is False
    manager.cancel();release.set();manager._thread.join(2)


def test_automatic_discovery_is_opt_in_and_can_be_paused(tmp_path):
    monitor=SimpleNamespace(snapshot=lambda:{"selected_interface":"wifi"})
    manager=DiscoveryManager(monitor,HistoryStore(tmp_path/"db.sqlite"),automatic_interval=60)
    assert manager.status()["automatic_enabled"] is False
    assert manager.set_automatic(True)["automatic_enabled"] is True
    assert manager.set_automatic(False)["automatic_enabled"] is False
    assert manager.stop()


def test_completed_scan_generates_cautious_not_observed_event(monkeypatch,tmp_path):
    from collections import namedtuple
    from netwatch.traffic import TrafficMonitor
    Counter=namedtuple("Counter","bytes_sent bytes_recv")
    monitor=TrafficMonitor(counter_reader=lambda pernic=False:{"wifi":Counter(0,0)})
    monitor.select("wifi")
    store=HistoryStore(tmp_path/"events.db")
    previous=store.begin_scan("wifi","192.168.2.0/24","windows_neighbor_table")
    device_id=store.save_device_observation(previous,{"ip_address":"192.168.2.7","mac_address":"aa:bb:cc:dd:ee:07"},"wifi","192.168.2.0/24")
    store.finish_scan(previous,"complete")
    import scapy.all as scapy
    class Packet:
        def __truediv__(self,other):return self
    monkeypatch.setattr("netwatch.discovery.selected_subnet",lambda _name:__import__('ipaddress').ip_network("192.168.2.0/24"))
    monkeypatch.setattr(scapy,"Ether",lambda **kw:Packet())
    monkeypatch.setattr(scapy,"ARP",lambda **kw:object())
    monkeypatch.setattr(scapy,"srp",lambda *a,**kw:([],None))
    manager=DiscoveryManager(monitor,store)
    manager._status={"running":True,"progress":0,"method":None,"message":"","scan_id":None,"error":None}
    manager._run("wifi",__import__('ipaddress').ip_network("192.168.2.0/24"))
    events=[e for e in store.events_page(limit=30)["items"] if e["event_type"]=="device_not_observed"]
    assert len(events)==1 and events[0]["device_id"]==device_id
    assert "does not confirm" in events[0]["message"]


def test_scan_uses_windows_fallback_when_scapy_missing(monkeypatch,tmp_path):
    import builtins,ipaddress
    from collections import namedtuple
    from netwatch.traffic import TrafficMonitor
    Counter=namedtuple("Counter","bytes_sent bytes_recv")
    monitor=TrafficMonitor(counter_reader=lambda pernic=False:{"wifi":Counter(0,0)})
    monitor.select("wifi")
    store=HistoryStore(tmp_path/"fallback.db")
    manager=DiscoveryManager(monitor,store)
    monkeypatch.setattr("netwatch.discovery.selected_subnet",lambda _name:ipaddress.ip_network("192.168.4.0/24"))
    monkeypatch.setattr("netwatch.discovery.psutil.net_if_addrs",lambda:{"wifi":[SimpleNamespace(family=2,address="192.168.4.8")]})
    real_import=builtins.__import__
    def no_scapy(name,*args,**kwargs):
        if name.startswith("scapy"): raise ImportError("Scapy not installed")
        return real_import(name,*args,**kwargs)
    monkeypatch.setattr(builtins,"__import__",no_scapy)
    monkeypatch.setattr("netwatch.discovery.subprocess.run",lambda *a,**k:SimpleNamespace(returncode=0,stdout="192.168.4.1 aa-bb-cc-dd-ee-01 dynamic",stderr=""))
    assert manager.start()
    manager._thread.join(3)
    assert manager.status()["running"] is False
    assert manager.status()["method"]=="windows_neighbor_table"
    assert store.devices_page()["total"]==1
    assert store.scans_page()[0]["method"]=="windows_neighbor_table"
