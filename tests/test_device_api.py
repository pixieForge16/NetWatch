from datetime import datetime, timezone

from netwatch.app import create_app
from netwatch.storage import HistoryStore


class DiscoveryStub:
    def __init__(self): self.running=False; self.enabled=False
    def status(self): return {"running":self.running,"method":"windows_neighbor_table","message":"fallback","progress":0,"automatic_enabled":self.enabled}
    def start(self):
        if self.running:return False
        self.running=True;return True
    def cancel(self): self.running=False
    def set_automatic(self,enabled): self.enabled=enabled;return self.status()


def test_device_inventory_update_export_and_scan_controls(tmp_path):
    store=HistoryStore(tmp_path/"devices.db")
    scan=store.begin_scan("wifi","192.168.1.0/24","arp")
    device_id=store.save_device_observation(scan,{"ip_address":"192.168.1.4","mac_address":"aa:bb:cc:dd:ee:04","observed_at":datetime.now(timezone.utc).isoformat()},"wifi","192.168.1.0/24")
    store.finish_scan(scan,"complete")
    discovery=DiscoveryStub()
    app=create_app({"TESTING":True,"HISTORY_STORE":store,"DISCOVERY_MANAGER":discovery})
    client=app.test_client()
    assert client.get("/api/devices").json["items"][0]["latest_ip"]=="192.168.1.4"
    assert client.put(f"/api/devices/{device_id}",json={"is_trusted":"yes"}).status_code==400
    assert client.put(f"/api/devices/{device_id}",json={"friendly_name":"Desk","is_trusted":True}).status_code==200
    assert client.get(f"/api/devices/{device_id}/history").json["observations"]
    assert client.get("/api/devices.csv").mimetype=="text/csv"
    assert client.post("/api/devices/scan").status_code==202
    assert client.post("/api/devices/scan").status_code==409
    assert client.post("/api/devices/scan/cancel").status_code==202
    assert client.put("/api/devices/scan/automatic",json={"enabled":"true"}).status_code==400
    assert client.put("/api/devices/scan/automatic",json={"enabled":True}).json["automatic_enabled"]
