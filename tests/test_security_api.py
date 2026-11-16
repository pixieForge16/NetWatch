from netwatch.app import create_app
from netwatch.storage import HistoryStore


def test_security_routes_expose_socket_state_settings_events_and_ack(tmp_path,monkeypatch):
    store=HistoryStore(tmp_path/"api.db")
    store.add_event("sample","warning","Observed","Explainable text",interface_name="wifi")
    monkeypatch.setattr("netwatch.app.listening_sockets",lambda:{"available":False,"permission_limited":True,"message":"Permission limited","items":[]})
    client=create_app({"TESTING":True,"HISTORY_STORE":store}).test_client()
    sockets=client.get("/api/security/listening-ports")
    assert sockets.json["permission_limited"] is True
    events=client.get("/api/security/events?severity=warning&interface=wifi")
    assert events.json["total"]==1
    event_id=events.json["items"][0]["id"]
    assert client.post(f"/api/security/alerts/{event_id}/acknowledge").status_code==200
    assert client.get("/api/security/alerts").json["items"][0]["acknowledged"]==1
    assert client.post("/api/security/alerts/999/acknowledge").status_code==404
    assert client.put("/api/security/alert-settings",json={"minimum_duration_seconds":0}).status_code==400
    response=client.put("/api/security/alert-settings",json={"bandwidth_threshold_mbps":50,"minimum_duration_seconds":20,"cooldown_seconds":60})
    assert response.status_code==200 and response.json["bandwidth_threshold_mbps"]==50
