from netwatch.app import create_app

def test_home_has_all_navigation_pages_and_no_metrics():
    response = create_app({"TESTING": True}).test_client().get("/")
    assert response.status_code == 200
    for label in (b"Overview", b"Devices", b"Traffic", b"Diagnostics", b"Security", b"History", b"Settings"):
        assert label in response.data
    assert b"not implemented yet" in response.data
    assert b"Mbps" not in response.data

def test_health_endpoint():
    response = create_app({"TESTING": True}).test_client().get("/api/health")
    assert response.status_code == 200
    assert response.json == {"application": "NETWATCH", "status": "ok"}

def test_unknown_route_returns_json_not_found():
    response = create_app({"TESTING": True}).test_client().get("/missing")
    assert response.status_code == 404 and response.is_json
