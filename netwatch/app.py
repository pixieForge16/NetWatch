from flask import Flask, jsonify, render_template, request, Response
from config import database_path
from netwatch.errors import register_error_handlers
from netwatch.discovery import DiscoveryManager
from netwatch.diagnostics import DiagnosticsManager
from netwatch.alerts import AlertEngine
from netwatch.storage import HistoryStore
from netwatch.traffic import TrafficMonitor
from netwatch.vendor import VendorDatabase
from netwatch.security import listening_sockets

def create_app(test_config=None):
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_mapping(TESTING=False)
    if test_config:
        app.config.update(test_config)
    store = (test_config or {}).get("HISTORY_STORE") or HistoryStore(app.config.get("DATABASE_PATH", database_path()))
    app.extensions["history_store"] = store
    alert_engine=(test_config or {}).get("ALERT_ENGINE") or AlertEngine(store)
    app.extensions["alert_engine"]=alert_engine
    monitor = (test_config or {}).get("TRAFFIC_MONITOR") or TrafficMonitor(
        interval=app.config.get("TRAFFIC_INTERVAL", 1.0),
        history_size=app.config.get("TRAFFIC_HISTORY_SIZE", 300),
        history_store=store,
        persist_interval=app.config.get("TRAFFIC_PERSIST_INTERVAL", 5.0),
        alert_engine=alert_engine,
    )
    if (test_config or {}).get("TRAFFIC_MONITOR"):monitor._alert_engine=alert_engine
    app.extensions["traffic_monitor"] = monitor
    vendors = (test_config or {}).get("VENDOR_DATABASE") or VendorDatabase()
    discovery = (test_config or {}).get("DISCOVERY_MANAGER") or DiscoveryManager(monitor, store, vendors.lookup,alert_engine=alert_engine)
    app.extensions["discovery_manager"] = discovery
    diagnostics = (test_config or {}).get("DIAGNOSTICS_MANAGER") or DiagnosticsManager(store,alert_engine)
    app.extensions["diagnostics_manager"] = diagnostics
    register_error_handlers(app)
    @app.get("/")
    def home():
        return render_template("index.html")
    @app.get("/api/health")
    def health():
        return jsonify(status="ok", application="NETWATCH")
    @app.get("/api/interfaces")
    def interfaces():
        return jsonify(interfaces=monitor.list_interfaces(), selected=monitor.snapshot()["selected_interface"])
    @app.post("/api/interfaces/selected")
    def select_interface():
        payload = request.get_json(silent=True) or {}
        name = payload.get("name")
        if not isinstance(name, str) or not name or len(name) > 256:
            return jsonify(error="A valid interface name is required"), 400
        try:
            return jsonify(monitor.select(name))
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
    @app.get("/api/traffic")
    def traffic():
        return jsonify(monitor.snapshot())
    @app.get("/api/history/traffic")
    def traffic_history():
        try:
            return jsonify(store.traffic_page(limit=request.args.get("limit", 100, type=int),
                offset=request.args.get("offset", 0, type=int), interface=request.args.get("interface"),
                since=request.args.get("since"), until=request.args.get("until")))
        except (ValueError, TypeError):
            return jsonify(error="Invalid history pagination or filter"), 400
    @app.get("/api/history/events")
    def event_history():
        try:
            return jsonify(store.events_page(limit=request.args.get("limit", 100, type=int), offset=request.args.get("offset", 0, type=int)))
        except (ValueError, TypeError):
            return jsonify(error="Invalid history pagination"), 400
    @app.get("/api/history/traffic.csv")
    def export_traffic():
        csv_data = store.export_traffic_csv(interface=request.args.get("interface"), since=request.args.get("since"), until=request.args.get("until"))
        return Response(csv_data, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=netwatch-traffic.csv"})
    @app.post("/api/history/cleanup")
    def cleanup_history():
        payload = request.get_json(silent=True) or {}
        try:
            days = payload.get("retention_days", 14)
            return jsonify(store.cleanup(retention_days=days))
        except (ValueError, TypeError):
            return jsonify(error="Retention must be an integer between 1 and 3650 days"), 400
    @app.get("/api/devices")
    def devices():
        try:
            trusted=request.args.get("trusted")
            if trusted not in (None,"true","false"): return jsonify(error="trusted must be true or false"),400
            data=store.devices_page(limit=request.args.get("limit",100,type=int),offset=request.args.get("offset",0,type=int),search=request.args.get("search"),trusted=None if trusted is None else trusted=="true",sort=request.args.get("sort","last_seen"))
            return jsonify({**data,"scans":store.scans_page(),"vendor_source":vendors.source,"vendor_database_date":vendors.database_date})
        except (ValueError,TypeError): return jsonify(error="Invalid device query"),400
    @app.get("/api/devices.csv")
    def export_devices():
        query={"limit":500,"offset":0,"search":request.args.get("search"),"sort":request.args.get("sort","last_seen")}
        trust=request.args.get("trusted")
        if trust in ("true","false"): query["trusted"]=trust=="true"
        result=store.devices_page(**query)
        import csv,io
        output=io.StringIO(newline=""); fields=["id","friendly_name","identity_key","mac_address","vendor","first_seen","last_seen","is_trusted","identity_confidence"]
        writer=csv.DictWriter(output,fieldnames=fields); writer.writeheader(); writer.writerows({k:d.get(k) for k in fields} for d in result["items"])
        return Response(output.getvalue(),mimetype="text/csv",headers={"Content-Disposition":"attachment; filename=netwatch-devices.csv"})
    @app.get("/api/devices/scan/status")
    def device_scan_status(): return jsonify(discovery.status())
    @app.put("/api/devices/scan/automatic")
    def set_automatic_scan():
        payload=request.get_json(silent=True) or {}
        if not isinstance(payload,dict) or set(payload)!={"enabled"} or not isinstance(payload["enabled"],bool): return jsonify(error="enabled must be a boolean"),400
        return jsonify(discovery.set_automatic(payload["enabled"]))
    @app.post("/api/devices/scan")
    def start_device_scan():
        try:
            if not discovery.start(): return jsonify(error="A device scan is already running"),409
            return jsonify(status="started"),202
        except ValueError as exc: return jsonify(error=str(exc)),400
    @app.post("/api/devices/scan/cancel")
    def cancel_device_scan():
        if not discovery.status()["running"]: return jsonify(error="No scan is running"),409
        discovery.cancel(); return jsonify(status="cancellation_requested"),202
    @app.get("/api/devices/<int:device_id>")
    def device_detail(device_id):
        result=store.device_detail(device_id)
        return (jsonify(result),200) if result else (jsonify(error="Device not found"),404)
    @app.get("/api/devices/<int:device_id>/history")
    def device_history(device_id):
        result=store.device_detail(device_id)
        return (jsonify(observations=result["observations"]),200) if result else (jsonify(error="Device not found"),404)
    @app.put("/api/devices/<int:device_id>")
    def update_device(device_id):
        payload=request.get_json(silent=True)
        allowed={"friendly_name","notes","is_trusted"}
        if not isinstance(payload,dict) or not payload or set(payload)-allowed: return jsonify(error="Provide friendly_name, notes, and/or is_trusted"),400
        if any(k in payload and not isinstance(payload[k],str) for k in ("friendly_name","notes")): return jsonify(error="Name and notes must be text"),400
        if "is_trusted" in payload and not isinstance(payload["is_trusted"],bool): return jsonify(error="is_trusted must be boolean"),400
        try:
            if not store.update_device(device_id,**payload): return jsonify(error="Device not found"),404
            return jsonify(store.device_detail(device_id))
        except ValueError as exc: return jsonify(error=str(exc)),400
    @app.delete("/api/devices/<int:device_id>")
    def delete_device(device_id):
        return ("",204) if store.delete_device(device_id) else (jsonify(error="Device not found"),404)
    def submit_diagnostic(test_type):
        payload=request.get_json(silent=True)
        if not isinstance(payload,dict): return jsonify(error="A JSON request with target is required"),400
        try:
            job=diagnostics.submit(test_type,payload.get("target"),payload.get("options",{}))
            return jsonify(job),202
        except ValueError as exc: return jsonify(error=str(exc)),400
        except RuntimeError as exc: return jsonify(error=str(exc)),503
    @app.post("/api/diagnostics/ping")
    def diagnostic_ping(): return submit_diagnostic("ping")
    @app.post("/api/diagnostics/dns")
    def diagnostic_dns(): return submit_diagnostic("dns")
    @app.post("/api/diagnostics/traceroute")
    def diagnostic_trace(): return submit_diagnostic("traceroute")
    @app.post("/api/diagnostics/http")
    def diagnostic_http(): return submit_diagnostic("http")
    @app.get("/api/diagnostics/jobs/<job_id>")
    def diagnostic_job(job_id):
        job=diagnostics.get(job_id)
        return (jsonify(job),200) if job else (jsonify(error="Diagnostic job not found"),404)
    @app.post("/api/diagnostics/jobs/<job_id>/cancel")
    def cancel_diagnostic(job_id):
        return (jsonify(status="cancellation_requested"),202) if diagnostics.cancel(job_id) else (jsonify(error="Job not found or already finished"),409)
    @app.get("/api/diagnostics/history")
    def diagnostics_history():
        try:
            result=store.diagnostics_page(request.args.get("limit",50,type=int),request.args.get("offset",0,type=int))
            import json
            for item in result["items"]:
                try:item["result"] = json.loads(item.pop("result_json"))
                except (ValueError,TypeError):item["result"]={"message":"Saved result could not be decoded"}
            return jsonify(result)
        except (ValueError,TypeError): return jsonify(error="Invalid history pagination"),400
    @app.get("/api/security/listening-ports")
    def security_listening_ports():return jsonify(listening_sockets())
    @app.get("/api/security/events")
    def security_events():
        try:return jsonify(store.events_page(request.args.get("limit",100,type=int),request.args.get("offset",0,type=int),request.args.get("event_type"),request.args.get("severity"),request.args.get("interface")))
        except (ValueError,TypeError):return jsonify(error="Invalid event history query"),400
    @app.get("/api/security/alerts")
    def security_alerts():
        try:return jsonify(store.events_page(request.args.get("limit",100,type=int),request.args.get("offset",0,type=int),severity=request.args.get("severity")))
        except (ValueError,TypeError):return jsonify(error="Invalid alert history query"),400
    @app.post("/api/security/alerts/<int:event_id>/acknowledge")
    def acknowledge_alert(event_id):
        return (jsonify(status="acknowledged"),200) if store.acknowledge_event(event_id) else (jsonify(error="Alert not found"),404)
    @app.get("/api/security/alert-settings")
    def get_alert_settings():return jsonify(alert_engine.settings())
    @app.put("/api/security/alert-settings")
    def update_alert_settings():
        try:return jsonify(alert_engine.update_settings(request.get_json(silent=True)))
        except ValueError as exc:return jsonify(error=str(exc)),400
    return app
