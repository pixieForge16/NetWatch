"""SQLite persistence for traffic samples and network events."""
import csv
import io
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEMA_VERSION = 4
MAX_PAGE_SIZE = 500


class HistoryStore:
    def __init__(self, path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=5)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def initialize(self):
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
            row = db.execute("SELECT version FROM schema_version LIMIT 1").fetchone()
            if row is None:
                db.execute("INSERT INTO schema_version(version) VALUES (?)", (SCHEMA_VERSION,))
            elif row[0] > SCHEMA_VERSION:
                raise RuntimeError("Database schema is newer than this NETWATCH version")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS traffic_samples (
                    id INTEGER PRIMARY KEY,
                    interface_name TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    bytes_sent_total INTEGER NOT NULL,
                    bytes_recv_total INTEGER NOT NULL,
                    upload_bps REAL,
                    download_bps REAL
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_time ON traffic_samples(timestamp);
                CREATE INDEX IF NOT EXISTS idx_traffic_interface_time ON traffic_samples(interface_name,timestamp);
                CREATE TABLE IF NOT EXISTS network_events (
                    id INTEGER PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'info',
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    interface_name TEXT,
                    created_at TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0 CHECK(acknowledged IN (0,1))
                );
                CREATE INDEX IF NOT EXISTS idx_events_created ON network_events(created_at);
                CREATE TABLE IF NOT EXISTS alert_cooldowns (
                    dedupe_key TEXT PRIMARY KEY, last_created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS discovery_scans (
                    id INTEGER PRIMARY KEY, interface_name TEXT NOT NULL, subnet TEXT NOT NULL,
                    method TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL,
                    completed_at TEXT, error TEXT
                );
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY, identity_key TEXT NOT NULL UNIQUE,
                    friendly_name TEXT, mac_address TEXT, vendor TEXT,
                    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
                    is_trusted INTEGER NOT NULL DEFAULT 0 CHECK(is_trusted IN (0,1)),
                    notes TEXT, identity_confidence TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_device_identity ON devices(identity_key);
                CREATE TABLE IF NOT EXISTS device_observations (
                    id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
                    scan_id INTEGER NOT NULL REFERENCES discovery_scans(id) ON DELETE CASCADE,
                    ip_address TEXT NOT NULL, mac_address TEXT, hostname TEXT, interface_name TEXT,
                    subnet TEXT NOT NULL, discovery_method TEXT NOT NULL, observed_at TEXT NOT NULL,
                    UNIQUE(scan_id, device_id, ip_address)
                );
                CREATE INDEX IF NOT EXISTS idx_observation_device_time ON device_observations(device_id,observed_at);
                CREATE TABLE IF NOT EXISTS diagnostic_runs (
                    id INTEGER PRIMARY KEY, test_type TEXT NOT NULL, target TEXT NOT NULL,
                    started_at TEXT NOT NULL, completed_at TEXT, success INTEGER,
                    result_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_diagnostic_started ON diagnostic_runs(started_at);
            """)
            event_columns={r[1] for r in db.execute("PRAGMA table_info(network_events)")}
            for name, declaration in (("device_id","INTEGER REFERENCES devices(id) ON DELETE SET NULL"),("observed_value","TEXT"),("threshold_value","TEXT"),("dedupe_key","TEXT")):
                if name not in event_columns:
                    db.execute(f"ALTER TABLE network_events ADD COLUMN {name} {declaration}")
            db.execute("CREATE INDEX IF NOT EXISTS idx_event_dedupe ON network_events(dedupe_key)")
            if row is not None and row[0] < SCHEMA_VERSION:
                db.execute("UPDATE schema_version SET version=?", (SCHEMA_VERSION,))

    @staticmethod
    def device_identity(mac_address, ip_address, interface_name, subnet):
        if mac_address:
            compact = mac_address.replace(":", "").replace("-", "").replace(".", "").upper()
            if len(compact) == 12 and all(ch in "0123456789ABCDEF" for ch in compact) and int(compact[:2], 16) & 1 == 0 and int(compact, 16) != 0:
                normalized = ":".join(compact[i:i+2] for i in range(0, 12, 2))
                return "mac:" + normalized, normalized, "high"
        return f"ip:{interface_name}:{subnet}:{ip_address}", None, "low"

    def begin_scan(self, interface_name, subnet, method):
        now = datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            cur = db.execute("INSERT INTO discovery_scans(interface_name,subnet,method,status,started_at) VALUES (?,?,?,'running',?)", (interface_name,subnet,method,now))
            return cur.lastrowid

    def finish_scan(self, scan_id, status, error=None):
        with self.connect() as db:
            db.execute("UPDATE discovery_scans SET status=?,completed_at=?,error=? WHERE id=?", (status,datetime.now(timezone.utc).isoformat(),error,scan_id))

    def set_scan_method(self, scan_id, method):
        with self.connect() as db: db.execute("UPDATE discovery_scans SET method=? WHERE id=?",(method,scan_id))

    def save_device_observation(self, scan_id, observation, interface_name, subnet):
        key, normalized_mac, confidence = self.device_identity(observation.get("mac_address"), observation["ip_address"], interface_name, subnet)
        timestamp = observation.get("observed_at") or datetime.now(timezone.utc).isoformat()
        old_ip=None;is_new=False
        with self.connect() as db:
            existing=db.execute("SELECT id FROM devices WHERE identity_key=?",(key,)).fetchone()
            is_new=existing is None
            if existing:
                previous=db.execute("SELECT ip_address FROM device_observations WHERE device_id=? ORDER BY observed_at DESC,id DESC LIMIT 1",(existing[0],)).fetchone()
                old_ip=previous[0] if previous else None
            db.execute("INSERT INTO devices(identity_key,mac_address,vendor,first_seen,last_seen,identity_confidence) VALUES (?,?,?,?,?,?) ON CONFLICT(identity_key) DO UPDATE SET last_seen=excluded.last_seen,mac_address=COALESCE(excluded.mac_address,devices.mac_address),vendor=COALESCE(excluded.vendor,devices.vendor),identity_confidence=CASE WHEN excluded.identity_confidence='high' THEN 'high' ELSE devices.identity_confidence END", (key,normalized_mac,observation.get("vendor"),timestamp,timestamp,confidence))
            device_id = db.execute("SELECT id FROM devices WHERE identity_key=?",(key,)).fetchone()[0]
            db.execute("INSERT INTO device_observations(device_id,scan_id,ip_address,mac_address,hostname,interface_name,subnet,discovery_method,observed_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(scan_id,device_id,ip_address) DO UPDATE SET hostname=excluded.hostname,mac_address=excluded.mac_address,discovery_method=excluded.discovery_method",(device_id,scan_id,observation["ip_address"],normalized_mac,observation.get("hostname"),interface_name,subnet,observation.get("discovery_method","unknown"),timestamp))
        if is_new:
            self.add_event("device_first_observed","info","New local device observed",f"Identity {key} was observed at {observation['ip_address']} on interface {interface_name}. Device presence alone does not indicate a security problem.",interface_name=interface_name,device_id=device_id,observed_value=observation["ip_address"],dedupe_key=f"device-first:{key}",once=True)
        elif old_ip and old_ip!=observation["ip_address"]:
            self.add_event("device_ip_changed","info","Known device IP changed",f"Known identity {key} was last observed at {old_ip} and is now observed at {observation['ip_address']}.",interface_name=interface_name,device_id=device_id,observed_value=observation["ip_address"],dedupe_key=f"device-ip:{device_id}:{observation['ip_address']}",cooldown_seconds=21600)
        return device_id

    def scans_page(self, limit=20):
        with self.connect() as db:
            return [dict(x) for x in db.execute("SELECT * FROM discovery_scans ORDER BY id DESC LIMIT ?",(max(1,min(int(limit),100)),))]

    def devices_for_interface(self,interface_name,exclude_scan=None):
        with self.connect() as db:
            if exclude_scan is None:
                rows=db.execute("SELECT DISTINCT device_id FROM device_observations WHERE interface_name=?",(interface_name,))
            else:
                rows=db.execute("SELECT DISTINCT o.device_id FROM device_observations o JOIN discovery_scans s ON s.id=o.scan_id WHERE o.interface_name=? AND o.scan_id<>? AND s.status='complete'",(interface_name,exclude_scan))
            return {row[0] for row in rows}

    def devices_page(self, limit=100, offset=0, search=None, trusted=None, sort="last_seen"):
        limit=max(1,min(int(limit),MAX_PAGE_SIZE)); offset=max(0,int(offset))
        order={"last_seen":"last_seen DESC","first_seen":"first_seen DESC","name":"COALESCE(friendly_name,mac_address,identity_key) COLLATE NOCASE ASC"}.get(sort)
        if not order: raise ValueError("Invalid device sort")
        clauses=[]; values=[]
        if search:
            clauses.append("(friendly_name LIKE ? OR mac_address LIKE ? OR identity_key LIKE ? OR id IN (SELECT device_id FROM device_observations WHERE ip_address LIKE ? OR hostname LIKE ?))")
            term=f"%{search[:100]}%"; values.extend([term,term,term,term,term])
        if trusted is not None:
            clauses.append("is_trusted=?"); values.append(int(bool(trusted)))
        where=" WHERE "+" AND ".join(clauses) if clauses else ""
        with self.connect() as db:
            items=[dict(x) for x in db.execute("SELECT devices.*,(SELECT ip_address FROM device_observations WHERE device_id=devices.id ORDER BY observed_at DESC,id DESC LIMIT 1) AS latest_ip,(SELECT hostname FROM device_observations WHERE device_id=devices.id ORDER BY observed_at DESC,id DESC LIMIT 1) AS latest_hostname FROM devices"+where+f" ORDER BY {order} LIMIT ? OFFSET ?",(*values,limit,offset))]
            total=db.execute("SELECT COUNT(*) FROM devices"+where,values).fetchone()[0]
        return {"items":items,"total":total,"limit":limit,"offset":offset}

    def device_detail(self, device_id, observation_limit=100):
        with self.connect() as db:
            row=db.execute("SELECT * FROM devices WHERE id=?",(device_id,)).fetchone()
            if row is None: return None
            result=dict(row)
            result["observations"]=[dict(o) for o in db.execute("SELECT * FROM device_observations WHERE device_id=? ORDER BY observed_at DESC LIMIT ?",(device_id,min(observation_limit,MAX_PAGE_SIZE)))]
            return result

    def update_device(self, device_id, friendly_name=None, notes=None, is_trusted=None):
        updates=[]; values=[]
        if friendly_name is not None: updates.append("friendly_name=?"); values.append(friendly_name[:100] or None)
        if notes is not None: updates.append("notes=?"); values.append(notes[:2000] or None)
        if is_trusted is not None: updates.append("is_trusted=?"); values.append(int(bool(is_trusted)))
        if not updates: raise ValueError("No editable device fields supplied")
        old_trust=None
        with self.connect() as db:
            row=db.execute("SELECT is_trusted FROM devices WHERE id=?",(device_id,)).fetchone()
            if row is None:return False
            old_trust=bool(row[0])
            cur=db.execute("UPDATE devices SET "+", ".join(updates)+" WHERE id=?",(*values,device_id))
        if is_trusted is not None and old_trust!=bool(is_trusted):
            self.add_event("device_trust_changed","info","Device trust state changed",f"Device {device_id} was manually marked {'trusted' if is_trusted else 'untrusted'} by the user.",device_id=device_id,observed_value="trusted" if is_trusted else "untrusted",dedupe_key=f"device-trust:{device_id}:{int(bool(is_trusted))}",cooldown_seconds=1)
        return cur.rowcount > 0

    def delete_device(self, device_id):
        with self.connect() as db:
            cur=db.execute("DELETE FROM devices WHERE id=?",(device_id,)); return cur.rowcount > 0

    def add_diagnostic(self, test_type, target, started_at, completed_at, success, result_json):
        with self.connect() as db:
            cur=db.execute("INSERT INTO diagnostic_runs(test_type,target,started_at,completed_at,success,result_json) VALUES (?,?,?,?,?,?)",(test_type,target,started_at,completed_at,int(success),result_json))
            return cur.lastrowid

    def diagnostics_page(self, limit=50, offset=0):
        limit=max(1,min(int(limit),MAX_PAGE_SIZE)); offset=max(0,int(offset))
        with self.connect() as db:
            items=[dict(row) for row in db.execute("SELECT * FROM diagnostic_runs ORDER BY id DESC LIMIT ? OFFSET ?",(limit,offset))]
            total=db.execute("SELECT COUNT(*) FROM diagnostic_runs").fetchone()[0]
        return {"items":items,"total":total,"limit":limit,"offset":offset}

    def add_traffic(self, sample):
        if sample.get("state") != "available":
            return None
        with self.connect() as db:
            cur = db.execute("INSERT INTO traffic_samples(interface_name,timestamp,bytes_sent_total,bytes_recv_total,upload_bps,download_bps) VALUES (?,?,?,?,?,?)",
                             (sample["interface"], sample["timestamp"], sample["bytes_sent"], sample["bytes_received"], sample["upload_mbps"]*1_000_000, sample["download_mbps"]*1_000_000))
            return cur.lastrowid

    def add_event(self, event_type, severity, title, message, interface_name=None, created_at=None,
                  device_id=None, observed_value=None, threshold_value=None, dedupe_key=None,
                  cooldown_seconds=0, once=False):
        if severity not in {"info", "warning", "critical"}:
            raise ValueError("Invalid severity")
        timestamp=created_at or datetime.now(timezone.utc).isoformat()
        with self.connect() as db:
            if dedupe_key:
                if once and db.execute("SELECT 1 FROM network_events WHERE dedupe_key=? LIMIT 1",(dedupe_key,)).fetchone(): return None
                if not once:
                    row=db.execute("SELECT last_created_at FROM alert_cooldowns WHERE dedupe_key=?",(dedupe_key,)).fetchone()
                    if row:
                        try:
                            previous=datetime.fromisoformat(row[0]); current=datetime.fromisoformat(timestamp)
                            if (current-previous).total_seconds()<cooldown_seconds:return None
                        except ValueError: pass
            cur = db.execute("INSERT INTO network_events(event_type,severity,title,message,device_id,interface_name,created_at,observed_value,threshold_value,dedupe_key) VALUES (?,?,?,?,?,?,?,?,?,?)",
                             (event_type,severity,title,message,device_id,interface_name,timestamp,None if observed_value is None else str(observed_value),None if threshold_value is None else str(threshold_value),dedupe_key))
            if dedupe_key and not once:
                db.execute("INSERT INTO alert_cooldowns(dedupe_key,last_created_at) VALUES (?,?) ON CONFLICT(dedupe_key) DO UPDATE SET last_created_at=excluded.last_created_at",(dedupe_key,timestamp))
            return cur.lastrowid

    def traffic_page(self, limit=100, offset=0, interface=None, since=None, until=None):
        limit = max(1, min(int(limit), MAX_PAGE_SIZE)); offset = max(0, int(offset))
        where, values = [], []
        if interface:
            where.append("interface_name=?"); values.append(interface)
        if since:
            where.append("timestamp>=?"); values.append(since)
        if until:
            where.append("timestamp<=?"); values.append(until)
        sql = "SELECT * FROM traffic_samples" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?"
        with self.connect() as db:
            rows = [dict(r) for r in db.execute(sql, (*values, limit, offset))]
            total = db.execute("SELECT COUNT(*) FROM traffic_samples" + (" WHERE " + " AND ".join(where) if where else ""), values).fetchone()[0]
        return {"items": rows, "limit": limit, "offset": offset, "total": total}

    def events_page(self, limit=100, offset=0, event_type=None, severity=None, interface=None):
        limit = max(1, min(int(limit), MAX_PAGE_SIZE)); offset = max(0, int(offset))
        where=[];values=[]
        if event_type:where.append("event_type=?");values.append(event_type)
        if severity:where.append("severity=?");values.append(severity)
        if interface:where.append("interface_name=?");values.append(interface)
        clause=" WHERE "+" AND ".join(where) if where else ""
        with self.connect() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM network_events"+clause+" ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?", (*values,limit, offset))]
            total = db.execute("SELECT COUNT(*) FROM network_events"+clause,values).fetchone()[0]
        return {"items": rows, "limit": limit, "offset": offset, "total": total}

    def acknowledge_event(self,event_id):
        with self.connect() as db:
            cur=db.execute("UPDATE network_events SET acknowledged=1 WHERE id=?",(event_id,));return cur.rowcount>0

    def set_setting(self,key,value):
        import json
        with self.connect() as db:
            db.execute("INSERT INTO app_settings(key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at",(key,json.dumps(value,ensure_ascii=False),datetime.now(timezone.utc).isoformat()))

    def get_setting(self,key,default=None):
        import json
        with self.connect() as db: row=db.execute("SELECT value FROM app_settings WHERE key=?",(key,)).fetchone()
        if not row:return default
        try:return json.loads(row[0])
        except (ValueError,TypeError):return default

    def device_ip_before_observation(self,device_id):
        with self.connect() as db:
            row=db.execute("SELECT ip_address FROM device_observations WHERE device_id=? ORDER BY observed_at DESC,id DESC LIMIT 1",(device_id,)).fetchone()
            return row[0] if row else None

    def export_traffic_csv(self, interface=None, since=None, until=None):
        output = io.StringIO(newline=""); writer = csv.DictWriter(output, fieldnames=["id","interface_name","timestamp","bytes_sent_total","bytes_recv_total","upload_bps","download_bps"])
        writer.writeheader()
        where, values = [], []
        if interface: where.append("interface_name=?"); values.append(interface)
        if since: where.append("timestamp>=?"); values.append(since)
        if until: where.append("timestamp<=?"); values.append(until)
        sql = "SELECT id,interface_name,timestamp,bytes_sent_total,bytes_recv_total,upload_bps,download_bps FROM traffic_samples" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY timestamp,id"
        with self.connect() as db:
            cursor = db.execute(sql, values)
            while batch := cursor.fetchmany(500):
                writer.writerows(dict(row) for row in batch)
        return output.getvalue()

    def cleanup(self, retention_days=14, now=None):
        if not isinstance(retention_days, int) or not 1 <= retention_days <= 3650:
            raise ValueError("Retention must be between 1 and 3650 days")
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(days=retention_days)
        with self.connect() as db:
            traffic = db.execute("DELETE FROM traffic_samples WHERE timestamp < ?", (cutoff.isoformat(),)).rowcount
            events = db.execute("DELETE FROM network_events WHERE created_at < ?", ((current - timedelta(days=90)).isoformat(),)).rowcount
        return {"traffic_deleted": traffic, "events_deleted": events}
