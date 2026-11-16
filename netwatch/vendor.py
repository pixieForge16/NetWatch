"""Offline OUI lookup. Never makes network requests."""
import csv
from datetime import date
from pathlib import Path


class VendorDatabase:
    def __init__(self, path=None):
        self.path=Path(path) if path else Path(__file__).resolve().parent.parent / "data" / "oui.csv"
        self._entries={}
        if self.path.is_file():
            try:
                with self.path.open(encoding="utf-8-sig",newline="") as source:
                    for row in csv.DictReader(source):
                        prefix="".join(ch for ch in row.get("prefix","").upper() if ch in "0123456789ABCDEF")
                        vendor=row.get("vendor","").strip()
                        if len(prefix)==6 and vendor: self._entries[prefix]=vendor
            except (OSError,csv.Error): pass
        self._scapy_db=None
        self.database_date=None
        if not self._entries:
            try:
                from scapy import __version__ as scapy_version
                from scapy.data import MANUFDB
                self._scapy_db=MANUFDB
                self.source=f"Scapy {scapy_version} bundled manufacturer database (offline)"
                self.database_date=f"Bundled with Scapy {scapy_version}"
            except ImportError:
                self.source="No local OUI database available; vendor shown as Unknown"
        else: self.source=f"Local CSV: {self.path.name}"
        if self._entries:self.database_date=date.fromtimestamp(self.path.stat().st_mtime).isoformat()

    def lookup(self, mac):
        if not mac: return None
        prefix="".join(ch for ch in mac.upper() if ch in "0123456789ABCDEF")[:6]
        if prefix in self._entries:return self._entries[prefix]
        if self._scapy_db:
            try:return self._scapy_db.lookup(mac)[1]
            except (KeyError,IndexError,TypeError):pass
        return None
