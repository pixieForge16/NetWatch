"""Bounded local-subnet device discovery with Scapy and Windows ARP fallback."""
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
import ipaddress
import re
import socket
import subprocess
import threading
import time

import psutil

MAX_HOSTS = 256
SCAN_TIMEOUT = 3.0
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
ARP_LINE = re.compile(r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})")
_hostname_cache={}; _hostname_lock=threading.Lock()


def normalize_mac(value):
    if not isinstance(value,str) or not MAC_RE.fullmatch(value.strip()): return None
    packed=value.strip().replace("-",":").upper()
    octets=packed.split(":")
    if int(octets[0],16)&1 or all(x=="00" for x in octets): return None
    return packed


def parse_arp_answers(pairs, subnet):
    network=ipaddress.ip_network(subnet,strict=False); found={}
    for sent,received in pairs:
        try:
            ip=str(ipaddress.ip_address(str(received.psrc)))
            mac=normalize_mac(str(received.hwsrc))
            if ipaddress.ip_address(ip) in network and mac:
                found[ip]={"ip_address":ip,"mac_address":mac,"hostname":None,"vendor":None,"discovery_method":"arp","observed_at":datetime.now(timezone.utc).isoformat(),"confidence":"high"}
        except (ValueError,AttributeError,TypeError):
            continue
    return list(found.values())


def parse_windows_arp(output, subnet):
    network=ipaddress.ip_network(subnet,strict=False); found={}
    for match in ARP_LINE.finditer(output or ""):
        try:
            ip=str(ipaddress.ip_address(match.group("ip"))); mac=normalize_mac(match.group("mac"))
            if ipaddress.ip_address(ip) in network and mac:
                found[ip]={"ip_address":ip,"mac_address":mac,"hostname":None,"vendor":None,"discovery_method":"windows_neighbor_table","observed_at":datetime.now(timezone.utc).isoformat(),"confidence":"medium"}
        except ValueError: continue
    return list(found.values())


def selected_subnet(interface_name):
    addresses=psutil.net_if_addrs().get(interface_name)
    if addresses is None: raise ValueError("Selected interface is unavailable")
    choices=[]
    for item in addresses:
        if item.family != socket.AF_INET or not item.netmask: continue
        try:
            nic=ipaddress.ip_interface(f"{item.address}/{item.netmask}")
            if nic.ip.is_private and not nic.ip.is_loopback and nic.network.num_addresses > 2:
                choices.append(nic.network)
        except ValueError: continue
    if not choices: raise ValueError("Selected interface has no private IPv4 subnet for local discovery")
    network=max(choices,key=lambda x:x.prefixlen)
    if network.num_addresses-2 > MAX_HOSTS: raise ValueError(f"Subnet {network} exceeds the safe {MAX_HOSTS}-host scan limit")
    return network


def resolve_hostnames(observations, timeout=0.8):
    pending={}
    pool=ThreadPoolExecutor(max_workers=8,thread_name_prefix="netwatch-dns")
    now=time.monotonic()
    for item in observations:
        if item.get("ip_address"):
            with _hostname_lock: cached=_hostname_cache.get(item["ip_address"])
            if cached and cached[0]>now:item["hostname"]=cached[1]
            else:
                future=pool.submit(socket.gethostbyaddr,item["ip_address"]); pending[future]=item
    done,not_done=wait(pending,timeout=timeout)
    for future in done:
        try:
            hostname=future.result()[0]; pending[future]["hostname"]=hostname
            with _hostname_lock:_hostname_cache[pending[future]["ip_address"]]=(time.monotonic()+300,hostname)
        except Exception:
            with _hostname_lock:_hostname_cache[pending[future]["ip_address"]]=(time.monotonic()+30,None)
    for future in not_done: future.cancel()
    pool.shutdown(wait=False,cancel_futures=True)
    return observations


class DiscoveryManager:
    def __init__(self, monitor, store, vendor_lookup=None, automatic_interval=300, alert_engine=None):
        self.monitor,self.store,self.vendor_lookup=monitor,store,vendor_lookup or (lambda mac:None)
        self.alert_engine=alert_engine
        self._lock=threading.Lock(); self._thread=None; self._cancel=threading.Event()
        self._auto_interval=automatic_interval; self._auto_enabled=False; self._auto_stop=threading.Event(); self._auto_thread=None
        self._status={"running":False,"progress":0,"method":None,"message":"No scan run yet","scan_id":None,"error":None}

    def status(self):
        with self._lock: return {**self._status,"automatic_enabled":self._auto_enabled,"automatic_interval_seconds":self._auto_interval}

    def set_automatic(self,enabled):
        if not isinstance(enabled,bool): raise ValueError("enabled must be boolean")
        with self._lock:
            self._auto_enabled=enabled
            if enabled:
                self._auto_stop.clear()
                if not self._auto_thread or not self._auto_thread.is_alive():
                    self._auto_thread=threading.Thread(target=self._auto_run,name="netwatch-auto-discovery",daemon=False);self._auto_thread.start()
            else:self._auto_stop.set()
        return self.status()

    def _auto_run(self):
        while not self._auto_stop.wait(self._auto_interval):
            with self._lock: enabled=self._auto_enabled
            if enabled:
                try:self.start()
                except ValueError as exc:
                    with self._lock:self._status.update(running=False,message="Automatic scan skipped",error=str(exc))

    def start(self):
        if not self._lock.acquire(blocking=False): return False
        try:
            if self._status["running"]: return False
            selected=self.monitor.snapshot()["selected_interface"]
            if not selected: raise ValueError("Select a network interface before scanning")
            subnet=selected_subnet(selected)
            self._cancel.clear(); self._status={"running":True,"progress":0,"method":None,"message":f"Preparing scan of {subnet}","scan_id":None,"error":None}
            self._thread=threading.Thread(target=self._run,args=(selected,subnet),name="netwatch-discovery",daemon=False); self._thread.start(); return True
        finally: self._lock.release()

    def cancel(self): self._cancel.set()

    def stop(self, timeout=5):
        self.cancel()
        self._auto_stop.set()
        thread=self._thread
        if thread and thread is not threading.current_thread(): thread.join(timeout)
        auto=self._auto_thread
        if auto and auto is not threading.current_thread(): auto.join(timeout)
        return not ((thread and thread.is_alive()) or (auto and auto.is_alive()))

    def _run(self,interface,network):
        scan_id=None
        known_ids=set();seen_ids=set()
        try:
            method="arp"
            try:
                from scapy.all import ARP, Ether, srp
                scan_id=self.store.begin_scan(interface,str(network),method)
                known_ids=self.store.devices_for_interface(interface,exclude_scan=scan_id)
                with self._lock: self._status.update(scan_id=scan_id,method=method,message="Sending bounded ARP requests on selected subnet")
                answers,_=srp(Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=str(network)),timeout=SCAN_TIMEOUT,retry=0,verbose=False)
                observations=parse_arp_answers(answers,str(network))
            except ImportError:
                observations=None
            except Exception as exc:
                observations=None
                method_error=str(exc)
            if observations is None:
                method="windows_neighbor_table"
                if scan_id is not None:self.store.set_scan_method(scan_id,method)
                local_ip=next((str(x.address) for x in psutil.net_if_addrs().get(interface,[]) if x.family==socket.AF_INET and ipaddress.ip_address(x.address) in network),None)
                if not local_ip: raise RuntimeError("Could not find selected interface IPv4 address")
                if scan_id is None: scan_id=self.store.begin_scan(interface,str(network),method)
                known_ids=self.store.devices_for_interface(interface,exclude_scan=scan_id)
                with self._lock: self._status.update(scan_id=scan_id,method=method,message="Using Windows neighbor table; it may contain only recently observed devices")
                result=subprocess.run(["arp","-a","-N",local_ip],capture_output=True,text=True,timeout=SCAN_TIMEOUT,shell=False,check=False)
                if result.returncode: raise RuntimeError(f"Windows neighbor table returned exit code {result.returncode}")
                observations=parse_windows_arp(result.stdout,str(network))
                if 'method_error' in locals():
                    with self._lock: self._status["message"] += f" (Scapy unavailable: {method_error})"
            observations=resolve_hostnames(observations)
            for index,item in enumerate(observations,1):
                if self._cancel.is_set(): break
                item["vendor"]=self.vendor_lookup(item.get("mac_address")) or "Unknown"
                seen_ids.add(self.store.save_device_observation(scan_id,item,interface,str(network)))
                with self._lock: self._status["progress"]=index
            status="cancelled" if self._cancel.is_set() else "complete"
            self.store.finish_scan(scan_id,status)
            if status=="complete":
                for device_id in known_ids-seen_ids:
                    self.store.add_event("device_not_observed","info","Known device not observed in latest scan",f"Previously observed device {device_id} did not respond or appear in this scan of {network}. This does not confirm that the device is offline.",interface_name=interface,device_id=device_id,observed_value="not observed in latest scan",dedupe_key=f"device-not-observed:{device_id}",cooldown_seconds=21600)
            with self._lock: self._status.update(running=False,message=f"{len(observations)} hosts observed; devices not returned by discovery are not confirmed offline",error=None)
        except Exception as exc:
            if scan_id: self.store.finish_scan(scan_id,"error",str(exc)[:500])
            with self._lock: self._status.update(running=False,message="Discovery failed",error=str(exc)[:500])
