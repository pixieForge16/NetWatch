"""Explainable local event and sustained-bandwidth alert rules."""
import threading
import time


DEFAULT_ALERT_SETTINGS={"bandwidth_threshold_mbps":100.0,"minimum_duration_seconds":10,"cooldown_seconds":300}


class AlertEngine:
    def __init__(self,store):
        self.store=store;self._lock=threading.RLock();self._above_since={};self._interface_states={}

    def settings(self): return {**DEFAULT_ALERT_SETTINGS,**self.store.get_setting("alert_rules",{})}

    def update_settings(self,values):
        if not isinstance(values,dict) or set(values)-set(DEFAULT_ALERT_SETTINGS) or not values: raise ValueError("Invalid alert settings")
        current=self.settings();candidate={**current,**values}
        threshold=candidate["bandwidth_threshold_mbps"];duration=candidate["minimum_duration_seconds"];cooldown=candidate["cooldown_seconds"]
        if isinstance(threshold,bool) or not isinstance(threshold,(int,float)) or not 0.1<=threshold<=100000:raise ValueError("Bandwidth threshold must be 0.1–100000 Mbps")
        if isinstance(duration,bool) or not isinstance(duration,int) or not 1<=duration<=3600:raise ValueError("Minimum duration must be 1–3600 seconds")
        if isinstance(cooldown,bool) or not isinstance(cooldown,int) or not 10<=cooldown<=86400:raise ValueError("Cooldown must be 10–86400 seconds")
        self.store.set_setting("alert_rules",candidate);return candidate

    def process_traffic(self,sample,now=None):
        if sample.get("state")!="available":return None
        now=time.monotonic() if now is None else now
        settings=self.settings();rate=max(sample.get("upload_mbps") or 0,sample.get("download_mbps") or 0);name=sample["interface"]
        with self._lock:
            if rate < settings["bandwidth_threshold_mbps"]:
                self._above_since.pop(name,None);return None
            started=self._above_since.setdefault(name,now)
            if now-started < settings["minimum_duration_seconds"]:return None
        return self.store.add_event("bandwidth_threshold","warning","Sustained interface bandwidth threshold exceeded",
            f"Observed {rate:.3f} Mbps on {name}, above configured {settings['bandwidth_threshold_mbps']} Mbps for at least {settings['minimum_duration_seconds']} seconds. This is local interface traffic, not per-device router usage.",
            interface_name=name,observed_value=round(rate,3),threshold_value=settings["bandwidth_threshold_mbps"],
            dedupe_key=f"bandwidth:{name}",cooldown_seconds=settings["cooldown_seconds"])

    def interface_selected(self,old_name,new_name):
        if old_name and new_name and old_name!=new_name:
            self.store.add_event("interface_changed","info","Monitored interface changed",f"Monitoring selection changed from {old_name} to {new_name}.",interface_name=new_name,observed_value=new_name,dedupe_key=f"interface-selection:{old_name}:{new_name}",cooldown_seconds=30)

    def interface_state(self,name,is_up):
        with self._lock:
            previous=self._interface_states.get(name);self._interface_states[name]=bool(is_up)
        if previous is not None and previous!=bool(is_up):
            self.store.add_event("interface_state_changed","warning" if not is_up else "info","Interface state changed",f"Operating system reports interface {name} is now {'up' if is_up else 'down'}.",interface_name=name,observed_value="up" if is_up else "down",dedupe_key=f"interface-state:{name}:{int(bool(is_up))}",cooldown_seconds=60)

    def diagnostic_result(self,test_type,target,result):
        if result.get("success"):return
        status=result.get("status","failed")
        self.store.add_event("diagnostic_failed","warning","Connectivity diagnostic failed",f"{test_type} test for {target} ended with {status}: {result.get('message','No additional detail')}",observed_value=status,dedupe_key=f"diagnostic:{test_type}:{target}:{status}",cooldown_seconds=300)
