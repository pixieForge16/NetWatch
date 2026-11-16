"""Validated, bounded diagnostics executed by one managed background worker."""
from datetime import datetime, timezone
from http.client import HTTPException
import ipaddress
import json
import queue
import re
import subprocess
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

HOST_RE=re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$")
MAX_OUTPUT=8192


def validate_target(value):
    if not isinstance(value,str) or not value or len(value)>2048 or value!=value.strip(): raise ValueError("Enter a valid IP address or hostname")
    try: return str(ipaddress.ip_address(value))
    except ValueError: pass
    if not HOST_RE.fullmatch(value) or value.startswith("-"): raise ValueError("Enter a valid IP address or hostname")
    return value


def validate_http_url(value):
    if not isinstance(value,str) or len(value)>2048: raise ValueError("Enter an HTTP or HTTPS URL under 2048 characters")
    try: parts=urlsplit(value)
    except ValueError as exc: raise ValueError("Enter a valid HTTP or HTTPS URL") from exc
    if parts.scheme.lower() not in {"http","https"} or not parts.hostname or parts.username or parts.password: raise ValueError("Only HTTP and HTTPS URLs without embedded credentials are supported")
    validate_target(parts.hostname)
    try: _=parts.port
    except ValueError as exc: raise ValueError("URL port is invalid") from exc
    return value


def validate_options(test_type,options):
    if not isinstance(options,dict): raise ValueError("Diagnostic options must be a JSON object")
    allowed={"ping":{"count","timeout"},"traceroute":{"max_hops","timeout"},"http":{"timeout"},"dns":set()}[test_type]
    if set(options)-allowed: raise ValueError("Unsupported diagnostic option")
    count=options.get("count",4);timeout=options.get("timeout",8 if test_type=="http" else 2 if test_type=="ping" else 1)
    if test_type=="ping" and (not isinstance(count,int) or isinstance(count,bool) or not 1<=count<=4): raise ValueError("Ping count must be 1–4")
    if test_type=="traceroute":
        hops=options.get("max_hops",10)
        if not isinstance(hops,int) or isinstance(hops,bool) or not 1<=hops<=15: raise ValueError("Maximum hops must be 1–15")
    max_timeout=10 if test_type=="http" else 5 if test_type=="ping" else 2 if test_type=="traceroute" else None
    if max_timeout and (not isinstance(timeout,int) or isinstance(timeout,bool) or not 1<=timeout<=max_timeout): raise ValueError(f"Timeout must be 1–{max_timeout} seconds")
    return dict(options)


def _run_command(args, timeout, cancel_event):
    started=time.monotonic()
    try:
        process=subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding="utf-8",errors="replace",shell=False)
    except FileNotFoundError:
        return {"success":False,"status":"unavailable","message":f"Required Windows command is unavailable: {args[0]}","output":""}
    except PermissionError:
        return {"success":False,"status":"permission_denied","message":"Windows denied permission to run the diagnostic command","output":""}
    except OSError as exc:
        return {"success":False,"status":"execution_error","message":str(exc)[:500],"output":""}
    while True:
        if cancel_event.is_set():
            process.terminate()
            try: output,_=process.communicate(timeout=1)
            except subprocess.TimeoutExpired: process.kill(); output,_=process.communicate()
            return {"success":False,"status":"cancelled","message":"Diagnostic was cancelled","output":(output or "")[:MAX_OUTPUT]}
        remaining=timeout-(time.monotonic()-started)
        if remaining<=0:
            process.kill(); output,_=process.communicate()
            return {"success":False,"status":"timeout","message":"Diagnostic timed out","output":(output or "")[:MAX_OUTPUT]}
        try:
            output,_=process.communicate(timeout=min(.2,remaining))
            output=output or ""
            return {"success":process.returncode==0,"status":"complete" if process.returncode==0 else "unreachable","message":"Command completed" if process.returncode==0 else f"Command exited with code {process.returncode}","output":output[:MAX_OUTPUT],"output_truncated":len(output)>MAX_OUTPUT}
        except subprocess.TimeoutExpired: continue


def run_diagnostic(test_type,target,options,cancel_event):
    started=time.monotonic()
    if test_type=="http":
        url=validate_http_url(target); timeout=options.get("timeout",8)
        if not isinstance(timeout,int) or isinstance(timeout,bool) or not 1<=timeout<=10: raise ValueError("HTTP timeout must be 1–10 seconds")
        try:
            request=Request(url,headers={"User-Agent":"NETWATCH local diagnostics"},method="GET")
            with urlopen(request,timeout=timeout) as response:
                return {"success":200<=response.status<400,"status":"complete","message":f"HTTP response {response.status}","http_status":response.status,"elapsed_ms":round((time.monotonic()-started)*1000,2),"output":"Response body was not downloaded"}
        except HTTPError as exc:
            return {"success":False,"status":"http_error","message":f"HTTP response {exc.code}","http_status":exc.code,"elapsed_ms":round((time.monotonic()-started)*1000,2),"output":""}
        except (TimeoutError,URLError,HTTPException,OSError) as exc:
            timeout_hit=isinstance(exc,TimeoutError) or isinstance(getattr(exc,"reason",None),TimeoutError)
            return {"success":False,"status":"timeout" if timeout_hit else "unreachable","message":"Request timed out" if timeout_hit else str(exc)[:500],"elapsed_ms":round((time.monotonic()-started)*1000,2),"output":""}
    host=validate_target(target)
    if test_type=="dns":
        return _run_command(["nslookup",host],6,cancel_event)
    if test_type=="ping":
        count=options.get("count",4); timeout=options.get("timeout",2)
        if not isinstance(count,int) or isinstance(count,bool) or not 1<=count<=4: raise ValueError("Ping count must be 1–4")
        if not isinstance(timeout,int) or isinstance(timeout,bool) or not 1<=timeout<=5: raise ValueError("Ping timeout must be 1–5 seconds")
        result=_run_command(["ping","-n",str(count),"-w",str(timeout*1000),host],count*timeout+2,cancel_event)
        result["elapsed_ms"]=round((time.monotonic()-started)*1000,2);return result
    if test_type=="traceroute":
        hops=options.get("max_hops",10); timeout=options.get("timeout",1)
        if not isinstance(hops,int) or isinstance(hops,bool) or not 1<=hops<=15: raise ValueError("Maximum hops must be 1–15")
        if not isinstance(timeout,int) or isinstance(timeout,bool) or not 1<=timeout<=2: raise ValueError("Per-hop timeout must be 1–2 seconds")
        result=_run_command(["tracert","-d","-h",str(hops),"-w",str(timeout*1000),host],hops*timeout+3,cancel_event)
        result["elapsed_ms"]=round((time.monotonic()-started)*1000,2);return result
    raise ValueError("Unknown diagnostic type")


class DiagnosticsManager:
    def __init__(self,store,alert_engine=None):
        self.store=store;self.alert_engine=alert_engine;self._queue=queue.Queue(maxsize=50);self._lock=threading.RLock();self._jobs={};self._cancel={};self._worker=None;self._stopping=False

    def submit(self,test_type,target,options=None):
        if test_type not in {"ping","dns","traceroute","http"}: raise ValueError("Unknown diagnostic type")
        clean_target=validate_http_url(target) if test_type=="http" else validate_target(target)
        options=validate_options(test_type,options or {})
        job_id=uuid.uuid4().hex;job={"id":job_id,"test_type":test_type,"target":clean_target,"status":"queued","submitted_at":datetime.now(timezone.utc).isoformat(),"result":None}
        cancel=threading.Event()
        with self._lock:
            if self._stopping: raise RuntimeError("Diagnostics worker is shutting down")
            if self._queue.full(): raise RuntimeError("Diagnostics queue is full; wait for a running test")
            if len(self._jobs)>=500:
                for old_id,old_job in list(self._jobs.items()):
                    if old_job["status"] in {"complete","error","cancelled"}:
                        self._jobs.pop(old_id,None);self._cancel.pop(old_id,None)
                        if len(self._jobs)<400:break
            self._jobs[job_id]=job;self._cancel[job_id]=cancel
            if self._worker is None or not self._worker.is_alive():
                self._worker=threading.Thread(target=self._run,name="netwatch-diagnostics",daemon=False);self._worker.start()
            self._queue.put((job_id,test_type,clean_target,options or {},cancel))
        return dict(job)

    def get(self,job_id):
        with self._lock:
            job=self._jobs.get(job_id)
            return dict(job) if job else None

    def cancel(self,job_id):
        with self._lock:
            event=self._cancel.get(job_id);job=self._jobs.get(job_id)
            if not job:return False
            if job["status"] in {"complete","error","cancelled"}:return False
            event.set();return True

    def _run(self):
        while True:
            item=self._queue.get()
            if item is None: self._queue.task_done();break
            job_id,test_type,target,options,cancel=item
            with self._lock:
                if cancel.is_set():
                    self._jobs[job_id]["status"]="cancelled";self._queue.task_done();continue
                self._jobs[job_id]["status"]="running"
            started=datetime.now(timezone.utc).isoformat()
            try:
                result=run_diagnostic(test_type,target,options,cancel)
                status=result.get("status","complete")
                completed=datetime.now(timezone.utc).isoformat()
                self.store.add_diagnostic(test_type,target,started,completed,result.get("success",False),json.dumps(result,ensure_ascii=False))
                if self.alert_engine:self.alert_engine.diagnostic_result(test_type,target,result)
                with self._lock:self._jobs[job_id].update(status="cancelled" if status=="cancelled" else "complete",result=result,completed_at=completed)
            except Exception as exc:
                result={"success":False,"status":"error","message":str(exc)[:500],"output":""}
                completed=datetime.now(timezone.utc).isoformat()
                self.store.add_diagnostic(test_type,target,started,completed,False,json.dumps(result))
                with self._lock:self._jobs[job_id].update(status="error",result=result,completed_at=completed)
            finally:self._queue.task_done()

    def stop(self,timeout=5):
        with self._lock:
            self._stopping=True
            for event in self._cancel.values():event.set()
            worker=self._worker
            if worker and worker.is_alive():self._queue.put(None)
        if worker and worker is not threading.current_thread():worker.join(timeout)
        return not (worker and worker.is_alive())
