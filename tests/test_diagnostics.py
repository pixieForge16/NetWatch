import json
import threading
import time
from types import SimpleNamespace

import pytest

from netwatch.app import create_app
from netwatch.diagnostics import DiagnosticsManager, _run_command, validate_http_url, validate_options, validate_target
from netwatch.storage import HistoryStore


@pytest.mark.parametrize("value",["localhost","192.168.1.4","example.org"])
def test_valid_diagnostic_targets(value): assert validate_target(value)==value


@pytest.mark.parametrize("value",["", "not a host", "x; whoami", "-n 5", "a"*254, "http://example.org"])
def test_reject_invalid_host_targets(value):
    with pytest.raises(ValueError): validate_target(value)


@pytest.mark.parametrize("url",["ftp://example.org","http://user:pass@example.org","https://bad host/","https:///missing"])
def test_reject_invalid_http_urls(url):
    with pytest.raises(ValueError):validate_http_url(url)


def test_http_url_and_options_are_strict():
    assert validate_http_url("https://example.org/test?q=1").startswith("https://")
    with pytest.raises(ValueError):validate_options("ping",{"count":100})
    with pytest.raises(ValueError):validate_options("traceroute",{"max_hops":16})
    with pytest.raises(ValueError):validate_options("http",{"timeout":20})
    with pytest.raises(ValueError):validate_options("dns",{"shell":True})


def test_subprocess_uses_argument_vector_shell_false_and_caps_output(monkeypatch):
    seen={}
    class Proc:
        returncode=0
        def __init__(self,args,**kwargs):seen.update(args=args,kwargs=kwargs)
        def communicate(self,timeout=None):return "x"*10000,None
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",Proc)
    result=_run_command(["ping","127.0.0.1"],2,threading.Event())
    assert seen["kwargs"]["shell"] is False and seen["args"]==["ping","127.0.0.1"]
    assert len(result["output"])==8192 and result["output_truncated"]


def test_subprocess_timeout_and_missing_executable(monkeypatch):
    class Slow:
        def __init__(self,*args,**kwargs):self.returncode=-9
        def communicate(self,timeout=None):
            if timeout is None:return "partial",None
            raise __import__('subprocess').TimeoutExpired("ping",timeout)
        def kill(self):pass
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",Slow)
    assert _run_command(["ping"],.01,threading.Event())["status"]=="timeout"
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",lambda *a,**k:(_ for _ in ()).throw(FileNotFoundError()))
    assert _run_command(["missing"],1,threading.Event())["status"]=="unavailable"


def test_subprocess_permission_and_os_errors(monkeypatch):
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",lambda *a,**k:(_ for _ in ()).throw(PermissionError()))
    assert _run_command(["ping"],1,threading.Event())["status"]=="permission_denied"
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",lambda *a,**k:(_ for _ in ()).throw(OSError("broken process")))
    assert _run_command(["ping"],1,threading.Event())["status"]=="execution_error"


def test_dns_nonzero_exit_is_reported_as_failure(monkeypatch):
    class Failed:
        returncode=1
        def __init__(self,*args,**kwargs):self.args=args;self.kwargs=kwargs
        def communicate(self,timeout=None):return "DNS request timed out",None
    monkeypatch.setattr("netwatch.diagnostics.subprocess.Popen",Failed)
    result=__import__('netwatch.diagnostics',fromlist=['run_diagnostic']).run_diagnostic("dns","example.org",{},threading.Event())
    assert result["status"]=="unreachable" and "timed out" in result["output"]


def test_http_timeout_is_reported(monkeypatch):
    import socket
    def timeout(*a,**kw):raise __import__('urllib.error',fromlist=['URLError']).URLError(socket.timeout("timed out"))
    monkeypatch.setattr("netwatch.diagnostics.urlopen",timeout)
    result=__import__('netwatch.diagnostics',fromlist=['run_diagnostic']).run_diagnostic("http","https://example.org",{"timeout":2},threading.Event())
    assert result["status"]=="timeout"


def test_api_validation_and_diagnostic_persistence(monkeypatch,tmp_path):
    store=HistoryStore(tmp_path/"diag.db")
    manager=DiagnosticsManager(store)
    monkeypatch.setattr("netwatch.diagnostics.run_diagnostic",lambda kind,target,options,cancel:{"success":True,"status":"complete","message":"verified","output":"plain text"})
    client=create_app({"TESTING":True,"HISTORY_STORE":store,"DIAGNOSTICS_MANAGER":manager}).test_client()
    assert client.post("/api/diagnostics/ping",json={"target":"bad;whoami"}).status_code==400
    assert client.post("/api/diagnostics/ping",json={"target":"localhost","options":{"count":50}}).status_code==400
    started=client.post("/api/diagnostics/dns",json={"target":"localhost"})
    assert started.status_code==202
    job_id=started.json["id"]
    for _ in range(50):
        job=client.get(f"/api/diagnostics/jobs/{job_id}").json
        if job["status"]=="complete":break
        time.sleep(.02)
    assert job["result"]["message"]=="verified"
    history=client.get("/api/diagnostics/history").json
    assert history["total"]==1 and history["items"][0]["target"]=="localhost"
    assert client.post(f"/api/diagnostics/jobs/{job_id}/cancel").status_code==409
    assert manager.stop()


def test_job_manager_records_failure_without_traceback(monkeypatch,tmp_path):
    manager=DiagnosticsManager(HistoryStore(tmp_path/"db.sqlite"))
    monkeypatch.setattr("netwatch.diagnostics.run_diagnostic",lambda *args:(_ for _ in ()).throw(RuntimeError("controlled failure")))
    job=manager.submit("dns","example.org")
    for _ in range(50):
        result=manager.get(job["id"])
        if result["status"]=="error":break
        time.sleep(.02)
    assert result["result"]["message"]=="controlled failure"
    assert manager.stop()
