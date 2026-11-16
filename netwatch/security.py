"""Local socket inspection; this reports OS observations, not threat verdicts."""
import psutil
import socket


def listening_sockets(connection_reader=None):
    read=connection_reader or (lambda:psutil.net_connections(kind="inet"))
    try: connections=read()
    except psutil.AccessDenied:
        return {"available":False,"permission_limited":True,"message":"Windows denied access to local socket details. Try running NETWATCH with appropriate permissions.","items":[]}
    except (OSError,psutil.Error) as exc:
        return {"available":False,"permission_limited":False,"message":f"Socket information is unavailable: {str(exc)[:300]}","items":[]}
    rows=[];permission_limited=False
    for connection in connections:
        kind=getattr(connection,"type",None)
        if kind==socket.SOCK_STREAM and connection.status!=psutil.CONN_LISTEN:continue
        if kind==socket.SOCK_DGRAM:
            if not connection.laddr:continue
            state="bound"
        elif kind==socket.SOCK_STREAM:state="listening"
        else:continue
        addr=connection.laddr
        if not addr:continue
        pid=getattr(connection,"pid",None);process_name=None;exe=None
        if pid is not None:
            try:
                process=psutil.Process(pid);process_name=process.name()
                try:exe=process.exe()
                except (psutil.AccessDenied,psutil.NoSuchProcess,psutil.ZombieProcess):permission_limited=True
            except (psutil.AccessDenied,psutil.NoSuchProcess,psutil.ZombieProcess):permission_limited=True
        rows.append({"protocol":"TCP" if kind==socket.SOCK_STREAM else "UDP","local_address":addr.ip,"local_port":addr.port,"state":state,"pid":pid,"process_name":process_name,"executable":exe})
    rows.sort(key=lambda row:(row["protocol"],row["local_port"],row["local_address"]))
    return {"available":True,"permission_limited":permission_limited,"message":"Some process details are unavailable without elevated permissions." if permission_limited else "Socket states are reported by Windows; an open port alone is not evidence of a threat.","items":rows}
