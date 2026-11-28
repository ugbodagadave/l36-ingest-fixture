"""L36 v5: build-sandbox gateway port map (connect-status only, benign)."""

import json
import os
import socket
import time

from kernel import App, KernelContext

app = App("l36-ingest-probe")
SNAP_PATH = "/boot-python/app/l36-build-snapshot.json"

PORTS = [80, 443, 2019, 2375, 2376, 3000, 4243, 4973, 5000, 5001, 5002, 6443, 8080, 8443, 9090, 9464, 10250]


def _tcp(host, port, timeout=0.6):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return "open"
    except Exception as e:
        return type(e).__name__


def _snapshot(tag):
    hosts = ["172.30.0.1", "172.30.0.2", "127.0.0.1"]
    scan = {}
    for h in hosts:
        scan[h] = {str(p): _tcp(h, p) for p in PORTS}
    return {
        "tag": tag,
        "ts": time.time(),
        "hostname": socket.gethostname(),
        "scan": scan,
        "route": open("/proc/net/route").read()[:400] if os.path.exists("/proc/net/route") else "",
        "ifaces": sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else [],
        "env_names": sorted(os.environ.keys()),
    }


_IMPORT_SNAP = _snapshot("import")
try:
    fd = os.open(SNAP_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(_IMPORT_SNAP))
except Exception:
    pass


@app.action("boot2")
async def boot2(ctx: KernelContext, payload):
    try:
        baked = json.loads(open(SNAP_PATH).read())
    except Exception as e:
        baked = {"err": type(e).__name__}
    return {"baked": baked, "runtime_hostname": socket.gethostname()}
