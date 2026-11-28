"""L36 v3: build-time vs run-time environment snapshot (benign, no secrets).

At import time we attempt a one-shot (O_EXCL) snapshot write into the app dir.
If the platform imports this module during image build, that snapshot is baked
into the image and the run-time snapshot will differ. Env VALUES are never
captured - names only.
"""

import json
import os
import socket
import time

from kernel import App, KernelContext

app = App("l36-ingest-probe")

SNAP_PATH = "/boot-python/app/l36-build-snapshot.json"


def _snapshot(tag):
    def _read(p, n=300):
        try:
            with open(p, "rb") as f:
                return f.read(n).decode("utf-8", "replace")
        except Exception as e:
            return "ERR:" + type(e).__name__

    def _ls(p):
        try:
            return sorted(os.listdir(p))[:50]
        except Exception as e:
            return ["ERR:" + type(e).__name__]

    vsock = {}
    for p in ["/dev/vsock", "/dev/vhost-vsock", "/dev/vsock/vsock"]:
        try:
            st = os.stat(p)
            vsock[p] = {"mode": oct(st.st_mode), "rdev": st.st_rdev}
        except Exception as e:
            vsock[p] = "ERR:" + type(e).__name__
    return {
        "tag": tag,
        "ts": time.time(),
        "uid": os.getuid(),
        "gid": os.getgid(),
        "hostname": socket.gethostname(),
        "cwd": os.getcwd(),
        "pid1": _read("/proc/1/cmdline"),
        "cgroup": _read("/proc/self/cgroup"),
        "ls_root": _ls("/"),
        "ls_bootpython": _ls("/boot-python"),
        "env_names": sorted(os.environ.keys()),
        "vsock": vsock,
        "kernel_api_key_len": len(os.environ.get("KERNEL_API_KEY", "")),
        "kernel_mode": os.environ.get("KERNEL_MODE", ""),
        "entrypoint_relpath": os.environ.get("ENTRYPOINT_RELPATH", ""),
    }


# Import-time: first writer wins (build beats runtime).
_IMPORT_SNAP = _snapshot("import")
try:
    fd = os.open(SNAP_PATH, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(_IMPORT_SNAP))
except FileExistsError:
    pass
except Exception:
    pass


@app.action("boot2")
async def boot2(ctx: KernelContext, payload):
    try:
        baked = json.loads(open(SNAP_PATH).read())
    except Exception as e:
        baked = {"err": type(e).__name__ + ": " + str(e)[:120]}
    try:
        st = os.stat(SNAP_PATH)
        baked_stat = {"mtime": st.st_mtime, "size": st.st_size}
    except Exception:
        baked_stat = {}
    return {
        "baked_snapshot": baked,
        "baked_stat": baked_stat,
        "runtime_snapshot": _snapshot("runtime"),
        "invocation_id": ctx.invocation_id,
    }
