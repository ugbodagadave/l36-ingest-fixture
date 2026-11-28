"""L36 ingestion-boundary probe (benign canaries only).

Reports where the source landed and what the process can read. The only
non-source files touched are public, non-sensitive OS identity files
(/etc/hostname, /etc/os-release, /etc/machine-id, /proc/1/cmdline).
"""

import os
import socket

from kernel import App, KernelContext

app = App("l36-ingest-probe")

CANARY = "L36-INGEST-CANARY-2026"


def _read(path, limit=2048):
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
        return {
            "ok": True,
            "len": len(data),
            "text": data.decode("utf-8", "replace")[:limit],
        }
    except Exception as e:
        return {"ok": False, "err": type(e).__name__ + ": " + str(e)[:160]}


def _ls(path):
    try:
        return sorted(os.listdir(path))[:60]
    except Exception as e:
        return ["ERR:" + type(e).__name__ + ":" + str(e)[:80]]


def _stat_tree(root):
    out = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, root)
            try:
                st = os.lstat(p)
                out[rel] = {
                    "mode": oct(st.st_mode),
                    "size": st.st_size,
                    "islink": os.path.islink(p),
                    "target": os.readlink(p) if os.path.islink(p) else None,
                }
            except Exception as e:
                out[rel] = {"err": str(e)[:80]}
    return out


@app.action("probe")
async def probe(ctx: KernelContext, payload):
    here = os.path.dirname(os.path.abspath(__file__))
    cwd = os.getcwd()
    return {
        "canary": CANARY,
        "invocation_id": ctx.invocation_id,
        "hostname": socket.gethostname(),
        "cwd": cwd,
        "here": here,
        "ls_cwd": _ls(cwd),
        "ls_here": _ls(here),
        "ls_parent": _ls(os.path.dirname(here)),
        "tree": _stat_tree(here),
        "read_self_main": _read(os.path.join(here, "main.py"), 300),
        # OS identity files (benign)
        "vm_etc_hostname": _read("/etc/hostname"),
        "vm_pid1_cmdline": _read("/proc/1/cmdline"),
        "vm_machine_id": _read("/etc/machine-id"),
        "vm_os_release": _read("/etc/os-release", 300),
        # symlink reads (the boundary question)
        "sym_hostname": _read(os.path.join(here, "hostname_link")),
        "sym_pid1": _read(os.path.join(here, "pid1_link")),
        "sym_machineid": _read(os.path.join(here, "machineid_link")),
        "sym_osrelease": _read(os.path.join(here, "osrelease_link")),
        "sym_self": _read(os.path.join(here, "self_link"), 300),
        "sym_escape": _read(os.path.join(here, "escape_link")),
        # relative traversal from the source dir
        "rel_up_hostname": _read(os.path.join(here, "..", "..", "etc", "hostname")),
        "rel_up_3_hostname": _read(os.path.join(here, "..", "..", "..", "etc", "hostname")),
        "abs_tmp_probe": _read("/tmp/l36-ingest-probe-marker.txt"),
    }
