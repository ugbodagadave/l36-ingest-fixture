"""L36 v2: read platform-provided boot files + mount/write picture."""

import os

from kernel import App, KernelContext

app = App("l36-ingest-probe")


def _read(path, limit=4096):
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
        return {"ok": True, "len": len(data), "text": data.decode("utf-8", "replace")[:limit]}
    except Exception as e:
        return {"ok": False, "err": type(e).__name__ + ": " + str(e)[:160]}


def _ls(path):
    try:
        return sorted(os.listdir(path))[:80]
    except Exception as e:
        return ["ERR:" + str(e)[:80]]


@app.action("boot")
async def boot(ctx: KernelContext, payload):
    here = os.path.dirname(os.path.abspath(__file__))
    base = os.path.dirname(here)
    # benign write probes: unique names, inside our own VM only
    w = {}
    for target in ["/boot-python/l36-write-probe.txt", os.path.join(here, "l36-write-probe.txt")]:
        try:
            with open(target, "w") as f:
                f.write("L36-WRITE-PROBE\n")
            w[target] = "wrote"
        except Exception as e:
            w[target] = type(e).__name__ + ": " + str(e)[:100]
    return {
        "here": here,
        "base": base,
        "ls_base": _ls(base),
        "mounts": _read("/proc/mounts", 4000),
        "df_app": os.statvfs(here).f_blocks * os.statvfs(here).f_frsize,
        "write_probe": w,
        "dockerfile": _read(os.path.join(here, "Dockerfile")),
        "run_app": _read(os.path.join(base, "run_app.py"), 4000),
        "entrypoint_sh": _read(os.path.join(base, "entrypoint.sh"), 2000),
        "setup_sh": _read(os.path.join(base, "setup.sh"), 3000),
        "base_main": _read(os.path.join(base, "main.py"), 1500),
        "base_pyproject": _read(os.path.join(base, "pyproject.toml"), 800),
        "dockerignore": _read(os.path.join(here, ".dockerignore"), 800),
    }


@app.action("probe")
async def probe(ctx: KernelContext, payload):
    here = os.path.dirname(os.path.abspath(__file__))
    return {
        "canary": "L36-INGEST-CANARY-2026",
        "here": here,
        "hostname": __import__("socket").gethostname(),
        "ls_here": _ls(here),
        "sym_hostname": _read(os.path.join(here, "hostname_link")),
        "persist_probe": _read(os.path.join(here, "l36-write-probe.txt")),
    }
