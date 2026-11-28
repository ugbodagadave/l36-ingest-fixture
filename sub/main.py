"""L36 subdirectory app, used to test the `path` deploy root."""

import os

from kernel import App, KernelContext

app = App("l36-ingest-sub")

CANARY = "L36-SUB-CANARY-2026"


@app.action("subprobe")
async def subprobe(ctx: KernelContext, payload):
    here = os.path.dirname(os.path.abspath(__file__))
    return {
        "canary": CANARY,
        "here": here,
        "cwd": os.getcwd(),
        "ls_here": sorted(os.listdir(here))[:40],
        "ls_parent": sorted(os.listdir(os.path.dirname(here)))[:40],
        "read_self": open(os.path.join(here, "main.py")).read()[:200],
        "read_parent_main": (lambda p: os.path.exists(p))(os.path.join(os.path.dirname(here), "main.py")),
    }
