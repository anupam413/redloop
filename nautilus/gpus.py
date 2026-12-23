#!/usr/bin/env python3
"""What GPUs are free on Nautilus right now, per GPU model, and could a pod of yours start on one?

Nautilus users cannot list other namespaces' pods, but the cluster's Prometheus is public: it has every node's
allocatable GPUs, CPU and memory, the requests of every running pod, the nodes' taints and cordons, and their GPU
model. This script subtracts one from the other. GPU generation and memory come from `kubectl get nodes` (labels set
by NVIDIA's GPU feature discovery), so a job's needs can be checked too. Standard library only.

    ./nautilus/run.sh gpus                        # in any of the four repos: that job's needs and pod size
    python nautilus/gpus.py --all                 # every GPU model, whatever it can run
    python nautilus/gpus.py --min-compute 7 --min-gb 10 --cpu 4 --mem-gb 12   # other needs and pod size

A GPU counts as free for you when its node is ready, not cordoned, has no taint your pod does not tolerate, and still
has the CPU and memory your pod asks for. These are requests, not use: a busy node can still have room. Figures are
about a minute old, and the scheduler may still decide otherwise (it also counts init containers, for example).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import textwrap
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

PROMETHEUS = os.environ.get("NRP_PROMETHEUS", "https://thanos.nrp-nautilus.io")
TOLERATED = {"nvidia.com/gpu"}  # the only taint the GPU pods of these projects tolerate
ACTIVE = 'max by (namespace, pod) (kube_pod_status_phase{phase=~"Pending|Running"})'
# GPUs most nodes offer as nvidia.com/gpu; the big ones are requested by type, and a namespace's quota for those is
# zero unless granted, so they are open only to pods with priorityClassName: opportunistic (preemptible at any time).
GPU_RESOURCES = ("nvidia_com_gpu", "nvidia_com_a100", "nvidia_com_h100", "nvidia_com_h200", "nvidia_com_gh200")
RESOURCES = f'resource=~"{"|".join(GPU_RESOURCES)}|cpu|memory"'


def query(promql: str) -> list[dict]:
    url = f"{PROMETHEUS}/api/v1/query?" + urllib.parse.urlencode({"query": promql})
    with urllib.request.urlopen(url, timeout=120) as r:
        body = json.load(r)
    if body.get("status") != "success":
        raise RuntimeError(f"Prometheus: {body}")
    return body["data"]["result"]


def per_node(promql: str) -> dict[str, dict[str, float]]:
    out: dict[str, dict[str, float]] = defaultdict(dict)
    for s in query(promql):
        out[s["metric"].get("node", "")][s["metric"].get("resource", "")] = float(s["value"][1])
    return out


def gpu_specs() -> dict[str, tuple[int, int]]:
    """GPU model -> (compute capability major, memory in MiB), from the node labels; empty if kubectl fails."""
    cols = "-L=nvidia.com/gpu.product,nvidia.com/gpu.compute.major,nvidia.com/gpu.memory"
    try:
        out = subprocess.run(["kubectl", "get", "nodes", "--no-headers", "--request-timeout=90s", cols],
                             capture_output=True, text=True, timeout=120, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    specs = {}
    for line in out.splitlines():
        f = line.split()  # NAME STATUS ROLES AGE VERSION product major memory (blank labels drop out)
        if len(f) == 8 and f[6].isdigit() and f[7].isdigit():
            specs[f[5]] = (int(f[6]), int(f[7]))
    return specs


def job_requests(path: Path) -> tuple[float, float]:
    """CPU cores and GiB of memory a Job template's pod asks for: the sum over its containers (native sidecars run
    alongside the main container). Reads the `requests: {cpu: "N", memory: MGi, ...}` lines."""
    cpu = mem = 0.0
    for c, m in re.findall(r'requests:\s*\{cpu:\s*"?([\d.]+)"?,\s*memory:\s*([\d.]+)Gi', path.read_text("utf-8")):
        cpu, mem = cpu + float(c), mem + float(m)
    if not cpu:
        raise SystemExit(f"no 'requests: {{cpu: ..., memory: ...Gi}}' lines in {path}")
    return cpu, mem


def gpu_resource(have: dict[str, float]) -> str | None:
    """The resource a node offers its GPUs as (nvidia_com_gpu, or a big GPU's own type), None without GPUs."""
    return next((r for r in GPU_RESOURCES if have.get(r, 0) > 0), None)


def availability(product: dict[str, str], alloc: dict[str, dict[str, float]], used: dict[str, dict[str, float]],
                 closed: set[str], cpu: float, mem_gb: float) -> dict[str, Counter]:
    """Per GPU model: nodes, gpus, closed (GPUs on closed nodes), free, usable (free on a node with room for the pod)
    and usable_nodes."""
    rows: dict[str, Counter] = defaultdict(Counter)
    for node, model in product.items():
        have = alloc.get(node, {})
        taken = used.get(node, {})
        res = gpu_resource(have)
        if res is None:
            continue
        total = int(have[res])
        r = rows[model]
        r["nodes"] += 1
        r["gpus"] += total
        if node in closed:
            r["closed"] += total
            continue
        free = total - int(taken.get(res, 0))
        if free <= 0:
            continue
        r["free"] += free
        room = (have.get("cpu", 0) - taken.get("cpu", 0) >= cpu
                and (have.get("memory", 0) - taken.get("memory", 0)) / 2**30 >= mem_gb)
        if room:
            r["usable"] += free
            r["usable_nodes"] += 1
    return rows


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--min-compute", type=int, default=8, help="compute capability major, at least (default 8)")
    ap.add_argument("--min-gb", type=float, default=15, help="GPU memory in GB, more than (default 15)")
    ap.add_argument("--max-gb", type=float, default=50, help="GPU memory in GB, less than (default 50)")
    ap.add_argument("--cpu", type=float, default=6, help="CPU cores your pods on the node need (default 6: a vLLM "
                    "engine, 4, plus the benchmark's load generator, 2, which runs on the same node)")
    ap.add_argument("--mem-gb", type=float, default=20, help="memory in GiB your pods need (default 20: 16 + 4)")
    ap.add_argument("--job", type=Path, help="take --cpu and --mem-gb from this Job template's requests")
    ap.add_argument("--all", action="store_true", help="list every GPU model, also those that miss the needs")
    a = ap.parse_args()
    if a.job:
        a.cpu, a.mem_gb = job_requests(a.job)

    product = {s["metric"]["node"]: s["metric"]["label_nvidia_com_gpu_product"]
               for s in query('max by (node, label_nvidia_com_gpu_product) '
                              '(kube_node_labels{label_nvidia_com_gpu_product!=""})')}
    alloc = per_node(f"max by (node, resource) (kube_node_status_allocatable{{{RESOURCES}}})")
    requests = ("max by (namespace, pod, container, node, resource) "
                f"(kube_pod_container_resource_requests{{{RESOURCES}}})")
    used = per_node(f"sum by (node, resource) ({requests} * on (namespace, pod) group_left() {ACTIVE})")
    tainted = {s["metric"]["node"] for s in query("max by (node, key, effect) (kube_node_spec_taint)")
               if s["metric"].get("key") not in TOLERATED and s["metric"].get("effect") != "PreferNoSchedule"}
    cordoned = {s["metric"]["node"] for s in query("max by (node) (kube_node_spec_unschedulable) == 1")}
    ready = {s["metric"]["node"] for s in query(
        'max by (node) (kube_node_status_condition{condition="Ready", status="true"}) == 1')}
    closed = tainted | cordoned | (set(product) - ready)
    specs = gpu_specs()
    rows = availability(product, alloc, used, closed, a.cpu, a.mem_gb)

    def meets(model: str) -> bool | None:
        if model not in specs:
            return None
        major, mib = specs[model]
        return major >= a.min_compute and a.min_gb * 1000 < mib < a.max_gb * 1000

    big = {m for node, m in product.items() if gpu_resource(alloc.get(node, {})) not in (None, GPU_RESOURCES[0])}
    shown = sorted((m for m in rows if m not in big), key=lambda m: (-rows[m]["usable"], -rows[m]["free"], m))
    needs = f"compute capability {a.min_compute}.0 or newer, {a.min_gb:g}-{a.max_gb:g} GB"
    if not specs:
        tables = [("Every GPU model (kubectl get nodes failed, so generation and memory are unknown):", shown)]
    else:
        tables = [(f"Meet the needs ({needs}):", [m for m in shown if meets(m) is not False])]
        if a.all:
            tables.append(("Miss the needs:", [m for m in shown if meets(m) is False]))
    if big:
        title = ("Big GPUs: only with priorityClassName: opportunistic (preemptible at any time),\n"
                 "requested as nvidia.com/a100, h100, h200 or gh200 (your quota for them is 0):")
        tables.append((title, sorted(big, key=lambda m: (-rows[m]["usable"], -rows[m]["free"], m))))
    width = max(len(m) for _, models in tables for m in [*models, "GPU model"])
    for i, (title, models) in enumerate(tables):
        print(("\n" if i else "") + title)
        print(f"{'GPU model':{width}} {'cc':>3} {'GB':>4} {'nodes':>5} {'GPUs':>5} {'closed':>6} {'free':>5} "
              f"{'fits pod':>8}")
        for m in models:
            r = rows[m]
            major, mib = specs.get(m, (0, 0))
            print(f"{m:{width}} {major or '?':>3} {round(mib / 1024) if mib else '?':>4} {r['nodes']:5} {r['gpus']:5} "
                  f"{r['closed']:6} {r['free']:5} {r['usable']:8}")
    print()
    for line in ("closed: GPUs on nodes reserved for a group (tainted), cordoned or down.",
                 f"fits pod: free GPUs whose node also has {a.cpu:g} CPUs and {a.mem_gb:g} GiB left for your pod."):
        print(textwrap.fill(line, 79, subsequent_indent="  "))
    if specs:
        now = sum(rows[m]["usable"] for m in rows if meets(m))
        print(f"GPUs that meet the needs and could take your pod now: {now}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
