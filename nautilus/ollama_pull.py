"""Pull the Ollama models that sections of a config name, through the server's HTTP API (the Nautilus job's Python
image has no ollama CLI). Runs inside the job once the Ollama sidecar is up; models already on the shared volume
are only checked against the registry.

    python nautilus/ollama_pull.py configs/default.yaml:llm,judge,embeddings [OTHER.yaml:KEY,...]

A section counts when its backend is openai (Ollama's OpenAI-compatible API); a nested `llm:` block is read when
present, as in hpc/common.sh. OLLAMA_URL overrides the server address (default http://127.0.0.1:11434).

Downloads from Ollama's registry can stall or get reset. The pull streams its progress into the job log, gives up on
an attempt after PULL_IDLE_S (default 600) without a new byte, and tries again up to PULL_ATTEMPTS (default 6)
times; Ollama keeps the parts it has, so a retry resumes. With PULL_LOCK set to a file on the shared volume, jobs
take turns: two Ollama servers downloading the same model into one folder write the same partial files, and on
CephFS, writes to one file from two nodes all go synchronous. The first two runs on Nautilus (2026-12-22) pulled
the same model at once, and both stalled until the one-hour limit of the old pull.

Then it loads a chat model and checks that Ollama put it on the GPU. On a GPU it cannot use, Ollama quietly runs on
the CPU: the job would crawl while holding a GPU it leaves idle, which Nautilus counts against the namespace. So
the job stops there instead. CHECK_GPU=0 skips the check. The same file ships in agentic-research-assistant and
redloop.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterator

import yaml

try:
    import fcntl
except ImportError:  # not POSIX: no shared-volume lock (only the tests run there)
    fcntl = None

PULL_ATTEMPTS = int(os.environ.get("PULL_ATTEMPTS", "6"))
PULL_IDLE_S = float(os.environ.get("PULL_IDLE_S", "600"))
PULL_RETRY_S = float(os.environ.get("PULL_RETRY_S", "30"))
NO_RETRY = ("file does not exist", "not found", "invalid model name")  # the model is not in the registry


def models_of(spec: str) -> set[str]:
    """Model names of the sections in CONFIG:KEY,KEY."""
    path, _, keys = spec.rpartition(":")
    if not path:
        raise SystemExit(f"expected CONFIG:KEY[,KEY...], got {spec!r}")
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}
    names = set()
    for key in filter(None, keys.split(",")):
        sec = cfg.get(key) or {}
        sec = sec.get("llm", sec)
        if sec.get("backend") == "openai" and sec.get("model"):
            names.add(sec["model"])
    return names


def wait_for(url: str, seconds: float = 300) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            urllib.request.urlopen(f"{url}/api/version", timeout=5).close()
            return
        except OSError:
            if time.monotonic() > deadline:
                raise SystemExit(f"Ollama did not answer at {url} within {seconds:.0f} s") from None
            time.sleep(2)


def pull_once(url: str, name: str) -> str | None:
    """One streamed pull, its progress printed in tenths. None when it succeeded, else why it did not.

    Ollama sends a progress line every 60 ms even while a download stalls, so progress means the byte count growing
    (or the next step starting), not lines arriving. Closing the request cancels the server's pull."""
    body = json.dumps({"model": name, "stream": True}).encode()
    req = urllib.request.Request(f"{url}/api/pull", data=body, headers={"Content-Type": "application/json"})
    stalled = f"no progress for {PULL_IDLE_S / 60:.0f} min"
    shown: tuple[str, int] = ("", -1)
    best: dict[str, int] = {}  # per step: the most bytes seen
    start: dict[str, tuple[float, int]] = {}  # per step: when this attempt first saw it, and how much it had then
    moved = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=PULL_IDLE_S) as r:  # also a limit on every read
            for line in r:
                if not line.strip():
                    continue
                msg = json.loads(line)
                if msg.get("error"):
                    return str(msg["error"])
                status = str(msg.get("status", ""))
                if status == "success":
                    return None
                total, done = msg.get("total") or 0, msg.get("completed") or 0
                now = time.monotonic()
                if status not in best or done > best[status]:
                    best[status], moved = done, now
                elif now - moved > PULL_IDLE_S:
                    return stalled
                tenth = int(10 * done / total) if total else -1
                if (status, tenth) == shown or 0 < total < 2**20:  # small layers (template, license) get no lines
                    continue
                shown = (status, tenth)
                if tenth < 0:
                    print(f"  {status}", flush=True)
                    continue
                t0, d0 = start.setdefault(status, (now, done))
                if d0 == total:
                    print(f"  {status}: {total / 2**20:.0f} MiB, already in the cache", flush=True)
                    continue
                rate = (done - d0) / 2**20 / max(now - t0, 1e-3)
                print(f"  {status}: {done / 2**20:.0f} of {total / 2**20:.0f} MiB ({rate:.1f} MiB/s)", flush=True)
    except urllib.error.HTTPError as e:
        return e.read().decode(errors="replace").strip() or str(e)
    except (OSError, ValueError) as e:  # a silent server, a connection reset or refused, a garbled line
        if isinstance(e, TimeoutError) or isinstance(getattr(e, "reason", None), TimeoutError):
            return stalled
        return f"{type(e).__name__}: {e}"
    return "the server ended the pull without success"


def pull(url: str, name: str) -> None:
    for attempt in range(1, PULL_ATTEMPTS + 1):
        why = pull_once(url, name)
        if why is None:
            return
        if attempt == PULL_ATTEMPTS or any(s in why.lower() for s in NO_RETRY):
            raise SystemExit(f"pulling {name} failed (attempt {attempt} of {PULL_ATTEMPTS}): {why}")
        print(f"  attempt {attempt} of {PULL_ATTEMPTS} failed: {why}. Ollama keeps the parts it has; "
              f"retrying in {PULL_RETRY_S:.0f} s", flush=True)
        time.sleep(PULL_RETRY_S)


@contextlib.contextmanager
def shared_cache_turn(path: str | None) -> Iterator[None]:
    """Hold an exclusive lock on PATH (on the shared volume) while this job pulls, so jobs pull one at a time."""
    if not path or fcntl is None:
        yield
        return
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a") as f:  # closing it releases the lock, also when the job dies
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("another job is pulling into the shared model cache; waiting for it to finish", flush=True)
            t0 = time.monotonic()
            fcntl.flock(f, fcntl.LOCK_EX)
            print(f"  its pull finished after {time.monotonic() - t0:.0f} s of waiting", flush=True)
        except OSError as e:  # a file system without locks
            print(f"cannot lock {path} ({e}); pulling without taking turns", flush=True)
        yield


def check_gpu(url: str, names: list[str]) -> None:
    """Load the first model that can generate (embedding models cannot) and stop if Ollama runs it on the CPU."""
    for name in names:
        body = json.dumps({"model": name, "prompt": "", "stream": False}).encode()  # an empty prompt only loads it
        req = urllib.request.Request(f"{url}/api/generate", data=body, headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=900).close()
        except urllib.error.HTTPError:
            continue
        with urllib.request.urlopen(f"{url}/api/ps", timeout=30) as r:
            loaded = json.load(r).get("models") or []
        m = next((m for m in loaded if {m.get("name"), m.get("model")} & {name, f"{name}:latest"}), None)
        m = m or (loaded[0] if loaded else {})
        size, vram = m.get("size", 0), m.get("size_vram", 0)
        if not vram:
            raise SystemExit(
                f"Ollama runs {name} on the CPU, not on this node's GPU: it cannot use this GPU, or the node's driver "
                "is too old. The job would crawl while the GPU it holds sits idle, so it stops here. Pick other "
                "GPUs: raise GPU_MIN_COMPUTE in nautilus/run.sh, or set NRP_GPU to models that work.")
        if size and vram < size:
            print(f"{name}: {vram / size:.0%} on the GPU, the rest on the CPU (slower)", flush=True)
        else:
            print(f"{name} runs on the GPU ({vram / 2**30:.1f} GiB)", flush=True)
        return
    print("no chat model to check the GPU with", flush=True)


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    url = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    names = sorted(set().union(*(models_of(spec) for spec in argv)))
    wait_for(url)
    with shared_cache_turn(os.environ.get("PULL_LOCK")):
        for name in names:
            start = time.monotonic()
            print(f"pulling {name}", flush=True)
            pull(url, name)
            print(f"  ready after {time.monotonic() - start:.0f} s", flush=True)
    if os.environ.get("CHECK_GPU", "1") != "0":
        check_gpu(url, names)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
