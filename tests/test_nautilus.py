"""The Nautilus job (nautilus/) renders to a pod that fits a shared namespace and matches its run.sh."""

import http.server
import importlib.util
import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
NAUTILUS = ROOT / "nautilus"
RUN_ID = "redloop-20261219-120000"


# Git Bash or a Linux bash from PATH (on Windows a bare "bash" can start WSL's, from System32, instead)
BASH = next((b for b in [shutil.which("bash")] if b and "system32" not in b.lower()), None)
EXISTS = [{"key": "nvidia.com/gpu.product", "operator": "Exists"}]


def run_sh(name: str) -> str:
    m = re.search(rf"^{name}=(.+?)\s*(#.*)?$", (NAUTILUS / "run.sh").read_text(encoding="utf-8"), re.MULTILINE)
    assert m, name
    return m.group(1)


def gpu_needs() -> list[dict]:
    """The node-affinity expressions nrp.sh renders by default, from run.sh's GPU_MIN_COMPUTE and GPU_MIN_GB."""
    compute, gb = int(run_sh("GPU_MIN_COMPUTE")), int(run_sh("GPU_MIN_GB"))
    return [{"key": "nvidia.com/gpu.compute.major", "operator": "Gt", "values": [str(compute - 1)]},
            {"key": "nvidia.com/gpu.memory", "operator": "Gt", "values": [str(gb * 1000)]},
            {"key": "nvidia.com/gpu.memory", "operator": "Lt", "values": ["50000"]}]


def render(match: list[dict] | None = None) -> str:
    """The template as nrp_render fills it: "- __GPU_MATCH__" becomes one line per expression."""
    text = (ROOT / run_sh("TEMPLATE")).read_text(encoding="utf-8")
    for key, value in {"__RUN_ID__": RUN_ID, "__NAMESPACE__": "my-lab", "__PVC__": "cv-projects"}.items():
        text = text.replace(key, value)
    exprs = gpu_needs() if match is None else match
    return re.sub(r"^(\s*)- __GPU_MATCH__$", lambda m: "\n".join(f"{m[1]}- {json.dumps(e)}" for e in exprs),
                  text, flags=re.MULTILINE)


def gpu_terms(job: dict) -> list:
    node = job["spec"]["template"]["spec"]["affinity"]["nodeAffinity"]
    return node["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"][0]["matchExpressions"]


def test_template_placeholders_are_the_ones_nrp_sh_fills():
    template = (ROOT / run_sh("TEMPLATE")).read_text(encoding="utf-8")
    filled = set(re.findall(r"__[A-Z_]+__", (NAUTILUS / "nrp.sh").read_text(encoding="utf-8")))
    used = {p for line in template.splitlines() if not line.lstrip().startswith("#")
            for p in re.findall(r"__[A-Z_]+__", line)}
    assert used and used <= filled
    code = [ln for ln in render().splitlines() if not ln.lstrip().startswith("#")]
    assert not re.search(r"__[A-Z_]+__", "\n".join(code))


def test_job_fits_a_shared_namespace():
    job = yaml.safe_load(render())
    assert job["kind"] == "Job" and job["metadata"]["namespace"] == "my-lab"
    assert job["spec"]["backoffLimit"] == 0 and "activeDeadlineSeconds" not in job["spec"]
    pod = job["spec"]["template"]["spec"]
    assert pod["activeDeadlineSeconds"] > 0  # on the pod: queueing for a GPU does not count
    containers = pod.get("initContainers", []) + pod["containers"]
    gpus = 0
    for c in containers:
        res = c["resources"]
        assert res["requests"] == res["limits"], c["name"]
        assert {"cpu", "memory"} <= set(res["limits"]), c["name"]
        gpus += int(res["limits"].get("nvidia.com/gpu", 0))
    assert gpus == 1
    for sidecar in pod.get("initContainers", []):
        assert sidecar["restartPolicy"] == "Always" and "startupProbe" in sidecar
    assert gpu_terms(job) == gpu_needs()  # any free GPU that meets the job's needs
    assert gpu_terms(yaml.safe_load(render(EXISTS))) == EXISTS


def test_job_matches_run_sh():
    job = yaml.safe_load(render())
    app = run_sh("APP")
    # status, logs and fetch select the job and its pods by this label
    assert job["metadata"]["labels"]["app.kubernetes.io/name"] == app
    assert job["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/name"] == app
    pod = job["spec"]["template"]["spec"]
    main = [c for c in pod["containers"] if c["name"] == run_sh("MAIN")]
    assert len(main) == 1
    script = main[0]["args"][0]
    assert f"/data/state/{app}" in script  # fetch copies state/<APP>/
    volumes = {v["name"]: v for v in pod["volumes"]}
    assert volumes["data"]["persistentVolumeClaim"]["claimName"] == "cv-projects"
    assert volumes["code"]["configMap"]["name"] == RUN_ID
    shipped = set(re.findall(r'"([\w.-]+):', run_sh("CODE"))) | {"run.env"}
    assert set(re.findall(r"/code/([\w.-]+)", script)) <= shipped
    assert run_sh("SIDECARS") == ("1" if pod.get("initContainers") else "0")


def test_ollama_pull_finds_the_models_of_the_config():
    spec = importlib.util.spec_from_file_location("ollama_pull", NAUTILUS / "ollama_pull.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # judge and attacker keep their model under a nested llm: block
    names = mod.models_of(str(ROOT / "configs" / "ara.yaml") + ":judge,attacker")
    assert names == {"llama3.2:3b", "qwen2.5:3b-instruct"}
    assert mod.models_of(str(ROOT / "configs" / "mock.yaml") + ":judge,attacker") == set()


def test_ollama_pull_stops_when_ollama_runs_on_the_cpu():
    """On a GPU it cannot use, Ollama runs on the CPU and the GPU sits idle: the job must stop instead."""
    spec = importlib.util.spec_from_file_location("ollama_pull", NAUTILUS / "ollama_pull.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    state = {"vram": 0}

    class Ollama(http.server.BaseHTTPRequestHandler):  # stands in for the sidecar's API
        def reply(self, code: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # /api/generate: embedding models cannot generate
            model = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["model"]
            self.reply(400 if "embed" in model else 200, {"done": True})

        def do_GET(self) -> None:  # /api/ps
            self.reply(200, {"models": [{"name": "chat:3b", "model": "chat:3b", "size": 100,
                                         "size_vram": state["vram"]}]})

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        with pytest.raises(SystemExit, match="on the CPU"):
            mod.check_gpu(url, ["embed-text", "chat:3b"])
        for vram in (50, 100):  # partly or wholly on the GPU: carry on
            state["vram"] = vram
            mod.check_gpu(url, ["embed-text", "chat:3b"])
    finally:
        server.shutdown()
        server.server_close()


def load_ollama_pull():
    spec = importlib.util.spec_from_file_location("ollama_pull", NAUTILUS / "ollama_pull.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_ollama_pull_retries_a_stalled_or_failed_download(capsys):
    """Registry downloads stall (Ollama keeps reporting the same byte count) or fail: retry, since Ollama resumes."""
    mod = load_ollama_pull()
    mod.PULL_IDLE_S, mod.PULL_RETRY_S = 0.5, 0
    plan: list[str] = []
    seen: list[str] = []

    class Ollama(http.server.BaseHTTPRequestHandler):  # /api/pull, streamed as Ollama does
        def do_POST(self) -> None:
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["model"])
            self.send_response(200)
            self.send_header("Content-Type", "application/x-ndjson")
            self.end_headers()
            what = plan.pop(0)
            mib = 2**20
            lines = {"stall": [{"status": "pulling abc", "total": 100 * mib, "completed": 40 * mib}] * 60,
                     "reset": [{"status": "pulling manifest"}, {"error": "read: connection reset by peer"}],
                     "missing": [{"error": "pull model manifest: file does not exist"}],
                     "cached": [{"status": "pulling abc", "total": 100 * mib, "completed": 100 * mib},
                                {"status": "pulling cfg", "total": 500, "completed": 500}, {"status": "success"}],
                     "ok": [{"status": "pulling abc", "total": 100 * mib, "completed": c * mib} for c in (40, 70, 100)]
                     + [{"status": "verifying sha256 digest"}, {"status": "success"}]}[what]
            try:
                for line in lines:
                    self.wfile.write(json.dumps(line).encode() + b"\n")
                    self.wfile.flush()
                    time.sleep(0.05)
            except OSError:  # the client gave up on a stall
                pass

        def log_message(self, *args: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Ollama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        plan[:] = ["stall", "reset", "ok"]
        mod.pull(url, "chat:3b")
        out = capsys.readouterr().out
        assert seen == ["chat:3b"] * 3 and not plan
        assert "attempt 1 of 6 failed: no progress for" in out
        assert "attempt 2 of 6 failed: read: connection reset by peer" in out
        assert "pulling abc: 40 of 100 MiB" in out and "pulling abc: 100 of 100 MiB" in out  # resumed at 40
        assert "verifying sha256 digest" in out

        plan[:] = ["cached"]  # already on the volume: say so, and no line for small layers
        mod.pull(url, "chat:3b")
        out = capsys.readouterr().out
        assert "pulling abc: 100 MiB, already in the cache" in out and "pulling cfg" not in out

        seen.clear()
        plan[:] = ["missing", "ok"]  # not in the registry: no point retrying
        with pytest.raises(SystemExit, match=r"attempt 1 of 6.*file does not exist"):
            mod.pull(url, "nope:1b")
        assert len(seen) == 1

        mod.PULL_ATTEMPTS = 2
        plan[:] = ["reset", "reset"]
        with pytest.raises(SystemExit, match="attempt 2 of 2"):
            mod.pull(url, "chat:3b")
    finally:
        server.shutdown()
        server.server_close()


def test_jobs_take_turns_pulling_into_the_shared_cache(tmp_path):
    """Two jobs downloading one model into one folder at once both stalled: the second must wait for the first."""
    mod = load_ollama_pull()
    if mod.fcntl is None:
        pytest.skip("flock needs a POSIX system")
    lock = tmp_path / "cache" / ".pull-lock"
    lock.parent.mkdir()
    entered = threading.Event()

    def second_job() -> None:
        with mod.shared_cache_turn(str(lock)):
            entered.set()

    with mod.shared_cache_turn(str(lock)):  # the first job is pulling
        t = threading.Thread(target=second_job, daemon=True)
        t.start()
        assert not entered.wait(1.0)
    assert entered.wait(10.0)
    t.join(10.0)


@pytest.mark.skipif(BASH is None, reason="bash not installed")
def test_nrp_render_chooses_gpus_by_need_or_by_name():
    """The real nrp_render: by default the job's needs; NRP_GPU=any; or named GPU models."""
    settings = "".join(f"{v}={run_sh(v)}\n" for v in ("TEMPLATE", "GPU_MIN_COMPUTE", "GPU_MIN_GB"))
    named = [{"key": "nvidia.com/gpu.product", "operator": "In", "values": ["NVIDIA-L4", "NVIDIA-A10"]}]
    for gpu, want in (("", gpu_needs()), ("any", EXISTS), ("NVIDIA-L4,NVIDIA-A10", named)):
        script = f"{settings}NRP_GPU={gpu}\nsource nautilus/nrp.sh\nRUN_ID={RUN_ID} NS=my-lab\nnrp_render\n"
        # on stdin: Windows hands a command line to Git Bash with its backslashes parsed as escapes
        run = subprocess.run([BASH, "-s"], input=script, cwd=ROOT, capture_output=True, text=True, check=False)
        assert run.returncode == 0, run.stderr
        assert gpu_terms(yaml.safe_load(run.stdout)) == want


def test_gpus_reads_the_pod_size_from_the_template():
    """`run.sh gpus` passes the template to nautilus/gpus.py, which sums the pod's CPU and memory requests."""
    spec = importlib.util.spec_from_file_location("gpus", NAUTILUS / "gpus.py")
    gpus = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gpus)
    pod = yaml.safe_load(render())["spec"]["template"]["spec"]
    containers = pod.get("initContainers", []) + pod["containers"]
    cpu = sum(float(c["resources"]["requests"]["cpu"]) for c in containers)
    mem = sum(float(c["resources"]["requests"]["memory"].removesuffix("Gi")) for c in containers)
    assert gpus.job_requests(ROOT / run_sh("TEMPLATE")) == (cpu, mem)
    nrp = (NAUTILUS / "nrp.sh").read_text(encoding="utf-8")
    assert '--job "$TEMPLATE"' in nrp and "gpus)   nrp_gpus" in nrp
