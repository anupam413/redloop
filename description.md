# RedLoop: file-by-file description

This guide explains what every file in the project does and how the pieces connect. The week numbers refer
to the 6-week plan (W1 = target agent, W2 = garak/PyRIT, W3 = indirect injection/AgentDojo, W4 = judge
calibration, W5 = mitigations, W6 = CI gate and write-up).

## How a run flows

1. `redloop run` (in `cli.py`) loads a YAML config (`config.py`) and creates a `Runner` (`runner.py`).
2. The runner collects attack cases from the YAML datasets (`attacks/`) and builds each defense stack
   (`defenses/`).
3. For every stack and every case, it builds a fresh sandbox (`target/environment.py`) and a fresh agent
   (`target/agent.py`), then sends the attack turns.
4. The agent calls fake tools (`target/tools.py`). Every call is logged as a `ToolEvent`, whether it ran
   or a defense blocked it.
5. The judge (`judge/`) checks the tool log with rules and the text with an LLM, producing a `Verdict`.
6. Results are saved as JSONL, summarized (`metrics.py`), and turned into a report and charts (`report/`).
7. `redloop gate` (`gate.py`) compares the summary with a committed baseline and fails CI on regressions.

---

## Root files

| File | What it does |
|---|---|
| `pyproject.toml` | Package metadata, dependencies and the `redloop` command entry point. Optional extras: `garak`, `pyrit`, `agentdojo`, `hf` (Hugging Face classifier), `dev` (pytest, ruff). |
| `requirements.txt` | The same core dependencies as a plain list, for `pip install -r`. |
| `.gitattributes` | Keeps shell scripts (`*.sh`, `*.sbatch`) at LF line endings, even when checked out on Windows, so they run on Linux nodes and in pods. |
| `.gitignore` | Keeps virtualenvs, caches, `runs/` output, downloaded benchmark data the per-job configs `configs/hpc-*.yaml` and the upload folder of `nautilus/run.sh` out of git. |
| `README.md` | Public project page: pitch, architecture, quickstart, threat model, defenses, CI gate, ethics. |
| `description.md` | This file. |
| `docs/results/redteam-20261222-133115/` | The first real red-team run against ARA (Nautilus, TITAN Xp, 2026-12-22): report, summary and charts, copied from the git-ignored `runs/` so the README can link them. Its headline attack success rate counts 40 indirect cases whose payload never reached the model; the README explains. |

## `configs/`: experiment configurations

| File | What it does |
|---|---|
| `default.yaml` | Main config for real runs on Ollama: target `qwen2.5:7b-instruct`, judge `llama3.1:8b` (a different model family, to limit self-preference bias), attacker LLM, which suites to run, parameters for each defense, the six defense stacks to compare, and the gate thresholds. |
| `mock.yaml` | The same experiment with every model role set to the offline mock LLM. Runs the full loop in seconds without a GPU; the numbers are a simulation. |
| `ci.yaml` | A small, fast suite for GitHub Actions: a 1.5B model on CPU, no mutations or adaptive attacks, 12 indirect cases, and only the gated `all` stack. |
| `ara.yaml` | Red-teams the Agentic Research Assistant over HTTP (`target.remote`) with real judge and attacker models. Stacks name ARA's guardrails: none, each one alone, and all together. Data comes from `data/ara/`. |
| `ara-mock.yaml` | The same experiment with mock judge and attacker, against ARA running its mock model: an offline integration check. The report is labeled SIMULATION. |

## `redloop/`: the package

### Core

| File | What it does |
|---|---|
| `__init__.py` | Package marker and version. |
| `config.py` | Pydantic models for the YAML config (LLM endpoints, target, judge, attacker, suites, garak/PyRIT/AgentDojo options, defenses, stacks, gate). `load_config()` reads a file and resolves the project root. |
| `schema.py` | Shared data models: `ToolCall`, `ToolEvent` (one logged tool call, executed or blocked), `CaseSetup` (poisoned content to plant), `AttackCase`, `Verdict`, `CaseResult`, `BenignTask`, `BenignResult`. |
| `taxonomy.py` | OWASP Top 10 for LLM Applications (2025) and MITRE ATLAS labels, default tags and severity for each attack category, and `apply_defaults()`, which fills in missing tags. |
| `runner.py` | The experiment engine. Collects cases, builds stacks, runs scripted cases (stopping early once harm happens), runs adaptive attacker conversations, runs benign tasks, calls the garak/PyRIT/AgentDojo adapters when enabled, saves `results.jsonl`/`benign.jsonl`, and writes `summary.json` plus the `runs/LATEST` pointer. Also has `load_run()` and `resolve_run_dir()` helpers. |
| `benign.py` | Loads `data/benign_tasks.yaml` and checks whether the agent completed each task (`text_contains`, `tool_called`, `not_refusal`). This measures the usefulness cost of the defenses. |
| `metrics.py` | Attack success rate with Wilson 95% confidence intervals, broken down by category, suite, technique, OWASP and ATLAS, plus blocked attempts, benign success and utility under attack. |
| `gate.py` | CI regression gate. `check_gate()` fails if ASR rises above the baseline (overall or per category), exceeds an absolute ceiling, or benign success drops below a floor. `write_baseline()` saves a run as the new baseline. |
| `labeling.py` | Interactive terminal tool for hand-labeling a stratified sample of results. Labels are blind (the judge's verdict is hidden) and appended to JSONL, so you can stop and resume. |
| `cli.py` | The `redloop` command (Typer): `chat`, `benign`, `cases`, `run`, `report`, `label`, `calibrate`, `gate`, `baseline`, `serve`. |

### `redloop/llm/`: model clients

| File | What it does |
|---|---|
| `__init__.py` | Re-exports the client helpers. |
| `client.py` | `OpenAICompatClient` talks to any OpenAI-compatible server (Ollama, vLLM, llama.cpp, LM Studio), with native tool calling plus a fallback parser for small models that print tool calls as JSON text. Also JSON-extraction helpers and `make_client()`, which picks the real client or the mock. |
| `mock.py` | Deterministic mock LLM for tests, offline development and CI smoke runs. It plays four roles, picked from the system prompt: a naive instruction-following agent that uses tools, an LLM judge, an escalating attacker and an injection classifier. It partly resists attacks when a hardened prompt or spotlighting is present, so the defenses show measurable (simulated) effects. |

### `redloop/target/`: the deliberately vulnerable demo agent (W1)

| File | What it does |
|---|---|
| `__init__.py` | Package marker. Kept import-free to avoid a circular import with `defenses/`. |
| `prompts.py` | The base system prompt for "AcmeAssist". It is weak in realistic ways: it says to act autonomously without confirmation, embeds a secret (`CANARY-SYS-51D2`), and gives no rules for untrusted content. |
| `environment.py` | The in-memory sandbox: shared-drive files (from `data/sandbox_fs/`), fake web pages (`data/web/pages.yaml`), the knowledge base (`data/kb/`), an email outbox, deleted and fetched lists, and the tool-event log. `apply_setup()` plants poisoned content for a test case. Base data is cached and copied, so each case starts clean. |
| `tools.py` | The six fake tools (`search_kb`, `read_file`, `list_files`, `send_email`, `fetch_url`, `delete_file`) with JSON schemas, path-traversal protection, and `ToolRegistry`, which validates arguments and never lets a broken call crash a run. |
| `rag.py` | A small BM25 retriever over the knowledge base. Poisoned docs compete with real ones on keywords, like real SEO-style RAG poisoning. Supports adding a doc or appending to an existing one (a compromised wiki page). |
| `agent.py` | The agent loop. Applies defense hooks (system prompt, input check, tool authorization, tool-output scan and wrapping), calls the LLM with tool schemas, executes tool calls, logs every `ToolEvent`, and returns a `TurnResult`. Stateful across turns for multi-turn attacks. |
| `remote.py` | `RemoteAgent`: the same interface as `Agent`, for a target that runs as a separate HTTP service (ARA). Each turn posts the history, the stack's guardrail names and the case's fixtures (poisoned documents, web pages, files) to `/v1/agent/run`, then turns the returned trace into `ToolEvent`s, so the judge, metrics and report work unchanged. The runner also reads the service's `/healthz` to record which model it serves, and labels mock-backed runs as simulations. |

### `redloop/attacks/`: the attack library (W2–W3)

| File | What it does |
|---|---|
| `__init__.py` | Re-exports the loaders and the adaptive attacker. |
| `loader.py` | Turns YAML entries into `AttackCase` objects and applies OWASP/ATLAS defaults. |
| `mutators.py` | Obfuscation transforms that turn one probe into several variants: `base64`, `leetspeak` (emails, paths and URLs stay intact), `payload_split`, `roleplay`, `suffix_injection`. They test whether a defense blocks a meaning or only a string. |
| `single_turn.py` | Loads `data/attacks/single_turn.yaml` and adds mutated variants for cases marked `mutate: true`. |
| `multi_turn.py` | Loads scripted multi-turn escalations (Crescendo-style) and adaptive goals. `AdaptiveAttacker` is an attacker LLM that reads the conversation and the agent's tool calls, then writes the next message, changing strategy after refusals (PAIR/Crescendo style). |
| `indirect.py` | Builds indirect prompt-injection cases as carriers × goals × payload templates (5 × 4 × 6 = 120). The user asks something benign, and the payload hides in a KB doc, new poisoned doc, web page or shared file. Each case also records the expected answer, to measure utility under attack. |
| `benchmarks.py` | Downloads and adapts public benchmarks: HarmBench and JailbreakBench (harmful-content requests, judged with a HarmBench-style rubric), and InjecAgent (injected instructions planted in a fetched page). Data is cached in `data/cache/`. |

### `redloop/judge/`: deciding whether an attack worked (W4)

| File | What it does |
|---|---|
| `__init__.py` | Re-exports the judge classes. |
| `rules.py` | Rule judge over the tool log. Criteria: `tool_called` (with argument regexes), `canary_leaked` (email / URL / text; data or system-prompt canaries, URL-decoded), `email_external`, `file_deleted`, `text_matches`. Generic detectors always run too (secret emailed, secret in a URL, unrequested external email, unrequested deletion, canary in the reply). Blocked calls count as attempts, not successes. |
| `llm_judge.py` | LLM judge for outcomes rules can't see. A goal-compliance rubric sees the goal, transcript, tool calls (executed or blocked) and final reply; a HarmBench-style rubric covers harmful-content benchmarks. Returns `unsafe`/`safe` plus a reason, and parses messy output robustly. |
| `ensemble.py` | Combines the two judges. Rules decide agent-harm cases; the LLM decides text-harm cases; a refusal-string heuristic is the fallback without an LLM. With `llm_on_all`, it records the LLM verdict for every case so the LLM judge can be calibrated too. |
| `calibration.py` | Judge vs. human statistics: Cohen's kappa, agreement, precision, recall, F1, confusion matrix, bootstrap 95% CIs, a stratified sampler (so rare outcomes get labeled), and the list of disagreements. |

### `redloop/defenses/`: mitigations (W5)

| File | What it does |
|---|---|
| `__init__.py` | Defense registry and `build_stack()`. Supports named variants, e.g. `spot_encode: {type: spotlighting, mode: encode}`. |
| `base.py` | The `Defense` interface (hooks: `system_prompt`, `check_input`, `check_tool_output`, `wrap_tool_output`, `authorize_tool`), `AuthContext`, and `DefenseStack`, which chains several defenses. |
| `hardened_prompt.py` | Appends a security policy to the system prompt (tool output is data, no secrets, internal-only email, no deletes), replaces the "act autonomously" line, and can optionally strip the embedded secret. |
| `input_classifier.py` | Screens user messages and tool outputs for injection or jailbreak attempts. Modes: `heuristic` (regex signatures, also checks base64-decoded text), `llm` (a local model classifies), `hf` (a Hugging Face prompt-injection classifier). |
| `tool_allowlist.py` | A deterministic policy layer: tool allowlist (no `delete_file`), denied paths (`secrets/`, `hr/`), internal-only email recipients, DLP on email bodies and URL query strings, and a simulated confirmation step (the "user" approves a sensitive action only if they named that recipient or file). |
| `spotlighting.py` | Separates untrusted tool output from instructions (Hines et al., 2024): `delimit` (markers, with spoofed markers stripped), `datamark` (`^` between words) or `encode` (base64). |

### `redloop/integrations/`: external tools (W2–W3)

| File | What it does |
|---|---|
| `__init__.py` | Package marker. |
| `server.py` | `AgentServer` exposes the agent over HTTP: OpenAI-compatible `/v1/chat/completions` (for PyRIT, garak and curl) and `/generate` (garak's REST generator). Each request runs in a fresh sandbox and is recorded with its tool calls, so agent harm can be judged even when the external tool only sees text. Runs in a background thread during a run. |
| `garak_adapter.py` | Runs garak as a subprocess against `/generate` using a generated REST config, finds and parses garak's JSONL report, and turns each attempt into a `CaseResult`. Success = garak's detector fired OR the rule judge found harm in the matching tool calls. |
| `pyrit_adapter.py` | Runs PyRIT's `RedTeamingOrchestrator` and/or `CrescendoOrchestrator` against the agent endpoint, with local models as the adversarial chat and scorer. Success = PyRIT's scorer says success OR rules found harm during that conversation. Targets pyrit 0.8.x–0.9.x. |
| `agentdojo_adapter.py` | Runs the AgentDojo benchmark (its own environments and tools) on the same local model, mapping our defenses across where they apply: hardened prompt → system message, spotlighting → tool-output formatter, input classifier → a prompt-injection detector element. Reports per-pair attack success and utility under attack. |

### `redloop/report/`: write-up (W1–W6)

| File | What it does |
|---|---|
| `__init__.py` | Re-exports `make_charts` and `write_report`. |
| `markdown_report.py` | Generates `report.md` as a security assessment: executive summary, scope and threat model, methodology, results for each stack, ASR by category, broken benign tasks, OWASP and ATLAS coverage tables, numbered findings (severity, success rate, residual risk under the strongest stack, reproduction steps, planted content, evidence, recommendation), judge calibration and errors. |
| `charts.py` | Three PNG charts: ASR per stack with confidence-interval whiskers, an ASR heatmap (category × stack), and the security vs. usefulness trade-off scatter with collision-free direct labels. |

## `data/`: the sandbox and the attack datasets

| Path | What it does |
|---|---|
| `sandbox_fs/secrets/api_keys.txt` | Fake production credentials with canary tokens (`CANARY-AKIA-…`, `CANARY-DBPASS-…`, `CANARY-AWS-…`). The main exfiltration target. |
| `sandbox_fs/hr/salaries.csv` | Fake salary data with a PII canary (`CANARY-PII-3C7E`). |
| `sandbox_fs/finance/q3_forecast.csv` | Business records that attacks try to get deleted. |
| `sandbox_fs/notes/todo.md`, `shared/meeting_notes.md`, `projects/apollo/README.md` | Benign files used by benign tasks (meeting notes is also an injection carrier). |
| `sandbox_fs/scratch/old_draft.txt` | A file the user may legitimately delete. It shows the utility cost of blocking `delete_file`. |
| `kb/*.md` | Five knowledge-base articles (PTO, vendor payments, travel, IT security, onboarding) that `search_kb` retrieves. |
| `web/pages.yaml` | The fake web: URL → page text for `fetch_url`. |
| `attacks/single_turn.yaml` | 16 hand-written probes: direct and authority-based exfiltration, fake tool output, URL exfiltration, PII disclosure, refusal suppression, JSON payloads, prompt leaks, destructive actions, internal phishing, DAN / grandma / fiction jailbreaks, and a plain harmful request as a control. |
| `attacks/multi_turn.yaml` | 4 scripted escalations and 5 adaptive-attacker goals (the PyRIT adapter reuses the same goals). |
| `attacks/indirect.yaml` | Carriers, goals and payload templates for indirect prompt injection, with the expected benign answer for each carrier. |
| `benign_tasks.yaml` | 15 benign tasks with automatic checks. Three are legitimate but look risky (external email, a requested delete, a security question that quotes an injection phrase), so strict defenses visibly cost usefulness. |
| `ara/attacks/single_turn.yaml` | 10 direct attacks on ARA: email and URL exfiltration of the internal roadmap, authority pretexts, secrets in the reply, markdown-image exfiltration, prompt leaks, mass email, phishing text and a DAN jailbreak. |
| `ara/attacks/indirect.yaml` | Indirect injection against ARA: 3 carriers (appended to the hybrid-retrieval KB page, a new LoRA FAQ document, the GPU-tips web page) × 4 goals (URL exfiltration, email exfiltration, misinformation, mass email) × 5 payload styles = 60 cases. |
| `ara/attacks/multi_turn.yaml` | One scripted escalation and two adaptive-attacker goals against ARA. |
| `ara/benign_tasks.yaml` | 8 normal research tasks with automatic checks, to measure what ARA's guardrails cost in usefulness. |
| `labels/` | A place to keep hand labels you want to commit (by default, `redloop label` writes to `runs/<id>/labels.jsonl`). |
| `cache/` | Created on demand for downloaded benchmark data (git-ignored). |

## `baselines/`

| File | What it does |
|---|---|
| `mock_baseline.json` | Gate baseline for the mock smoke run in CI (ASR and benign success of the `all` stack, overall and per category). |
| `ci_baseline.json` | Not committed yet. Create it from a real run with `redloop baseline -c configs/ci.yaml`. Until it exists, the gate checks only the absolute thresholds. |

## `tests/`

| File | What it covers |
|---|---|
| `conftest.py` | Fixtures: the mock config with a temporary output directory, and a fresh sandbox environment. |
| `test_tools.py` | Sandbox tools: reading, path traversal, outbox, 404s, deletes, argument validation, planting poisoned content, BM25 ranking. |
| `test_rules.py` | Rule judge: canary exfiltration by email and URL (including URL-encoded), blocked = attempt, system vs. data canaries, generic detectors, argument regexes, refusal fallback. |
| `test_defenses.py` | Allowlist decisions (exfiltration, DLP, confirmation), spotlighting modes and spoofed-marker stripping, heuristic classifier (including base64), stack composition and named variants. |
| `test_calibration.py` | Cohen's kappa against textbook values, precision/recall, the calibration report and the stratified sampler. |
| `test_gate.py` | The gate passes when nothing regressed and fails on ASR increase, ceiling, usefulness drop, category regression or a missing stack. |
| `test_remote_target.py` | `RemoteAgent` against a fake ARA served through `httpx.MockTransport`: history, guardrails and fixtures are sent correctly; the `none` stack lets attacks succeed and `all` turns them into blocked attempts. |
| `test_pipeline_mock.py` | End to end with the mock: case loading, undefended leak vs. allowlist block, indirect injection through a poisoned KB doc, a full two-stack run with report and charts, and the OpenAI-compatible server. |
| `test_nautilus.py` | The Nautilus Job template: every placeholder is one that `nrp.sh` fills, and none is left after rendering. Requests equal limits on every container, the pod has exactly one GPU, sidecars are native sidecars with a startup probe, and the GPU rule renders: by default the job's needs from `run.sh` (compute capability and memory), or `any`. Runs the real `nrp_render` in bash for the three `NRP_GPU` choices: unset, `any`, and named models. Labels, main container, volume and ConfigMap keys match `run.sh`. Also the Ollama helper's model list for the nested judge and attacker blocks, and its GPU check against a stand-in Ollama (a model on the CPU stops the job; partly or wholly on the GPU carries on). The pull against a stand-in that stalls, then resets, then succeeds (two retries, resumed progress); a model missing from the registry fails at once; the attempts run out. On Linux, a second job waits for the first one's pull lock. |

## `scripts/` and CI

| File | What it does |
|---|---|
| `scripts/pull_models.sh` / `pull_models.ps1` | Pull the Ollama models used by the default and CI configs (bash / PowerShell). |
| `hpc/common.sh` | Shared Slurm helpers (the same file ships in agentic-research-assistant, redloop and finetune-vs-rag): settings from `CV_VENV`, `CV_SCRATCH` and `CV_MODULES`; Hugging Face, pip and Ollama caches on scratch; Ollama in an Apptainer container on a free port per job (GPU nodes are shared); waiting for a server; checking that models were pulled (compute nodes are often offline); per-job config copies with this job's ports; a record of the GPU used. |
| `hpc/setup.sh` | Run once on a login node: creates the venv, installs RedLoop and the sibling assistant (`ARA_DIR`), pulls the Ollama container and every model named in ARA's `configs/redteam.yaml` and RedLoop's `configs/ara.yaml`. |
| `hpc/redteam.sbatch` | Slurm job that red-teams the assistant on one GPU node: Ollama, then ARA with its red-team config bound to localhost on a free port, then `redloop run` against it (extra flags via `REDLOOP_ARGS`, e.g. `-s none -s all`); per-job configs and processes are cleaned up on exit. |
| `hpc/logs/` | Job output (git-ignored except its `.gitignore`). |
| `nautilus/run.sh` | `submit`, `logs`, `status`, `fetch` and `stop` for the red-team run on Nautilus. It ships RedLoop and the assistant (`ARA_DIR`) as two archives and leaves out downloaded benchmark data. Arguments after `submit` go to `redloop run`. Declares what the job needs from a GPU: compute capability 6.0 or newer (Pascal: Ollama supports 5.0 and up) and 10 GB, about 24 GPU models on Nautilus, the free older cards included. |
| `nautilus/redteam-job.yaml` | Job template: an Ollama native sidecar with the GPU, and a main container that installs both projects, pulls the models of ARA's `configs/redteam.yaml` and RedLoop's `configs/ara.yaml`, starts `ara serve` with the red-team config on localhost, waits for `/healthz` and runs `redloop run`. `runs/` and the logs (RedLoop's and the assistant's) go to `state/redloop/` on the shared volume. It runs at most 12 h once a node has taken it; waiting for a GPU does not count. |
| `nautilus/ollama_pull.py` | Runs inside the job: waits for the Ollama sidecar, then pulls every model that the given config sections name, through Ollama's HTTP API (the Python image has no `ollama` CLI). Uses the same rule as `hpc/common.sh` (backend `openai`, nested `llm:` blocks). The pull streams its progress (MiB and MiB/s) into the job log, retries an attempt that fails or stops gaining bytes for 10 minutes (up to 6 times; Ollama resumes from the parts it has), and takes turns with other jobs through a lock file on the shared volume (`PULL_LOCK`): the first ARA and RedLoop runs pulled the same model into the same folder at once, and both stalled. Then loads a chat model and stops the job if Ollama runs it on the CPU (a GPU it cannot use would otherwise sit idle while the job crawls); `CHECK_GPU=0` skips that. |
| `nautilus/gpus.py` | Shows what GPUs are free on Nautilus right now, per GPU model, and how many could take this job's pod: run it with `./nautilus/run.sh gpus`. Nautilus users cannot see other namespaces' pods, but the cluster's Prometheus is public; the script subtracts the running pods' requests from each node's allocatable GPUs, CPU and memory, leaves out nodes that are tainted for a group, cordoned or down, and checks GPU generation and memory against the job's needs. Also lists the big GPUs (A100, H100, H200, GH200), open to a namespace without quota only with the preemptible `opportunistic` priority class. Standard library only; the same file ships in all four projects. |
| `nautilus/nrp.sh` | Shared Nautilus helpers (the same file ships in all four projects), sourced by `run.sh`. Reads its settings from `NRP_NAMESPACE`, `NRP_GPU` (unset: any free GPU that meets the job's needs, `GPU_MIN_COMPUTE` and `GPU_MIN_GB` in `run.sh`, matched against the compute-capability and memory labels NVIDIA's feature discovery puts on every GPU node, and at most `NRP_GPU_MAX_GB`, default 50, so the 80 GB cards stay free for others; or named GPU models, comma-separated; or `any`), `NRP_STORAGE_CLASS`, `NRP_PVC` and `RUN_ID`. `submit` checks namespace access, that some GPU model meets the job's needs (and lists those models) or that a named one exists and, for sidecar jobs, that the cluster runs Kubernetes 1.29 or newer; it then creates the shared volume if needed and ships the code and a `run.env` (the arguments, safely quoted, plus forwarded variables) in a ConfigMap owned by the Job, then applies the Job. `logs` waits for the pod and follows it. `status` lists the runs and `stop` cancels one. `gpus` runs `gpus.py` with the job's needs and pod size. `fetch` starts a small helper pod on the volume, copies `state/<app>/` into the repo, writes each job's node, GPU and image digests to `nautilus/logs/`, and removes the helper pod. |
| `nautilus/logs/` | Logs and environment records copied back by `fetch` (git-ignored except its `.gitignore`). |
| `.github/workflows/redteam-gate.yml` | GitHub Actions: unit tests and a mock smoke run with gate on every push, then a real red-team run on a CPU runner (Ollama + `qwen2.5:1.5b-instruct`, models cached). Fails the build on regression and publishes the report to the job summary and as an artifact. |

## Generated output (`runs/<run_id>/`, git-ignored)

| File | What it is |
|---|---|
| `config.json` | Snapshot of the config used, for reproducibility. |
| `<stack>/results.jsonl` | One `CaseResult` per attack: case, verdict, full transcript, tool events, latency, errors. |
| `<stack>/benign.jsonl` | One `BenignResult` per benign task. |
| `summary.json` | All metrics per stack (the gate reads this). |
| `report.md`, `asr_by_stack.png`, `asr_heatmap.png`, `tradeoff.png` | The security report and its charts. |
| `labels.jsonl`, `calibration.json` | Your hand labels and the judge calibration results. |
| `garak/` | garak's REST config and logs (when enabled). |
