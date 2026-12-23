# Shared settings and helpers for the Slurm scripts in hpc/. Sourced, not run. The same file ships in
# agentic-research-assistant, redloop and finetune-vs-rag.
#
# Set once, e.g. in ~/.bashrc (defaults in brackets):
#   CV_VENV     Python venv with the projects installed            [$HOME/venvs/cv-projects]
#   CV_SCRATCH  large storage for models and container images      [${SCRATCH:-$HOME}/cv-projects]
#   CV_MODULES  modules to load, space separated                   [none]  e.g. "python/3.11 apptainer"
# sbatch also reads SBATCH_ACCOUNT, SBATCH_PARTITION, SBATCH_GRES (e.g. gpu:a100:1) and SBATCH_TIMELIMIT from the
# environment; they override the #SBATCH defaults at the top of each job script.

CV_VENV="${CV_VENV:-$HOME/venvs/cv-projects}"
CV_SCRATCH="${CV_SCRATCH:-${SCRATCH:-$HOME}/cv-projects}"
if [[ -n "${CV_MODULES:-}" ]] && command -v module >/dev/null 2>&1; then
  # shellcheck disable=SC2086  # a list of module names
  module load $CV_MODULES
fi
export HF_HOME="$CV_SCRATCH/hf"
export PIP_CACHE_DIR="$CV_SCRATCH/pip-cache"
export OLLAMA_MODELS="$CV_SCRATCH/ollama/models"
OLLAMA_SIF="$CV_SCRATCH/images/ollama.sif"
OLLAMA_IMAGE="${OLLAMA_IMAGE:-docker://ollama/ollama:latest}"
mkdir -p "$HF_HOME" "$PIP_CACHE_DIR" "$OLLAMA_MODELS" "$(dirname "$OLLAMA_SIF")"
APPTAINER="$(command -v apptainer || command -v singularity || true)"

die() { echo "error: $*" >&2; exit 1; }

activate_venv() {
  [[ -f "$CV_VENV/bin/activate" ]] || die "no venv at $CV_VENV: run hpc/setup.sh on a login node first"
  # shellcheck disable=SC1091
  source "$CV_VENV/bin/activate"
}

ensure_venv() {  # create the shared venv if needed (login node)
  [[ -f "$CV_VENV/bin/activate" ]] || python3 -m venv "$CV_VENV"
  activate_venv
  python -m pip install --quiet --upgrade pip
}

free_port() {  # an unused local port: GPU nodes are shared, so fixed ports can collide with other jobs
  python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

wait_http() {  # wait_http URL SECONDS [PID]: until URL answers, PID dies or time runs out
  local url=$1 deadline=$((SECONDS + $2)) pid=${3:-}
  until curl -fsS -o /dev/null "$url"; do
    if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then echo "process $pid exited before $url came up" >&2; return 1; fi
    if ((SECONDS > deadline)); then echo "timed out waiting for $url" >&2; return 1; fi
    sleep 3
  done
}

ensure_ollama_image() {  # login node: pull the Ollama container once (no root or Docker needed)
  [[ -n "$APPTAINER" ]] || die "apptainer/singularity not found: add it to CV_MODULES"
  [[ -f "$OLLAMA_SIF" ]] || "$APPTAINER" pull "$OLLAMA_SIF" "$OLLAMA_IMAGE"
}

start_ollama() {  # start_ollama LOGFILE: Ollama on a free port, GPU if present; sets OLLAMA_PORT and OLLAMA_PID
  [[ -n "$APPTAINER" ]] || die "apptainer/singularity not found: add it to CV_MODULES"
  [[ -f "$OLLAMA_SIF" ]] || die "no $OLLAMA_SIF: run hpc/setup.sh on a login node first"
  OLLAMA_PORT=$(free_port)
  # --env, not the inherited environment: the image's own OLLAMA_HOST would win over the host's
  "$APPTAINER" run --nv --bind "$CV_SCRATCH" \
    --env "OLLAMA_HOST=127.0.0.1:$OLLAMA_PORT,OLLAMA_MODELS=$OLLAMA_MODELS" "$OLLAMA_SIF" serve >"$1" 2>&1 &
  OLLAMA_PID=$!
  wait_http "http://127.0.0.1:$OLLAMA_PORT/api/version" 300 "$OLLAMA_PID"
}

ollama_cli() {  # ollama_cli ARGS...: talk to the server started by start_ollama
  "$APPTAINER" run --bind "$CV_SCRATCH" --env "OLLAMA_HOST=127.0.0.1:$OLLAMA_PORT" "$OLLAMA_SIF" "$@"
}

require_ollama_models() {  # fail early, with the fix, if a model was not pulled (compute nodes are often offline)
  local m
  for m in "$@"; do
    ollama_cli show "$m" >/dev/null 2>&1 || die "Ollama model $m is missing: run hpc/setup.sh on a login node"
  done
}

ollama_models_of() {  # ollama_models_of CONFIG KEY...: model names of the given sections (KEY or KEY.llm)
  python3 - "$@" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
names = set()
for key in sys.argv[2:]:
    sec = cfg.get(key) or {}
    sec = sec.get("llm", sec)
    if sec.get("backend") == "openai" and sec.get("model"):
        names.add(sec["model"])
print(" ".join(sorted(names)))
PY
}

job_config() {  # job_config SRC DEST SED_EXPR...: a per-job copy of a config with this job's ports
  local src=$1 dest=$2; shift 2
  local args=() e
  for e in "$@"; do args+=(-e "$e"); done
  sed "${args[@]}" "$src" >"$dest"
}

gpu_report() {  # what the job actually ran on, for the record
  echo "host $(hostname)  job ${SLURM_JOB_ID:-none}  $(date -u +%FT%TZ)"
  if command -v nvidia-smi >/dev/null 2>&1; then
    nvidia-smi --query-gpu=name,driver_version,memory.total --format=csv,noheader
  else
    echo "no nvidia-smi: running on CPU"
  fi
}
