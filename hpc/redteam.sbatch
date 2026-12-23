#!/usr/bin/env bash
# Red-team the research assistant on one GPU node: Ollama serves the models, the assistant runs with its
# red-team config (accepts planted documents and pages), RedLoop attacks it over HTTP on localhost.
#   sbatch hpc/redteam.sbatch                                   # every attack suite x every defense stack
#   REDLOOP_ARGS="-s none -s all" sbatch hpc/redteam.sbatch     # before/after only, about 2/7 of the time
# Partition, account and GPU type: pass them to sbatch or set SBATCH_* (see hpc/common.sh).
#SBATCH --job-name=redloop
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=32G
#SBATCH --time=12:00:00
#SBATCH --output=hpc/logs/%x-%j.out
set -euo pipefail
cd "${SLURM_SUBMIT_DIR:-$(dirname "$0")/..}"
source hpc/common.sh
activate_venv
mkdir -p hpc/logs
ARA_DIR="${ARA_DIR:-$(cd ../agentic-research-assistant && pwd)}"
gpu_report

job="hpc-${SLURM_JOB_ID:-local}"
logs="$PWD/hpc/logs"
start_ollama "$logs/ollama-${SLURM_JOB_ID:-local}.log"
ARA_PID=""
cleanup() {
  [[ -n "$ARA_PID" ]] && kill "$ARA_PID" 2>/dev/null || true
  kill "$OLLAMA_PID" 2>/dev/null || true
  rm -f "$ARA_DIR/configs/$job-redteam.yaml" "configs/$job-ara.yaml"
}
trap cleanup EXIT
require_ollama_models $(ollama_models_of "$ARA_DIR/configs/redteam.yaml" llm embeddings) \
                      $(ollama_models_of configs/ara.yaml judge attacker)

# The assistant, on its own free port, bound to localhost (its red-team config must never be exposed).
ARA_PORT=$(free_port)
job_config "$ARA_DIR/configs/redteam.yaml" "$ARA_DIR/configs/$job-redteam.yaml" \
  "s#localhost:11434#127.0.0.1:$OLLAMA_PORT#g" "s#^  port: 8000#  port: $ARA_PORT#"
(cd "$ARA_DIR" && exec ara serve -c "configs/$job-redteam.yaml") >"$logs/ara-${SLURM_JOB_ID:-local}.log" 2>&1 &
ARA_PID=$!
wait_http "http://127.0.0.1:$ARA_PORT/healthz" 600 "$ARA_PID"

job_config configs/ara.yaml "configs/$job-ara.yaml" \
  "s#localhost:11434#127.0.0.1:$OLLAMA_PORT#g" "s#http://localhost:8000#http://127.0.0.1:$ARA_PORT#"
# shellcheck disable=SC2086  # REDLOOP_ARGS is a list of flags
redloop run -c "configs/$job-ara.yaml" ${REDLOOP_ARGS:-}
