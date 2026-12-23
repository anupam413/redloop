#!/usr/bin/env bash
# One-time setup on a LOGIN node (it has internet; compute nodes often do not): venv with RedLoop and the
# assistant it attacks (../agentic-research-assistant, or ARA_DIR), the Ollama container, and every model the
# two configs name.
#   bash hpc/setup.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source hpc/common.sh
ARA_DIR="${ARA_DIR:-$(cd ../agentic-research-assistant 2>/dev/null && pwd || true)}"
[[ -d "$ARA_DIR" ]] || die "agentic-research-assistant not found next to redloop: set ARA_DIR"

ensure_venv
pip install --quiet -e . -e "$ARA_DIR"
ensure_ollama_image

models="$(ollama_models_of "$ARA_DIR/configs/redteam.yaml" llm embeddings) $(ollama_models_of configs/ara.yaml judge attacker)"
start_ollama "$CV_SCRATCH/ollama-setup.log"
trap 'kill $OLLAMA_PID 2>/dev/null || true' EXIT
for m in $(echo "$models" | tr ' ' '\n' | sort -u); do
  echo "pulling $m"
  ollama_cli pull "$m"
done
echo "ready: sbatch hpc/redteam.sbatch"
