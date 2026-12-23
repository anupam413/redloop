#!/usr/bin/env bash
# Red-team the research assistant as a Nautilus (NRP) GPU job: Ollama in a sidecar, the assistant from
# ../agentic-research-assistant (or ARA_DIR) with its red-team config on localhost in the same pod, then RedLoop.
# Results land on the shared volume and come back with fetch. Settings: nautilus/nrp.sh.
#
#   export NRP_NAMESPACE=<your namespace>
#   ./nautilus/run.sh submit                     # every attack suite x every defense stack
#   ./nautilus/run.sh submit -s none -s all      # arguments after submit go to `redloop run`
#   ./nautilus/run.sh logs [RUN_ID]              # follow the newest (or the named) run
#   ./nautilus/run.sh status
#   ./nautilus/run.sh gpus                       # free GPUs this job could get right now
#   ./nautilus/run.sh fetch                      # results into runs/, logs into nautilus/logs/
#   ./nautilus/run.sh stop RUN_ID
set -euo pipefail
cd "$(dirname "$0")/.."
ARA_DIR="${ARA_DIR:-../agentic-research-assistant}"
[ -f "$ARA_DIR/configs/redteam.yaml" ] || { echo "error: no assistant at $ARA_DIR: set ARA_DIR" >&2; exit 1; }

APP=redloop                       # Job label and results folder (state/redloop/ on the volume)
MAIN=redloop                      # the Job's main container
TEMPLATE=nautilus/redteam-job.yaml
CODE=("code.tgz:." "ara.tgz:$ARA_DIR")   # what the run's ConfigMap carries, key:directory
EXTRA_EXCLUDES=(--exclude=./data/cache)  # downloaded benchmark data
FORWARD=()                        # environment variables passed on to the job
SIDECARS=1                        # the template has a native sidecar (Kubernetes >= 1.29)
GPU_MIN_COMPUTE=6                 # what the job needs from a GPU: Ollama runs 3B models on Pascal or newer (and checks it)
GPU_MIN_GB=10                     # and 10 GB holds the assistant, attacker, judge and embedding models

source nautilus/nrp.sh
nrp_main "$@"
