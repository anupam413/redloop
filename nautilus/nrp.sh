# Shared helpers for nautilus/run.sh: run this project's GPU job on Nautilus (National Research Platform) and copy
# its results back. Sourced, not run. The same file ships in agentic-research-assistant, redloop, finetune-vs-rag and
# llm-serving-k8s; each run.sh sets APP, MAIN, TEMPLATE, CODE, FORWARD, SIDECARS and what the job needs from a GPU
# (GPU_MIN_COMPUTE, GPU_MIN_GB), optionally the pod's size for `gpus` (POD_CPU, POD_MEM_GB; otherwise the sum of the
# template's requests), then calls nrp_main "$@".
#
#   NRP_NAMESPACE      your namespace (required)
#   NRP_GPU            unset: any free GPU that meets the job's needs; or GPU models, comma-separated
#                      (kubectl get nodes -L nvidia.com/gpu.product); or "any" for any GPU at all
#   NRP_GPU_MAX_GB     leave GPUs with more memory than this to others (80 GB A100s, H100s)  [50]
#   NRP_STORAGE_CLASS  storage class of the shared volume                  [rook-cephfs]
#   NRP_PVC            the shared volume                                   [cv-projects]
#   NRP_PVC_SIZE       its size when it is first created                   [50Gi]
#   RUN_ID             name of the run (and of its Job)                    [<app>-<date>-<time>]
#
# The shared volume holds cache/{pip,hf,ollama} (models are downloaded once) and state/<app>/, where every run
# writes its results and log. Jobs run on their own: the laptop can be off until `run.sh fetch`.
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash on Windows: leave /data/... arguments for the pods alone

GPU="${NRP_GPU:-auto}"
GPU_MAX_GB="${NRP_GPU_MAX_GB:-50}"
SC="${NRP_STORAGE_CLASS:-rook-cephfs}"
PVC="${NRP_PVC:-cv-projects}"
PVC_SIZE="${NRP_PVC_SIZE:-50Gi}"
EXCLUDES=(--exclude=.git --exclude=.venv --exclude=venv --exclude=__pycache__ --exclude=.pytest_cache
          --exclude=.ruff_cache --exclude='*.egg-info' --exclude=.index --exclude=./runs --exclude=./results
          --exclude=./adapters --exclude=./mlruns --exclude=./mlflow.db --exclude=./hpc/logs
          --exclude=./nautilus/logs --exclude='./nautilus/.tmp-*')

die() { echo "error: $*" >&2; exit 1; }
k() { kubectl -n "$NS" "$@"; }

nrp_init() {  # settings every command needs; checks that kubectl reaches the namespace
  NS="${NRP_NAMESPACE:?set NRP_NAMESPACE to your Nautilus namespace}"
  [[ "$NS" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || die "NRP_NAMESPACE '$NS' is not a namespace name"
  [[ "$PVC" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || die "NRP_PVC '$PVC' is not a volume name"
  [[ "$GPU" =~ ^[A-Za-z0-9._-]+(,[A-Za-z0-9._-]+)*$ ]] \
    || die "NRP_GPU '$GPU' is not a comma-separated list of GPU models"
  local v
  for v in GPU_MIN_COMPUTE GPU_MIN_GB GPU_MAX_GB; do
    [[ "${!v:-}" =~ ^[0-9]+$ ]] || die "$v must be a whole number (GPU_MIN_* in run.sh, NRP_GPU_MAX_GB)"
  done
  k get pods >/dev/null 2>&1 \
    || die "cannot list pods in namespace '$NS': check NRP_NAMESPACE and 'kubectl config current-context'"
}

# Node-affinity expressions for the template, one per line. By default they describe the job's needs, using the
# labels NVIDIA's feature discovery puts on every GPU node (compute capability, memory in MiB), so the job takes
# whichever GPU that meets them is free first.
nrp_gpu_match() {
  case "$GPU" in
    auto)
      echo "{key: nvidia.com/gpu.compute.major, operator: Gt, values: [\"$((GPU_MIN_COMPUTE - 1))\"]}"
      echo "{key: nvidia.com/gpu.memory, operator: Gt, values: [\"$((GPU_MIN_GB * 1000))\"]}"
      echo "{key: nvidia.com/gpu.memory, operator: Lt, values: [\"$((GPU_MAX_GB * 1000))\"]}" ;;
    any) echo '{key: nvidia.com/gpu.product, operator: Exists}' ;;
    *) echo "{key: nvidia.com/gpu.product, operator: In, values: [\"${GPU//,/\", \"}\"]}" ;;
  esac
}

nrp_gpu_desc() {
  case "$GPU" in
    auto) echo "any free GPU with compute capability $GPU_MIN_COMPUTE.0 or newer and $GPU_MIN_GB-$GPU_MAX_GB GB" ;;
    any) echo "any free GPU" ;;
    *) echo "$GPU" ;;
  esac
}

nrp_render() {  # the Job template with this run's values; "- __GPU_MATCH__" becomes one line per expression
  local match
  match=$(nrp_gpu_match | awk 'NR > 1 {printf "\\n\\1- "} {printf "%s", $0}')
  sed -E -e "s/__RUN_ID__/$RUN_ID/g" -e "s/__NAMESPACE__/$NS/g" -e "s/__PVC__/$PVC/g" \
      -e "s#^([[:space:]]*)- __GPU_MATCH__\$#\\1- $match#" "$TEMPLATE"
}

nrp_check_gpu() {  # stops early if no node could ever take the job; says which GPU models it may get
  local nodes models
  [ "$GPU" = any ] && return 0
  if [ "$GPU" = auto ]; then
    nodes=$(kubectl get nodes --no-headers \
      -L nvidia.com/gpu.product,nvidia.com/gpu.compute.major,nvidia.com/gpu.memory 2>/dev/null) || return 0
    models=$(printf '%s\n' "$nodes" \
      | awk -v c="$GPU_MIN_COMPUTE" -v lo="$((GPU_MIN_GB * 1000))" -v hi="$((GPU_MAX_GB * 1000))" \
          'NF == 8 && $7 >= c && $8 > lo && $8 < hi {print $6}' | sort -u | paste -sd, - | sed 's/,/, /g')
    [ -n "$models" ] || die "no GPU model meets the job's needs: $(nrp_gpu_desc)"
    echo "GPU models this job may get: $models"
    return 0
  fi
  if nodes=$(kubectl get nodes -l "nvidia.com/gpu.product in ($GPU)" -o name 2>/dev/null); then
    if [ -z "$nodes" ]; then
      echo "no node has any of the GPUs '$GPU' (NRP_GPU; 'any' takes any GPU). GPU models and node counts:" >&2
      kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.labels.nvidia\.com/gpu\.product}{"\n"}{end}' \
        | grep -v '^$' | sort | uniq -c | sort -rn >&2
      exit 1
    fi
  fi
}

nrp_check_sidecars() {  # the job's sidecar is a native sidecar container: Kubernetes 1.29 or newer
  local minor
  minor=$(kubectl version -o json 2>/dev/null \
    | sed -n '/serverVersion/,/}/s/.*"minor": *"\([0-9]*\).*/\1/p' | head -1) || true
  if [ -n "$minor" ] && [ "$minor" -lt 29 ]; then
    die "the cluster runs Kubernetes 1.$minor; the job's sidecar needs 1.29 or newer"
  fi
}

nrp_ensure_pvc() {
  k get pvc "$PVC" >/dev/null 2>&1 && return 0
  local found
  found=$(kubectl get storageclass "$SC" -o name 2>&1) || true
  if [[ "$found" == *NotFound* ]]; then
    echo "storage class '$SC' (NRP_STORAGE_CLASS) does not exist. Storage classes:" >&2
    kubectl get storageclass -o name >&2 || true
    exit 1
  fi
  echo "creating the shared volume $PVC ($PVC_SIZE, $SC) for model caches and results"
  k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: $PVC
  labels: {app.kubernetes.io/part-of: cv-projects}
spec:
  accessModes: [${NRP_PVC_ACCESS:-ReadWriteMany}]
  storageClassName: $SC
  resources:
    requests: {storage: $PVC_SIZE}
EOF
}

nrp_latest() {
  k get jobs -l "app.kubernetes.io/name=$APP" --sort-by=.metadata.creationTimestamp \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' 2>/dev/null | tail -1 || true
}

nrp_submit() {  # nrp_submit [ARGS...]: ship the code, start the Job; ARGS reach the job's command
  nrp_init
  RUN_ID="${RUN_ID:-$APP-$(date +%Y%m%d-%H%M%S)}"
  [[ "$RUN_ID" =~ ^[a-z0-9]([-a-z0-9]{0,50}[a-z0-9])?$ ]] \
    || die "RUN_ID must be lowercase letters, digits and dashes, at most 52 characters"
  nrp_check_gpu
  if [ "$SIDECARS" = 1 ]; then nrp_check_sidecars; fi
  k get job "$RUN_ID" >/dev/null 2>&1 && die "a job named $RUN_ID exists already"
  nrp_ensure_pvc

  # Relative paths: kubectl on Windows cannot open Git Bash's /tmp paths.
  local tmp="nautilus/.tmp-$RUN_ID" spec key dir v args=()
  mkdir -p "$tmp"
  trap "rm -rf '$tmp'" EXIT  # expanded now: \$tmp is local, gone by the time the trap runs
  {
    printf 'ARGS=('
    if [ "$#" -gt 0 ]; then printf '%q ' "$@"; fi
    printf ')\n'
    for v in ${FORWARD[@]+"${FORWARD[@]}"}; do
      if [ -n "${!v:-}" ]; then printf 'export %s=%q\n' "$v" "${!v}"; fi
    done
  } >"$tmp/run.env"
  for spec in "${CODE[@]}"; do
    key=${spec%%:*}; dir=${spec#*:}
    tar czf "$tmp/$key" "${EXCLUDES[@]}" ${EXTRA_EXCLUDES[@]+"${EXTRA_EXCLUDES[@]}"} -C "$dir" .
    args+=("--from-file=$key=$tmp/$key")
  done
  args+=("--from-file=run.env=$tmp/run.env")
  [ "$(cat "$tmp"/* | wc -c)" -lt 900000 ] || die "the code is over 900 KB, too big for a ConfigMap: what is in it?"

  k create configmap "$RUN_ID" "${args[@]}" >/dev/null
  k label configmap "$RUN_ID" "app.kubernetes.io/name=$APP" app.kubernetes.io/part-of=cv-projects >/dev/null
  if ! nrp_render | k apply -f - >/dev/null; then
    k delete configmap "$RUN_ID" >/dev/null 2>&1 || true
    die "the Job was refused (see above)"
  fi
  # The ConfigMap goes when its Job goes (stop, or seven days after the job ends).
  local uid
  uid=$(k get job "$RUN_ID" -o jsonpath='{.metadata.uid}')
  k patch configmap "$RUN_ID" --type merge -p "{\"metadata\":{\"ownerReferences\":[{\"apiVersion\":\"batch/v1\",\
\"kind\":\"Job\",\"name\":\"$RUN_ID\",\"uid\":\"$uid\"}]}}" >/dev/null

  echo "submitted $RUN_ID (GPU: $(nrp_gpu_desc), namespace: $NS). Next:"
  echo "  ./nautilus/run.sh logs             # follow it; Ctrl-C stops following, not the job"
  echo "  ./nautilus/run.sh status"
  echo "  ./nautilus/run.sh fetch            # copy results into this repo (also works while it runs)"
  echo "  ./nautilus/run.sh stop $RUN_ID"
}

nrp_logs() {  # nrp_logs [RUN_ID]: wait for the job to start, then follow its log
  nrp_init
  local job="${1:-$(nrp_latest)}" pod status ended
  [ -n "$job" ] || die "no $APP job in $NS"
  k get job "$job" >/dev/null 2>&1 || die "no job $job in $NS (./nautilus/run.sh status lists them)"
  until k logs "job/$job" -c "$MAIN" --tail=1 >/dev/null 2>&1; do
    pod=$(k get pods -l "job-name=$job" -o name 2>/dev/null | head -1) || true
    if [ -z "$pod" ]; then  # a finished job whose pod is gone has no log left to follow
      ended=$(k get job "$job" -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}: {.reason}{"\n"}{end}' \
        2>/dev/null | grep -E '^(Complete|Failed):' | head -1) || true
      if [ -n "$ended" ]; then
        echo "$job has ended (${ended%: }) and its pod is gone; ./nautilus/run.sh fetch brings back its log" \
          "(nautilus/logs/$job.log)"
        if [[ "$ended" == Complete* ]]; then return 0; fi
        return 1
      fi
    fi
    status=$(k get pods -l "job-name=$job" --no-headers 2>/dev/null | awk '{print $3}' | head -1) || true
    echo "$job: ${status:-no pod yet} (the first start pulls images and models; Pending = waiting for a GPU)"
    if [ -n "$pod" ]; then
      k get events --field-selector "involvedObject.name=${pod#pod/}" --sort-by=.lastTimestamp \
        -o custom-columns=REASON:.reason,MESSAGE:.message --no-headers 2>/dev/null | tail -1 || true
    fi
    sleep 20
  done
  k logs -f "job/$job" -c "$MAIN"
}

nrp_status() {
  nrp_init
  k get jobs -l "app.kubernetes.io/name=$APP"
  k get pods -l "app.kubernetes.io/name=$APP" -o wide
}

nrp_stop() {  # nrp_stop RUN_ID: cancel a job (its results so far stay on the volume)
  nrp_init
  [ -n "${1:-}" ] || die "usage: ./nautilus/run.sh stop RUN_ID   (names: ./nautilus/run.sh status)"
  k delete job "$1"
}

nrp_fetch() {  # copy state/<app>/ from the shared volume into this repo, plus where each job ran
  nrp_init
  k get pvc "$PVC" >/dev/null 2>&1 || die "no volume $PVC in $NS: nothing has run yet"
  local helper="cv-shell-$APP" p job node gpu images
  trap "k delete pod '$helper' --ignore-not-found --wait=false >/dev/null 2>&1 || true" EXIT
  k apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $helper
  labels: {app.kubernetes.io/part-of: cv-projects, app.kubernetes.io/component: shell}
spec:
  restartPolicy: Never
  activeDeadlineSeconds: 3600
  containers:
    - name: shell
      image: busybox:1.36
      command: ["sleep", "3600"]
      resources:
        requests: {cpu: 500m, memory: 256Mi}
        limits: {cpu: 500m, memory: 256Mi}
      volumeMounts: [{name: data, mountPath: /data}]
  volumes:
    - name: data
      persistentVolumeClaim: {claimName: $PVC}
EOF
  k wait --for=condition=Ready "pod/$helper" --timeout=10m >/dev/null
  k exec "$helper" -- test -d "/data/state/$APP" || die "no results from $APP on the volume yet"
  echo "copying state/$APP/ from the volume into $(pwd)"
  k exec "$helper" -- sh -c "cd /data/state/$APP && tar czf - *" | tar xzf -

  mkdir -p nautilus/logs
  for p in $(k get pods -l "app.kubernetes.io/name=$APP" -o name); do
    job=$(k get "$p" -o jsonpath='{.metadata.labels.job-name}')
    node=$(k get "$p" -o jsonpath='{.spec.nodeName}')
    # Nautilus lets users list nodes but not get one by name
    gpu=$(kubectl get nodes --field-selector "metadata.name=$node" \
      -o jsonpath='{.items[0].metadata.labels.nvidia\.com/gpu\.product}' 2>/dev/null) || true
    images=$(k get "$p" -o jsonpath='{range .status.initContainerStatuses[*]}{.name}={.imageID} {end}{range .status.containerStatuses[*]}{.name}={.imageID} {end}')
    echo "job $job  node $node  gpu ${gpu:-unknown}  images $images" >"nautilus/logs/$job.environment.txt"
  done
  echo "done: logs and environment records in nautilus/logs/"
}

nrp_gpus() {  # free GPUs right now that this job could get, from Nautilus's public Prometheus
  local py size=(--job "$TEMPLATE")
  py=$(command -v python3 || command -v python) || die "gpus needs Python 3 on this machine"
  if [ -n "${POD_CPU:-}" ]; then size=(--cpu "$POD_CPU" --mem-gb "$POD_MEM_GB"); fi
  "$py" nautilus/gpus.py --min-compute "$GPU_MIN_COMPUTE" --min-gb "$GPU_MIN_GB" --max-gb "$GPU_MAX_GB" \
    "${size[@]}" "$@"
}

nrp_usage() { sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; }

nrp_main() {
  local cmd="${1:-help}"
  [ "$#" -gt 0 ] && shift
  case "$cmd" in
    submit) nrp_submit "$@" ;;
    logs)   nrp_logs "$@" ;;
    status) nrp_status ;;
    fetch)  nrp_fetch ;;
    stop)   nrp_stop "$@" ;;
    gpus)   nrp_gpus "$@" ;;
    *)      nrp_usage ;;
  esac
}
