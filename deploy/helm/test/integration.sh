#!/usr/bin/env bash
# Installs the chart in a kind cluster and sends it deliveries signed as GitHub
# signs them. The cluster is new, and deleted at the end; its kubeconfig is a
# temporary file, so no other cluster can be reached.
#
#   test/integration.sh IMAGE     IMAGE is a local logbook image, name:tag
set -euo pipefail

image="${1:?usage: test/integration.sh IMAGE}"
cd "$(dirname "$0")/.."

cluster="ci-logbook-chart-$$"
ns=ci-logbook
tmp="$(mktemp -d)"
export KUBECONFIG="$tmp/kubeconfig"
trap 'kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT

fail() {
    echo "FAIL: $*" >&2
    kubectl -n "$ns" get pods >&2 || true
    kubectl -n "$ns" logs deploy/ci-logbook --tail=40 >&2 || true
    exit 1
}
step() { printf '\n== %s\n' "$*"; }

kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s
kind load docker-image "$image" --name "$cluster"

openssl genrsa -out "$tmp/key.pem" 2048 2>/dev/null
openssl rand -hex 32 | tr -d '\n' > "$tmp/current"
openssl rand -hex 32 | tr -d '\n' > "$tmp/next"
kubectl create namespace "$ns"
# As strict as Kubernetes gets, so a pod that needs more is refused.
kubectl label namespace "$ns" pod-security.kubernetes.io/enforce=restricted
secret() {
    kubectl -n "$ns" create secret generic ci-logbook --dry-run=client -o yaml \
        --from-file=private-key.pem="$tmp/key.pem" --from-file=webhook-secret="$tmp/current" "$@" | kubectl apply -f -
}
secret
kubectl -n "$ns" apply -f - <<'EOF'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: ci-logbook}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 100Mi}}
EOF

deploy() {
    # Nothing answers on that API address, so no test calls GitHub.
    helm upgrade --install ci-logbook ./ci-logbook -n "$ns" --wait --timeout 120s \
        -f ci-logbook/ci/app-key-values.yaml \
        --set image.registry= --set image.repository="${image%:*}" --set-string image.tag="${image##*:}" \
        --set image.pullPolicy=Never --set config.github.api_url=https://127.0.0.1:9 --set config.server.log_level=debug "$@" >/dev/null || fail "the chart did not install"
}
# The pod that stays: one being replaced is still listed while it stops.
pod() { kubectl -n "$ns" get pods -l app.kubernetes.io/name=ci-logbook -o go-template='{{range .items}}{{if not .metadata.deletionTimestamp}}{{.metadata.name}}{{end}}{{end}}'; }

# A client in the cluster, so that requests go through the Service.
kubectl create namespace client
kubectl -n client run client --image=curlimages/curl:8.16.0 --command -- sleep 3600
kubectl -n client wait --for=condition=Ready pod/client --timeout=120s
url="http://ci-logbook.$ns.svc:8080/webhook"

job='{"action":"completed","workflow_job":{"id":30004,"run_id":9876543210,"run_attempt":1,"status":"completed","conclusion":"success","name":"build","labels":["arc-runner-set"],"runner_id":77,"runner_name":"arc-runner-set-7h2kx-runner-9tq4z","runner_group_id":1,"runner_group_name":"Default","workflow_name":"CI","head_sha":"3484a3fb816e0859fd6e1cea078d76385ff50625"},"repository":{"id":186853002,"name":"octo-repo","full_name":"octo-org/octo-repo","private":true,"visibility":"private","owner":{"login":"octo-org","id":38302899,"type":"Organization"}},"organization":{"login":"octo-org","id":38302899},"installation":{"id":61234567}}'
sign() { printf 'sha256=%s' "$(printf '%s' "$2" | openssl dgst -sha256 -hmac "$(cat "$1")" | awk '{print $NF}')"; }
# post SECRET_FILE EVENT BODY: the status code. An empty SECRET_FILE signs nothing.
post() {
    local signature=()
    [ -z "$1" ] || signature=(-H "X-Hub-Signature-256: $(sign "$1" "$3")")
    kubectl -n client exec client -- curl -s -o /dev/null -w '%{http_code}' -X POST "$url" \
        -H 'Content-Type: application/json' -H "X-GitHub-Event: $2" \
        -H "X-GitHub-Delivery: $(uuidgen)" ${signature[@]+"${signature[@]}"} -d "$3"
}
expect() { [ "$2" = "$3" ] || fail "$1: got $2, want $3"; echo "ok   $1: $2"; }

step "install"
deploy
first="$(pod)"
expect "runs as user" "$(kubectl -n "$ns" get pod "$first" -o jsonpath='{.status.containerStatuses[0].user.linux.uid}')" 65532
expect "read-only root" "$(kubectl -n "$ns" get pod "$first" -o jsonpath='{.spec.containers[0].securityContext.readOnlyRootFilesystem}')" true

# A ready pod is not yet a Service that routes to it.
kubectl -n client exec client -- curl -fsS -o /dev/null --connect-timeout 2 --retry 30 --retry-delay 1 --retry-connrefused "${url%/webhook}/ready" || fail "the Service does not answer"

step "deliveries"
expect "signed job" "$(post "$tmp/current" workflow_job "$job")" 202
kubectl -n "$ns" logs "$first" | grep '"job_id":30004' | grep -q arc-raw || fail "no decision logged for the signed job"
echo "ok   the decision is logged, with its rule"
for _ in $(seq 20); do
    kubectl -n "$ns" logs "$first" | grep '"job_id":30004' | grep -q '"msg":"log not stored yet"' && tried=yes && break
    sleep 1
done
[ "${tried:-}" = yes ] || fail "logbook did not try to store the job's log"
echo "ok   it tries to store the job's log, and will again"
expect "unsigned job" "$(post "" workflow_job "$job")" 401
expect "job signed with the next secret, before the rotation" "$(post "$tmp/next" workflow_job "$job")" 401
helm test ci-logbook -n "$ns" >/dev/null || fail "helm test"
echo "ok   helm test"

step "metrics have a port of their own"
address="$(kubectl -n "$ns" get pod "$first" -o jsonpath='{.status.podIP}')"
kubectl -n client exec client -- curl -s "http://$address:9090/metrics" | grep -q '^logbook_jobs{stage="scan_waiting"} 0$' || fail "the pod does not serve its metrics"
echo "ok   the pod serves them on 9090"
expect "GET /metrics where webhooks come in" "$(kubectl -n client exec client -- curl -s -o /dev/null -w '%{http_code}' "${url%/webhook}/metrics")" 404

step "a new policy restarts the pod"
deploy --set 'policy.rules[0].name=renamed'
second="$(pod)"
[ "$second" != "$first" ] || fail "the pod did not restart"
echo "ok   $first became $second"
# Until it stops, the old pod still answers some requests, with the old policy.
kubectl -n "$ns" wait --for=delete pod/"$first" --timeout=60s >/dev/null
expect "signed job" "$(post "$tmp/current" workflow_job "$job")" 202
kubectl -n "$ns" logs "$second" | grep '"job_id":30004' | grep -q renamed || fail "the new policy is not in use"

step "adding the next secret drops no delivery"
secret --from-file=next-webhook-secret="$tmp/next"
ping='{"zen":"Keep it logically awesome."}'
# One new connection per delivery, as fast as it goes, until /tmp/stop exists.
# shellcheck disable=SC2016  # expanded by the shell in the pod
kubectl -n client exec client -- sh -c '
    while [ ! -e /tmp/stop ]; do
        curl -s -o /dev/null -w "%{http_code}\n" --max-time 5 -X POST "$1" -H "Content-Type: application/json" \
            -H "X-GitHub-Event: ping" -H "X-GitHub-Delivery: d" -H "X-Hub-Signature-256: $2" -d "$3" || true
    done' sh "$url" "$(sign "$tmp/current" "$ping")" "$ping" > "$tmp/codes" &
loop=$!
sleep 2
deploy --set webhook.nextSecretKey=next-webhook-secret
kubectl -n "$ns" wait --for=delete pod/"$second" --timeout=60s >/dev/null
sleep 2
kubectl -n client exec client -- touch /tmp/stop
wait "$loop"
total="$(wc -l < "$tmp/codes" | tr -d ' ')"
refused="$(grep -vc '^200$' "$tmp/codes" || true)"
[ "$total" -gt 50 ] || fail "only $total deliveries were sent during the rollout"
[ "$refused" = 0 ] || fail "$refused of $total deliveries were not answered: $(sort "$tmp/codes" | uniq -c | tr '\n' ' ')"
echo "ok   $total deliveries sent during the rollout, all answered 200"
expect "signed with the current secret" "$(post "$tmp/current" workflow_job "$job")" 202
expect "signed with the next secret" "$(post "$tmp/next" workflow_job "$job")" 202

step "the volume is read as the README says, and outlives the chart"
key=ops/v1/github.com/1/2/2026/12/run-3.1/job-4/log.raw.gz
helm uninstall ci-logbook -n "$ns" --wait >/dev/null
# The README's own pod, writable here so that it can also make a log.
sed -n '/^   kind: Pod$/,/^   EOF$/p' ci-logbook/README.md | sed -e 's/^   //' -e '/^EOF$/d' -e 's/claimName: ci-logbook-logs/claimName: ci-logbook/' > "$tmp/pod"
{ echo 'apiVersion: v1'; sed -e 's/readOnly: true}\]/readOnly: false}]/' "$tmp/pod"; } | kubectl -n "$ns" apply -f - >/dev/null
kubectl -n "$ns" wait --for=condition=Ready pod/read-logs --timeout=120s >/dev/null || fail "the README's pod did not start"
expect "logbook's folder is still there" "$(kubectl -n "$ns" exec read-logs -- sh -c 'cd /logs/.tmp && echo yes')" yes
kubectl -n "$ns" exec read-logs -- sh -c 'mkdir -p "/logs/${1%/*}" && echo hello | gzip > "/logs/$1"' sh "$key"
kubectl -n "$ns" delete pod read-logs --now >/dev/null
{ echo 'apiVersion: v1'; cat "$tmp/pod"; } | kubectl -n "$ns" apply -f - >/dev/null
kubectl -n "$ns" wait --for=condition=Ready pod/read-logs --timeout=120s >/dev/null || fail "the README's pod did not start"
expect "a stored log" "$(kubectl -n "$ns" exec read-logs -- gunzip -c "/logs/$key")" hello

printf '\nAll checks passed.\n'
