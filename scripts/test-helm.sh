#!/bin/bash

# Local test for vault-gsync. Requires installed docker, kind, kubectl.

set -e -o pipefail

: ${GITHUB_SHA:=$(git describe --always)}

function cleanup() {
    kind delete cluster || true
}

trap cleanup EXIT

# Create Kubernetes cluster
cat <<EOF | kind create cluster --config=-
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
  image: kindest/node:v1.29.4
EOF

# Deploy Vault
kubectl create ns vault
helm repo add hashicorp https://helm.releases.hashicorp.com
helm upgrade --install vault hashicorp/vault --namespace=vault --set server.dev.enabled=true --set injector.enabled=false

# Wait for Vault readiness
kubectl --namespace=vault get service
for i in $(seq 1 30); do
    if kubectl --namespace=vault get pods 2>/dev/null | grep -q vault-0 &>/dev/null; then
        break
    fi
    sleep 1
done
kubectl --namespace=vault wait pod/vault-0 --for=condition=Ready --timeout=180s
kubectl --namespace=vault logs vault-0

# Create secret backends
kubectl --namespace=vault exec vault-0 -- vault secrets enable -version=2 -path=src kv
kubectl --namespace=vault exec vault-0 -- vault secrets enable -version=2 -path=dst kv
kubectl --namespace=vault exec vault-0 -- vault kv put -mount src test1 foo=bar

# Build Docker image
docker build -t illenko/vault-gsync:$GITHUB_SHA .

# Load Docker image to the cluster
kind load docker-image illenko/vault-gsync:$GITHUB_SHA

# Deploy vault-gsync
kubectl create namespace vault-gsync
cd install/helm/vault-gsync/
helm install --namespace=vault-gsync vault-gsync -f - . <<EOF
image:
    tag: $GITHUB_SHA
vaultSync:
    id: vault-gsync
    full_sync_interval: 3600
    src:
        url: http://vault.vault.svc.cluster.local:8200
        backend: src
    dst:
        url: http://vault.vault.svc.cluster.local:8200
        backend: dst
# Secrets must be base64 encoded
secrets:
    VAULT_SYNC_SRC_TOKEN: cm9vdA==
    VAULT_SYNC_DST_TOKEN: cm9vdA==
EOF

# Wait for vault-gsync readiness
for i in $(seq 1 30); do
    if kubectl --namespace=vault-gsync get pods 2>/dev/null | grep -q vault-gsync &>/dev/null; then
        break
    fi
    sleep 1
done
if ! kubectl --namespace=vault-gsync wait pod -l app.kubernetes.io/instance=vault-gsync --for=condition=Ready --timeout=180s; then
    kubectl get pods -A
    kubectl --namespace=vault-gsync logs -l app.kubernetes.io/instance=vault-gsync
    exit 1
fi

# Check sync result
sleep 5
kubectl --namespace=vault exec vault-0 -- vault kv get -mount dst test1

# Show vault-gsync logs
kubectl --namespace=vault-gsync logs -l app.kubernetes.io/instance=vault-gsync

# Test external secret
kubectl delete namespace vault-gsync
kubectl --namespace=vault exec vault-0 -- vault kv put -mount src test2 foo=bar
kubectl create namespace vault-gsync
kubectl --namespace=vault-gsync create secret generic vault-gsync-secret \
    --from-literal=VAULT_SYNC_SRC_TOKEN=root \
    --from-literal=VAULT_SYNC_DST_TOKEN=root

helm install --namespace=vault-gsync vault-gsync -f - . <<EOF
image:
    tag: $GITHUB_SHA
vaultSync:
    id: vault-gsync
    full_sync_interval: 3600
    src:
        url: http://vault.vault.svc.cluster.local:8200
        backend: src
    dst:
        url: http://vault.vault.svc.cluster.local:8200
        backend: dst
existingSecretName: vault-gsync-secret
EOF

# Wait for vault-gsync readiness
for i in $(seq 1 30); do
    if kubectl --namespace=vault-gsync get pods | grep -q vault-gsync &>/dev/null; then
        break
    fi
    sleep 1
done
if ! kubectl --namespace=vault-gsync wait pod -l app.kubernetes.io/instance=vault-gsync --for=condition=Ready --timeout=180s; then
    kubectl get pods -A
    kubectl --namespace=vault-gsync logs -l app.kubernetes.io/instance=vault-gsync
    exit 1
fi

# Check sync result
sleep 5
kubectl --namespace=vault exec vault-0 -- vault kv get -mount dst test2

# Show vault-gsync logs
kubectl --namespace=vault-gsync logs -l app.kubernetes.io/instance=vault-gsync
