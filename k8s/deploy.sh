#!/bin/bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"

ENV_FILE="$PROJECT_DIR/.env"
NAMESPACE="aipalclub-bots"
SECRET_NAME="aipalclub-moderator-secret"
CONFIGMAP_NAME="aipalclub-moderator-code"
DEPLOYMENT_NAME="aipalclub-moderator"

if [ ! -f "$ENV_FILE" ]; then
    echo "❌ Error: .env file not found at $ENV_FILE"
    exit 1
fi

echo "🚀 Deploying $DEPLOYMENT_NAME to Kubernetes namespace [$NAMESPACE]..."

# 1. Ensure Namespace exists
kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -

# 2. Create / Update Secret from .env
echo "🔐 Creating/updating Secret [$SECRET_NAME] from .env..."
kubectl create secret generic "$SECRET_NAME" \
    --namespace="$NAMESPACE" \
    --from-env-file="$ENV_FILE" \
    --dry-run=client -o yaml | kubectl apply -f -

# 3. Create / Update ConfigMap from server.js
echo "📦 Creating/updating ConfigMap [$CONFIGMAP_NAME] from server.js..."
kubectl create configmap "$CONFIGMAP_NAME" \
    --namespace="$NAMESPACE" \
    --from-file=server.js="$PROJECT_DIR/server.js" \
    --dry-run=client -o yaml | kubectl apply -f -

# 4. Apply K8s Manifests (Deployment, PVC, Service, Ingress, NetworkPolicy)
echo "📄 Applying K8s manifests..."
kubectl apply -f "$SCRIPT_DIR/deployment.yaml"

# 5. Restart Deployment & Wait for Rollout
echo "🔄 Restarting deployment [$DEPLOYMENT_NAME]..."
kubectl rollout restart deployment/"$DEPLOYMENT_NAME" -n "$NAMESPACE"
kubectl rollout status deployment/"$DEPLOYMENT_NAME" -n "$NAMESPACE"

echo "✅ Deployment successful!"
