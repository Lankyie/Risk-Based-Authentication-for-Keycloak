#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(dirname -- "$0")

PROVIDER_DIR="rba-provider"
TARGET_DIR="keycloak/providers"
CONTAINER_NAME="keycloak-dev"

cd "$SCRIPT_DIR"

"$PROVIDER_DIR/mvnw" -f "$PROVIDER_DIR/pom.xml" clean package

rm -f "$TARGET_DIR"/*.jar
cp "$PROVIDER_DIR/target/risk-based-authentication-1.0.0-SNAPSHOT.jar" "$TARGET_DIR"/
docker compose up -d --force-recreate "$CONTAINER_NAME"

echo "Deployment successful, please wait 15 seconds for Keycloak to set up."