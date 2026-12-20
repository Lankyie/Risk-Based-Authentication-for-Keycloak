#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(dirname -- "$0")

PROVIDER_DIR="rba-provider"
TARGET_DIR="keycloak/providers"
CONTAINER_NAME="keycloak-dev"

cd "$SCRIPT_DIR"

"$PROVIDER_DIR/mvnw" -f "$PROVIDER_DIR/pom.xml" clean package

shopt -s nullglob
jars=("$PROVIDER_DIR"/target/risk-based-authentication-*.jar)
shopt -u nullglob

if [ "${#jars[@]}" -ne 1 ]; then
    echo "Expected exactly one shaded JAR in $PROVIDER_DIR/target, found ${#jars[@]}." >&2
    exit 1
fi

jar_path="${jars[0]}"
jar_name=$(basename -- "$jar_path")

mkdir -p "$TARGET_DIR"
rm -f "$TARGET_DIR"/*.jar
cp "$jar_path" "$TARGET_DIR"/
docker compose up -d --force-recreate "$CONTAINER_NAME"

echo "Deployed $jar_name successfully, please wait 15 seconds for Keycloak to set up."
