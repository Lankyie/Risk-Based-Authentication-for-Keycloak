#!/usr/bin/env bash
set -euo pipefail

SERVICE="${KC_SERVICE:-keycloak-dev}"
KC_BIN="${KC_BIN:-/opt/keycloak/bin/kcadm.sh}"

exec docker compose exec -T "$SERVICE" "$KC_BIN" "$@"