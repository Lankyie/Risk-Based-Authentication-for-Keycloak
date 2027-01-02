#!/usr/bin/env bash
set -euo pipefail

KCADM="${KCADM:-/opt/keycloak/bin/kcadm.sh}"
SERVER_URL="${KC_SERVER_URL:-http://localhost:8080}"
REALM="${1:-${KC_REALM:-}}"
ADMIN_REALM="${KC_ADMIN_REALM:-master}"
ADMIN_USER="${KC_BOOTSTRAP_ADMIN_USERNAME:-admin}"
ADMIN_PASSWORD="${KC_BOOTSTRAP_ADMIN_PASSWORD:-}"
LISTENER_ID="${RBA_EVENT_LISTENER_ID:-rba-history-writer}"
SOURCE_FLOW="${KC_SOURCE_BROWSER_FLOW:-browser}"
TARGET_FLOW="${KC_RBA_BROWSER_FLOW:-rba-browser}"
FORMS_FLOW="${KC_FORMS_FLOW:-rba-browser forms}"
MFA_FLOW="${KC_MFA_FLOW:-mfa rba}"
RTT_PROVIDER="${RBA_RTT_PROVIDER:-rba-rtt-prepare}"
RBA_PROVIDER="${RBA_PROVIDER:-rba-authenticator}"
MFA_COND_PROVIDER="${RBA_MFA_CONDITION_PROVIDER:-rba-mfa-condition}"
OTP_PROVIDER="${KC_OTP_PROVIDER:-auth-otp-form}"

for cmd in jq; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Missing tools: $cmd" >&2
        exit 2
    fi
done

if [[ -z "$REALM" ]]; then
    echo "Usage: $0 <realm> (or set KC_REALM=)" >&2
    exit 2
fi

: "${KC_BOOTSTRAP_ADMIN_USERNAME:?KC_BOOTSTRAP_ADMIN_USERNAME missing}"
: "${KC_BOOTSTRAP_ADMIN_PASSWORD:?KC_BOOTSTRAP_ADMIN_PASSWORD missing}"

"$KCADM" config credentials \
    --server "$SERVER_URL" \
    --realm "$ADMIN_REALM" \
    --user "$ADMIN_USER" \
    --password "$ADMIN_PASSWORD" >/dev/null

# ensure realm exists
if ! realm_json="$("$KCADM" get "realms/${REALM}" 2>/dev/null)"; then
    echo "Realm '${REALM}' does not exist, aborting." >&2
    exit 2
fi

# ensure extension is loaded
providers_json="$("$KCADM" get authentication/authenticator-providers -r "$REALM")"
if ! jq -e '
    [.. | objects | .id? // empty] | index("rba-authenticator") != null
' >/dev/null <<<"$providers_json"; then
    echo "extension is not loaded, aborting." >&2
    exit 1
fi

# activate EventListener
if ! jq -e --arg lid "$LISTENER_ID" '
    (.eventsListeners // []) | index($lid) != null
' >/dev/null <<<"$realm_json"; then
    updated_listeners="$(
        jq -c --arg lid "$LISTENER_ID" '
            ((.eventsListeners // []) + [$lid] | unique)
        ' <<<"$realm_json")"
    "$KCADM" update "realms/${REALM}" -s "eventsListeners=${updated_listeners}" >/dev/null
fi

# activate CONFIGURE_TOTP
if req_action_json="$("$KCADM" get "authentication/required-actions/CONFIGURE_TOTP" -r "$REALM" 2>/dev/null)"; then
    if [[ "$(jq -r '.enabled // false' <<<"$req_action_json")" != "true" ]]; then
        updated_ra="$(jq -c '.enabled = true' <<<"$req_action_json")"
        printf '%s\n' "$updated_ra" | "$KCADM" update "authentication/required-actions/CONFIGURE_TOTP" -r "$REALM" -f - >/dev/null
    fi
else
    "$KCADM" create authentication/register-required-action -r "$REALM" \
        -s providerId=CONFIGURE_TOTP -s name="Configure OTP" >/dev/null 2>&1 || true
fi

# copy browser flow and create rba-browser,if not available
flows_json="$("$KCADM" get "authentication/flows" -r "$REALM")"
if ! jq -e --arg alias "$TARGET_FLOW" '
    map(select(.alias == $alias)) | length > 0
' >/dev/null <<<"$flows_json"; then
    "$KCADM" create "authentication/flows/${SOURCE_FLOW}/copy" -r "$REALM" \
        -s "newName=${TARGET_FLOW}" >/dev/null
fi

urlencode() {
    local s="$1" out="" i c hex
    LC_ALL=C
    for (( i=0; i<${#s}; i++ )); do
        c="${s:i:1}"
        case "$c" in
            [a-zA-Z0-9.~_-]) out+="$c" ;;
            *) printf -v hex '%%%02X' "'$c"; out+="$hex" ;;
        esac
    done
    printf '%s' "$out"
}

set_execution_fields() {
    local flow_alias="$1" exec_id="$2" req="$3" prio="${4:-}"
    local enc_flow current
    enc_flow="$(urlencode "$flow_alias")"
    current="$("$KCADM" get "authentication/flows/${enc_flow}/executions" -r "$REALM" \
        | jq -c --arg id "$exec_id" '.[] | select(.id == $id)')"
    if [[ -n "$prio" ]]; then
        current="$(jq -c --arg req "$req" --argjson prio "$prio" '.requirement = $req | .priority = $prio' <<<"$current")"
    else
        current="$(jq -c --arg req "$req" '.requirement = $req' <<<"$current")"
    fi
    printf '%s\n' "$current" | "$KCADM" update "authentication/flows/${enc_flow}/executions" -r "$REALM" -f - >/dev/null 
}

ensure_execution_in_flow() {
    local flow_alias="$1" provider_id="$2" req="$3" prio="${4:-}"
    local enc_flow execs eid
    enc_flow="$(urlencode "$flow_alias")"
    execs="$("$KCADM" get "authentication/flows/${enc_flow}/executions" -r "$REALM")"
    eid="$(jq -r --arg p "$provider_id" '.[] | select(.providerId == $p) | .id' <<<"$execs" | head -n1)"
    if [[ -z "$eid" ]]; then
        "$KCADM" create "authentication/flows/${enc_flow}/executions/execution" -r "$REALM" \
            -b "{\"provider\":\"${provider_id}\"}" >/dev/null
        execs="$("$KCADM" get "authentication/flows/${enc_flow}/executions" -r "$REALM")"
        eid="$(jq -r --arg p "$provider_id" '.[] | select(.providerId == $p) | .id' <<<"$execs" | head -n1)"
    fi
    [[ -n "$eid" ]] && set_execution_fields "$flow_alias" "$eid" "$req" "$prio"
}

# ensure top-level-requirements, forms subflow and mfa subflow
top_execs="$("$KCADM" get "authentication/flows/${TARGET_FLOW}/executions" -r "$REALM")"
for pair in \
    "auth-cookie:ALTERNATIVE" \
    "auth-spnego:DISABLED" \
    "identity-provider-redirector:ALTERNATIVE"; do
    prov="${pair%%:*}"
    req="${pair##*:}"
    eid="$(jq -r --arg p "$prov" '.[] | select(.providerId == $p) | .id' <<<"$top_execs" | head -n1)"
    if [[ -n "$eid" ]]; then
        set_execution_fields "$TARGET_FLOW" "$eid" "$req"
    else
        echo "Warning: execution for provider '${prov}' not found in '${TARGET_FLOW}'." >&2
    fi
done

forms_alias="$(jq -r '.[] | select(.authenticationFlow == true and (.displayName // "" | test("forms"; "i"))) | .alias // .displayName' <<<"$top_execs" | head -n1)"
forms_alias="${forms_alias:-$FORMS_FLOW}"

forms_execs="$("$KCADM" get "authentication/flows/$(urlencode "$forms_alias")/executions" -r "$REALM")"
old_2fa_ids="$(jq -r --arg mfa "$MFA_FLOW" '
    .[] | select(.authenticationFlow == true and (.displayName // "" | test("conditional.*2fa|2fa"; "i")))
    | select((.displayName // "") != $mfa)
    | .id
' <<<"$forms_execs")"
while IFS= read -r old_id; do
    [[ -z "$old_id" ]] && continue
    set_execution_fields "$forms_alias" "$old_id" "DISABLED"
done <<<"$old_2fa_ids"

ensure_execution_in_flow "$forms_alias" "$RTT_PROVIDER" "REQUIRED" 5
ensure_execution_in_flow "$forms_alias" "auth-username-password-form" "REQUIRED"
ensure_execution_in_flow "$forms_alias" "$RBA_PROVIDER" "REQUIRED" 15

mfa_exec_id="$(jq -r --arg alias "$MFA_FLOW" '.[] | select(.authenticationFlow == true and .displayName == $alias) | .id' <<<"$forms_execs" | head -n1)"
if [[ -z "$mfa_exec_id" ]]; then
    "$KCADM" create "authentication/flows/$(urlencode "$forms_alias")/executions/flow" -r "$REALM" \
        -b "{\"alias\":\"${MFA_FLOW}\",\"type\":\"basic-flow\",\"description\":\"Conditional MFA based on RBA\"}" >/dev/null
    forms_execs="$("$KCADM" get "authentication/flows/${TARGET_FLOW}/executions" -r "$REALM")"
    mfa_exec_id="$(jq -r --arg alias "$MFA_FLOW" '.[] | select(.authenticationFlow == true and .displayName == $alias) | .id' <<<"$forms_execs" | head -n1)"
fi
[[ -n "$mfa_exec_id" ]] && set_execution_fields "$forms_alias" "$mfa_exec_id" "CONDITIONAL"

ensure_execution_in_flow "$MFA_FLOW" "$MFA_COND_PROVIDER" "REQUIRED"
ensure_execution_in_flow "$MFA_FLOW" "$OTP_PROVIDER" "REQUIRED"

echo "Setup finished for realm ${REALM} (flow ${TARGET_FLOW})."