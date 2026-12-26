#!/usr/bin/env bash
# Run after installing the locked test extra. Keep the full-suite coverage intact.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export SSF_DATABASE_PATH="$work/ssf.db" SSF_KEYS_DIR="$work/keys"

check_contract() {
    local title="$1"
    shift
    echo "Checking $title"
    if python -m pytest --no-cov "$@"; then
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "- Passed $title" >> "$GITHUB_STEP_SUMMARY"
        fi
    else
        if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
            echo "- Failed $title" >> "$GITHUB_STEP_SUMMARY"
        fi
        return 1
    fi
}

check_contract "SSF discovery, stream lifecycle, signed SETs and push receipts" \
    tests/test_app.py tests/test_issuer_discovery.py tests/test_set_claims.py \
    tests/test_verification_endpoint.py tests/test_pusher.py tests/test_outbox.py tests/test_stream_updated.py
check_contract "Authentik source paging and Apple SCIM reconciliation" \
    tests/test_scim_authentik.py tests/test_scim_sync_failures.py tests/test_scim_users_differ.py
check_contract "OIDC code flow, browser sessions and Apple authorization handoff" \
    tests/test_admin_oidc.py tests/test_admin_sessions.py
