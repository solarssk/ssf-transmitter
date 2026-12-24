#!/usr/bin/env bash
# Rehearse a stopped backup, offline migration, restart, and restore on published
# image digests. Only synthetic credentials and uniquely named Docker volumes.
set -euo pipefail

old=${1:?Supply the v0.6.1 image digest}
candidate=${2:?Supply the candidate image digest}
arch=${3:?Supply amd64 or arm64}
for image in "$old" "$candidate"; do
  [[ "$image" =~ ^docker\.io/solarssk/ssf-transmitter@sha256:[a-f0-9]{64}$ ]] ||
    { echo "Use a pinned public ssf-transmitter image digest." >&2; exit 1; }
  docker pull --platform "linux/$arch" "$image"
  [[ "$(docker image inspect --format '{{.Architecture}}' "$image")" == "$arch" ]]
done
case "$(uname -m):$arch" in
  x86_64:amd64|aarch64:arm64|arm64:arm64) ;;
  *) echo "Use a native runner for $arch." >&2; exit 1 ;;
esac

fixture="$(cd "$(dirname "$0")/.." && pwd)/tests_e2e/upgrade_fixture.py"
prefix="ssf-rehearsal-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}-$RANDOM"
container="$prefix-service"
volumes=()
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  if (("${#volumes[@]}" > 0)); then
    docker volume rm "${volumes[@]}" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

new_volume() {
  docker volume create "$1" >/dev/null
  volumes+=("$1")
}

copy_volume() {
  docker run --rm --network none --user 0:0 --entrypoint cp \
    -v "$1:/source:ro" -v "$2:/backup" "$old" -a /source/. /backup
}

run_service() {
  local image=$1 mode=$2 data=$3 keys=$4
  docker run -d --name "$container" --network none "${env_args[@]}" \
    -v "$data:/app/data" -v "$keys:/app/keys" -v "$fixture:/rehearsal.py:ro" "$image" >/dev/null
  if ! docker exec "$container" python3 /rehearsal.py "$mode"; then
    docker logs "$container"
    return 1
  fi
  docker stop --time 15 "$container" >/dev/null
  [[ "$(docker inspect --format '{{.State.ExitCode}}' "$container")" == "0" ]]
  docker rm "$container" >/dev/null
}

for key_source in derived dedicated; do
  env_args=(
    -e PYTHONPATH=/app
    -e SSF_CONTAINER_PORT=8000
    -e SSF_ISSUER=https://ssf.rehearsal.invalid/shared-signals
    -e SSF_BASE_URL=https://ssf.rehearsal.invalid/shared-signals
    -e SSF_ROOT_PATH=/shared-signals
    -e SSF_MANAGEMENT_TOKEN=synthetic-management-token-for-upgrade
    -e SSF_WEBHOOK_TOKEN=synthetic-webhook-token-for-upgrade
    -e SSF_WEBHOOK_AUTH_MODE=bearer
  )
  if [[ "$key_source" == dedicated ]]; then
    env_args+=(-e SSF_TOKEN_ENCRYPTION_KEY=synthetic-dedicated-encryption-key-for-upgrade)
  fi
  data="$prefix-$key_source-data"
  keys="$prefix-$key_source-keys"
  backup_data="$prefix-$key_source-backup-data"
  backup_keys="$prefix-$key_source-backup-keys"
  restored_data="$prefix-$key_source-restored-data"
  restored_keys="$prefix-$key_source-restored-keys"
  for volume in "$data" "$keys" "$backup_data" "$backup_keys" "$restored_data" "$restored_keys"; do
    new_volume "$volume"
  done

  echo "Rehearsing $arch with $key_source encryption key"
  # Initialize only the fresh test volumes for the image's non-root UID.
  docker run --rm --network none --user 0:0 --entrypoint sh \
    -v "$data:/app/data" -v "$keys:/app/keys" "$old" \
    -c 'chown 10001:10001 /app/data /app/keys && chmod 700 /app/data /app/keys'
  docker run --rm --network none "${env_args[@]}" --entrypoint python3 \
    -v "$data:/app/data" -v "$keys:/app/keys" -v "$fixture:/rehearsal.py:ro" \
    "$old" /rehearsal.py seed
  run_service "$old" legacy "$data" "$keys"
  # Both source volumes are stopped. Keep the matching backup untouched during
  # migration, and restore it into fresh volumes instead of downgrading the DB.
  copy_volume "$data" "$backup_data"
  copy_volume "$keys" "$backup_keys"
  run_service "$candidate" candidate "$data" "$keys"
  run_service "$candidate" candidate "$data" "$keys"
  copy_volume "$backup_data" "$restored_data"
  copy_volume "$backup_keys" "$restored_keys"
  run_service "$old" legacy "$restored_data" "$restored_keys"
  echo "PASS: $arch $key_source old → candidate → restart → restored old"
done
