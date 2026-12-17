#!/usr/bin/env bash
set -euo pipefail

image="${1:?Usage: bash scripts/smoke-container.sh IMAGE EXPECTED_VERSION}"
expected_version="${2:?Supply the expected application version}"
volume="$(docker volume create)"
container=""
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null
  fi
  docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT

container="$(docker run --platform linux/amd64 --detach --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --tmpfs /tmp \
  --volume "$volume:/data" --publish 127.0.0.1::8000 "$image")"

address="$(docker port "$container" 8000/tcp)"
if ! health="$(curl --fail --silent --show-error --retry 20 --retry-delay 1 \
  --retry-all-errors --connect-timeout 2 --max-time 5 \
  "http://$address/api/health")"; then
  docker logs "$container" >&2
  exit 1
fi
python3 -c '
import json, sys
health = json.load(sys.stdin)
assert health["ok"] is True
version = health.get("version")
if version != sys.argv[1]:
    sys.exit(f"/api/health version: expected {sys.argv[1]!r}, got {version!r}")
' "$expected_version" <<< "$health"

curl --fail --silent --show-error --max-time 5 "http://$address/api/status" |
  python3 -c '
import json, sys
status = json.load(sys.stdin)
assert status["setupCompleted"] is False and status["authenticated"] is False
version = status.get("version")
if version != sys.argv[1]:
    sys.exit(f"/api/status version: expected {sys.argv[1]!r}, got {version!r}")
' "$expected_version"

curl --fail --silent --show-error --max-time 5 "http://$address/" >/dev/null

docker exec "$container" python -c '
import os, stat
from pathlib import Path
assert os.geteuid() == 1000
assert Path("/data/vault.db").is_file()
secret = Path("/data/.server-secret")
assert secret.stat().st_size > 0
assert stat.S_IMODE(secret.stat().st_mode) == 0o600
'
