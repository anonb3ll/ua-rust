#!/usr/bin/env bash
# Validate deploy templates under deploy/ (Docker Compose, Dockerfile, systemd,
# launchd XML plists, Litestream/workflow/Cloud Build YAML, and shell scripts).
set -euo pipefail

echo "deploy-templates: checking Docker Compose configs..."
docker compose -f deploy/docker/compose.yaml config -q
for overlay in \
    deploy/docker/compose.airgap.yaml \
    deploy/docker/compose.litestream.yaml \
    deploy/docker/compose.proxy.yaml
do
    docker compose -f deploy/docker/compose.yaml -f "$overlay" config -q
done

echo "deploy-templates: checking Dockerfile..."
docker buildx build --check --progress=plain -f deploy/docker/Dockerfile .

echo "deploy-templates: checking systemd unit files..."
tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT
mkdir -p "$tmp_root/usr/local/bin" "$tmp_root/etc/systemd/system" "$tmp_root/usr/lib/systemd/system"
printf '#!/bin/sh\nexit 0\n' > "$tmp_root/usr/local/bin/ua"
chmod +x "$tmp_root/usr/local/bin/ua"
# Copy standard host *.target units into the isolated root so systemd-analyze on
# Ubuntu 24.04 resolves implicit/standard targets (sysinit.target, timers.target,
# sockets.target, network-online.target, etc.) while keeping real unit errors fatal.
for target_dir in /usr/lib/systemd/system /lib/systemd/system; do
    if [ -d "$target_dir" ]; then
        cp -n "$target_dir"/*.target "$tmp_root/usr/lib/systemd/system/" 2>/dev/null || true
    fi
done
cp deploy/systemd/*.service deploy/systemd/*.socket deploy/systemd/*.timer "$tmp_root/etc/systemd/system/"
systemd-analyze --root="$tmp_root" verify \
    "$tmp_root/etc/systemd/system/ua-hub.service" \
    "$tmp_root/etc/systemd/system/ua-hub.socket" \
    "$tmp_root/etc/systemd/system/ua-backup.service" \
    "$tmp_root/etc/systemd/system/ua-backup.timer"

echo "deploy-templates: checking launchd plists..."
python3 - <<'PY'
import glob
import plistlib
import sys

plists = sorted(glob.glob("deploy/launchd/*.plist"))
if not plists:
    sys.exit("no launchd plists found under deploy/launchd/")
for path in plists:
    with open(path, "rb") as f:
        data = plistlib.load(f)
    if not isinstance(data, dict) or not data.get("Label") or not data.get("ProgramArguments"):
        sys.exit(f"{path}: missing required Label or ProgramArguments")
PY

echo "deploy-templates: checking Litestream, workflow, and Cloud Build YAML templates..."
if python3 -c "import yaml" 2>/dev/null; then
    python3 - <<'PY'
import glob
import sys
import yaml

yaml_files = (
    sorted(glob.glob("deploy/litestream/*.yml"))
    + sorted(glob.glob("deploy/workflows/*.yaml"))
    + sorted(glob.glob("deploy/cloudbuild/*.yaml"))
)
if not yaml_files:
    sys.exit("no YAML templates found under deploy/")
for path in yaml_files:
    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    if not isinstance(doc, dict) or not doc:
        sys.exit(f"{path}: expected a non-empty YAML mapping")
PY
elif command -v ruby >/dev/null 2>&1; then
    ruby -ryaml -e '
      files = Dir.glob("deploy/litestream/*.yml").sort +
              Dir.glob("deploy/workflows/*.yaml").sort +
              Dir.glob("deploy/cloudbuild/*.yaml").sort
      abort("no YAML templates found under deploy/") if files.empty?
      files.each do |path|
        doc = YAML.safe_load_file(path)
        abort("#{path}: expected a non-empty YAML mapping") unless doc.is_a?(Hash) && !doc.empty?
      end
    '
else
    echo "python3 PyYAML or ruby is required to validate deploy YAML templates" >&2
    exit 1
fi

echo "deploy-templates: checking deploy shell scripts..."
if command -v shellcheck >/dev/null 2>&1; then
    shellcheck deploy/cloudbuild/ci-step.sh
elif [ "${CI:-}" = "true" ]; then
    echo "shellcheck is required in CI" >&2
    exit 1
else
    bash -n deploy/cloudbuild/ci-step.sh
    echo "deploy-templates: shellcheck not installed locally; ran bash -n"
fi

echo "deploy-templates: all checks passed"
