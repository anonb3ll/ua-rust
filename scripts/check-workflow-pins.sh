#!/usr/bin/env bash
# Verify that every third-party `uses:` reference in .github/workflows/ is
# pinned to a full 40-character commit SHA (or a docker://...@sha256:... digest).
# Local actions and local reusable workflows (`./...`) are exempt.
#
# Usage: scripts/check-workflow-pins.sh [workflows-dir]
set -euo pipefail

workflows_dir="${1:-.github/workflows}"

exec python3 -I - "$workflows_dir" <<'PY'
import os
import re
import sys

try:
    import yaml
except ImportError as exc:
    print(f"workflow-pins: PyYAML is required ({exc})", file=sys.stderr)
    sys.exit(1)

SHA_PIN_RE = re.compile(r"^[^\s@]+@[0-9a-f]{40}$")
DOCKER_PIN_RE = re.compile(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$")


def iter_pairs(node, seen=None):
    if not isinstance(node, yaml.MappingNode):
        return
    seen = set() if seen is None else seen
    if id(node) in seen:
        return
    seen = seen | {id(node)}
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode) and k.value == "<<" and k.style is None:
            targets = v.value if isinstance(v, yaml.SequenceNode) else [v]
            for t in targets:
                yield from iter_pairs(t, seen)
        elif isinstance(k, yaml.ScalarNode):
            yield k.value, v


def check_uses(path, val, errors):
    line = val.start_mark.line + 1
    if isinstance(val, yaml.ScalarNode) and val.tag != "tag:yaml.org,2002:null":
        ref = val.value.strip()
        if (ref.startswith("./") and not any(c.isspace() for c in ref)) or SHA_PIN_RE.match(ref) or DOCKER_PIN_RE.match(ref):
            return
        label = ref or "<empty>"
    else:
        label = "<empty>"
    errors.append(f"{path}:{line}: unpinned GitHub Action reference: {label}")


def check_file(path, errors):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            docs = list(yaml.compose_all(fh.read(), Loader=yaml.SafeLoader))
    except (OSError, yaml.YAMLError) as exc:
        mark = getattr(exc, "problem_mark", None)
        loc = f"{path}:{mark.line + 1}" if mark else path
        errors.append(f"{loc}: failed to parse workflow YAML: {exc}")
        return
    for doc in docs:
        for k, jobs in iter_pairs(doc):
            if k != "jobs":
                continue
            for _, job in iter_pairs(jobs):
                for jk, jv in iter_pairs(job):
                    if jk == "uses":
                        check_uses(path, jv, errors)
                    elif jk == "steps" and isinstance(jv, yaml.SequenceNode):
                        for step in jv.value:
                            for sk, sv in iter_pairs(step):
                                if sk == "uses":
                                    check_uses(path, sv, errors)


workflows_dir = sys.argv[1]
if not os.path.isdir(workflows_dir):
    print(f"workflow-pins: workflows directory not found: {workflows_dir}", file=sys.stderr)
    sys.exit(1)

errors = []
for name in sorted(os.listdir(workflows_dir)):
    if name.endswith((".yml", ".yaml")):
        path = os.path.join(workflows_dir, name)
        if os.path.isfile(path):
            check_file(path, errors)

if errors:
    for msg in errors:
        print(msg, file=sys.stderr)
    sys.exit(1)

print("workflow-pins: all GitHub Actions references are SHA-pinned")
PY
