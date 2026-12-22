#!/usr/bin/env bash
# Verify that every third-party `uses:` reference in .github/workflows/ is
# pinned to a full 40-character commit SHA (or a docker://...@sha256:... digest).
# Local reusable workflows (`./...`) are exempt.
set -euo pipefail

fail=0
while IFS= read -r -d '' wf; do
    lineno=0
    while IFS= read -r line; do
        lineno=$((lineno + 1))
        # Strip full-line comments and extract `uses: <ref>`.
        case "$line" in
            *[!#]*uses:*) ;;
            *) continue ;;
        esac
        # Ignore comments that happen to mention `uses:`.
        trimmed="${line#"${line%%[![:space:]]*}"}"
        case "$trimmed" in
            \#*) continue ;;
        esac
        if [[ "$trimmed" =~ ^(-[[:space:]]*)?uses:[[:space:]]*([^[:space:]#]+) ]]; then
            ref="${BASH_REMATCH[2]}"
            # Strip surrounding quotes if present.
            ref="${ref#\"}"
            ref="${ref%\"}"
            ref="${ref#\'}"
            ref="${ref%\'}"
            case "$ref" in
                ./*)
                    continue
                    ;;
                docker://*@sha256:[0-9a-f]*)
                    continue
                    ;;
            esac
            if [[ ! "$ref" =~ @[0-9a-f]{40}$ ]]; then
                echo "::error file=${wf},line=${lineno}::unpinned GitHub Action reference: ${ref} (pin to a 40-char commit SHA)" >&2
                fail=1
            fi
        fi
    done < "$wf"
done < <(find .github/workflows -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 | sort -z)

if [ "$fail" -ne 0 ]; then
    exit 1
fi
echo "workflow-pins: all GitHub Actions references are SHA-pinned"
