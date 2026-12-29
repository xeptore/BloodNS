#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z ${1:-} ]]; then
    echo "Usage: $0 <private-key-path>" >&2
    exit 2
fi

exec node "$(dirname "$0")/release.mjs" generate "$1"
