#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || -z ${1:-} ]]; then
    echo "Usage: $0 <version>" >&2
    exit 2
fi

: "${BLOODNS_SIGNING_KEY:?Set BLOODNS_SIGNING_KEY to the private signing key}"
exec node "$(dirname "$0")/release.mjs" sign "$1"
