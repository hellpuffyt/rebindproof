#!/bin/sh
# Installs the libraries into a temporary folder and runs rebindproof on each of them.
# Needs network access, uv, npm and an installed rebindproof on PATH. About 150 MB, removed at the end.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$here"/* "$work"/
cd "$work"

row() { # name, version, licence, then the rebindproof arguments
    name=$1 version=$2 licence=$3
    shift 3
    result=$(rebindproof "$@" 2>&1 | tail -n 1 | sed 's/^.*: //') || true
    printf '| %s | %s | %s | %s |\n' "$name" "$version" "$licence" "$result"
}

npm ci --ignore-scripts --no-audit --no-fund --silent
uv venv -q -p 3.12 py && uv pip install -q -p py -r requirements.txt
for v in 0.62.0 0.63.0; do
    uv venv -q -p 3.12 "dm-$v" && uv pip install -q -p "dm-$v" "datamodel-code-generator[http]==$v"
done

echo '| Library | Version | Licence | Result |'
echo '|---|---|---|---|'
node_row() { row "$1" "$2" "$3" --node "targets.mjs#$4"; }
py_row() { row "$1" "$2" "$3" --python "library_targets:$4" --interpreter "$5/bin/python"; }
node_row request-filtering-agent 3.3.2 MIT requestFilteringAgent
node_row ssrf-req-filter 1.1.1 MIT ssrfReqFilter
node_row guarded-fetch 0.3.0 Apache-2.0 vercelGuardedFetch
node_row ssrf-guard 2.3.0 MIT ssrfGuard
# @atproto-labs/fetch-node is left out: it refuses the reserved names that are safe to use here.
node_row @microsoft/antissrf 1.0.0 MIT microsoftAntiSSRF
py_row advocate 1.0.0 Apache-2.0 advocate_get py
py_row drawbridge 0.1.2 MIT drawbridge_get py
py_row requests-hardened 1.3.0 BSD-3-Clause requests_hardened_get py
py_row "safehttpx (follow_redirects=True)" 0.2.3 MIT safehttpx_get py
node_row "link-preview-js (GHSA-cpjf-6666-r8fx)" 4.0.3 MIT linkPreviewVulnerable
node_row "link-preview-js, fixed" 4.0.4 MIT linkPreviewFixed
py_row "datamodel-code-generator (GHSA-vx7x-vcc2-c44g)" 0.62.0 MIT datamodel_get_body dm-0.62.0
py_row "datamodel-code-generator, fixed" 0.63.0 MIT datamodel_get_body dm-0.63.0
