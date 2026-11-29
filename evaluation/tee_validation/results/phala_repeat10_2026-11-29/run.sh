#!/usr/bin/env bash
set -u
SP=${SP:?set SP to a working directory holding verifier-venv and trusted-measurements4.json}
C=$HOME/.config/deaddrop
EP=${EP:?set EP to the CVM endpoint}
R=$SP/repeat10
mkdir -p "$R"
cd "$(git rev-parse --show-toplevel)"
export PYTHONDONTWRITEBYTECODE=1
bench() {
  "$SP/verifier-venv/bin/python" validator/tee/benchmark.py "$EP" --mode tdx \
    --policy "$SP/trusted-measurements4.json" --recipient "$(cat "$C/recipient.txt")" \
    --token-file "$C/access_token" --bundle-dir "$R/bundles" "$@"
}
run() {  # case variant warmups
  echo "$(date -u +%T) start $1 $2"
  bench --case "$1" --variant "$2" --warmups "$3" --runs 10 >> "$R/$1.jsonl" 2>> "$R/errors.log" \
    || echo "$(date -u +%T) FAILED $1 $2"
}
run paper_asset_security exploit 1
run paper_asset_security benign 1
run paper_asset_security invalid_malformed 0
run paper_asset_security invalid_future_block 0
run paper_koth exploit 1
run paper_koth benign 1
run paper_koth invalid_revert 0
run paper_koth invalid_cheat 0
run paper_koth invalid_compile 0
run templedao_stax_access_control benign 1
run dfx_finance_reentrancy_guard benign 1
run euler_finance_collateral_floor benign 1
echo "$(date -u +%T) done"
