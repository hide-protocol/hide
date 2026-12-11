<#
HIDE land gate - the command `agentq land` runs before it merges this repository.

It mirrors the first and central step of `.husky/pre-push`: the workspace suite with
all features, which is where the format and the frozen vectors are exercised. The
desktop crate and the cross-surface conformance need extra builds (WASM and the Node
SDK) that a land slot does not carry; CI runs those.

Set HIDE_SKIP_PUSH_CHECKS=1 to skip, the same escape the hook documents for a
documentation-only push.

Declared in `bin/agentq-config.json` as landGate.hide. Exit non-zero to block the land.
#>
$ErrorActionPreference = 'Continue'
Set-Location (git rev-parse --show-toplevel)

if ($env:HIDE_SKIP_PUSH_CHECKS -eq '1') {
  Write-Host 'land_gate: skipped by HIDE_SKIP_PUSH_CHECKS'
  exit 0
}

Write-Host 'land_gate: cargo test --workspace --all-features'
& cargo test --workspace --all-features
if ($LASTEXITCODE -ne 0) {
  [Console]::Error.WriteLine('land_gate: workspace tests failed')
  exit 1
}

Write-Host 'land_gate: OK'
exit 0
