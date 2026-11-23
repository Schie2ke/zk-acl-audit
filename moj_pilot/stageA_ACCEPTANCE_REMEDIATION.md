# Stage A acceptance status

The source repository is available in `repo/` as a non-shallow clone. Its pinned HEAD is `59ef9fccefa072c5d6eb0fef3f1ea56188e600af`, with 23,284 reachable commits. Source acquisition is complete. The existing pilot is a limited scan and has not passed the requested full-history acceptance gate.

The read-only findings, source line references, preserved artifact hashes, and concrete omitted-input examples are in `stageA_acceptance_scope_audit.json`. This audit's `complete: true` means that the acceptance audit finished; its `full_stageA_acceptance_passed` and `stageB_full_requested_policy_accepted` fields are both `false`.

| Requirement | Existing artifact limitation | Required correction |
|---|---|---|
| Historical dependency scope | The scanner enumerates 76 module-path commits. A dependency-path superset contains 2,406 commits; the network JSON path alone has 1,533. The larger counts include irrelevant and formatting changes and are not asserted to be NACL semantic-change counts. | Enumerate the complete module, caller, and referenced-input history and retain a per-commit semantic/filter ledger. |
| Historical inputs | Selected replay calls use HEAD CIDRs and empty additional CIDR/VPC lists. | Read each environment JSON, caller expression, external-reference name, and module version at the replayed commit. Keep unresolved references explicit. |
| All environments | Seven scopes are hard-coded for historical replay. | Rank all fully reconstructible ingress environments by semantic revision count before selecting Stage B. |
| Zero silent drops | Exported output has aggregate HEAD counts and selected replay summaries. | Export each raw rule, its dynamic expansion or unresolved symbolic cardinality, source file, source line, expression, environment, direction, and commit. Retain legacy live-prefix-list cases. |
| Registered policy | Current policy bytes hash to `a63216297027f38d6d9689d858d2a1f66b5a06d6e9ccf10b50be01e7f4a20ad8`, while the original sidecar records `8e05a36006f6581af3b9b1baf0a1595884db7424960c0c2de0394800f9799819`. | Preserve both files and use the separately recovered original registration for the original requested scan. Do not rewrite the sidecar to conceal the discrepancy. |
| Stage B statement | Existing examples prove the RDP-only `Q=4` subset. | Treat these as a scoped supplementary result. The original primary policy includes SSH and RDP (`Q=8`); matching full-policy evidence must follow the corrected Stage A selection. |

## Original preregistration recovery

`preregistered_policy_original_recovered.json` is a separate, byte-exact reconstruction of the original policy definition from `circom/m5b_supplements/initialize_m5b.cjs` with its retained original registration timestamp. Its SHA-256 matches the independently retained original sidecar exactly. `stageA_policy_original_recovery.json` records this check. Neither the current policy nor the sidecar was replaced.

Reproduce the recovery and read-only audit from the project directory:

```powershell
node moj_pilot/recover_original_policy.cjs
$stageAAuditPython = '<HOST_USER_DIR>\AppData\Roaming\uv\python\cpython-3.12.11-windows-x86_64-none\python.exe'
(Get-Process -Id $PID).ProcessorAffinity = 85
& $stageAAuditPython moj_pilot/audit_stageA_scope.py
```

The original M4/M5 artifacts, existing scanner, existing Stage A/Stage B results, and proof directories were not modified by this acceptance audit. No proving or circuit compilation was initiated by the Stage A audit agent.
