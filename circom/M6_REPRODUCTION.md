# M6 Reproduction Guide: Conservative Safety-State Abstraction Spectrum

All M6 artifacts write exclusively to `circom/m6_spectrum/` without modifying `m4_results/`, `m5_validation_20261122/`, or `m5b_supplements/`.

```powershell
# 1. Build controlled N=256 high unlocked-risky-DENY churn trace
python ..\build_high_deny_churn_trace.py

# 2. Compile and Groth16 setup all 5 DELTA-Freeze circuits (all fit pot17)
node build_circuits.cjs fw_delta_light_freeze_N16_Q4_k4 fw_delta_light_freeze_N64_Q2_k4 fw_delta_cert_freeze_N64_Q2_k2_b2 fw_delta_light_freeze_N256_Q2_k4 fw_delta_cert_freeze_N256_Q2_k2_b2

# 3. Correctness & adversarial negative tests + dry-run routing check
node --max-old-space-size=8192 run_m6_correctness.cjs
node --max-old-space-size=8192 run_m6_spectrum.cjs --dry

# 4. Timed microbenchmarks + 7-suite 3-way Groth16 replays (fixed 4 workers, affinity 21760)
$p = [System.Diagnostics.Process]::GetCurrentProcess(); $p.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'; $env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m6_spectrum.cjs --micro --replays

# 5. Independently verify all 370 M6 saved proofs & Ed25519 snapshots + summarize
node --max-old-space-size=8192 verify_m6_evidence.cjs
python summarize_m6.py
```
