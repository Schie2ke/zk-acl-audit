# M5B Reproduction Guide

All M5B experiments preserve `circom/m4_results/` and `circom/m5_validation_20261122/` unmodified and write exclusively to `circom/m5b_supplements/` and `moj_pilot/`.

Timed Groth16 commands use `ZKFW_WORKERS=4` and Windows CPU affinity mask `21760` (logical CPUs 8, 10, 12, 14 on i7-12800HX):

```powershell
# 1. M5-3 Controlled Inheritance Ablation (N=64, 11 steps, 5 architectures)
python ..\build_inheritance_ablation_trace.py
node run_m5b_inheritance_ablation.cjs --dry
$p = [System.Diagnostics.Process]::GetCurrentProcess(); $p.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'; $env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m5b_inheritance_ablation.cjs

# 2. M5-5 Security Boundary Evidence + Formal Production R1CS Unsatisfiability Upgrade
node --max-old-space-size=8192 run_m5b_security_evidence.cjs
node --max-old-space-size=8192 run_m5b_formal_r1cs_upgrade.cjs

# 3. M5-5 Single-Factor N=256, K_cov=12 Bridge Microbenchmark
node build_circuits.cjs --compile-only fw_full_pure_lookup_N256_Q2_b2_K12 fw_full_ckpt_lookup_N256_Q2_b2_K12
node --max-old-space-size=8192 setup_all_groth16.cjs fw_full_pure_lookup_N256_Q2_b2_K12 fw_full_ckpt_lookup_N256_Q2_b2_K12
node --max-old-space-size=8192 run_m5b_bridge_micro.cjs

# 4. M5-2 UK MoJ AWS NACL Historical IaC Pilot (Stage A + Capacity-Matched N=16 Stage B)
# (Repo cloned at HEAD 59ef9fccefa072c5d6eb0fef3f1ea56188e600af; preregistered_policy.json written prior to inspection)
python ..\moj_pilot\run_stageA_moj_audit.py
node build_circuits.cjs fw_full_pure_lookup_N16_Q4_b1_K4 fw_full_ckpt_lookup_N16_Q4_b1_K4 fw_delta_light_strong_N16_Q4_k4
node --max-old-space-size=8192 run_m5b_moj_stageB.cjs

# 5. Independent Verification of All 101 M5B Saved Groth16 Proofs & Signatures + Summary
node --max-old-space-size=8192 verify_m5b_evidence.cjs
python summarize_m5b.py
```

# 6. Tightened MoJ b=0 Control (N=16, Q=4, b=0, K_cov=4)
node build_circuits.cjs fw_full_pure_lookup_N16_Q4_b0_K4 fw_full_ckpt_lookup_N16_Q4_b0_K4
$p = [System.Diagnostics.Process]::GetCurrentProcess(); $p.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'; $env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m5b_moj_stageB_b0.cjs
node --max-old-space-size=8192 verify_m5b_evidence.cjs
python summarize_m5b.py
