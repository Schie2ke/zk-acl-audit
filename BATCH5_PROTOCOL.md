# Batch V Execution Protocol: External Validity & Adoption Boundary Validation

This specification aligns 1-to-1 with **Section 7.6 & Appendix B** of the manuscript (`paper_jisa_zh/`) and maps every requirement directly onto the local workspace (`<ARTIFACT_ROOT>\`).

---

## 0. Hard Invariants & Read-Only Sealed Boundaries

**DO NOT MODIFY OR OVERWRITE** any existing sealed batch or hash-locked file:

- **Read-only directories**:
  - `circom/m4_results/` (Batch I, 312 proofs)
  - `circom/m5_validation_20261122/` (Batch II, 708 proofs)
  - `circom/m5b_supplements/` (Batch III, 131 proofs)
  - `circom/m6_spectrum/` (Batch IV, 370 proofs)
  - `moj_pilot/` (UK MoJ Stage A/B sealed archive)
  - `circom/build/` (27 compiled circuits, `verification_key.json`, `.r1cs`, `.zkey`)
  - `review_artifact_v1.0-anon/` and `zk_acl_audit_artifact_v1.0-anon.zip` (sealed v1.0-anon archive corresponding to Batches I–IV)
- **Hash-locked source files** (checked byte-for-byte by `circom/verify_m5_validation.cjs` against `m5_validation_20261122/manifest.json`):
  1. `circom/fw_zk_engine.cjs`
  2. `circom/fw_m4_measure.cjs`
  3. `circom/run_m5_validation.cjs`
  4. `circom/verify_m5_validation.cjs`
  5. `circom/summarize_m5_validation.cjs`
  6. `trace_N64_Q2.json`
  7. `trace_N256_Q2.json`
- **All new outputs MUST go strictly into new directories**:
  - `real_trace_pilot_v2/` (for **E1**)
  - `circom/m7_adoption_validation/` (for **E2** and **E3**)
- **No cross-batch timing pooling**: Batch V timings are reported in their own tables and never pooled with Batches I–IV.

### Local Runtime Environment

- **Node.js**: `v24.21.0`
- **Node dependencies**: `ZKFW_NODE_MODULES` defaults in `fw_zk_engine.cjs` / `fw_m4_measure.cjs` to `../../issuer-hiding-recruitment/node_modules` (`snarkjs 0.7.5`, `circomlibjs 0.1.7`, `ffjavascript 0.2.63`).
- **Python**: `python` (reference model in workspace root: `models.py`, `exact_oracle.py`, `certificate.py`, `state_machine.py`).
- **Fixed host parameters for all Groth16 benchmarks (E2 / E1-B)**:
  - `ZKFW_WORKERS=4` (same `os.cpus = () => realCpus.slice(0, 4)` override as `run_m5_validation.cjs` & `run_m6_spectrum.cjs`)
  - CPU affinity mask `21760` (`ZKFW_AFFINITY=21760`, set via PowerShell `ProcessorAffinity = 21760` when spawning Node).

---

## 1. Experiment E1: Larger-Scale Public Priority-Ordered Policy Histories (`real_trace_pilot_v2/`)

Matches **Appendix B.1**.

### 1.1 Pre-Registration First (Before Computing Any Routing Statistics)
Before inspecting or computing any Freeze/Lock routing statistics, create and hash-lock:
- `real_trace_pilot_v2/preregistered_protocol.json` + `real_trace_pilot_v2/preregistered_protocol.sha256`

Required fields & rules:
1. **Candidate order & inclusion criteria (no cherry-picking)**:
   - Prioritize real public repositories with operational Git history of **GCP VPC Firewall Rules** (Terraform/YAML) or **Calico `GlobalNetworkPolicy`/`NetworkPolicy`** whose native priority, ordering, and `ALLOW`/`DENY` actions faithfully reduce (preserving match order) to single-table first-match semantics on the declared scope and direction. Other priority-ordered firewall repos (e.g., `iptables`/`nftables`/pfSense/OPNsense) follow the exact same screening gate.
   - Minimum thresholds:
     - $\ge 30$ commits along the declared configuration module path entering screening;
     - At least one table at the pinned snapshot with $\ge 24$ effective rules (crossing $N=16$ into $N \in \{32, 64, 128, 256\}$) and containing both `ALLOW` and `DENY` rules.
   - Select the first 1–2 qualifying repositories in a fixed pre-declared candidate queue (never select by routing outcome). Record a complete screening ledger (`screening_ledger.json`) even for rejected candidates (and if zero candidates qualify, report the full ledger and reasons honestly).
2. **Explicit semantic projection & unsupported-feature ledger**:
   - Document per feature how `target_tags`, `service_accounts`, policy tiers/hierarchies, stateful tracking, implicit default actions, tie-breakers on equal priority (native platform rule), and external variables are resolved, scoped, or excluded. Never silently drop fields.
   - Restrict evaluation to faithfully mapped static IPv4 TCP/UDP projections.
3. **Pre-registered policy boxes**:
   - Primary policy: **TCP 3389 (RDP)** with 4 non-RFC 1918 IPv4 source complement boxes ($Q = 4$, identical to `moj_pilot/preregistered_policy.json`).
   - Optional secondary comparisons (e.g., TCP 22 SSH, TCP 3306/5432 DB): each registered as a separate independent 4-box policy. Never reverse-engineer policies from observed DENY rules.
4. **Exact commit accounting identity** (per table & direction, chronological order):
   $$\text{total\_commits} = \text{parse\_or\_unsupported} + \text{no\_semantic\_change} + \text{unsafe\_rejected} + \text{initial\_safe\_ckpt} + \text{subsequent\_safe\_updates}$$
   - Split `subsequent_safe_updates` into `normal_updates` and `recovery_checkpoints`.
   - Across any unsafe or unparsable gap, re-admission MUST go through a FULL checkpoint (never prove an incremental delta directly across an unsafe/unparsable gap).

### 1.2 Stage E1-A (Offline Exact Oracle + Freeze vs. Lock Audit)
- Script: `real_trace_pilot_v2/run_e1_stageA_audit.py` (reusing workspace root `models.py`, `exact_oracle.py`, `certificate.py`, `state_machine.py`).
- Output: `real_trace_pilot_v2/stageA_routing_audit.json`.
- Required metrics per table/history:
  - Effective rule count, minimal power-of-two capacity $N = 2^d$, priority-shadowing prevalence, per-step edit batch size $k$, peak risky instances $K_{\mathrm{cov}}$;
  - Exact covering depth: report minimal $b$ ONLY when all shallower depths were exhaustively ruled out and a certificate was found; report solver budget timeouts separately;
  - Route counts `(Light, Cert, Full)` for **Pure Full**, **Freeze**, and **Lock (`lock_reuse_first`)**;
  - Explicitly distinguish: (a) Cert triggers from new/expanded risky `ALLOW`, (b) monotonic `ALLOW` inheritance hits, (c) `Freeze-Full -> Lock-Light` transitions caused by weakening/deleting unlocked risky `DENY`.

### 1.3 Stage E1-B (Real Groth16 Replay if Compatible)
- If any pre-registered real subsequence matches already-compiled circuit capacities in `circom/build/` ($N \in \{16, 64, 256\}$, $Q \in \{2, 4\}$, $b \le 2$, $K_{\mathrm{cov}}$ within compiled bounds), run a same-session Groth16 replay (`Pure` vs. `Freeze` vs. `Lock`) into `real_trace_pilot_v2/stageB_groth16/` with an independent cryptographic verifier.
- If no existing circuit capacity matches, keep E1-A offline routing results and label any cost projection explicitly as analytical model estimation (do NOT fabricate or extrapolate uncompiled circuit timings as measured Groth16 runs).

---

## 2. Experiment E2: 3-Round Latin-Square Paired Freeze vs. Lock Reversal (`circom/m7_adoption_validation/`)

Matches **Appendix B.2**. Zero circuit recompilation needed — reuses compiled circuits in `circom/build/`.

### 2.1 Traces & Circuits (Matching Batch IV Bit-for-Bit)

| Workload ID | Trace File (read-only) | $N$ | Updates (+1 boot) | Pure / Ckpt Circuits | Freeze Circuits | Lock Circuits |
| :--- | :--- | :---: | :---: | :--- | :--- | :--- |
| `synth_64` | `trace_N64_Q2.json` | 64 | 34 (35 proofs) | `fw_full_pure_lookup_N64_Q2_b2_K12` / `fw_full_ckpt_lookup_N64_Q2_b2_K12` | `fw_delta_light_freeze_N64_Q2_k4`, `fw_delta_cert_freeze_N64_Q2_k2_b2` | `fw_delta_light_strong_N64_Q2_k4`, `fw_delta_cert_N64_Q2_k2_b2` |
| `synth_256` | `trace_N256_Q2.json` | 256 | 31 (32 proofs) | `fw_full_pure_lookup_N256_Q2_b2_K28` / `fw_full_ckpt_lookup_N256_Q2_b2_K28` | `fw_delta_light_freeze_N256_Q2_k4`, `fw_delta_cert_freeze_N256_Q2_k2_b2` | `fw_delta_light_strong_N256_Q2_k4`, `fw_delta_cert_N256_Q2_k2_b2` |
| `synth_256_high_deny_churn` | `trace_N256_high_deny_churn.json` | 256 | 32 (33 proofs) | `fw_full_pure_lookup_N256_Q2_b2_K28` / `fw_full_ckpt_lookup_N256_Q2_b2_K28` | `fw_delta_light_freeze_N256_Q2_k4`, `fw_delta_cert_freeze_N256_Q2_k2_b2` | `fw_delta_light_strong_N256_Q2_k4`, `fw_delta_cert_N256_Q2_k2_b2` |

### 2.2 Cyclic Latin-Square Schedule & Pairing Controls
For each of the 3 workloads, execute 3 rounds with cyclic rotation:
- **Round 1**: `pure_full -> delta_freeze -> delta_lock`
- **Round 2**: `delta_freeze -> delta_lock -> pure_full`
- **Round 3**: `delta_lock -> pure_full -> delta_freeze`

Strict within-round pairing:
- Within each `(workload, round)`, all 3 architectures share the exact same rule ordering, initial & per-step configuration opening salts, complete configuration root sequence $R_{\mathrm{cfg}, 0 \dots T}$, and policy hash $h_P$ (use distinct deterministic seed per `(workload, round)`).
- Record per-step fine-grained timings separately: `prep_ms`, `envelope_ms`, `witness_ms`, `prove_ms`, `verify_ms`, `total_ms` (verify `|sum(parts) - total_ms| < 1e-6`), plus `actual_workers === 4` and `affinity_mask`.
- Total runs: $3 \times 3 \times 3 = 27$ run files (`circom/m7_adoption_validation/runs/*.json`).
- Total proofs: $3 \times 3 \times (35 + 32 + 33) = 900$ distinct signed proof JSON files (`circom/m7_adoption_validation/proofs/*.json`).

### 2.3 Scripts & Mandatory Verification Gate
- **Runner**: `circom/run_m7_paired_reversal.cjs` (support `--dry` flag to validate routing, pairing, and `14 -> 2` counts before proving).
- **Independent Verifier**: `circom/verify_m7_paired.cjs` outputting `circom/m7_adoption_validation/verification.json`. Must assert:
  1. All 27 runs complete; all **900/900** Groth16 proofs & Ed25519 snapshot signatures verify cryptographically against `circom/build/<circuit>/verification_key.json` (`0` unreferenced proof files);
  2. Within every `(workload, round)`, `initial_cfg_root` and every `new_cfg_root` match identically across `pure_full`, `delta_freeze`, and `delta_lock`;
  3. Exact Eq. (6) joint-routing cost-ledger residual $|\text{residual}| < 10^{-6}\,\text{s}$ in every round of every workload;
  4. Deterministic route counts match Batch IV across all 3 rounds (in particular, `synth_256_high_deny_churn` = `14` Freeze fulls vs. `2` Lock fulls in all 3 rounds; if any mismatch occurs, emit full diagnostics);
  5. SHA-256 check confirming all 7 M5 hash-locked files and sealed directories are untouched.
- **Summary**: `circom/summarize_m7.py` outputting `circom/m7_adoption_validation/m7_summary.json` with per-round raw update & with-bootstrap timings, per-round paired ratios, 3-round medians and `[min, max]` ranges (noting exact two-sided sign test minimum $p = 0.25$ for $n=3$ pairs — descriptive paired replication, no statistical significance claim).

---

## 3. Experiment E3: Same-Host Trusted Signer Baseline & Conditional Selection Boundary (`circom/m7_adoption_validation/`)

Matches **Appendix B.3**.

### 3.1 Trusted Parameterized Signer Microbenchmark
- **Script**: `circom/run_m7_baseline_comparison.cjs`
- **Output**: `circom/m7_adoption_validation/trusted_signer_baseline.json`
- **Protocol**:
  - Same host (`Intel Core i7-12800HX`, Node.js 24.21.0), same canonical ACL fixtures and policies at $N \in \{16, 64, 256\}$ (using UK MoJ $N=16, Q=4$ snapshot + `trace_N64_Q2.json` + `trace_N256_Q2.json`).
  - **1 excluded warmup + 50 timed iterations** per scale:
    1. **Issuance latency** (median & P95): exact first-match plaintext policy evaluation $\operatorname{Check}(C, P)$ + `SHA-256(canonical_C)` + `Ed25519.sign(domain, scope, ver, H(C), H(P), verdict)`;
    2. **Verification latency** (median & P95): standalone `Ed25519.verify` of the signed attestation;
    3. **Artifact & message sizes** (exact byte counts in **both** documented compact binary format and UTF-8 JSON format):
       - Canonical plaintext ACL table ($N=16, 64, 256$);
       - Trusted-signer attestation payload (signature + metadata);
       - Single Groth16 proof + public signals + Ed25519 signed snapshot envelope (for Pure, Ckpt, Light-Freeze, Cert-Freeze, Light-Lock, Cert-Lock);
       - Explicitly list reusable public assets (`pk_exp`, `verification_key.json`) vs. per-update transmitted bytes.

### 3.2 Eq. (7) Conditional Selection Boundary Analysis
- **Script**: integrated into `circom/summarize_m7.py` -> `circom/m7_adoption_validation/selection_boundary.json`.
- **Formula (exact match to Appendix B.3)**:
  From each round of E2, extract paired per-route representative step cost differences $d_a = \bar{\tau}_{\mathrm{Lock}, a} - \bar{\tau}_{\mathrm{Freeze}, a}$ ($a \in \{L, C, F\}$), per-step `Freeze-Full -> Lock-Light` saving $g = \bar{\tau}_{\mathrm{Freeze}, F} - \bar{\tau}_{\mathrm{Lock}, L}$, and bootstrap delta $\Delta I = I_{\mathrm{Lock}} - I_{\mathrm{Freeze}}$, then take the **median across the 3 rounds** separately for `synth_64`, `synth_256`, and `synth_256_high_deny_churn`.
  For $T \in \{10, 30, 100\}$ and a grid of $(c, f)$ (paired Cert fraction and paired Full fraction), compute the minimal integer-compatible $r \in [0, 1 - c - f]$ satisfying:
  $$r(g + d_L) > \frac{\Delta I}{T} + (1 - c - f)d_L + c\,d_C + f\,d_F, \qquad 0 \le r \le 1 - c - f.$$
  Explicitly flag infeasible cells ($r_{\min} > 1 - c - f$) and missing paired-bucket samples (e.g., if a workload has no paired $F \to F$ or $C \to C$ sample). Note that non-listed cross-route buckets must be accounted via Eq. (6) and that boundaries are prototype- and hardware-specific selection references, not universal constants.

---

## 4. Final Deliverables Checklist Before Paper Integration

1. `real_trace_pilot_v2/preregistered_protocol.json` + `.sha256` + `screening_ledger.json` + `stageA_routing_audit.json` (and `stageB_groth16/` if circuit-compatible).
2. `circom/m7_adoption_validation/manifest.json`, `runs/*.json` (27 files), `proofs/*.json` (900 files).
3. `circom/m7_adoption_validation/verification.json` (`complete: true`, 900/900 verified, 0 unreferenced proofs, 0 root mismatches, `< 1e-6 s` ledger residuals, M5 hash-lock intact).
4. `circom/m7_adoption_validation/trusted_signer_baseline.json`, `m7_summary.json`, `selection_boundary.json`.
5. Once verified, integrate Batch V results into `paper_jisa_zh/` (replacing the unexecuted placeholders in Section 7.6 & Appendix B), regenerate figures/tables, and upgrade the anonymous review package from `v1.0-anon` to `v1.1-anon`.
