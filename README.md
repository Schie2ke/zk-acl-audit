# Incremental Zero-Knowledge Compliance Auditing for Ordered Stateless ACLs

This repository contains the complete Circom/Groth16 circuits, Protocol v2 verifier (policy-agnostic snapshots, stateless PRF salts, fail-closed/authorized-projection domain guard, liveness-safe full re-anchoring, and `Hybrid-FL` / `Adaptive-FL` anchor retention), reference models, synthetic traces, public cloud configuration replay scripts, and **3,392** independently verified proof artifacts across Batches I–IX accompanying the paper:

> **Incremental Zero-Knowledge Compliance Auditing of Ordered Stateless Access Control Lists**  
> *(有序无状态访问控制列表的增量零知识合规审计)*

## Overview

We formalize a **protection-set invariant** $J(C, S, P)$ that unifies two conservative incremental zero-knowledge auditing mechanisms for hidden, priority-ordered, first-match stateless ACLs:

- **Freeze (stateless policy-scoped freezing)**: Protects all prior `DENY` rules intersecting the forbidden traffic region $F(P)$ with zero auxiliary Merkle state.
- **Lock (authenticated selective per-slot locks)**: Maintains one authenticated protection bit per rule slot in a salted auxiliary Merkle tree ($R_{\mathrm{aux}}$), allowing unreferenced `DENY` rules intersecting $F(P)$ to be weakened or retired incrementally.
- **Hybrid-FL & Adaptive-FL (zero-new-circuit composition)**: Runs zero-auxiliary-state `Freeze-Light` on `Checkpoint/Lock` anchors while retaining $R_{\mathrm{aux}}$ unchanged (`Hybrid-FL`), and lazily upgrades from `Freeze` to `Hybrid-FL` on small-batch intersecting-`DENY` fallbacks (`Adaptive-FL`, $\theta_{\mathrm{up}}=2, W_{\mathrm{cool}}=12$).

Both mechanisms are paired with **monotone `ALLOW` inheritance**, **final-root bounded coverage certificates**, and **verifier predecessor-anchor type checks**.

## Repository Layout

| Path | Description |
| :--- | :--- |
| `verify_all.py` | Primary verification entry script (SHA-256 manifest, 33 circuit digests, 3,392 proofs across Batches I–IX, `Freeze-Proj`, and default cryptographic verification) |
| `verify_freeze_proj.py` | Deterministic counterfactual verifier for Policy-Projected Freeze (`Freeze-Proj`), `0/12` ALLOW-overlap audit, and UK MoJ 8-commit deduplication |
| `circom/protocol_v2.cjs` | Protocol v2 implementation: policy-agnostic Ed25519 snapshot envelope (`ts`, fail-closed/authorized-projection `unprojected_allow_count`), stateless HMAC-SHA256 PRF salt derivation, CSPRNG 252-bit salts, liveness-safe `ver > anchor.ver` full re-anchoring, and `advanceAnchorV2` (`Hybrid-FL` aux retention) |
| `circom/circuits/` & `circom/circuits_n128/` | All 45 Circom 2.2.3 production circuit sources (39 base + 6 compact `N=128` wrappers) |
| `circom/circomlib/` | Vendored `circomlib` templates |
| `circom/build/` & `circom/m8_n128_sensitivity/vks/` | All 33 Groth16 `verification_key.json` files (anchored in `PRODUCTION_R1CS_VK_DIGESTS.json`) |
| `circom/*.cjs`, `circom/*.py` | Proving/routing engines (`Freeze`, `Lock`, `Hybrid-FL`, `Adaptive-FL`), R1CS negative tests, and 9 batch cryptographic verifiers |
| `circom/m4_results/` ... `circom/m11_overlap/` | Raw logs and all **3,392** stored Groth16 proofs + Ed25519 snapshot signatures across Batches I–IX |
| `moj_pilot/` | Scoped UK Ministry of Justice public AWS NACL offline replay scripts, filtering ledger (`76 -> 11`), and `b=0/1` proofs |
| `real_trace_pilot_v2/` | Preregistered screening protocol, pinned commits, and exclusion ledger for 4 public infrastructure repositories (`0/4`) |
| `models.py`, `exact_oracle.py`, `certificate.py`, `state_machine.py`, `trace_*.json` | Offline Python reference model, lock-management stress sweep, and synthetic traces (`N=64, 128, 256`) |
| `paper_scripts/` | Deterministic table/figure generator (`generate_figures_tables.py`) and 50-file source SHA-256 receipt (`data_receipt.json`) |

## Quick Verification (Recommended Order)

Always run manifest and cryptographic checks **before** regenerating figures/tables (so newly generated files in `paper_scripts/generated/` do not trigger `verify_all.py`'s strict unlisted-file check):

### 1. Verify the archived results

Install the pinned runtime dependencies and run the default entry point. It checks
the SHA-256 manifest, circuit digests, deterministic metrics, all 3,392 Groth16
proofs and their Ed25519 snapshot signatures.

```bash
npm install --omit=dev
python verify_all.py
```

The optional --offline flag checks integrity and deterministic metrics without
running cryptographic verification. The existing --crypto flag also remains
accepted.

### 2. Rebuild circuits and regenerate proofs

Follow the isolated build commands below, provide the corresponding Powers-of-Tau
parameters and generate circuit-specific proving keys. The archive verifier uses
stored proofs and verification keys. Recompilation and proof generation are
separate operations.

For the overlap batch, set ZKFW_BUILD_N128 to the rebuilt compact circuit
directory and ZKFW_OVERLAP_OUT to a fresh output directory containing the
archived overlap trace, then run node circom/m11_overlap/run_overlap_groth16.cjs.
The archived historical timings are in overlap_experiment_summary.json.
replay_summary.json records the new archival run, whose proofs retain their
complete signed envelopes. See circom/m11_overlap/PROVENANCE.json.

### 3. Deterministic Table & Figure Regeneration (Optional, Python 3 + matplotlib)

```bash
python paper_scripts/generate_figures_tables.py --project .
```

## Benchmark keys and timing

This revision verifies nine experiment batches. All 33 benchmark verification keys were exported from the initial Groth16 setup with zero circuit-specific phase-two contributions. They are for reproducing research measurements. The soundness claim for deployment assumes a completed and independently verified ceremony for each circuit.

For Batches V and VI, the inclusive time counts updates and the initial proof, including witness calculation, proving and verification. Construction of the initial circuit input (including the Lock tree) precedes that timer. Fresh paired benchmark runs record this preparation separately as `bootstrap.input_construction_ms`. Historical logs contain no measurement for that field. Signing, disk writes and asset loading are outside the reported timing.

## Rebuilding circuits

Install the pinned build dependencies with `npm install --include=dev`. The builds use circom2 0.2.23 (Circom 2.2.3), circomlib 2.0.5 and snarkjs 0.7.5. For example:

```bash
node circom/build_circuits.cjs --compile-only fw_delta_light_freeze_N64_Q2_k4
node circom/build_setup_n128.cjs --compile-only fw_delta_light_freeze_N128_Q2_k4
```

Each command prints the path to a fresh rebuild workspace. The generated files are under its `circom/build/` or `circom/build_n128/` directory. Compare the new R1CS bytes to the digests in `PRODUCTION_R1CS_VK_DIGESTS.json`. For research setup, provide the appropriate Powers-of-Tau inputs and omit `--compile-only`; the original repository retains its archived keys. For the base builder's separate setup step, run the copy of `circom/setup_all_groth16.cjs` in the printed workspace after compilation.

See `README_REVIEW.md` for archival provenance and verification instructions.
