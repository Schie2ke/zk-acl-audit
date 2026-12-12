# Incremental Zero-Knowledge Compliance Auditing for Ordered Stateless Access Control Lists

This repository provides the Circom/Groth16 implementation, the Protocol v2 verifier, reference models and experiment records for the paper. The nine baseline batches contain **3,392 proof records**. The [experiment archive](experiments/README.md) contains **7,102 more** from the replacement, capacity, 100-step and UK Ministry of Justice (MoJ) studies.

## Reproduce the paper results

From the repository root, use Python 3.12 with its standard library. These commands run offline.

```sh
python -X utf8 verify_all.py --offline
python -X utf8 experiments/verify_evidence.py
python -X utf8 experiments/moj/paper_tables.py
```

The first command checks the repository manifest and baseline metrics. The second verifies the two archive parts, counts the four sets of proof records and checks the reported MoJ tables. The third prints Table 11 and Tables S10–S13 from the individual step logs. See the [experiment guide](experiments/README.md) to restore `ACL_Audit_Evidence.zip`, verify stored proofs or rerun the benchmarks. The manuscript's [reference commit](https://github.com/Schie2ke/zk-acl-audit/tree/59879b884039bdb88bdec31fa6e75817ca01e121) pins the original circuit and protocol code.

## Overview

We formalize a **protected-set invariant** $J(C, S, P)$ that unifies two conservative incremental zero-knowledge auditing mechanisms for hidden, priority-ordered, first-match stateless ACLs:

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
| [Single-leaf replacement](circom/m12_replacement/README.md) | REPLACE-1 circuit, correctness tests, and replay scripts for comparing Freeze, Freeze-Replace, and Lock. The [experiment archive](experiments/README.md) includes 594 proof records and the corresponding verification keys. |
| [Experiment code and evidence](experiments/README.md) | Capacity sweep, 100-step histories, 32-slot MoJ replays, paired comparisons, archived proofs and verification keys |
| `moj_pilot/` | Scoped UK Ministry of Justice public AWS NACL offline replay scripts, filtering ledger (`76 -> 11`), and `b=0/1` proofs |
| `real_trace_pilot_v2/` | Preregistered screening protocol, pinned commits, and exclusion ledger for 4 public infrastructure repositories (`0/4`) |
| `models.py`, `exact_oracle.py`, `certificate.py`, `state_machine.py`, `trace_*.json` | Offline Python reference model, lock-management stress sweep, and synthetic traces (`N=64, 128, 256`) |
| `paper_scripts/` | Deterministic table/figure generator (`generate_figures_tables.py`) and 50-file source SHA-256 receipt (`data_receipt.json`) |

## Reproduction environment

| Component | Version or setting |
| --- | --- |
| Original paired timings | Windows 11, Intel Core i7-12800HX, 32 GiB RAM, four Groth16 threads, Windows affinity mask 21760 |
| Node.js | 24.21.0 for the registered timings |
| JavaScript packages | Install with `npm ci`. The root lockfile pins the dependency tree, including snarkjs 0.7.5, circomlibjs 0.1.7 and ffjavascript 0.2.63 |
| Circuit build | circom2 0.2.23 (Circom 2.2.3), circomlib 2.0.5, optimization `--O2` |
| Python | CPython 3.12 (tested with 3.12.14). Archive verification uses the standard library. Optional plotting dependencies are in `requirements.txt` |

Run the commands below from the repository root. Fixed test keys and seeded inputs are benchmark fixtures.

## Baseline verification and replay

Always run manifest and cryptographic checks **before** regenerating figures/tables (so newly generated files in `paper_scripts/generated/` do not trigger `verify_all.py`'s strict unlisted-file check):

### 1. Verify the archived results

Install the pinned runtime dependencies and run the default entry point. It checks
the SHA-256 manifest, circuit digests, deterministic metrics, all 3,392 Groth16
proofs and their Ed25519 snapshot signatures.

```bash
npm ci --omit=dev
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

### Table 5 paired replays (Batches V and VI)

A routing-only replay needs the runtime npm dependencies. It reconstructs the three Batch V traces over three rounds and checks all 27 routes and configuration-root chains against the archive.

```sh
node circom/run_m7_paired_reversal.cjs --dry --out ../acl-v-routing
```

Each invocation creates a fresh result directory outside the checkout. The parent must exist and the result directory must be new. Omitting `--out` uses a unique temporary directory and prints its path. Portable mode records the actual host, uses up to four available CPU threads and leaves CPU affinity unmanaged. For a comparison on the registered host, add `--historical-host`, use Node 24.21.0 on the original Windows CPU and launch the node process with actual affinity mask 21760. This mode checks the machine and requires the original verification keys for proving.

To generate fresh proofs, pass a build directory containing one subdirectory per circuit with its R1CS, WASM, proving key and verification key. These large binaries are generated separately. The smoke test uses only `fw_full_pure_lookup_N64_Q2_b2_K12` and proves the initialization and first update of the original N=64 FULL-PURE run. The complete runs produce 900 and 297 new proofs respectively.

```sh
node --max-old-space-size=8192 circom/run_m7_paired_reversal.cjs --smoke --build ../base-build --out ../acl-v-smoke
node --max-old-space-size=8192 circom/run_m7_paired_reversal.cjs --replays --build ../base-build --out ../acl-v-results
node --max-old-space-size=8192 circom/run_m8_n128_paired.cjs --replays --build ../compact-build --out ../acl-vi-results
```

Use `--preflight` in place of `--replays` to validate all required assets without running the full schedule. The runner hashes each R1CS, WASM and key, checks the R1CS against the published digest, and copies the actual verification keys to the new output. Portable runs may use newly generated benchmark keys. Their manifests record whether each key matches the archived key. Proof generation verifies the resulting proofs and signatures. In each complete run, the recorded routes and roots must match those of the source trace.

The original Batch V registration remains in `circom/m7_adoption_validation/manifest.json`. The release hashes are in `ARTIFACT_MANIFEST.json`. The `batch_v_sources` and `paired_replay_release` entries in `ARCHIVE_PROVENANCE.json` map the registered digests to this release and explain the three pre-existing differences. New runs check this mapping before using the current source. Published measurements remain accessible to `verify_all.py`.

Individual legacy drivers that retain their historical dependency paths can be launched with `node --require ./circom/project_dependencies.cjs <driver>`. The supported override `ZKFW_NODE_MODULES` selects an alternative dependency installation.

### 3. Regenerate the earlier Chinese manuscript's tables and figures

The bundled plotting script produces 13 tables and 7 figures from the recorded JSON. Use a Python environment outside the checkout. Install a supported Chinese font or pass its path with `--font`.

```bash
python -m pip install -r requirements.txt
python paper_scripts/generate_figures_tables.py --project .
```

## Benchmark keys and timing

`verify_all.py` verifies the nine baseline batches. All 33 benchmark verification keys were exported from the initial Groth16 setup with zero circuit-specific phase-two contributions. They are for reproducing research measurements. The soundness claim for deployment assumes a completed and independently verified ceremony for each circuit.

For Batches V and VI, the inclusive time counts updates and the initial proof, including witness calculation, proving and verification. Construction of the initial circuit input (including the Lock tree) precedes that timer. Fresh paired benchmark runs record this preparation separately as `bootstrap.input_construction_ms`. Historical logs contain no measurement for that field. Signing, disk writes and asset loading are outside the reported timing.

## Rebuilding circuits

Install the pinned build dependencies with `npm ci --include=dev`. The builds use circom2 0.2.23 (Circom 2.2.3), circomlib 2.0.5 and snarkjs 0.7.5. For example:

```bash
node circom/build_circuits.cjs --compile-only fw_delta_light_freeze_N64_Q2_k4
node circom/build_setup_n128.cjs --compile-only fw_delta_light_freeze_N128_Q2_k4
```

Each command prints the path to a fresh rebuild workspace. The generated files are under its `circom/build/` or `circom/build_n128/` directory. Compare the new R1CS bytes to the digests in `PRODUCTION_R1CS_VK_DIGESTS.json`. For research setup, provide the appropriate Powers-of-Tau inputs and omit `--compile-only`; the original repository retains its archived keys. For the base builder's separate setup step, run the copy of `circom/setup_all_groth16.cjs` in the printed workspace after compilation.

For a complete Batch V build, the circuit names are the keys of `verification_keys` in the registered Batch V manifest. In PowerShell, compile them together so they share one build workspace:

```powershell
$registered = Get-Content -Raw circom/m7_adoption_validation/manifest.json | ConvertFrom-Json
$circuits = $registered.verification_keys.PSObject.Properties.Name
node circom/build_circuits.cjs --compile-only @circuits
```

In the printed workspace, run `node circom/setup_all_groth16.cjs` with the required research Powers-of-Tau inputs. Pass its `circom/build` directory to the Batch V runner. The Batch VI builder `node circom/build_setup_n128.cjs` compiles and sets up all six compact circuits by default. Pass its printed workspace's `circom/build_n128` directory to the Batch VI runner. See the scripts for the `ZKFW_PTAU17` through `ZKFW_PTAU20` parameter paths.

See `README_REVIEW.md` for archival provenance and verification instructions.
