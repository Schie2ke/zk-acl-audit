# Anonymous Review Artifact Package: `zk-acl-audit-artifact` (`v1.2-anon`)

This self-contained, double-blind artifact package accompanies the manuscript:
*Incremental Zero-Knowledge Compliance Auditing for Committed Priority-Ordered Stateless Access Control Lists*.

## 1. Directory Structure

| Path | Contents |
| :--- | :--- |
| `verify_all.py` | **Primary entry script**: checks SHA-256 manifest, double-blind anonymity, 33 production R1CS/VK digests, 2,718-proof inventory, paper-number reconciliation, and (with `--crypto`) full Groth16 + Ed25519 cryptographic re-verification |
| `ARTIFACT_MANIFEST.json` | Complete SHA-256 manifest of all bundled files |
| `PRODUCTION_R1CS_VK_DIGESTS.json` | Exact SHA-256 digests and constraint metadata for all 33 production `--O2` `.r1cs` binaries and `verification_key.json` files |
| `package.json` | Exact Node.js dependencies (`snarkjs 0.7.5`, `circomlibjs 0.1.7`, `ffjavascript 0.2.63`) |
| `circom/circuits/` | All 39 Circom 2.2.3 circuit source files (`fw_common.circom`, Full-Pure/Ckpt lookup & Merkle, Light/Cert Lock & Freeze) |
| `circom/circomlib/` | Vendored `circomlib` templates (`comparators.circom`, `poseidon.circom`, `bitify.circom`, `gates.circom`, etc.) |
| `circom/build/<circuit>/verification_key.json` | 27 original Groth16 verification keys (93.7 KiB; 6 additional N=128 VKs are in `circom/m8_n128_sensitivity/vks/`) for standalone cryptographic verification |
| `circom/*.cjs`, `circom/*.py` | Protocol verifier, witness generator, Freeze/Lock engines, negative R1CS tests, and 6 batch cryptographic verifier scripts (`verify_m4_evidence.cjs`, `verify_m5_validation.cjs`, `verify_m5b_evidence.cjs`, `verify_m6_evidence.cjs`, `verify_m7_paired.cjs`, `verify_m8_n128.cjs`) |
| `circom/m4_results/` | Batch I raw logs, microbenchmarks & 312 on-disk Groth16 proofs |
| `circom/m5_validation_20261122/` | Batch II 3-round paired replay logs, manifest & 708 on-disk Groth16 proofs |
| `circom/m5b_supplements/` | Batch III inheritance ablation, N=256 K=12 bridge, 23-case negative matrix, production `--O2` R1CS malicious-assignment check & proofs |
| `circom/m6_spectrum/` | Batch IV Freeze vs. Lock same-session comparison logs, exact cost ledger & 370 on-disk Groth16 proofs |
| `moj_pilot/` | Scoped UK MoJ public NACL audit scripts, preregistered policy, scope-audit logs, 76->11 filtering ledger & Stage B (`b=1` and tightened `b=0`) Groth16 proofs |
| `models.py`, `exact_oracle.py`, `certificate.py`, `state_machine.py`, `run_suite4c_stress.py`, `trace_*.json` | Offline Python reference model, lock-management stress sweep, and synthetic traces |
| `circom/m7_adoption_validation/` | Batch V: 27 paired runs, 900 signed proofs, trusted signer, and decision-boundary results |
| `real_trace_pilot_v2/` | Preregistration, pinned commits, exclusion ledger and offline screening scripts; source mirrors excluded |
| `ARCHIVE_PROVENANCE.json` | Original and archived digests for portable source projections, plus the build-host freeze check |
| `circom/m8_n128_sensitivity/` | Batch VI (N=128 compact-capacity sensitivity): 9 paired runs, 297 signed proofs, and 6 VKs |
| `circom/circuits_n128/` | 6 Circom wrappers instantiating the exact production templates at d=7 (N=128) |
| `verify_freeze_proj.py` | Deterministic counterfactual verifier for Policy-Projected Freeze (Freeze-Proj), ALLOW-overlap, and MoJ commit dedup |
| `paper_scripts/` | Deterministic table/figure generator (`generate_figures_tables.py`) and 50-file source SHA-256 receipt (`data_receipt.json`) |

## 2. Quick Verification (Offline, Python 3 Standard Library Only, ~2 seconds)

```bash
python verify_all.py
```

Checks:
1. SHA-256 integrity of every bundled file against `ARTIFACT_MANIFEST.json`, plus zero host-path / identity leaks.
2. Live SHA-256 verification of all 27 bundled `verification_key.json` files and anchoring of all 33 production `--O2` `.r1cs` digests.
3. Reconciliation of all 2,718 on-disk proof files (`312 + 708 + 131 + 370 + 900 + 297`), 23-entry negative matrix, 2/2 valid + 4/4 malicious production `--O2` R1CS checks, Batch IV `14 -> 2` full-fallback reduction, and UK MoJ `76 -> 11` funnel.

## 3. Full Cryptographic Re-Verification of All 2,718 Proofs (Node.js 24+)

```bash
npm install
python verify_all.py --crypto
```

This runs all six independent Node.js verifiers (`verify_m4_evidence.cjs`, `verify_m5_validation.cjs`, `verify_m5b_evidence.cjs`, `verify_m6_evidence.cjs`, `verify_m7_paired.cjs`, `verify_m8_n128.cjs`) against the 33 bundled `verification_key.json` files, cryptographically verifying every single Groth16 proof, Ed25519 snapshot signature, anchor chain, paired configuration root, and source SHA-256 digest across all 2,718 proofs.

The portable Batch V verifier recomputes the 900 proofs, signatures, chains, roots, route comparisons and cost ledgers on the reviewer's machine. The original live-host freeze validation is retained in the archived receipt. All circuits' VKs are checked directly; their R1CS digests are matched against the frozen inventory.

If the exact versions in package.json are already installed, use `--node-modules` or set `ZKFW_NODE_MODULES` to that directory. Cryptographic verification leaves the extracted evidence unchanged.

## 3b. Optional Deterministic Table & Figure Regeneration (Run AFTER `verify_all.py`)

Because `verify_all.py` strictly checks that no unlisted files exist in the unpacked tree, always run `python verify_all.py` and `python verify_all.py --crypto` **before** regenerating tables and figures:

```bash
python paper_scripts/generate_figures_tables.py --project .
```

## 4. Rebuilding Production `.r1cs` / `.zkey` Binaries from Scratch (Optional)

To keep the review archive lightweight , the 9+ GiB of compiled `.r1cs`, `.wasm`, `.zkey`, and research Powers-of-Tau (`.ptau`) files are omitted and anchored via `PRODUCTION_R1CS_VK_DIGESTS.json`. With `circom 2.2.3` and `snarkjs 0.7.5` installed, reviewers can recompile any circuit from `circom/circuits/` using `circom/build_circuits.cjs` and compare the resulting `.r1cs` constraint structure.

For the third-party UK Ministry of Justice public NACL repository (omitted from the archive to avoid redistributing third-party git history), see `moj_pilot/acquire_moj_repository.ps1` and the exact pinned commit SHA documented in Appendix A.3.
