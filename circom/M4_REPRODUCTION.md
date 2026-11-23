# M4 experiment reproduction

The measured batch uses four ffjavascript workers and Windows processor-affinity mask 21760 (logical CPUs 8, 10, 12, 14 on the recorded i7-12800HX topology). `m4_results/environment.json` records the environment. Timing data in this batch never use Checkpoint 3 timings.

`m4_results/M4_results.md` is the results narrative; `m4_results/m4_report.json` contains full numerical results. `microbenchmarks.json` retains five measurements after one excluded warmup for each fixture. Each `trace_*.json` retains every step of a complete N=64 replay, including fallback reasons. The bootstrap proof is separate from update totals. N=256 FULL is a static microbenchmark, not a replay of its complete update trace.

The original trace does not add Strong-Light hits. `N64_strong_inherited` and `N256_strong_inherited` are separate controlled fixtures. Do not interpret any timing difference between the original weak and strong replay as an increase in their Light hit rate.

`correctness.json`, `correctness_N256.json`, `inheritance_negative.json`, and `lookup_lock_negative.json` retain separate positive, circuit/input, direct witness-mutation, and application-verifier results. A witness-generator assertion is not labeled as a direct R1CS mutation check. `proofs/` contains all generated proofs and public signals, signed snapshots, public signature keys, and prior anchors; no signing secret keys are retained. `evidence_verification.json` is an independent verification pass over saved proof evidence.

The delivered source/evidence archive excludes large reproducible `.r1cs`, `.wasm`, `.zkey`, `.sym`, `.ptau`, temporary witnesses, and installed npm dependencies. Original verification keys and artifact SHA-256 hashes are included so saved proofs can be checked without proving keys. Regenerating a setup produces a new set of keys and requires new proofs.

Dependencies are the versions in `build_manifest.json` and the environment record. Set `ZKFW_NODE_MODULES` to the absolute npm `node_modules` directory if the default neighboring `issuer-hiding-recruitment/node_modules` directory is absent. Compilation also needs the included `circomlib` source tree. Configure `ZKFW_PTAU17` and `ZKFW_PTAU18` for existing local research parameters; `setup_all_groth16.cjs` can generate research-only powers 19 and 20 locally. These parameter files do not constitute a production trusted setup.

Compile named wrappers using `node build_circuits.cjs --compile-only CIRCUIT_NAME ...`, then run `node setup_all_groth16.cjs CIRCUIT_NAME ...`. All wrapper names used by the experiment appear in `build_manifest.json`. Compilation replaces only that named wrapper's build directory. Keep the original evidence directory before rerunning, because measurement files use fixed names.

The recorded validation and measurement order is:

```powershell
node run_m4_correctness.cjs
node run_m4_correctness.cjs --N256
node run_m4_inheritance_checks.cjs
node run_m4_lookup_lock_check.cjs
$benchProcess = [System.Diagnostics.Process]::GetCurrentProcess()
$benchProcess.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'
$env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m4_experiments.cjs --micro
node --max-old-space-size=8192 run_m4_experiments.cjs
node --max-old-space-size=8192 verify_m4_evidence.cjs
node summarize_m4.cjs
```

The affinity mask must be adapted when reproducing on different hardware. The workload is synthetic, the replay has one run per architecture, microbenchmark order is fixed, and instantaneous clock and temperature were not instrumented. These limits matter when interpreting small timing differences.
