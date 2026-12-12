# Reproducing the ACL experiments

Run the commands from the repository root with Python 3.12. The two quick checks need only the standard library and work offline. Neither command generates new proofs or contacts a cloud service.

```sh
python -X utf8 experiments/verify_evidence.py
python -X utf8 experiments/moj/paper_tables.py
```

The first command checks the SHA-256 digest of the complete archive, checks all 8,694 entries in its manifest, counts the stored proofs and compares the recalculated tables with the [reference CSVs](paper_tables/). The second prints Table 11, Tables S10–S13 and seven additional paired comparisons directly from the checked-in logs. [Batches I–IX](../README.md) have a separate verifier and 3,392 records.

| Experiment | Paper location | Stored records | Implementation |
| --- | --- | ---: | --- |
| Single-leaf replacement | Table 6 | 594 | [REPLACE-1 circuit, verifier and replay](../circom/m12_replacement/) |
| Capacity sweep | Section 6.3, Table S8 | 48 | [256–2,048 slots](capacity/), 36 measured steps and 12 warm-ups |
| 100-step histories | Section 6.2, Fig. 4, Table S9 | 3,400 | [Schedules and replay](histories/), 3,384 measured proofs and 16 warm-ups |
| UK Ministry of Justice ACLs | Section 6.4, Table 11, Tables S10–S13 | 3,060 | [Normalized and source replays](moj/), 2,844 and 216 proofs respectively |

A proof reused by several 100-step schedules is counted once per stored record. The MoJ study covers four archived histories from one repository and controlled edits to public ACLs. Its 12 failed attempts produced no proof. For each case, the table script pairs elapsed times within a trial, takes the median of three differences and then takes the median across cases. The local update p95 is the 32nd sorted value among 33 measurements per method. These observations come from three repetitions of 11 historical updates.

## Restore the complete evidence

The [two binary parts](archive/) contain one ZIP. Keep both parts together. This command checks them and writes a byte-for-byte copy to a new file outside the checkout. The second command extracts it into a separate directory.

```sh
python -X utf8 experiments/verify_evidence.py --save-archive ../ACL_Audit_Evidence.zip
python -m zipfile -e ../ACL_Audit_Evidence.zip ../acl-evidence
python -X utf8 ../acl-evidence/check_archive.py
```

The SHA-256 digest of `ACL_Audit_Evidence.zip` is `7db38a673bce14629eb6be518137a2f9b75c0050d560e18df880e5bcdf1bbcb8`. The archive includes inputs, verification keys, proofs, signatures where applicable, logs, source code, and the detailed instructions for each experiment. The source directories here mirror the experiment programs and the inputs needed for the MoJ tables. Use the extracted copy for individual experiment checks and benchmarks, which expect the full data layout. Keep generated files outside the repository because its manifest checks the complete file inventory.

## Verify stored proofs

The quick checks establish file integrity and reproduce the reported values. To check cryptographic pairings, use the **extracted** evidence and the exact [reference implementation](https://github.com/Schie2ke/zk-acl-audit/tree/59879b884039bdb88bdec31fa6e75817ca01e121). The MoJ runner checks this commit explicitly. Prepare a separate directory as follows.

```sh
git clone https://github.com/Schie2ke/zk-acl-audit.git ../acl-reference
git -C ../acl-reference checkout --detach 59879b884039bdb88bdec31fa6e75817ca01e121
npm --prefix ../acl-reference ci --omit=dev
```

From the current repository root, these PowerShell commands use Node.js 24, Go 1.27.2 and Python 3.12. The Go modules pin gnark-crypto 0.18.0. Initial dependency installation needs network access or a populated cache.

```powershell
$ref = (Resolve-Path ../acl-reference).Path
$data = (Resolve-Path ../acl-evidence).Path
$env:M12_OUT = Join-Path $data 'replacement/evidence/results'
$env:M12_VK_DIR = Join-Path $data 'replacement/evidence/vks'
node "$ref/circom/m12_replacement/verify.cjs"
go -C "$data/capacity/srs" run ./verify ../run
go -C "$data/histories/srs" run ./verify ../proofs
& "$data/moj/replay.ps1" -Repo $ref -Python python
```

The replacement verifier writes a report to the extracted results directory. Run the archive checks first. The MoJ runner checks the derived scenarios, verifies the stored proofs and checks signed transitions. For the signature and predecessor checks on the 100-step sequences, run the following in the same PowerShell session.

```powershell
$env:ZKFW_SOURCE = Join-Path $ref 'circom'
$env:ZKFW_NODE_MODULES = Join-Path $ref 'node_modules'
Push-Location "$data/histories"
try { node replay.cjs --check-only } finally { Pop-Location }
```

## Repeat the benchmarks

The extracted READMEs in `capacity/`, `histories/`, `moj/` and `replacement/` describe the build inputs and measurement boundaries. The [public configuration checks](checks/) use the [pinned MoJ snapshot](https://github.com/ministryofjustice/modernisation-platform/tree/59ef9fccefa072c5d6eb0fef3f1ea56188e600af). Fresh runs require separate build directories, Circom 2.2.3 and new benchmark proving keys. Test setup material and deterministic signing seeds are public research fixtures. Never use them for deployment. Differences in the prover, hardware and timing boundary limit comparisons of absolute times across experiments.

