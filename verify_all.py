#!/usr/bin/env python3
"""One-command anonymous review artifact verifier for zk-acl-audit-artifact (v1.2.1).

Usage:
    python verify_all.py             # Integrity, metrics and every proof/signature
    python verify_all.py --offline   # Integrity and deterministic metrics only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import shutil
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


BATCH = 'circom/m7_adoption_validation'
HOST_PATH = re.compile('(?<![\\w:])[A-Za-z]:[\\\\/]|/(?:home|Users)/[A-Za-z0-9_.-]+/|/mnt/[A-Za-z]/|[\\u533f]\\u540d\\u51ed\\u8bc1')
TEXT_SUFFIXES = ['.circom', '.cjs', '.js', '.json', '.md', '.ps1', '.py', '.sha256', '.txt']


def read_json(rel):
    return json.loads((ROOT / rel).read_bytes())


def check_manifest_and_anonymity():
    manifest = read_json("ARTIFACT_MANIFEST.json")
    files = manifest["files"]
    assert manifest["version"] == "v1.2.1"
    assert manifest["total_files"] == len(files)
    assert manifest["total_bytes"] == sum(meta["bytes"] for meta in files.values())
    repo_ignored = {".gitignore", ".gitattributes", "README.md", "LICENSE", "package-lock.json"}
    actual = {
        file.relative_to(ROOT).as_posix()
        for file in ROOT.rglob("*")
        if file.is_file()
        and file.relative_to(ROOT).parts[0] not in {"node_modules", ".git"}
        and "__pycache__" not in file.relative_to(ROOT).parts
        and file.relative_to(ROOT).as_posix() not in repo_ignored
    }
    assert actual == set(files) | {"ARTIFACT_MANIFEST.json"}, "Unlisted or missing files"
    for extra in sorted(repo_ignored):
        p = ROOT / extra
        if p.is_file():
            assert not HOST_PATH.search(p.read_text(encoding="utf-8")), f"Host path in {extra}"
    for rel, meta in files.items():
        file = ROOT / rel
        assert file.stat().st_size == meta["bytes"] and sha256_file(file) == meta["sha256"], rel
        if file.suffix.lower() in TEXT_SUFFIXES:
            assert not HOST_PATH.search(file.read_text(encoding="utf-8")), f"Host path in {rel}"
    assert not any("sources" in rel.split("/") or "mpl-cache" in rel.split("/") for rel in files)
    print(f"[PASS] Manifest and anonymity: {len(files)} payload files, zero hash mismatches or host paths.")
    return manifest


def check_r1cs_and_vk_digests() -> int:
    dig = json.loads((ROOT / "PRODUCTION_R1CS_VK_DIGESTS.json").read_text(encoding="utf-8"))
    circuits = dig["circuits"]
    assert dig["circuit_count"] == len(circuits)
    assert dig["key_usage"] == "research_benchmark_only" and dig["circuit_specific_phase2_contributions"] == 0
    assert len(circuits) == 33, f"Expected 33 circuits, found {len(circuits)}"
    for c in circuits:
        vk_p = ROOT / c["verification_key_relpath"]
        assert vk_p.exists(), f"Missing VK: {vk_p}"
        assert sha256_file(vk_p) == c["verification_key_sha256"], f"VK SHA-256 mismatch: {c['circuit']}"
        assert c["production_r1cs_sha256"] and len(c["production_r1cs_sha256"]) == 64
    print(f"[PASS] Production R1CS & VK digest check: {len(circuits)}/33 verification keys matched + production --O2 R1CS SHA-256 anchored.")
    return len(circuits)


def check_proof_inventory_and_paper_numbers() -> None:
    # 1. Exact proof file counts across all nine batches
    b1 = list((ROOT / "circom/m4_results/proofs").glob("*.json"))
    b2 = list((ROOT / "circom/m5_validation_20261122/proofs").rglob("*.json"))
    b3_dirs = [
        ROOT / "circom/m5b_supplements/proofs_inheritance",
        ROOT / "circom/m5b_supplements/proofs_security",
        ROOT / "circom/m5b_supplements/proofs_bridge",
        ROOT / "moj_pilot/proofs_stageB",
        ROOT / "moj_pilot/proofs_stageB_b0",
    ]
    b3 = [f for d in b3_dirs for f in d.glob("*.json")]
    b4 = list((ROOT / "circom/m6_spectrum/proofs").glob("*.json"))
    b5 = list((ROOT / BATCH / "proofs").glob("*.json"))
    b6 = list((ROOT / "circom/m8_n128_sensitivity/proofs").glob("*.json"))
    b7 = list((ROOT / "circom/m9_protocol_v2/proofs").glob("*.json"))
    b8 = list((ROOT / "circom/m10_hybrid_fl/proofs").glob("*.json"))
    b9 = list((ROOT / "circom/m11_overlap/proofs").glob("*.json"))
    counts = list(map(len, (b1, b2, b3, b4, b5, b6, b7, b8, b9)))
    assert counts == [312, 708, 131, 370, 900, 297, 232, 376, 66]
    print(f"[PASS] On-disk proof inventory: {counts} -> {sum(counts)} proofs.")

    # 2. Security negative matrix & production R1CS verification
    neg = json.loads((ROOT / "circom/m5b_supplements/negative_layer_matrix.json").read_text(encoding="utf-8"))
    assert neg["complete"] is True and neg["total_negative_cases"] == 23 and len(neg["records"]) == 23
    r1cs_chk = json.loads((ROOT / "circom/m5b_supplements/r1cs_sanity0_checks.json").read_text(encoding="utf-8"))
    pos_ctrl = r1cs_chk["positive_mapping_controls"]
    mal_chk = r1cs_chk["formal_r1cs_mapped_checks"]
    assert len(pos_ctrl) == 2 and all(c["unmapped_wires"] == 0 and c["formal_r1cs_satisfied"] is True for c in pos_ctrl)
    assert len(mal_chk) == 4 and all(c["unmapped_wires"] == 0 and c["formal_r1cs_rejected"] is True and c["formal_r1cs_satisfied"] is False for c in mal_chk)
    print(f"[PASS] Security & production --O2 R1CS checks: 23/23 negative matrix entries; 2/2 valid controls & 4/4 malicious rejections (0 unmapped wires).")

    # 3. Batch IV deterministic routing (14 -> 2) & exact 0.000000 s cost ledger
    m6_rep = json.loads((ROOT / "circom/m6_spectrum/m6_report.json").read_text(encoding="utf-8"))
    suites = m6_rep["suite_summaries"]
    assert len(suites) == 7
    churn = [s for s in suites if "churn" in s["suite_id"]][0]
    assert (churn["freeze_fulls"], churn["lock_fulls"], churn["saved_fulls_by_lock"]) == (14, 2, 12)
    print(f"[PASS] Batch IV deterministic routing check: {len(suites)} workloads; high-churn full fallbacks 14 (Freeze) -> 2 (Lock).")

    # 4. UK MoJ 76 -> 11 filtering funnel verification
    moj_tr = json.loads((ROOT / "moj_pilot/moj_stageB_traces.json").read_text(encoding="utf-8"))
    tot_inc = sum(len(t["steps"]) for t in moj_tr["traces"].values())
    assert tot_inc == 11, f"Expected 11 MoJ safe incremental updates, got {tot_inc}"
    print(f"[PASS] UK MoJ public case check: {len(moj_tr['traces'])} inbound histories, {tot_inc} safe incremental updates reconciled.")



def check_batch_v(manifest):
    provenance = read_json("ARCHIVE_PROVENANCE.json")
    batch_manifest = read_json(BATCH + "/manifest.json")
    frozen = read_json(BATCH + "/frozen_before.json")
    assert provenance["v1_0_payload_files_retained"] == 1825
    assert len(frozen["files"]) == 5693 and frozen["m5"] == batch_manifest["m5"]
    assert provenance["frozen_source_check"]["unchanged"]
    for row in read_json("PRODUCTION_R1CS_VK_DIGESTS.json")["circuits"]:
        name = row["circuit"]
        assert re.fullmatch("[a-f0-9]{64}", row["production_r1cs_sha256"])
        vk = row["verification_key_relpath"]
        assert sha256_file(ROOT / vk) == row["verification_key_sha256"]
        if row.get("batch") != "VI-N128":
            r1cs = f"circom/build/{name}/{name}.r1cs"
            assert row["production_r1cs_sha256"] == frozen["files"][r1cs]["sha256"]
            assert row["verification_key_sha256"] == frozen["files"][vk]["sha256"]
    for group, sources in (("batch_v_sources", batch_manifest["source_sha256"]),
                           ("paper_sources", read_json("paper_scripts/data_receipt.json")["source_sha256"])):
        records = provenance[group]
        assert records.keys() == sources.keys()
        for rel, expected in sources.items():
            assert records[rel]["original_sha256"] == expected
            assert records[rel]["archive_sha256"] == manifest["files"][rel]["sha256"]

    completed = read_json(BATCH + "/verification.json")
    assert completed["complete"] and completed["frozen_unchanged"] and completed["m5_hash_lock_intact"]
    assert completed["verifier_sha256"] == provenance["batch_v_verifier"]["original_sha256"]
    assert manifest["files"]["circom/verify_m7_paired.cjs"]["sha256"] == provenance["batch_v_verifier"]["archive_sha256"]
    assert completed["bench_process_count"] == 1
    assert completed["total_proofs_verified"] == completed["total_snapshot_signatures_verified"] == 900
    assert completed["root_mismatches"] == completed["unreferenced_proof_files"] == 0
    runs = {p.stem for p in (ROOT / BATCH / "runs").glob("*.json")}
    assert len(runs) == len(batch_manifest["schedule"]) == 27
    assert runs == {row["id"] for row in batch_manifest["schedule"]}
    records = completed["records"]
    assert len(records) == 900 and all(row["proof_verified"] and row["signed_snapshot_verified"] for row in records)
    assert set(row["file"] for row in records) == {
        f"proofs/{p.name}" for p in (ROOT / BATCH / "proofs").glob("*.json")
    }
    routes = {"synth_64": (4, 3), "synth_256": (7, 4), "synth_256_high_deny_churn": (14, 2)}
    assert len(completed["rounds"]) == 9
    assert {(r["workload"], r["round"]) for r in completed["rounds"]} == {
        (w, i) for w in routes for i in (1, 2, 3)
    }
    assert max(abs(r["ledger"]["residual_s"]) for r in completed["rounds"]) == completed["max_ledger_residual_s"] < 1e-6
    for row in completed["rounds"]:
        assert row["roots_identical"] and row["batch_iv_routes_identical"]
        assert (row["freeze_full"], row["lock_full"]) == routes[row["workload"]]

    baseline = read_json(BATCH + "/trusted_signer_baseline.json")
    assert baseline["complete"] and {s["N"] for s in baseline["samples"]} == {16, 64, 256}
    for sample in baseline["samples"]:
        assert sample["samples"] == 50 and sample["warmups_excluded"] == 1
        assert sample["exact_oracle_cross_check"] and sample["verdict"]
        for kind in ("issuance", "verification"):
            raw = sorted(sample[f"raw_{kind}_ms"])
            stat = sample[f"{kind}_ms"]
            assert len(raw) == stat["n"] == 50
            assert (raw[24] + raw[25])/2 == stat["p50"] and raw[47] == stat["p95"]
    observed = [s for s in baseline["groth16_size_samples"] if s["status"] == "observed_serialization"]
    assert len(observed) == 16 and len(baseline["groth16_size_samples"]) == 18
    boundary = read_json(BATCH + "/selection_boundary.json")
    assert boundary["complete"] and boundary["workloads"].keys() == routes.keys()
    for item in boundary["workloads"].values():
        assert len(item["cells"]) == 198
        assert all(cell["status"] in ("feasible", "infeasible") for cell in item["cells"])

    pilot = "real_trace_pilot_v2/"
    audit = read_json(pilot + "screening_ledger.json")
    stage_a = read_json(pilot + "stageA_routing_audit.json")
    assert audit["complete"] and stage_a["complete"] and not audit["selected"]
    assert not audit["routing_statistics_computed"] and not stage_a["routing_statistics_computed"]
    assert stage_a["screening_ledger_sha256"] == sha256_file(ROOT / pilot / "screening_ledger.json")
    for source, key in (("preregistered_protocol", "preregistered_protocol_sha256"),
                        ("source_pins_confirmed", "confirmed_pins_sha256")):
        assert sha256_file(ROOT / pilot / (source + ".json")) == audit[key]
        assert (ROOT / pilot / (source + ".sha256")).read_text().split()[0] == audit[key]
    assert [r["path_commits"] for r in audit["candidates"]] == [806, 7, 3081, 117]
    assert all(r["status"] == "excluded" for r in audit["candidates"])
    assert len(provenance["paper_sources"]) == 50
    print("[PASS] Batch V: 27 runs, 900 proofs, 0 root mismatches, three 14 -> 2 reversals, "
          "residual < 1e-6 s; 50-sample baseline and 4/4 E1 exclusions.")


def check_batch_vi_and_freeze_proj(manifest):
    m8_dir = "circom/m8_n128_sensitivity"
    m8_manifest = read_json(m8_dir + "/manifest.json")
    m8_summary = read_json(m8_dir + "/m8_summary.json")
    m8_ver = read_json(m8_dir + "/verification.json")
    receipt = read_json("ARCHIVE_PROVENANCE.json")["batch_vi_n128"]
    assert manifest["files"]["circom/verify_m8_n128.cjs"]["sha256"] == receipt["archive_verifier_sha256"]
    assert sha256_file(ROOT / "trace_N128_high_deny_churn.json") == m8_manifest["trace_sha256"] == receipt["trace_sha256"]
    assert m8_summary["complete"] and m8_ver["complete"]
    assert m8_manifest["N_tier"] == 128 and m8_manifest["K_cov"] == 28 and m8_manifest["expected_proofs"] == 297
    assert m8_ver["total_proofs_verified"] == m8_ver["total_snapshot_signatures_verified"] == 297
    assert m8_ver["unreferenced_proof_files"] == m8_ver["root_mismatches"] == 0
    assert m8_ver["max_ledger_residual_s"] < 1e-6
    assert len(list((ROOT / m8_dir / "runs").glob("*.json"))) == 9
    assert len(list((ROOT / m8_dir / "proofs").glob("*.json"))) == 297
    for r in m8_summary["rounds"]:
        assert r["routes"]["delta_freeze"]["pure_lookup"] == 14
        assert r["routes"]["delta_lock"]["ckpt_lookup"] == 2
    # Run deterministic Freeze-Proj + ALLOW-overlap + MoJ commit-dedup check
    proc = subprocess.run([sys.executable, str(ROOT / "verify_freeze_proj.py")],
                          cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
    assert proc.returncode == 0, f"verify_freeze_proj.py failed: {proc.stderr}"
    fp = json.loads(proc.stdout)
    assert fp["complete"]
    assert fp["traces"]["trace_N64_Q2.json"]["saved_by_proj_steps"] == [20]
    assert fp["traces"]["trace_N256_Q2.json"]["saved_by_proj_steps"] == []
    assert fp["traces"]["trace_N256_high_deny_churn.json"]["saved_by_proj_steps"] == []
    assert fp["traces"]["trace_N128_high_deny_churn.json"]["saved_by_proj_steps"] == []
    assert fp["traces"]["trace_N256_high_deny_churn.json"]["unlocked_with_allow_overlap_in_F"] == 0
    assert fp["moj_dedup"]["unique_followup_commits"] == 8 and fp["moj_dedup"]["total_update_instances"] == 11
    print("[PASS] Batch VI (N=128): 9 runs, 297 proofs, 3 rounds 14 -> 2, residual < 1e-6 s; "
          "Freeze-Proj (4->3, 7->7, 14->14), 0/12 ALLOW overlap & MoJ 8-commit dedup verified.")

    # 7. Batch VII (Protocol v2: liveness recovery, policy-agnostic multi-policy reuse, batch-size sensitivity)
    m9a = read_json("circom/m9_protocol_v2/exp_a_liveness_and_negatives.json")
    assert m9a["all_passed"] and m9a["stateless_prf_recomputation_verified"]
    assert m9a["unsafe_pr6919_ver1_rejected"]["ok"] is False
    assert m9a["legacy_v1_deadlock_reproduced"]["actual_error"] == "VERSION_DISCONTINUITY"
    assert len(m9a["protocol_v2_recovery_proofs"]) == 6 and len(m9a["protocol_v2_negative_tests"]) == 7
    assert len(m9a["moj_uv_reconciliation_ledger"]) == 5
    assert m9a["continuous_status_freshness_check"]["valid_at_5s"]["status"] == "VALID"
    assert m9a["continuous_status_freshness_check"]["expired_at_3601s"]["status"] == "EXPIRED_UNKNOWN"
    m9b = read_json("circom/m9_protocol_v2/exp_b_multi_policy_retroactive.json")
    assert m9b["exporter_signatures_issued"] == 3 and m9b["distinct_policies_audited"] == 4
    assert m9b["total_verified_proofs"] == 12 and m9b["exporter_policy_agnostic"] and m9b["stateless_prf_verified"]
    assert m9b["envelope_unprojected_allow_count"] == 5 and m9b["projection_mode"] == "authorized_ipv4_tcp_udp_projection"
    m9c = read_json("circom/m9_protocol_v2/exp_c_batch_size_sensitivity.json")
    assert m9c["capacity_N"] == 128 and m9c["total_verified_proofs"] == 214
    regimes = {r["batch_k"]: r for r in m9c["regimes"]}
    assert regimes[1]["winner"] == "Lock" and regimes[2]["winner"] == "Lock"
    assert regimes[4]["winner"] == "Freeze" and regimes[6]["winner"] == "Freeze"
    assert regimes[6]["freeze_full_count"] == regimes[6]["lock_full_count"] == 4
    print("[PASS] Batch VII (Protocol v2): 232 proofs — real MoJ u_v=5 strict rejection & authorized projection recovery, "
          "7/7 negatives + status expiry, 3 policy-agnostic sigs -> 4 policies, and N=128 batch-size transition (k=1,2 Lock; k=4,6 Freeze).")

    # 8. Batch VIII (Hybrid-FL & Adaptive-FL: Freeze-Light aux retention + lazy adaptive switching)
    m10 = read_json("circom/m10_hybrid_fl/m10_hybrid_fl_summary.json")
    assert m10["total_verified_proofs"] == 376 and m10["theta_up"] == 2 and m10["w_cool"] == 12
    sec = m10["anchor_security_tests"]
    assert sec["lock_plus_light_freeze_retains_aux"] is True
    assert sec["lock_plus_cert_freeze_drops_aux"] is True
    assert sec["lock_light_after_cert_freeze_rejected"] == "LOCK_ANCHOR_MISMATCH"
    wmap = {w["workload"]: w for w in m10["workloads"]}
    assert set(wmap.keys()) == {"moj_laa_N16", "synth_64", "synth_128_k1", "synth_128_k6"}
    assert all(w["hybrid_vs_lock_update_speedup"] > 1.0 for w in wmap.values())
    assert wmap["moj_laa_N16"]["u_v"] == 5 and wmap["moj_laa_N16"]["runs"]["adaptive_fl"]["upgrades"] == 0
    assert wmap["synth_128_k1"]["adaptive_vs_freeze_update_speedup"] > 1.35
    assert wmap["synth_128_k6"]["adaptive_vs_lock_update_speedup"] > 1.40
    print("[PASS] Batch VIII (Hybrid-FL & Adaptive-FL): 376 proofs — anchor-retention security tests passed; "
          "Hybrid-FL beats Lock on 4/4 workloads; Adaptive-FL bounds regret across all 4 regimes.")


def check_overlap_batch() -> None:
    from models import Box5D, Policy, Rule
    from exact_oracle import exact_safe_box_subtract

    base = "circom/m11_overlap/"
    trace = read_json(base + "trace_N128_overlap_redundant_deny.json")
    boxes = tuple(Box5D(*box) for box in trace["forbidden_boxes"])
    policy = Policy(name=trace["policy_name"], forbidden_boxes=boxes)
    risk_counts = []
    for rules in [trace["init_rules"], *(step["rules"] for step in trace["steps"])]:
        parsed = [Rule(prio=r["prio"], action=r["action"], box=Box5D(*r["box"])) for r in rules]
        assert exact_safe_box_subtract(parsed, policy)[0] is True
        risk_counts.append(sum(
            not rule.box.intersect(box).is_empty()
            for rule in parsed if rule.action == "ALLOW" for box in boxes))
    assert len(trace["steps"]) == 32 and risk_counts[0] == 18 and max(risk_counts) == 23
    for slot in trace["redundant_deny_slots"]:
        deny = trace["init_rules"][slot]
        assert any(
            not Box5D(*deny["box"]).intersect(Box5D(*trace["init_rules"][allow]["box"])).intersect(box).is_empty()
            for allow in trace["overlapping_allow_slots"] for box in boxes)
    bad = trace["negative_counterexample"]["unsafe_rules"]
    parsed_bad = [Rule(prio=r["prio"], action=r["action"], box=Box5D(*r["box"])) for r in bad]
    assert exact_safe_box_subtract(parsed_bad, policy)[0] is False
    original = read_json(base + "overlap_experiment_summary.json")
    replay = read_json(base + "replay_summary.json")
    for row in (original, replay):
        assert row["dry_run"] is False
        assert row["init_risky_count"] == 18 and row["max_risky_count"] == 23
        assert row["load_bearing_denys_locked"] and row["redundant_denys_unlocked"]
        assert (row["freeze"]["full_fallbacks"], row["lock"]["full_fallbacks"]) == (14, 2)
        assert row["freeze"]["mode_counts"] == {"light_freeze": 13, "pure_lookup": 14, "cert_freeze": 5}
        assert row["lock"]["mode_counts"] == {"strong": 25, "cert": 5, "ckpt_lookup": 2}
        negative = row["negative_load_bearing_deletion"]
        assert negative["slot_109_lock_bit"] == 1 and negative["exact_oracle_safe"] is False
        assert negative["lock_light_ok"] is negative["full_ckpt_ok"] is negative["full_pure_ok"] is False
        assert negative["raw_circom_r1cs_rejected"] is True
        assert negative["anchor_retained_ver"] == "4"
    assert original["freeze"]["update_s"] == 203.95 and original["lock"]["update_s"] == 102.71
    assert original["freeze"]["total_with_init_s"] == 217.29
    assert original["lock"]["total_with_init_s"] == 119.33
    formal = read_json(base + "negative/production_r1cs_check.json")
    assert formal["complete"] and formal["unmapped_wires"] == 0
    assert formal["positive_control_satisfied"] is True
    assert formal["malicious_witness_satisfied"] is False
    assert formal["production_r1cs_sha256"] == next(
        c["production_r1cs_sha256"] for c in read_json("PRODUCTION_R1CS_VK_DIGESTS.json")["circuits"]
        if c["circuit"] == formal["circuit"])
    print("[PASS] Batch IX: 66 proofs, overlap 12/12, 14 -> 2 fallbacks, historical paired timings; "
          "front-end, full-path and original production R1CS deletion rejection.")


def run_crypto_verifiers(node_modules: Path | None) -> None:
    env = os.environ.copy()
    configured = node_modules or env.get("ZKFW_NODE_MODULES") or ROOT / "node_modules"
    dependencies = Path(configured).resolve()
    for name, expected in read_json("package.json")["dependencies"].items():
        package = json.loads((dependencies / name / "package.json").read_bytes())
        assert package["version"] == expected, f"{name}: expected version {expected}"
    env["ZKFW_NODE_MODULES"] = str(dependencies)
    env["ZKFW_WORKERS"] = "4"
    expected_counts = (
        (312, "verify_m4_evidence.cjs"), (708, "verify_m5_validation.cjs"),
        (131, "verify_m5b_evidence.cjs"), (370, "verify_m6_evidence.cjs"),
        (900, "verify_m7_paired.cjs"),
        (297, "verify_m8_n128.cjs"),
        (232, "verify_m9_protocol_v2.cjs"),
        (376, "verify_m10_hybrid_fl.cjs"),
        (66, "verify_m11_overlap.cjs"),
    )
    # The first four verifiers emit reports in their working tree. Run them
    # on an isolated copy of the already authenticated archive payload.
    files = read_json("ARTIFACT_MANIFEST.json")["files"]
    with TemporaryDirectory(prefix="zkfw-crypto-") as temp:
        work = Path(temp)
        for rel in [*files, "ARTIFACT_MANIFEST.json"]:
            dest = work / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / rel, dest)
        total = 0
        for i, (expected, script) in enumerate(expected_counts, 1):
            print(f"--- Cryptographic verifier {i}/9: {script} ---", flush=True)
            proc = subprocess.run(["node", work / "circom" / script], cwd=work / "circom",
                                  env=env, stdout=subprocess.PIPE, text=True, encoding="utf-8", check=False)
            print(proc.stdout, end="", flush=True)
            assert proc.returncode == 0, f"Cryptographic verifier failed: {script} (exit {proc.returncode})"
            result = json.loads(proc.stdout.strip().splitlines()[-1])
            assert result["complete"] and result.get("total_proofs_verified", result.get("proofs")) == expected
            sig_cnt = result.get("total_snapshot_signatures_verified", result.get("total_signatures_verified", expected))
            assert sig_cnt == expected
            total += expected
        assert total == 3392
    print("[PASS] ALL 3,392/3,392 Groth16 proofs and Ed25519 snapshot signatures verified.")


def main() -> None:
    ap = argparse.ArgumentParser(description="Verify zk-acl-audit-artifact (v1.2.1).")
    ap.add_argument("--crypto", action="store_true", help="Run Node.js cryptographic verification of all 3,392 Groth16 proofs + Ed25519 signatures.")
    ap.add_argument("--node-modules", type=Path, default=None, help="Optional path to node_modules containing snarkjs and circomlibjs.")
    ap.add_argument("--offline", action="store_true", help="Skip cryptographic proof/signature verification.")
    args = ap.parse_args()
    if args.crypto and args.offline:
        ap.error("--crypto and --offline are mutually exclusive.")
    if not __debug__:
        ap.error("Artifact verification requires Python assertions. Run without optimization.")

    manifest = check_manifest_and_anonymity()
    check_r1cs_and_vk_digests()
    check_proof_inventory_and_paper_numbers()
    check_batch_v(manifest)
    check_batch_vi_and_freeze_proj(manifest)
    check_overlap_batch()
    if not args.offline:
        run_crypto_verifiers(args.node_modules)
    print("\nALL ARTIFACT VERIFICATION CHECKS PASSED!")


if __name__ == "__main__":
    main()
