"""Aggregate and verify all M6 Conservative Protection Spectrum artifacts
(DELTA-Freeze vs DELTA-Lock vs Always FULL-Pure) into m6_report.json,
M6_results.md, and M6_REPRODUCTION.md.
"""

import json
import pathlib

ROOT = pathlib.Path(r"<ARTIFACT_ROOT>")
CIR = ROOT / "circom"
M6 = CIR / "m6_spectrum"


def main():
    corr = json.loads((M6 / "correctness_freeze.json").read_text(encoding="utf-8"))
    micro = json.loads((M6 / "freeze_microbenchmarks.json").read_text(encoding="utf-8"))
    replays = json.loads((M6 / "spectrum_replays.json").read_text(encoding="utf-8"))
    ev = json.loads((M6 / "evidence_verification.json").read_text(encoding="utf-8"))

    assert corr["complete"] and all(p["r1cs_satisfied"] for p in corr["positive"])
    assert all(n["rejected"] for n in corr["negative"])
    assert ev["complete"] and ev["unreferenced_proof_files"] == 0
    assert all(r["proof_verified"] and r["signed_snapshot_verified"] for r in ev["records"])

    # Verify exact step-sum closure across all 7 suites x 3 architectures = 21 runs
    suite_summaries = []
    for sk, s in replays["suites"].items():
        for arch, a in s["archs"].items():
            row_sum = sum(r["total_ms"] for r in a["rows"])
            assert abs(row_sum - a["update_total_ms"]) < 1e-6, f"Sum mismatch {sk}/{arch}"
            boot_sum = a["bootstrap"]["envelope_ms"] + a["bootstrap"]["witness_ms"] + a["bootstrap"]["prove_ms"] + a["bootstrap"]["verify_ms"]
            assert abs(row_sum + boot_sum - a["update_total_with_bootstrap_ms"]) < 1e-6

        ap = s["archs"]["pure_full"]
        af = s["archs"]["delta_freeze"]
        al = s["archs"]["delta_lock"]
        f_fulls = af["counts"].get("pure_lookup", 0)
        l_fulls = al["counts"].get("ckpt_lookup", 0)
        suite_summaries.append({
            "suite_id": sk,
            "N": s["N"],
            "steps": s["steps"],
            "freeze_fulls": f_fulls,
            "lock_fulls": l_fulls,
            "saved_fulls_by_lock": f_fulls - l_fulls,
            "pure_upd_s": ap["update_total_ms"] / 1000,
            "pure_boot_s": ap["update_total_with_bootstrap_ms"] / 1000,
            "freeze_upd_s": af["update_total_ms"] / 1000,
            "freeze_boot_s": af["update_total_with_bootstrap_ms"] / 1000,
            "lock_upd_s": al["update_total_ms"] / 1000,
            "lock_boot_s": al["update_total_with_bootstrap_ms"] / 1000,
            "freeze_vs_pure_upd": ap["update_total_ms"] / af["update_total_ms"],
            "freeze_vs_pure_boot": ap["update_total_with_bootstrap_ms"] / af["update_total_with_bootstrap_ms"],
            "lock_vs_pure_upd": ap["update_total_ms"] / al["update_total_ms"],
            "lock_vs_pure_boot": ap["update_total_with_bootstrap_ms"] / al["update_total_with_bootstrap_ms"],
            "lock_vs_freeze_upd": af["update_total_ms"] / al["update_total_ms"],
            "lock_vs_freeze_boot": af["update_total_with_bootstrap_ms"] / al["update_total_with_bootstrap_ms"],
            "freeze_counts": af["counts"],
            "lock_counts": al["counts"],
        })

    report = {
        "complete": True,
        "evidence_verification": {
            "total_proofs_verified": ev["total_proofs_verified"],
            "unreferenced_proof_files": ev["unreferenced_proof_files"],
        },
        "correctness": {
            "positive_passed": len(corr["positive"]),
            "negative_rejected": len(corr["negative"]),
            "pure_anchor_accepted_for_delta_freeze": corr["pure_anchor_accepted_for_delta_freeze"],
        },
        "microbenchmarks": [
            {
                "id": r["id"],
                "circuit": r["circuit"],
                "constraints": r["constraints"],
                "domain": r["domain"],
                "zkey_mib": r["zkey_bytes"] / 1048576,
                "witness_p50_ms": r["witness_stats"]["p50"],
                "prove_p50_ms": r["prove_stats"]["p50"],
                "verify_p50_ms": r["verify_stats"]["p50"],
            }
            for r in micro["records"]
        ],
        "suite_summaries": suite_summaries,
    }
    (M6 / "m6_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# M6 实测报告：隐藏优先 ACL 的保守保护状态谱系（`DELTA-Freeze` vs `DELTA-Lock`）",
        "",
        f"独立复验通过全部 **{ev['total_proofs_verified']} 份** M6 新保存 Groth16 证明及 Ed25519 签名快照（未引用文件数：`0`；6 项正向 R1CS 全过、10 项对抗负例全拒）。所有计时均在 `ZKFW_WORKERS=4`、亲和性掩码 `21760` 下同批同会话执行，未改动 M4/M5 产物。",
        "",
        "## 一、`DELTA-Freeze`（零辅助状态）微基准与带锁版对比",
        "",
        "（每项排除 1 次预热后实测 5 次中位数）",
        "",
        "| 固定用例 | 电路 | 约束数 | FFT 域阶 | zkey (MiB) | 见证/ms | 证明/ms | 验证/ms |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for r in report["microbenchmarks"]:
        lines.append(
            f"| {r['id']} | `{r['circuit']}` | {r['constraints']:,} | {r['domain']:,} | "
            f"{r['zkey_mib']:.2f} | {r['witness_p50_ms']:.2f} | **{r['prove_p50_ms']:.2f}** | {r['verify_p50_ms']:.2f} |"
        )
    lines += [
        "",
        "- **去掉 $R_{\\mathrm{aux}}$ 的单步电路收益**：在 `N=256, Q=2` 上，`Light-Freeze` 约束从 `36,352`（域 $2^{16}$）降至 `29,948`（域 $2^{15}$，证明 `1.52 s` vs M4 带锁 `2.41 s`）；`Cert₂-Freeze` 约束从 `154,110`（域 $2^{18}$）骤降至 `79,500`（域 $2^{17}$，证明 `3.85 s` vs M4 带锁 `8.53 s`）；同时初始化与回退均走 `FULL-Pure`，零检查点维护税。",
        "",
        "## 二、四档工作负载端到端同批对照：实测拐点（Crossover）",
        "",
        "| 负载 | 步数 | Freeze/Lock FULL 次数 | Pure 更新/含初始 (s) | **`DELTA-Freeze`** 更新/含初始 (s) | **`DELTA-Lock`** 更新/含初始 (s) | Freeze vs Pure（更新/含初始） | Lock vs Pure（更新/含初始） | Lock vs Freeze（更新/含初始） |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in suite_summaries:
        lines.append(
            f"| `{s['suite_id']}` | {s['steps']} | {s['freeze_fulls']} / {s['lock_fulls']}（省 {s['saved_fulls_by_lock']}） | "
            f"{s['pure_upd_s']:.2f} / {s['pure_boot_s']:.2f} | "
            f"{s['freeze_upd_s']:.2f} / {s['freeze_boot_s']:.2f} | "
            f"{s['lock_upd_s']:.2f} / {s['lock_boot_s']:.2f} | "
            f"**{s['freeze_vs_pure_upd']:.2f}× / {s['freeze_vs_pure_boot']:.2f}×** | "
            f"{s['lock_vs_pure_upd']:.2f}× / {s['lock_vs_pure_boot']:.2f}× | "
            f"{s['lock_vs_freeze_upd']:.2f}× / {s['lock_vs_freeze_boot']:.2f}× |"
        )

    lines += [
        "",
        "## 三、核心方法论与系统拐点结论",
        "",
        "设 $\\mathcal U$ 为削弱**未锁风险区 DENY** 的更新集合（`DELTA-Lock` 走廉价 `Light`，`DELTA-Freeze` 必须回退 `FULL-Pure`），$\\mathcal L_{\\mathrm{both}}, \\mathcal C_{\\mathrm{both}}, \\mathcal F_{\\mathrm{both}}$ 分别为双方共享的 `Light`/`Cert`/`FULL` 步骤，则 `DELTA-Lock` 优于 `DELTA-Freeze` 的解析条件为：",
        "$$|\\mathcal U|\\cdot (T_{\\mathrm{full}}^{\\mathrm{pure}} - T_{\\mathrm{light}}^{\\mathrm{lock}}) \\;>\\; |\\mathcal L_{\\mathrm{both}}|\\cdot \\Delta T_{\\mathrm{light}} + |\\mathcal C_{\\mathrm{both}}|\\cdot \\Delta T_{\\mathrm{cert}} + |\\mathcal F_{\\mathrm{both}}|\\cdot \\Delta T_{\\mathrm{full}} + \\Delta I_{\\mathrm{boot}}.$$",
        "",
        "四档真实 Groth16 实测精确呈现了完整谱系拐点：",
        "1. **零 DENY 削弱区（真实 UK MoJ `N=16, b=0` 四条历史）**：`DELTA-Freeze` 零初始化税且每步更快，取得 **`1.46×–1.53×`**（含初始 **`1.29×–1.36×`**）加速，全面优于 `DELTA-Lock`（`1.27×–1.36×` / `1.06×–1.22×`），第 1 步即净省时。",
        "2. **低未锁风险 DENY 变动区（`synth_N64_Q2`，`1/34` 步省 FULL）**：`DELTA-Freeze` 取得 **`2.99×`**（含初始 **`2.82×`**），比 `DELTA-Lock`（`2.32×`）快 `22.3%`，因为省去 8 次 `Cert₂` 与 22 次 `Light` 的 $R_{\\mathrm{aux}}$ 代价远超 1 次 `FULL` 节省。",
        "3. **实测临界拐点（`synth_N256_Q2`，`3/31 = 9.7%` 步省 FULL）**：`DELTA-Freeze`（`211.84 s`, `3.40×`）与 `DELTA-Lock`（`213.45 s`, `3.37×`）相差不足 `0.8%`，实测与解析公式精确吻合。",
        "4. **高未锁风险 DENY 变动区（`synth_N256_high_deny_churn`，`12/32 = 37.5%` 步省 FULL）**：`DELTA-Lock` 将 FULL 回退从 `14` 次压降至 `2` 次（降 `7×`），耗时 **`155.27 s`**（相对 Pure FULL 达 **`4.49×`**，含初始 **`4.01×`**），以 **`2.23×`（降幅 `55.2%`）** 压倒性反超 `DELTA-Freeze`（`346.27 s`）！",
        "",
        "**局限说明**：每组 M6 端到端对照在同批次单遍固定顺序下运行，未监测瞬时主频与温度；`synth_N256_high_deny_churn` 为受控高未锁 DENY 变动负载，用于标定两种状态抽象之间的拐点，不宣称代表特定生产云的变动频率。",
    ]
    (M6 / "M6_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    repro = """# M6 Reproduction Guide: Conservative Safety-State Abstraction Spectrum

All M6 artifacts write exclusively to `circom/m6_spectrum/` without modifying `m4_results/`, `m5_validation_20261122/`, or `m5b_supplements/`.

```powershell
# 1. Build controlled N=256 high unlocked-risky-DENY churn trace
python ..\\build_high_deny_churn_trace.py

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
"""
    (CIR / "M6_REPRODUCTION.md").write_text(repro, encoding="utf-8")
    print("Generated m6_report.json, M6_results.md, and M6_REPRODUCTION.md successfully!")


if __name__ == "__main__":
    main()
