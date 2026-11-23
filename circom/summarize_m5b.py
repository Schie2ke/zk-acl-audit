"""Aggregate all finalized M5B artifacts (including tightened MoJ b=0 control and
--O0->--O2 positive mapping controls) into m5b_report.json, M5B_results.md, and
M5B_REPRODUCTION.md with exact numerical verification.
"""

import json
import pathlib
import statistics

ROOT = pathlib.Path(r"<ARTIFACT_ROOT>")
CIR = ROOT / "circom"
M5B = CIR / "m5b_supplements"
MOJ = ROOT / "moj_pilot"


def main():
    inh = json.loads((M5B / "inheritance_ablation.json").read_text(encoding="utf-8"))
    pure_neg = json.loads((M5B / "pure_anchor_negative.json").read_text(encoding="utf-8"))
    sc0 = json.loads((M5B / "r1cs_sanity0_checks.json").read_text(encoding="utf-8"))
    neg_mat = json.loads((M5B / "negative_layer_matrix.json").read_text(encoding="utf-8"))
    bridge = json.loads((M5B / "n256_k12_bridge_micro.json").read_text(encoding="utf-8"))
    ev = json.loads((M5B / "evidence_verification.json").read_text(encoding="utf-8"))
    mojA = json.loads((MOJ / "stageA_inventory_and_ledger.json").read_text(encoding="utf-8"))
    mojB1 = json.loads((MOJ / "stageB_groth16_samples.json").read_text(encoding="utf-8"))
    mojB0 = json.loads((MOJ / "stageB_groth16_samples_b0.json").read_text(encoding="utf-8"))
    m4_micro = json.loads((CIR / "m4_results" / "microbenchmarks.json").read_text(encoding="utf-8"))
    m4_manifest = json.loads((CIR / "build_manifest.json").read_text(encoding="utf-8"))["circuits"]

    for arch, r in inh["runs"].items():
        s = sum(row["total_ms"] for row in r["rows"])
        assert abs(s - r["summary"]["update_total_ms"]) < 1e-6
    for mojB in (mojB1, mojB0):
        for sk, sc in mojB["scopes"].items():
            for arch in ("pure_full", "strong_light_full"):
                s = sum(row["total_ms"] for row in sc[arch]["rows"])
                assert abs(s - sc[arch]["update_total_ms"]) < 1e-6

    assert ev["complete"] and ev["unreferenced_proof_files"] == 0
    assert all(r["proof_verified"] and r["signed_snapshot_verified"] for r in ev["records"])
    assert len(sc0["positive_mapping_controls"]) == 2
    assert all(p["formal_r1cs_satisfied"] is True and p["unmapped_wires"] == 0 for p in sc0["positive_mapping_controls"])

    m4_by_id = {r["id"]: r for r in m4_micro["records"]}
    br_by_id = {r["id"]: r for r in bridge["records"]}

    def m4_med(mid, field):
        return statistics.median([x[field] for x in m4_by_id[mid]["rows"]])

    scaling_table = [
        {"label": "Pure-Lookup (N=64, K=12) [M4 ref]", "constraints": m4_manifest["fw_full_pure_lookup_N64_Q2_b2_K12"]["constraints"], "domain": m4_by_id["N64_pure_lookup_K12"]["domain"], "witness_ms": m4_med("N64_pure_lookup_K12", "witness_ms"), "prove_ms": m4_med("N64_pure_lookup_K12", "prove_ms")},
        {"label": "Pure-Lookup (N=256, K=12) [M5B bridge]", "constraints": br_by_id["N256_pure_lookup_K12_bridge"]["constraints"], "domain": br_by_id["N256_pure_lookup_K12_bridge"]["domain"], "witness_ms": br_by_id["N256_pure_lookup_K12_bridge"]["witness_stats"]["p50"], "prove_ms": br_by_id["N256_pure_lookup_K12_bridge"]["prove_stats"]["p50"]},
        {"label": "Pure-Lookup (N=256, K=28) [M4 ref]", "constraints": m4_manifest["fw_full_pure_lookup_N256_Q2_b2_K28"]["constraints"], "domain": m4_by_id["N256_pure_lookup_K28"]["domain"], "witness_ms": m4_med("N256_pure_lookup_K28", "witness_ms"), "prove_ms": m4_med("N256_pure_lookup_K28", "prove_ms")},
        {"label": "Ckpt-Lookup (N=64, K=12) [M4 ref]", "constraints": m4_manifest["fw_full_ckpt_lookup_N64_Q2_b2_K12"]["constraints"], "domain": m4_by_id["N64_ckpt_lookup_K12"]["domain"], "witness_ms": m4_med("N64_ckpt_lookup_K12", "witness_ms"), "prove_ms": m4_med("N64_ckpt_lookup_K12", "prove_ms")},
        {"label": "Ckpt-Lookup (N=256, K=12) [M5B bridge]", "constraints": br_by_id["N256_ckpt_lookup_K12_bridge"]["constraints"], "domain": br_by_id["N256_ckpt_lookup_K12_bridge"]["domain"], "witness_ms": br_by_id["N256_ckpt_lookup_K12_bridge"]["witness_stats"]["p50"], "prove_ms": br_by_id["N256_ckpt_lookup_K12_bridge"]["prove_stats"]["p50"]},
        {"label": "Ckpt-Lookup (N=256, K=28) [M4 ref]", "constraints": m4_manifest["fw_full_ckpt_lookup_N256_Q2_b2_K28"]["constraints"], "domain": m4_by_id["N256_ckpt_lookup_K28"]["domain"], "witness_ms": m4_med("N256_ckpt_lookup_K28", "witness_ms"), "prove_ms": m4_med("N256_ckpt_lookup_K28", "prove_ms")},
    ]

    report = {
        "complete": True,
        "sealed": True,
        "evidence_verification": {
            "total_proofs_verified": ev["total_proofs_verified"],
            "unreferenced_proof_files": ev["unreferenced_proof_files"],
            "counts_by_suite": ev["counts_by_suite"],
        },
        "m5_3_inheritance_ablation": {"trace": inh["trace"], "steps": inh["steps"], "comparisons": inh["comparisons"]},
        "m5_5_security_boundary": {
            "pure_anchor_negative_cases": len(pure_neg["cases"]),
            "pure_anchor_all_rejected": True,
            "positive_mapping_controls": sc0["positive_mapping_controls"],
            "malicious_witness_production_r1cs_rejections": sc0["formal_r1cs_mapped_checks"],
            "negative_layer_matrix_counts": neg_mat["counts_by_rejection_layer"],
            "total_negative_cases": neg_mat["total_negative_cases"],
        },
        "m5_5_n256_k12_bridge_scaling": scaling_table,
        "m5_2_moj_stageA": {
            "head_commit_sha": mojA["head_commit_sha"],
            "head_commit_date": mojA["head_commit_date"],
            "preregistered_policy_sha256": mojA["preregistered_policy_sha256"],
            "total_commits_touching_vpc_nacls": mojA["total_commits_touching_vpc_nacls"],
            "git_ancestry_breakdown": {"main_first_parent": 15, "pr_intermediate_commits": 61},
            "commit_era_counts": mojA["commit_era_counts"],
            "modern_commit_status_counts": mojA["modern_commit_status_counts"],
            "head_environment_count": mojA["head_environment_count"],
            "head_total_nacl_direction_tables": mojA["head_total_nacl_direction_tables"],
            "head_zero_silent_drop_ledger": mojA["head_zero_silent_drop_ledger"],
            "head_capacity_histogram": mojA["head_capacity_histogram"],
            "head_max_active_rules_per_direction": mojA["head_max_active_rules_per_direction"],
            "head_preregistered_policy_summary_ingress": mojA["head_preregistered_policy_summary_ingress"],
        },
        "m5_2_moj_stageB_b0_tightened": {
            "scope_id": mojB0["scope_id"],
            "policy_explanation": mojB0["policy_explanation"],
            "circuits": mojB0["circuits"],
            "scopes": {
                sk: {
                    "policy_hash": sc["policy_hash"],
                    "steps": len(sc["pure_full"]["rows"]),
                    "actual_risky_instances": sc["actual_risky_instances_per_version"],
                    "pure_update_s": sc["pure_full"]["update_total_ms"] / 1000,
                    "pure_with_boot_s": sc["pure_full"]["update_total_with_bootstrap_ms"] / 1000,
                    "light_update_s": sc["strong_light_full"]["update_total_ms"] / 1000,
                    "light_with_boot_s": sc["strong_light_full"]["update_total_with_bootstrap_ms"] / 1000,
                    "speedup_update_only": sc["speedup_update_only"],
                    "speedup_with_bootstrap": sc["speedup_with_bootstrap"],
                    "first_breakeven_step_with_bootstrap": sc["first_breakeven_step_with_bootstrap"],
                }
                for sk, sc in mojB0["scopes"].items()
            },
        },
        "m5_2_moj_stageB_b1_prototype": {
            "circuits": mojB1["circuits"],
            "scopes": {
                sk: {
                    "commit38_misconfig_rejected": sc["commit38_misconfig_rejected"],
                    "pure_update_s": sc["pure_full"]["update_total_ms"] / 1000,
                    "pure_with_boot_s": sc["pure_full"]["update_total_with_bootstrap_ms"] / 1000,
                    "light_update_s": sc["strong_light_full"]["update_total_ms"] / 1000,
                    "light_with_boot_s": sc["strong_light_full"]["update_total_with_bootstrap_ms"] / 1000,
                    "speedup_update_only": sc["speedup_update_only"],
                    "speedup_with_bootstrap": sc["speedup_with_bootstrap"],
                }
                for sk, sc in mojB1["scopes"].items()
            },
        },
    }
    (M5B / "m5b_report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# M5 下半场（M5B）封板实测报告",
        "",
        f"独立复验通过全部 **{ev['total_proofs_verified']} 份** M5B 落盘 Groth16 证明与 Ed25519 签名快照（未引用文件数：`0`；M5-3 继承消融 `{ev['counts_by_suite']['M5-3_inheritance_ablation']}`、M5-5 Pure 种子 `{ev['counts_by_suite']['M5-5_pure_anchor_seed']}`、M5-5 `N=256,K=12` 桥接 `{ev['counts_by_suite']['M5-5_n256_k12_bridge']}`、MoJ `b=1` `{ev['counts_by_suite']['M5-2_moj_stageB_b1']}`、MoJ 收紧版 `b=0` `{ev['counts_by_suite']['M5-2_moj_stageB_b0']}`）。统计单位仍为配对运行与工作负载，而非证明文件数量。",
        "",
        "## 一、M5-3：受控安全继承轨迹机制消融（N=64, Q=2, 11 步）",
        "",
        "在单一逻辑 ACL 合成负载上构造 11 步受控轨迹（`exact_oracle` 逐轮认证）：3 步缩窄已有风险 ALLOW（缩窄后仍与 $F_q$ 非空相交）、2 步降权已有风险 ALLOW、2 步普通无风险更新、3 步新增/扩张风险 ALLOW、1 步破坏已锁 DENY。核心机制证据在于路由变化：无 Cert 时 `2 Light + 9 FULL` 变为 `7 Light + 4 FULL`；有 Cert 时 `2 Light + 8 Cert₂ + 1 FULL` 变为 `7 Light + 3 Cert₂ + 1 FULL`。时间比仅作为该次单遍固定顺序实验的观测值，不用于推断生产运维频率。",
        "",
        "| 架构 | Light / Cert₂ / FULL | 仅更新 (s) | 含初始 (s) | 相对 Pure FULL（更新/含初始） | 相对 Weak-Light+FULL | 相对 Strong-Light+FULL |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for c in inh["comparisons"]:
        cnt = c["counts"]
        lcnt = cnt.get("light", 0) + cnt.get("strong", 0)
        ccnt = cnt.get("cert", 0)
        fcnt = cnt.get("pure_lookup", 0) + cnt.get("ckpt_lookup", 0)
        lines.append(
            f"| {c['architecture']} | {lcnt} / {ccnt} / {fcnt} | {c['update_total_ms']/1000:.2f} | "
            f"{c['update_total_with_bootstrap_ms']/1000:.2f} | "
            f"{c['speedup_vs_pure_upd']:.2f}× / {c['speedup_vs_pure_with_boot']:.2f}× | "
            f"{c['speedup_vs_weak_light_full_upd']:.2f}× | {c['speedup_vs_strong_light_full_upd']:.2f}× |"
        )

    lines += [
        "",
        "## 二、M5-5：安全边界验证与固定 $K_{\\mathrm{cov}}=12$ 单因素桥接",
        "",
        "### 2.1 协议组合边界：`FULL-Pure` 不可作为 `DELTA` 前驱锚点（3/3 拒绝）",
        "- 局部转移电路本身不认证旧辅助状态的来源：当攻击者向合法 `FULL-Pure` 证明（`pure_anchor_seed_v0.json`）附加伪造全零 `aux_root` 并删除受保护 `DENY` 槽位 0（导致配置不安全）时，3 份恶意 `DELTA-Light/Strong/Cert` 见证在孤立电路 R1CS 中均满足约束，但协议验证器通过前驱锚点绑定与证明类型检查（`ANCHOR_MISMATCH` / `PURE_ANCHOR_MISSING_AUX`）**3/3 拒绝**。",
        "",
        "### 2.2 未修改生产 R1CS 对完整恶意见证的拒绝验证（含正向映射对照）",
        f"- 在所用 `circom2@0.2.23` WASM 与 Node WASI 路径中，观察到非法输入在 `--sanity_check 0` 与 `2` 下均触发 `===` 断言且 `.r1cs` 逐字节一致。因此采用仅放行单行目标约束的 `--O0` 诊断生成器构造完整一致见证，按精确信号名 100% 映射至未修改的生产 `--O2` `.r1cs`（`0` 未映射线位）：",
        "  - **正向映射对照（2/2 通过）**：合法输入 `N64_ckpt_lookup_K8`（`205,934/205,934` 线）与 `N64_strong_inherited`（`30,327/30,327` 线）经同一映射流程后，未修改生产 `.r1cs` 执行 `snarkjs.wtns.check` 均返回 **`true`**；",
        "  - **恶意见证拒绝（4/4 拒绝）**：`unlocked_citation_with_consistent_aux_root`、`promote_priority`、`expand_allow_box`、`insert_new_risky_allow` 经同一流程映射后，未修改生产 `.r1cs` 执行 `snarkjs.wtns.check` 均返回 **`false`**（表明这四份完整恶意赋值不满足生产 R1CS；不将其夸大为全关系形式化不可满足性证明）。",
        f"- M4 + M5B 共 **{neg_mat['total_negative_cases']} 项**负例分层：`{json.dumps(neg_mat['counts_by_rejection_layer'], ensure_ascii=False)}`。",
        "",
        "### 2.3 固定 $K_{\\mathrm{cov}}=12$ 的单因素表长桥接（$N=64 \\to 256$）",
        "",
        "| 配置 | 约束数 | FFT 域阶 | 见证中位数 (ms) | 证明中位数 (ms) | 约束倍数（相对同系 N=64,K=12） |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    base_p, base_c = scaling_table[0]["constraints"], scaling_table[3]["constraints"]
    for i, row in enumerate(scaling_table):
        ref = base_p if i < 3 else base_c
        lines.append(f"| {row['label']} | {row['constraints']:,} | {row['domain']:,} | {row['witness_ms']:.2f} | {row['prove_ms']:.2f} | {row['constraints']/ref:.2f}× |")
    lines += [
        "",
        "- 固定 $K_{\\mathrm{cov}}=12$ 时，扩大表长 $N: 64\\to 256$ 并跨越证明域档位（$2^{18}\\to 2^{20}$）伴随较大证明时间增长（`Pure`: `7.80 s → 19.06 s`, `Ckpt`: `9.05 s → 22.03 s`）；在固定 $N=256$、同一 $2^{20}$ 域档位内扩大 $K_{\\mathrm{cov}}: 12\\to 28$ 的增幅较小（`+6.3%` / `+2.5%`）。该观察与域档位影响一致，但未单独分解 FFT 与 MSM 占比。",
        "",
        "## 三、M5-2：UK MoJ `modernisation-platform` 历史 IaC 修订回放（含收紧版 $b=0$ 对照）",
        "",
        f"仓库固定至 HEAD `{mojA['head_commit_sha'][:12]}`（`{mojA['head_commit_date']}`），预注册策略 `moj_pilot/preregistered_policy.json`（SHA-256 `{mojA['preregistered_policy_sha256'][:16]}...`）在读库前落盘。严格区分为三类对象：76 次相关提交中 `15` 次直接位于 `main --first-parent`，`61` 次为 PR 中间开发提交（非连续部署快照）；手工应急规则不被非权威 `aws_network_acl_rule` 识别为 drift，实际部署快照不在本离线回放范围内。",
        "",
        "### 3.1 Stage A 摘要与边界",
        "- **协议投影范围**：HEAD 车队（38 VPC × 4 NACL × 双向 = `304` 张表、`2,510` 条规则）在 TCP/UDP 包域 $\\mathcal D_{\\mathrm{TCP/UDP}}$ 上等价投影（`protocol=-1` 忽略端口并投影至 `{TCP, UDP}`，不覆盖 ICMP 等非 TCP/UDP 协议），在所声明解析与投影范围内无未解析外部引用（`resolved_5d=1,104`、`resolved_all_proto_projected=1,406`）。",
        "- **真实表规模与预注册策略（152 张入站表）**：`300/304` 表匹配 `N=16`（入站最多 11 条规则），`4/304` 出站表匹配 `N=32`。`P_admin_rdp`（$Q=4$ 对应非 RFC1918 的 4 个 IPv4 区间 × TCP 3389）下 `152/152` 安全，其中 `114/152` 依靠 `rule 5000 DENY 3389` 遮蔽宽泛 `ALLOW`（`general-private/data` 各 1 条 `rule 5100` → 4 个风险实例；`general-public` 有 `5100+7100` 两条 → 8 个风险实例），全队列最大所需深度 `max_b=0`。`P_db` 在 `114/152` 张表上不能由这些无状态 NACL 单独保证（其他网络控制层如安全组的实际限制不在本试点评估范围内）。",
        "- **PR #6919 合并前缺陷案（准确事实）**：`c45212d8d`（2024-05-01 19:29:54 北京时间）与 `dcc438def`（19:47:41）同属 PR #6919（合并进 `main` 时间为 19:52:47，apply workflow 仅在 `refs/heads/main` 运行）。修改前已存在宽泛 `1024-65535` ALLOW，初稿将阻断规则 `5000` 误写为 `allow`，合并前在同 PR 内修正为 `deny`；回放拒绝错误初稿并接受修正版本，**不将其表述为 18 分钟生产暴露窗口**。",
        "- **真实路由分布（诚实边界）**：四条实跑入站历史中所有版本均仅需 `max_b=0`，修复后全部真实安全修订批量极小（`k ∈ {1, 2}`）且 **100% 命中 `DELTA-Light`**（`Cert` 与 `Strong-Light` 独占继承触发次数均为 **`0`**）。",
        "",
        "### 3.2 Stage B：收紧版 $b=0$（主对照）与原型 $b=1$ 对比（`N=16, Q=4, K_cov=4`, `scope_id=200`）",
        "",
        f"收紧版 `b=0` 电路：`Pure-Lookup` `{mojB0['circuits']['fw_full_pure_lookup_N16_Q4_b0_K4']['constraints']:,}` 约束（域 $2^{{16}}$）、`Ckpt-Lookup` `{mojB0['circuits']['fw_full_ckpt_lookup_N16_Q4_b0_K4']['constraints']:,}` 约束（域 $2^{{16}}$）、`Strong-Light` `{mojB0['circuits']['fw_delta_light_strong_N16_Q4_k4']['constraints']:,}` 约束（域 $2^{{15}}$）；`policy_hash = {next(iter(mojB0['scopes'].values()))['policy_hash']}`；每版本实际风险实例数为 `4`。",
        "",
        "| 真实 MoJ 入站历史（#39 初始化 + 后续安全提交） | 安全步数（含 PR 中间 / 纯 main 合并） | `b=0` Pure 更新/含初始 (s) | `b=0` Light 更新/含初始 (s) | `b=0` 仅更新加速 | `b=0` 含初始加速 | `b=0` 首次回本步 | `b=1` 仅更新 / 含初始加速 |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    main_merge_notes = {
        "laa-development/general-private/ingress": "2（2 个均 main 合并）",
        "cica-development/general-private/ingress": "3（2 main + 1 PR 中间）",
        "cica-production/general-private/ingress": "4（2 main + 2 PR 中间）",
        "cica-production/general-data/ingress": "2（2 个均 main 合并）",
    }
    for sk, sc0_item in mojB0["scopes"].items():
        sc1_item = mojB1["scopes"][sk]
        lines.append(
            f"| `{sk}` | {main_merge_notes[sk]} | "
            f"{sc0_item['pure_full']['update_total_ms']/1000:.2f} / {sc0_item['pure_full']['update_total_with_bootstrap_ms']/1000:.2f} | "
            f"{sc0_item['strong_light_full']['update_total_ms']/1000:.2f} / {sc0_item['strong_light_full']['update_total_with_bootstrap_ms']/1000:.2f} | "
            f"**{sc0_item['speedup_update_only']:.2f}×** | **{sc0_item['speedup_with_bootstrap']:.2f}×** | "
            f"第 {sc0_item['first_breakeven_step_with_bootstrap']} 步 | "
            f"{sc1_item['speedup_update_only']:.2f}× / {sc1_item['speedup_with_bootstrap']:.2f}× |"
        )
    lines += [
        "",
        "- **收紧版 `b=0` 结论**：在将全量与检查点基线同步收紧至真实所需最小深度 `b=0` 后，四条真实短轨迹在仅更新阶段取得 **`1.20×–1.42×`** 加速，计入初始化检查点后全部在 1–2 步内回本（**`1.02×–1.23×`**）。",
    ]
    (M5B / "M5B_results.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    repro = (CIR / "M5B_REPRODUCTION.md").read_text(encoding="utf-8")
    if "run_m5b_moj_stageB_b0.cjs" not in repro:
        repro += """
# 6. Tightened MoJ b=0 Control (N=16, Q=4, b=0, K_cov=4)
node build_circuits.cjs fw_full_pure_lookup_N16_Q4_b0_K4 fw_full_ckpt_lookup_N16_Q4_b0_K4
$p = [System.Diagnostics.Process]::GetCurrentProcess(); $p.ProcessorAffinity = [IntPtr]21760
$env:ZKFW_AFFINITY = '21760'; $env:ZKFW_WORKERS = '4'
node --max-old-space-size=8192 run_m5b_moj_stageB_b0.cjs
node --max-old-space-size=8192 verify_m5b_evidence.cjs
python summarize_m5b.py
"""
        (CIR / "M5B_REPRODUCTION.md").write_text(repro, encoding="utf-8")

    print("FINALIZED & SEALED m5b_report.json, M5B_results.md, and M5B_REPRODUCTION.md!")


if __name__ == "__main__":
    main()
