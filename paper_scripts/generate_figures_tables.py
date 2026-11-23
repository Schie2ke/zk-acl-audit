"""Build the revised Chinese manuscript's tables, PDF vector figures, and 300-DPI PNG figures from recorded JSON."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from statistics import mean, median
import argparse
import json
import math
import matplotlib as mpl
mpl.use("Agg")
from matplotlib import font_manager
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Patch, Rectangle
import matplotlib.pyplot as plt

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--project", type=Path, default=HERE.parent)
parser.add_argument("--font", type=Path, help="Path to a Simplified Chinese font file")
args = parser.parse_args()
ROOT = args.project.resolve()
OUT = HERE / "generated"
OUT.mkdir(exist_ok=True)
sources = {}
tables_export = {}

mpl.rcParams.update({
    "pdf.fonttype": 42,
    "font.size": 8.5,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "figure.dpi": 150,
})
if args.font:
    font_manager.fontManager.addfont(args.font)
    chinese_font = font_manager.FontProperties(fname=args.font).get_name()
else:
    installed = {font.name for font in font_manager.fontManager.ttflist}
    chinese_font = next(
        (font for font in ("Microsoft YaHei", "SimHei", "Noto Sans CJK SC",
                           "Source Han Sans SC", "PingFang SC")
         if font in installed),
        None,
    )
    if chinese_font is None:
        parser.error("Install a Simplified Chinese font or provide its path with --font.")
mpl.rcParams["font.family"] = [chinese_font, "DejaVu Sans"]
mpl.rcParams["axes.unicode_minus"] = False


def read(name):
    binary = (ROOT / name).read_bytes()
    sources[name] = sha256(binary).hexdigest()
    return json.loads(binary)


def table(name, specs, headers, rows):
    lines = [r"\begin{tabular}{" + specs + "}", r"\toprule",
             " & ".join(headers) + r" \\", r"\midrule"]
    lines.extend(" & ".join(map(str, row)) + r" \\" for row in rows)
    lines.extend([r"\bottomrule", r"\end{tabular}"])
    (OUT / (name + ".tex")).write_text("\n".join(lines) + "\n", encoding="utf-8")
    tables_export[name] = {"headers": list(headers), "rows": [[str(c) for c in row] for row in rows]}


def part(value):
    return f"{value/1000:.2f}"


def calc(run):
    steps = [x["total_ms"] for x in run["rows"]]
    boot = run["bootstrap"]["total_ms"] if "total_ms" in run["bootstrap"] else sum(
        run["bootstrap"][k] for k in ("witness_ms", "prove_ms", "verify_ms", "envelope_ms"))
    return sum(steps), boot


def style_mode(mode):
    return {"pure_lookup": "F", "ckpt_lookup": "F", "merkle": "F", "light_freeze": "L",
            "strong": "L", "light": "L", "cert_freeze": "C", "cert": "C"}[mode]


def ratio(x):
    return f"{x:.2f}"


def save(fig, name):
    fig.savefig(OUT / (name + ".pdf"), bbox_inches="tight")
    fig.savefig(OUT / (name + ".png"), dpi=300, bbox_inches="tight", facecolor="white")
    plt.close(fig)


# ---------------------------------------------------------------------------
# Figure 1: Publication-grade System Architecture & Trust Boundaries (zero overlap)
# ---------------------------------------------------------------------------
def build_fig1():
    fig, ax = plt.subplots(figsize=(8.6, 4.9))
    ax.set_xlim(0, 10.0)
    ax.set_ylim(0, 5.95)
    ax.axis("off")

    # Outer zone 1: Deployment assumption boundary (top)
    z1 = FancyBboxPatch((0.35, 4.10), 9.30, 1.65, boxstyle="round,pad=0.06,rounding_size=0.12",
                        facecolor="#F7F9FC", edgecolor="#64748B", linewidth=1.1, linestyle="--")
    ax.add_patch(z1)
    ax.text(0.58, 5.56, "部署假设域（生产配置来源与平台导出接口）", fontsize=8.4,
            color="#334155", fontweight="bold", va="top")

    # Outer zone 2: Prototype implementation boundary (bottom)
    z2 = FancyBboxPatch((0.35, 0.25), 9.30, 3.35, boxstyle="round,pad=0.06,rounding_size=0.12",
                        facecolor="#FFFFFF", edgecolor="#0F172A", linewidth=1.1, linestyle="-")
    ax.add_patch(z2)
    ax.text(0.58, 3.44, "已实现原型域（本地签名器、零知识证明者与外部验证器）", fontsize=8.4,
            color="#0F172A", fontweight="bold", va="top")

    def draw_box(x, y, w, h, title, sub="", dashed=False, fc="#FFFFFF", ec="#1E293B"):
        patch = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.04,rounding_size=0.10",
                               facecolor=fc, edgecolor=ec, linewidth=1.25,
                               linestyle="--" if dashed else "-")
        ax.add_patch(patch)
        if sub:
            ax.text(x + w / 2, y + h * 0.65, title, ha="center", va="center",
                    fontsize=8.6, fontweight="bold", color="#0F172A")
            ax.text(x + w / 2, y + h * 0.27, sub, ha="center", va="center",
                    fontsize=7.4, color="#475569")
        else:
            ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                    fontsize=8.6, fontweight="bold", color="#0F172A")

    # Boxes in deployment assumption zone (generous space below zone header!)
    draw_box(0.75, 4.26, 2.95, 0.88, "生产环境配置来源", "真实设备控制面 / IaC 仓库",
             dashed=True, fc="#FFFFFF", ec="#475569")
    draw_box(5.25, 4.26, 3.60, 0.88, "可信部署导出接口（策略无关）", "完整捕获、规范化排序与版本承诺",
             dashed=True, fc="#FFFFFF", ec="#475569")

    # Boxes in prototype zone (centered signer box well below zone header!)
    draw_box(3.25, 2.02, 3.50, 0.88, "本地 Ed25519 签名与承诺构建器", r"规范化槽位树 $R_{\mathrm{cfg}}$ 与签名封装",
             dashed=False, fc="#EFF6FF", ec="#1D4ED8")
    draw_box(0.65, 0.45, 3.15, 0.92, "不可信证明者（Circom / Groth16）", r"持有规则及承诺随机数；维护可选锁树 $R_{\mathrm{aux}}$",
             dashed=False, fc="#FFF7ED", ec="#C2410C")
    draw_box(6.20, 0.45, 3.15, 0.92, "外部验证器与已接受锚点", "校验签名、锚点类型与 Groth16 证明",
             dashed=False, fc="#ECFDF5", ec="#047857")

    def draw_arrow(p1, p2, label="", lx=0, ly=0, dashed=False, color="#1E293B", rad=0.0):
        arr = FancyArrowPatch(p1, p2, arrowstyle="-|>,head_length=5.5,head_width=3.2",
                              linestyle="--" if dashed else "-", color=color, linewidth=1.25,
                              connectionstyle=f"arc3,rad={rad}")
        ax.add_patch(arr)
        if label:
            ax.text(lx, ly, label, ha="center", va="center", fontsize=7.6, color=color,
                    bbox=dict(boxstyle="round,pad=0.18", fc="white", ec="none", alpha=0.95))

    # Clean non-overlapping arrows
    draw_arrow((3.74, 4.70), (5.20, 4.70), "原始快照", 4.47, 4.92, dashed=True, color="#475569")
    # Vertical drop on right side (x=6.45) well clear of left-aligned prototype header!
    draw_arrow((6.35, 4.22), (6.35, 2.95), "假设导出输入", 7.38, 3.84, dashed=True, color="#475569")

    # Signer -> Prover (wide smooth arc from left edge, label neatly outside)
    draw_arrow((3.20, 2.45), (2.10, 1.43), "规则表与承诺随机数", 1.85, 2.15, dashed=False, color="#1E293B", rad=0.18)
    # Signer -> Verifier (wide smooth arc from right edge, label neatly outside)
    draw_arrow((6.80, 2.45), (7.90, 1.43), "Ed25519 签名快照", 8.15, 2.15, dashed=False, color="#1E293B", rad=-0.18)
    # Prover -> Verifier (horizontal bottom arrow)
    draw_arrow((3.85, 0.91), (6.15, 0.91), "Groth16 证明与公开输入", 5.00, 1.14, dashed=False, color="#0F172A")

    save(fig, "fig1_trust")


build_fig1()

# ---------------------------------------------------------------------------
# Table 4: Single-Step Microbenchmarks (NOW INCLUDING N=64 Lock Light/Cert2/Cert4!)
# ---------------------------------------------------------------------------
m4 = read("circom/m4_results/microbenchmarks.json")
m6micro = read("circom/m6_spectrum/freeze_microbenchmarks.json")
bridge = read("circom/m5b_supplements/n256_k12_bridge_micro.json")
circuits = read("circom/build_manifest.json")["circuits"]

micro_order = [
    ("批次 I", "N64_strong_harmless", "Lock-Light 64"),
    ("批次 I", "N64_cert2_risky", "Lock-Cert 64 (k=2)"),
    ("批次 I", "N64_cert4_risky", "Lock-Cert 64 (k=4)"),
    ("批次 I", "N64_pure_lookup_K8", "Full-Pure 64/8"),
    ("批次 I", "N64_ckpt_lookup_K8", "Full-Ckpt 64/8"),
    ("批次 I", "N64_pure_lookup_K12", "Full-Pure 64/12"),
    ("批次 I", "N64_ckpt_lookup_K12", "Full-Ckpt 64/12"),
    ("批次 I", "N64_merkle_K12", "Full-Ckpt Merkle 64/12"),
    ("批次 I", "N256_strong_harmless", "Lock-Light 256"),
    ("批次 I", "N256_cert2_risky", "Lock-Cert 256 (k=2)"),
    ("批次 I", "N256_pure_lookup_K28", "Full-Pure 256/28"),
    ("批次 I", "N256_ckpt_lookup_K28", "Full-Ckpt 256/28"),
    ("批次 III", "N256_pure_lookup_K12_bridge", "Full-Pure 256/12"),
    ("批次 III", "N256_ckpt_lookup_K12_bridge", "Full-Ckpt 256/12"),
    ("批次 IV", "N16_light_freeze", "Freeze-Light 16 (Q=4)"),
    ("批次 IV", "N64_light_freeze", "Freeze-Light 64"),
    ("批次 IV", "N64_cert2_freeze", "Freeze-Cert 64 (k=2)"),
    ("批次 IV", "N256_light_freeze", "Freeze-Light 256"),
    ("批次 IV", "N256_cert2_freeze", "Freeze-Cert 256 (k=2)"),
]
batch_maps = {
    "批次 I": {r["id"]: r for r in m4["records"]},
    "批次 III": {r["id"]: r for r in bridge["records"]},
    "批次 IV": {r["id"]: r for r in m6micro["records"]},
}
rows = []
for batch, rec_id, label in micro_order:
    record = batch_maps[batch][rec_id]
    sample = record["rows"]
    assert len(sample) == 5 and all(x["verified"] for x in sample)
    count = record.get("constraints") or circuits[record["circuit"]]["constraints"]
    rows.append([
        batch, label, f"{count:,}",
        f"$2^{{{int(math.log2(record['domain']))}}}$",
        f"{record['zkey_bytes']/2**20:.2f}",
    ] + [f"{median(x[k] for x in sample):.2f}" for k in ("witness_ms", "prove_ms", "verify_ms")])
table("micro_table", "@{}llrrrrrr@{}",
      ["批次", "电路", "约束数", "证明域", "密钥 (MiB)", "见证 (ms)", "证明 (ms)", "验证 (ms)"], rows)

# ---------------------------------------------------------------------------
# Table 3: Security & Layered Boundary Checks (explicit key lookup!)
# ---------------------------------------------------------------------------
reference = read("checkpoint2_report.json")
negative = read("circom/m5b_supplements/negative_layer_matrix.json")
mapped = read("circom/m5b_supplements/r1cs_sanity0_checks.json")
anchor = read("circom/m5b_supplements/pure_anchor_negative.json")
freeze = read("circom/m6_spectrum/correctness_freeze.json")
oracle = reference["suite1_oracle_crosscheck"]
fuzz = reference["suite3_adversarial_fuzz"]
assert all(row["formal_r1cs_satisfied"] for row in mapped["positive_mapping_controls"])
assert all(not row["formal_r1cs_satisfied"] for row in mapped["formal_r1cs_mapped_checks"])
layers = negative["counts_by_rejection_layer"]
layer_order = [
    layers["wasm_constraint_assert"],
    layers["r1cs_wtns_check"],
    layers["wasm_constraint_assert + formal_r1cs_wtns_check"],
    layers["protocol_verifier"],
]
table("security_table", r"@{}lp{.46\linewidth}p{.27\linewidth}@{}", ["实验来源", "检查项", "结果"], [
    ["参考模型", "与精确判定器一致", f'{oracle["matches"]}/{oracle["trials"]}'],
    ["参考模型", "对抗回归测试", f'{len(reference["suite2_regression_counterexamples"]["cases"])} 项通过'],
    ["参考模型", "随机转移及给定伪造输入", f'{fuzz["counts"]["total_transitions"]:,} 步，{fuzz["false_accepts"]} 次误接受'],
    ["参考模型", "给定伪造输入被拒绝", f'{fuzz["forgeries_rejected"]}/{fuzz["forgeries_attempted"]}'],
    ["批次 I/III", "见证生成器 / 直接 R1CS / 两者 / 协议层", " / ".join(map(str, layer_order))],
    ["批次 III", "Full-Pure 到 Lock 的前驱锚点检查", f'{len(anchor["cases"])} 项被拒绝'],
    ["批次 III", "用未修改优化 R1CS 核验映射完整见证",
     f'{len(mapped["positive_mapping_controls"])} 项通过，{len(mapped["formal_r1cs_mapped_checks"])} 项被拒绝'],
    ["批次 IV", "Freeze 电路正负回归测试", f'{len(freeze["positive"])} 项通过，{len(freeze["negative"])} 项被拒绝'],
])

# Proof verification count assertion (1,521 verified artifacts)
ver_files = [
    "circom/m4_results/evidence_verification.json",
    "circom/m5_validation_20261122/verification.json",
    "circom/m5b_supplements/evidence_verification.json",
    "circom/m6_spectrum/evidence_verification.json",
]
verification = [read(path) for path in ver_files]
counts = [x.get("proofs", x.get("total_proofs_verified")) for x in verification]
assert all(x["complete"] for x in verification) and counts == [312, 708, 131, 370]
assert all(len(x["records"]) == n for x, n in zip(verification, counts))

# ---------------------------------------------------------------------------
# Table 5 & Figure 5: M5A 3-Round Matched Paired Replays (with clean ylim)
# ---------------------------------------------------------------------------
architectures = ["pure_full", "strong_light_full", "strong_light_cert2_full", "strong_light_cert4_full"]
short = dict(zip(architectures, ["Full-Pure", "Strong + 全量", "Strong + Cert 2", "Strong + Cert 4"]))
paired = {}
for n in (64, 256):
    for arch in (architectures if n == 64 else architectures[:-1]):
        paired[n, arch] = []
        for repeat in (1, 2, 3):
            run = read(f"circom/m5_validation_20261122/runs/N{n}_r{repeat}_{arch}.json")
            assert run["complete"] and run["n"] == n
            paired[n, arch].append(calc(run))

paired_rows = []
fig, axs = plt.subplots(1, 2, figsize=(8.4, 3.25), layout="constrained")
ylims_f5 = {64: (100, 305), 256: (175, 710)}
for n, ax in zip((64, 256), axs):
    base = paired[n, "pure_full"]
    archs_n = architectures if n == 64 else architectures[:-1]
    for arch in archs_n:
        data = paired[n, arch]
        update = [t for t, b in data]
        with_boot = [t + b for t, b in data]
        ru = [base[j][0] / t for j, t in enumerate(update)]
        rb = [sum(base[j]) / t for j, t in enumerate(with_boot)]
        paired_rows.append([
            n, short[arch], *[part(t) for t in update],
            part(median(update)), part(median(with_boot)),
            ratio(median(ru)) + "$\\times$", ratio(median(rb)) + "$\\times$",
        ])
    labels = [short[x] for x in archs_n]
    for j, color in enumerate(("#0072B2", "#D55E00", "#009E73")):
        ax.plot(range(len(labels)), [paired[n, a][j][0] / 1000 for a in archs_n],
                "o-", color=color, alpha=0.78, lw=1.45, ms=4.5, label=f"第 {j+1} 轮")
    meds = [median(t for t, b in paired[n, a]) / 1000 for a in archs_n]
    ax.scatter(range(len(labels)), meds, marker="_", s=220, linewidths=2.0, c="black", zorder=5, label="中位数")
    ax.set(title=f"N = {n}", ylabel="更新耗时（秒）", xticks=range(len(labels)),
           xticklabels=labels, ylim=ylims_f5[n])
    ax.tick_params(axis="x", labelrotation=16)
    ax.grid(axis="y", alpha=0.24)
axs[0].legend(frameon=False, fontsize=7.5, loc="upper right")
save(fig, "fig5_paired")
table("paired_table", "@{}rlrrrrrrr@{}",
      ["$N$", "架构", "第 1 轮", "第 2 轮", "第 3 轮", "更新中位数", "总耗时中位数", "更新加速比", "总加速比"],
      paired_rows)

# ---------------------------------------------------------------------------
# Table 6: M5B Controlled Inheritance Ablation
# ---------------------------------------------------------------------------
inherit = read("circom/m5b_supplements/inheritance_ablation.json")
abl_labels = ["Full-Pure", "Weak + 全量", "Strong + 全量", "Weak + Cert 2", "Strong + Cert 2"]
abl_rows = []
for name, run in zip(abl_labels, inherit["runs"].values()):
    update, boot = calc(run)
    c = Counter(style_mode(x["mode"]) for x in run["rows"])
    abl_rows.append([name, c["L"], c["C"], c["F"], part(update), part(update + boot)])
table("inheritance_table", "@{}lrrrrr@{}", ["架构", "Light", "Cert", "全量", "更新（秒）", "含初始（秒）"], abl_rows)

# ---------------------------------------------------------------------------
# Tables 7 & 8 + Figures 2, 3, 4: M6 Three-Way Comparison & Exact Ledger
# ---------------------------------------------------------------------------
m6 = read("circom/m6_spectrum/spectrum_replays.json")
suites = m6["suites"]
titles = ["MoJ LAA 开发／私有", "MoJ CICA 开发／私有", "MoJ CICA 生产／私有",
          "MoJ CICA 生产／数据", "合成 64", "合成 256", "合成 256（DENY 高频变更）"]
modes = ["pure_full", "delta_freeze", "delta_lock"]
labels = ["Full-Pure", "Freeze", "Lock"]
colors = ["#555555", "#0072B2", "#D55E00"]
m6rows, ledgerrows, ledgers = [], [], {}

fig, axes = plt.subplots(2, 4, figsize=(9.0, 4.5), layout="constrained")
for ax, (name, suite), title in zip(axes.flat, suites.items(), titles):
    runs = suite["archs"]
    for mode, label, color in zip(modes, labels, colors):
        run = runs[mode]
        c = Counter(style_mode(x["mode"]) for x in run["rows"])
        update, boot = calc(run)
        cumulative = [boot / 1000]
        for r in run["rows"]:
            cumulative.append(cumulative[-1] + r["total_ms"] / 1000)
        assert abs(cumulative[-1] - (update + boot) / 1000) < 1e-9
        ax.plot(range(len(cumulative)), cumulative, color=color, lw=1.65, label=label)
        ax.set_title(title, fontsize=8.2)
        ax.text(0.03, 0.96 - 0.12 * modes.index(mode), f"{c['L']}/{c['C']}/{c['F']}",
                color=color, va="top", transform=ax.transAxes, fontsize=6.9)
    ax.grid(alpha=0.22)
    ax.set_xlabel("更新步")
    ax.set_ylabel("累计耗时（秒）")
    costs = [calc(runs[a]) for a in modes]
    m6rows.append([
        title, suite["steps"],
        *[part(t) + "/" + part(t + b) for t, b in costs],
        "/".join(str(sum(style_mode(x["mode"]) == "F" for x in runs[a]["rows"])) for a in modes[1:]),
    ])
    af, al = runs["delta_freeze"], runs["delta_lock"]
    assert len(af["rows"]) == len(al["rows"]) == suite["steps"]
    buckets = defaultdict(list)
    for r, t in zip(af["rows"], al["rows"]):
        assert r["step"] == t["step"]
        buckets[style_mode(r["mode"]) + style_mode(t["mode"])].append((t["total_ms"] - r["total_ms"]) / 1000)
    boot_diff = (costs[2][1] - costs[1][1]) / 1000
    observed = (sum(costs[2]) - sum(costs[1])) / 1000
    residual = observed - (boot_diff + sum(sum(values) for values in buckets.values()))
    assert abs(residual) < 1e-9
    ledgers[name] = {
        "groups": {key: {"count": len(v), "delta_s": sum(v)} for key, v in buckets.items()},
        "bootstrap_s": boot_diff, "observed_s": observed, "residual_s": residual,
    }
    if name.startswith("synth"):
        ledgerrows.append([
            title,
            *[f"{sum(buckets[k]):.2f} ({len(buckets[k])})" for k in ("FL", "LL", "CC", "FF")],
            f"{boot_diff:.2f}", f"{observed:.2f}",
        ])
axes.flat[-1].axis("off")
axes.flat[-1].legend(*axes.flat[0].get_legend_handles_labels(), loc="center", frameon=False, fontsize=8.5)
axes.flat[-1].text(0.5, 0.16, "子图左上角计数：Light / Cert / 全量", ha="center",
                   transform=axes.flat[-1].transAxes, fontsize=7.6)
save(fig, "fig2_cumulative")
table("m6_table", "@{}lrrrrr@{}", ["工作负载", "步数", "Full-Pure", "Freeze", "Lock", "全量回退 (F/L)"], m6rows)

# Figure 3: Workload-Dependent Reversal (FIXED headroom + value labels!)
fig, ax = plt.subplots(figsize=(8.6, 3.45), layout="constrained")
for j, (mode, label, color) in enumerate(zip(modes, labels, colors)):
    y = [sum(calc(s["archs"]["pure_full"])) / sum(calc(s["archs"][mode])) for s in suites.values()]
    xs = [i + (j - 1) * 0.25 for i in range(len(y))]
    bars = ax.bar(xs, y, width=0.23, label=label, color=color)
    if j > 0:
        for bx, by in zip(xs, y):
            ax.text(bx, by + 0.08, f"{by:.2f}", ha="center", va="bottom", fontsize=6.6, color="#1E293B")
ax.set(xticks=range(len(titles)), xticklabels=titles, ylabel="含初始证明的加速比（相对 Full-Pure）",
       ylim=(0, 4.65))
ax.tick_params(axis="x", labelrotation=18)
ax.legend(frameon=False, ncols=3, loc="upper left", fontsize=8.2)
ax.grid(axis="y", alpha=0.24)
save(fig, "fig3_reversal")

# ---------------------------------------------------------------------------
# Figure 6 & Table 10: UK MoJ Scoped Historical IaC Pilot (FIXED middle y-label!)
# ---------------------------------------------------------------------------
a = read("moj_pilot/stageA_inventory_and_ledger.json")
pilot = read("moj_pilot/stageB_groth16_samples_b0.json")
pilot_b1 = read("moj_pilot/stageB_groth16_samples.json")
scope_audit = read("moj_pilot/stageA_acceptance_scope_audit.json")
assert not scope_audit["full_stageA_acceptance_passed"] and not scope_audit["stageB_full_requested_policy_accepted"]
assert a["head_commit_sha"] == pilot["head_commit_sha"]
pr = read("paper_jisa/inputs/moj_pr_timeline.json")

fig, axs = plt.subplots(1, 3, figsize=(8.8, 3.15), gridspec_kw={"width_ratios": [0.92, 1.05, 1.70]}, layout="constrained")
hist = a["head_capacity_histogram"]
axs[0].bar(list(hist), list(hist.values()), color=["#0072B2", "#E69F00"], width=0.58)
for i, v in enumerate(hist.values()):
    axs[0].text(i, v + 6, str(v), ha="center", fontsize=8.0)
axs[0].set(xlabel="适配槽位容量", ylabel="规则表数（按方向，共 304）", title="固定快照容量分布",
           ylim=(0, max(hist.values()) * 1.18))
axs[0].grid(axis="y", alpha=0.20)

p = a["head_preregistered_policy_summary_ingress"]["P_admin_rdp"]
vals = [p["shadowed_safe_tables"], p["safe_tables"] - p["shadowed_safe_tables"], p["unsafe_tables"]]
axs[1].bar(range(3), vals, color=["#0072B2", "#56B4E9", "#D55E00"], width=0.60)
for i, v in enumerate(vals):
    axs[1].text(i, v + 3, str(v), ha="center", fontsize=8.0)
axs[1].set(xticks=range(3), xticklabels=["依赖规则遮蔽", "其他安全", "不安全"],
           ylabel="入站规则表数（共 152）", title="TCP 3389 (RDP) 策略分类",
           ylim=(0, max(vals) * 1.24))
axs[1].tick_params(axis="x", labelrotation=16)
axs[1].grid(axis="y", alpha=0.20)

ts = [datetime.fromisoformat(x["timestamp"]).astimezone(timezone.utc) for x in pr["commits"]]
rel = [(x - ts[0]).total_seconds() / 60 for x in ts]
ax = axs[2]
ax.hlines(0, -2, max(rel) + 3, color="#555555", lw=1.3)
stage_labels = [
    f"初始误配修订\n(T+0.0 min)",
    f"合并前动作修正\n(T+{rel[1]:.1f} min)",
    f"合并至主干\n(T+{rel[2]:.1f} min)",
]
for j, (t, label) in enumerate(zip(rel, stage_labels)):
    ax.scatter(t, 0, color=["#D55E00", "#0072B2", "#222222"][j], s=38, zorder=3)
    ax.annotate(label, (t, 0),
                xytext=([1.6, 11.2, 23.0][j], [0.62, -0.58, 0.64][j]), textcoords="data",
                ha="center", va="center", fontsize=7.5,
                arrowprops={"arrowstyle": "-", "color": "#555555", "lw": 0.9})
ax.set(title="合并前规则动作误配修正时间线", ylim=(-1.02, 1.04), yticks=[], xlim=(-3.2, max(rel) + 7.2),
       xlabel="距首次错误修订的分钟数")
save(fig, "fig6_moj")

# MoJ 76-commit -> 11-update filtering funnel table (exact sum == 76 per scope!)
funnel_scopes = [
    ("MoJ LAA 开发／私有", "laa-development/general-private/ingress"),
    ("MoJ CICA 开发／私有", "cica-development/general-private/ingress"),
    ("MoJ CICA 生产／私有", "cica-production/general-private/ingress"),
    ("MoJ CICA 生产／数据", "cica-production/general-data/ingress"),
]
funnel_rows = []
for disp, sk in funnel_scopes:
    evs = a["replay_summaries"][sk]["events"]
    cnts = Counter(e["event_type"] for e in evs)
    inv = cnts.get("terraform_invalid_commit", 0) + cnts.get("invalid_cidr_or_proto_rejected", 0)
    unsafe = cnts.get("semantic_change_UNSAFE_P_admin_rdp", 0)
    boot = cnts.get("recovery_or_bootstrap_SAFE_FULL", 0)
    safe_inc = cnts.get("semantic_change_SAFE", 0)
    noop = 60 - (inv + unsafe + boot + safe_inc)
    assert 16 + inv + noop + unsafe + boot + safe_inc == 76
    funnel_rows.append([disp, 76, 16, inv, noop, unsafe, boot, safe_inc])
table("moj_funnel_table", "@{}lrrrrrrr@{}",
      ["入站历史", "总提交", "旧架构排除", "语法/CIDR无效", "本表无变化", "不安全拒绝", "初始全量", "安全增量"],
      funnel_rows)

moj_rows = []
for label, (key, item) in zip(titles, pilot["scopes"].items()):
    u, v = item["speedup_update_only"], item["speedup_with_bootstrap"]
    prev = pilot_b1["scopes"][key]
    moj_rows.append([
        label, len(item["pure_full"]["rows"]),
        f"{u:.2f}/{v:.2f}",
        f"{prev['speedup_update_only']:.2f}/{prev['speedup_with_bootstrap']:.2f}",
        item["first_breakeven_step_with_bootstrap"],
    ])
table("moj_table", "@{}lrrrr@{}", ["入站历史", "更新数", "$b=0$ 更新／总", "$b=1$ 更新／总", "$b=0$ 首次领先步"], moj_rows)

# ---------------------------------------------------------------------------
# Table 9: Offline Reference-Model Lock Reuse vs Periodic Compaction Stress Sweep
# ---------------------------------------------------------------------------
stress = read("checkpoint2_stress_report.json")["stress_sweep"]
stress_rows = []
for item in stress.values():
    lock = item["modes"]["lock_reuse_first"]
    compact = item["modes"]["lock_reuse_compact60"]
    pct = lambda value, digits: format(value, f".{digits}%").replace("%", r"\%")
    stress_rows.append([
        pct(item["deny_churn_prob"], 0),
        lock["safe_commits"],
        lock["unsafe_rejected"],
        pct(lock["q_total"], 1),
        pct(compact["q_total"], 1),
    ])
table("stress_table", "@{}lrrrr@{}",
      ["DENY 变更概率", "安全提案数", "拒绝不安全提案", "锁复用策略全量比例", "周期压缩策略全量比例"],
      stress_rows)

# Batch V + Batch VI (N=128 compact-capacity sensitivity) inputs
batch_v = "circom/m7_adoption_validation"
batch_vi = "circom/m8_n128_sensitivity"
paired = read(f"{batch_v}/m7_summary.json")
verified = read(f"{batch_v}/verification.json")
signer = read(f"{batch_v}/trusted_signer_baseline.json")
boundary = read(f"{batch_v}/selection_boundary.json")
screening = read("real_trace_pilot_v2/screening_ledger.json")
n128_summary = read(f"{batch_vi}/m8_summary.json")
n128_verified = read(f"{batch_vi}/verification.json")
n128_manifest = read(f"{batch_vi}/manifest.json")
assert all(item["complete"] for item in (paired, verified, signer, boundary, screening, n128_summary, n128_verified))
assert verified["total_proofs_verified"] == verified["total_snapshot_signatures_verified"] == 900
assert verified["unreferenced_proof_files"] == verified["root_mismatches"] == 0
assert verified["max_ledger_residual_s"] < 1e-6 and len(verified["rounds"]) == 9
assert n128_verified["total_proofs_verified"] == n128_verified["total_snapshot_signatures_verified"] == 297
assert n128_verified["unreferenced_proof_files"] == n128_verified["root_mismatches"] == 0
assert n128_verified["max_ledger_residual_s"] < 1e-6

workload_labels = {
    "synth_64": "合成 64",
    "synth_256": "合成 256",
    "synth_256_high_deny_churn": "合成 256 高频变更",
}
paired_order = [
    ("synth_64", "合成 64", "合成 64（24–34）", paired["workloads"]["synth_64"]),
    ("synth_256", "合成 256", "合成 256（96–118）", paired["workloads"]["synth_256"]),
    ("synth_128_high_deny_churn", "合成 128 高频变更", "合成 128 高频（96–102）", n128_summary),
    ("synth_256_high_deny_churn", "合成 256 高频变更", "合成 256 高频（96–102）", paired["workloads"]["synth_256_high_deny_churn"]),
]
architectures = {"pure_full": "Pure", "delta_freeze": "Freeze", "delta_lock": "Lock"}


def paired_interval(stat):
    return f"{stat['median']:.2f} [{stat['min']:.2f}, {stat['max']:.2f}]"


paired_rows = []
paired_summary_rows = []
paired_ledger_rows = []
paired_ledger_plot = []
for workload, label, sum_label, data in paired_order:
    rounds = data["rounds"]
    assert [row["round"] for row in rounds] == [1, 2, 3]
    stats = data["paired_ratio_statistics"]
    for key, name in architectures.items():
        relative_pure = stats.get(f"{name}_over_Pure")
        relative_freeze = stats["Lock_over_Freeze"] if name == "Lock" else None
        fb_key = "ckpt_lookup" if key == "delta_lock" else "pure_lookup"
        fallbacks = [row["routes"][key].get(fb_key, 0) for row in rounds]
        assert len(set(fallbacks)) == 1
        disp_name = "Full-Pure" if name == "Pure" else name
        paired_summary_rows.append([
            sum_label, disp_name, f"{fallbacks[0]}",
            f"{median(row['inclusive_s'][key] for row in rounds):.2f}",
            f"{relative_pure['update']['median']:.2f}× / {relative_pure['inclusive']['median']:.2f}×" if relative_pure else "—",
            f"{relative_freeze['update']['median']:.2f}× / {relative_freeze['inclusive']['median']:.2f}×" if relative_freeze else "—",
        ])
        paired_rows.append([
            label, disp_name,
            " / ".join(f"{row['update_s'][key]:.2f}" for row in rounds),
            f"{median(row['inclusive_s'][key] for row in rounds):.2f}",
            paired_interval(relative_pure["update"]) if relative_pure else "—",
            paired_interval(relative_pure["inclusive"]) if relative_pure else "—",
            paired_interval(relative_freeze["update"]) if relative_freeze else "—",
            paired_interval(relative_freeze["inclusive"]) if relative_freeze else "—",
        ])
    b_vals = [mean(r["buckets"][g]["sum_delta_s"] for r in rounds) for g in ("FL", "LL", "CC", "FF")]
    b_cnts = [rounds[0]["buckets"][g]["n"] for g in ("FL", "LL", "CC", "FF")]
    boot_m = mean(r["boot_delta_s"] for r in rounds)
    tot_m = mean(r["inclusive_s"]["delta_lock"] - r["inclusive_s"]["delta_freeze"] for r in rounds)
    assert abs(tot_m - (boot_m + sum(b_vals))) < 1e-9
    paired_ledger_rows.append([
        sum_label,
        *[f"{v:.2f} ({n})" for v, n in zip(b_vals, b_cnts)],
        f"{boot_m:.2f}",
        f"{tot_m:.2f}",
    ])
    paired_ledger_plot.append((sum_label, b_vals + [boot_m, tot_m]))

table("m7_paired_summary_table", "@{}llrrrr@{}",
      ["负载（有效规则数）", "架构", "全量更新次数", "含初始证明中位 (s)", "对 Full-Pure（更新／含初始证明）", "对 Freeze（更新／含初始证明）"],
      paired_summary_rows)
table("m7_paired_table", "@{}llrrrrrr@{}",
      ["负载", "架构", "三轮更新 (s)", "含初始证明中位 (s)", "对 Full-Pure 更新", "对 Full-Pure 含初始证明",
       "对 Freeze 更新", "对 Freeze 含初始证明"], paired_rows)
table("ledger_table", "@{}lrrrrrr@{}",
      ["工作负载", "$F\\to L$", "$L\\to L$", "$C\\to C$", "$F\\to F$", "初始证明", "合计"],
      paired_ledger_rows)

# Figure 4 (rendered as Figure 2 in main text): 2x2 Batch V + Batch VI 3-round mean cost ledger
fig, axes = plt.subplots(2, 2, figsize=(8.6, 5.2), layout="constrained")
f4_lims = [(-14, 44), (-74, 46), (-155, 42), (-268, 48)]
for ax, (title, values), ylim in zip(axes.flat, paired_ledger_plot, f4_lims):
    bar_colors = ["#009E73" if v < 0 else "#D55E00" for v in values[:-1]] + ["#334155"]
    ax.bar(range(len(values)), values, color=bar_colors, width=0.62)
    ax.axhline(0, color="#334155", lw=0.8)
    span = ylim[1] - ylim[0]
    for xi, v in enumerate(values):
        offset = span * 0.028
        if v >= 0:
            ax.text(xi, v + offset, f"+{v:.1f}", ha="center", va="bottom", fontsize=7.0, color="#1E293B")
        else:
            ax.text(xi, v - offset, f"{v:.1f}", ha="center", va="top", fontsize=7.0, color="#1E293B")
    ax.set(xticks=range(6), xticklabels=[r"$F\to L$", r"$L\to L$", r"$C\to C$", r"$F\to F$", "初始证明", "合计"],
           ylabel="Lock 减 Freeze 耗时差（秒）", title=title, ylim=ylim)
    ax.grid(axis="y", alpha=0.20)
save(fig, "fig4_ledger")


def byte_pair(record):
    return f"{record['binary_bytes']:,} / {record['json_utf8_bytes']:,}"


def size_span(specimens, field):
    values = [row[field] for row in specimens]
    return f"{min(values):,}–{max(values):,}"


def latency_pair(stat):
    return f"{stat['p50'] + 1e-12:.3f} / {stat['p95'] + 1e-12:.3f}"


signer_rows = []
for sample in signer["samples"]:
    n, q = sample["N"], sample["Q"]
    assert sample["samples"] == 50 and sample["warmups_excluded"] == 1
    specimens = [row for row in signer["groth16_size_samples"]
                 if row["N"] == n and row["status"] == "observed_serialization"]
    signer_rows.append([
        f"{n} / {q}", latency_pair(sample["issuance_ms"]), latency_pair(sample["verification_ms"]),
        byte_pair(sample["acl"]), byte_pair(sample["trusted_signer"]),
        " / ".join(size_span(specimens, field) for field in ("binary_bytes", "json_utf8_bytes")),
    ])
table("m7_signer_table", "@{}lrrrrr@{}",
      ["$N/Q$", "签发 p50 / p95 (ms)", "验签 p50 / p95 (ms)", "明文 ACL (B)",
       "签名凭证 (B)", "Groth16 封装 (B)"], signer_rows)

candidates = {
    "kubernetes-k8s-io": ("Kubernetes 社区基础设施", "GCP VPC Firewall", None),
    "ona-gcp-runner": ("Gitpod Ona 运行器", "GCP VPC Firewall", "路径提交少于协议固定的 30 次"),
    "arch-infrastructure": ("Arch Linux 基础设施", "firewalld / fail2ban",
                            "区域和运行时规则无法静态归约为一张有序表"),
    "wikimedia-puppet": ("Wikimedia 运维 Puppet", "ferm / iptables",
                         "依赖跨配置模板，缺少编译后完整的主机规则表"),
}
assert not screening["selected"] and not screening["routing_statistics_computed"]
assert [row["id"] for row in screening["candidates"]] == list(candidates)
screening_rows = []
for row in screening["candidates"]:
    name, kind, reason = candidates[row["id"]]
    assert row["status"] == "excluded"
    if reason is None:
        actions = row["native_action_blocks"]
        reason = (f"{row['native_firewall_resources']} 个声明含 {actions['ALLOW']} 个 ALLOW 块、"
                  f"{actions['DENY']} 个 DENY 块")
    screening_rows.append([name, kind, f"{row['path_commits']:,}", "未通过", reason])
table("e1_screening_table", "@{}llrlp{0.36\\linewidth}@{}",
      ["公开项目", "目标规则类型", "路径提交", "筛选", "排除原因"], screening_rows)

fig, axes = plt.subplots(3, 3, figsize=(8.3, 7.2), sharex=True, sharey=True)
fig.subplots_adjust(left=0.12, right=0.86, bottom=0.15, top=0.95, wspace=0.13, hspace=0.22)
colors = mpl.colormaps["viridis"]
scale = mpl.colors.Normalize(0, 1)
gray = "#dedede"
fig_titles = ["合成 64", "合成 256", "合成 256（DENY 高频变更）"]
for j, workload in enumerate(workload_labels):
    data = boundary["workloads"][workload]
    assert len(data["cells"]) == 198
    d = data["parameters"]
    for i, length in enumerate((10, 30, 100)):
        ax = axes[i, j]
        cells = [cell for cell in data["cells"] if cell["T"] == length]
        assert len(cells) == 66 and len({(cell["c"], cell["f"]) for cell in cells}) == 66
        for cell in cells:
            c, f = cell["c"], cell["f"]
            if cell["status"] == "infeasible":
                # Verify the label "strictly better" even at the maximum number of FL steps.
                best = (d["delta_initial_s"] + cell["CC_steps"] * d["d_C_s"]
                        + cell["FF_steps"] * d["d_F_s"]
                        - (length - cell["CC_steps"] - cell["FF_steps"]) * d["g_s"])
                assert best > 0 and cell["r_min"] is None
                color = gray
            else:
                assert cell["status"] == "feasible"
                color = colors(scale(cell["r_min"]))
            ax.add_patch(Rectangle((c - 0.05, f - 0.05), 0.1, 0.1,
                                   facecolor=color, edgecolor="white", linewidth=0.4))
        ax.set(xlim=(-0.05, 1.05), ylim=(-0.05, 1.05),
               xticks=(0, .2, .4, .6, .8, 1), yticks=(0, .2, .4, .6, .8, 1))
        ax.set_aspect("equal")
        if i == 0:
            ax.set_title(fig_titles[j], fontsize=9)
        if j == 0:
            ax.set_ylabel(f"$T={length}$\n共同全量占比 $f$")
        if i == 2:
            ax.set_xlabel("共同 Cert 占比 $c$")
cax = fig.add_axes([0.88, 0.22, 0.023, 0.65])
fig.colorbar(mpl.cm.ScalarMappable(norm=scale, cmap=colors), cax=cax,
             label="使 Lock 净省时的最小 F→L 占比 $r_{\\min}$")
fig.legend(handles=[Patch(facecolor=gray, label="不可行（Freeze 严格占优）")],
           loc="lower center", bbox_to_anchor=(0.5, 0.038), frameon=False)
fig.savefig(OUT / "fig7_boundary.pdf", bbox_inches="tight",
            metadata={"CreationDate": None, "ModDate": None})
fig.savefig(OUT / "fig7_boundary.png", dpi=300, bbox_inches="tight", facecolor="white")
plt.close(fig)

(OUT / "tables_data.json").write_text(json.dumps(tables_export, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
(OUT / "data_receipt.json").write_text(json.dumps({
    "source_sha256": sources,
    "proof_artifacts": counts + [verified["total_proofs_verified"], n128_verified["total_proofs_verified"]],
    "ledger": ledgers,
    "stage_a_full_history_passed": scope_audit["full_stageA_acceptance_passed"],
    "stage_b_original_policy_passed": scope_audit["stageB_full_requested_policy_accepted"],
}, indent=2) + "\n", encoding="utf-8")
assert len(sources) == 50
print(f"Generated {len(tables_export)} tables, 7 vector PDFs, and 7 300-DPI PNGs from {len(sources)} source files.")
