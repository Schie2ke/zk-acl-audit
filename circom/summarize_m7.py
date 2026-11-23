"""Summarize independently verified Batch V measurements and the Eq. (7) scenarios."""
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import median
import json

OUT = Path(__file__).resolve().parent / "m7_adoption_validation"
WORKLOADS = ["synth_64", "synth_256", "synth_256_high_deny_churn"]
ARCH = ("pure_full", "delta_freeze", "delta_lock")
NATIVE = {"pure_lookup": "F", "ckpt_lookup": "F", "cert": "C", "cert_freeze": "C",
          "strong": "L", "light_freeze": "L"}


def read(name):
    return json.loads((OUT / name).read_bytes())


def put(name, value):
    tmp = OUT / (name + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    tmp.replace(OUT / name)


def robust(values):
    return {"median": median(values), "min": min(values), "max": max(values)}


def evaluate_workload(name):
    series = []
    for round_no in (1, 2, 3):
        runs = {arch: read(f"runs/{name}_r{round_no}_{arch}.json") for arch in ARCH}
        for run in runs.values():
            assert run["complete"] and run["workload"] == name
        freeze, lock = runs["delta_freeze"], runs["delta_lock"]
        update = {arch: r["update_total_ms"] / 1000 for arch, r in runs.items()}
        incl = {arch: r["update_total_with_bootstrap_ms"] / 1000 for arch, r in runs.items()}
        ratios = {}
        for label, base, method in [("Lock_over_Freeze", "delta_freeze", "delta_lock"),
                                    ("Freeze_over_Pure", "pure_full", "delta_freeze"),
                                    ("Lock_over_Pure", "pure_full", "delta_lock")]:
            ratios[label] = {"update": update[base] / update[method], "inclusive": incl[base] / incl[method]}
        buckets = defaultdict(list)
        for f, l in zip(freeze["rows"], lock["rows"], strict=True):
            assert f["step"] == l["step"]
            route = NATIVE[f["mode"]] + NATIVE[l["mode"]]
            buckets[route].append((f["total_ms"] / 1000, l["total_ms"] / 1000))
        delta = {key: [l - f for f, l in values] for key, values in buckets.items()}
        boot = (lock["bootstrap"]["total_ms"] - freeze["bootstrap"]["total_ms"]) / 1000
        recon = boot + sum(sum(items) for items in delta.values())
        residual = incl["delta_lock"] - incl["delta_freeze"] - recon
        assert abs(residual) < 1e-6
        route_costs = {}
        for key, values in sorted(buckets.items()):
            f_cost = median(pair[0] for pair in values)
            l_cost = median(pair[1] for pair in values)
            route_costs[key] = {"n": len(values), "median_freeze_s": f_cost, "median_lock_s": l_cost,
                                "representative_delta_s": l_cost - f_cost,
                                "median_step_delta_s": median(delta[key]), "sum_delta_s": sum(delta[key])}
        series.append({"round": round_no, "order": sorted(ARCH, key=lambda a: runs[a]["position"]),
                       "update_s": update, "inclusive_s": incl, "paired_ratios": ratios,
                       "boot_delta_s": boot, "residual_s": residual,
                       "routes": {a: r["counts"] for a, r in runs.items()},
                       "buckets": route_costs})
    return {"rounds": series, "paired_ratio_statistics": {
        lab: {measure: robust([r["paired_ratios"][lab][measure] for r in series])
              for measure in ("update", "inclusive")}
        for lab in series[0]["paired_ratios"]
    }}


def parameters(workload):
    rounds = workload["rounds"]
    out = {"delta_initial_s": median([r["boot_delta_s"] for r in rounds])}
    for route, label, sign in [("LL", "d_L_s", 1), ("CC", "d_C_s", 1),
                               ("FF", "d_F_s", 1), ("FL", "g_s", -1)]:
        vals = [sign * r["buckets"][route]["representative_delta_s"] for r in rounds if route in r["buckets"]]
        out[label] = median(vals) if len(vals) == 3 else None
        out[label + "_paired_rounds"] = len(vals)
    return out


def cells(params):
    rows = []
    for length in (10, 30, 100):
        for c10 in range(11):
            for f10 in range(11 - c10):
                cc, ff = length * c10 // 10, length * f10 // 10
                row = {"T": length, "c": c10 / 10, "f": f10 / 10, "CC_steps": cc, "FF_steps": ff}
                possible, blocked = [], set()
                for fl in range(length - cc - ff + 1):
                    ll = length - cc - ff - fl
                    weights = {"d_L_s": ll, "d_C_s": cc, "d_F_s": ff, "g_s": -fl}
                    missing = {key for key, count in weights.items() if count and params[key] is None}
                    if missing:
                        blocked.update(missing)
                        continue
                    delta = params["delta_initial_s"] + sum(
                        count * params[key] for key, count in weights.items() if count
                    )
                    if delta < 0:
                        possible.append((fl, delta))
                if possible and not blocked:
                    fl, delta = possible[0]
                    row.update(status="feasible", required_FL_steps=fl, r_min=fl / length, predicted_lock_minus_freeze_s=delta)
                elif possible and possible[0][0] == 0:
                    row.update(status="feasible", required_FL_steps=0, r_min=0, predicted_lock_minus_freeze_s=possible[0][1])
                elif blocked:
                    row.update(status="missing_samples", missing=sorted(blocked), r_min=None)
                else:
                    row.update(status="infeasible", r_min=None)
                rows.append(row)
    return rows


def plot_boundary(data):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import Normalize
    from matplotlib.patches import Patch

    fig, axs = plt.subplots(3, 3, figsize=(10, 9), sharex=True, sharey=True, layout="constrained")
    colors = {"infeasible": "#c1c5c9", "missing_samples": "#bca5c8"}
    mapper = matplotlib.colormaps["viridis"]
    for col, name in enumerate(WORKLOADS):
        for row, length in enumerate((10, 30, 100)):
            ax = axs[row][col]
            subset = [item for item in data[name]["cells"] if item["T"] == length]
            for cell in subset:
                face = mapper(cell["r_min"]) if cell["status"] == "feasible" else colors[cell["status"]]
                ax.add_patch(plt.Rectangle((cell["c"]-.05,cell["f"]-.05),.1,.1,facecolor=face,
                                           edgecolor="white",linewidth=.4))
            ax.set(xlim=(-.05,1.05), ylim=(-.05,1.05), aspect="equal")
            ax.set_xticks([0,.2,.4,.6,.8,1]); ax.set_yticks([0,.2,.4,.6,.8,1])
            if row == 0:
                ax.set_title(name.replace("synth_", "N=").replace("_high_deny_churn", ", high DENY churn"))
            if col == 0:
                ax.set_ylabel(f"T={length}\nPaired Full share f")
            if row == 2:
                ax.set_xlabel("Paired Cert share c")
    scalar = plt.cm.ScalarMappable(norm=Normalize(0,1), cmap=mapper)
    fig.colorbar(scalar, ax=axs, shrink=.7, label="Minimum Full→Light share for Lock to save time")
    fig.legend([Patch(facecolor=v) for v in colors.values()], ["Infeasible", "Missing route samples"],
               loc="outside lower center", ncols=2, frameon=False)
    fig.suptitle("Batch V conditional adoption boundary")
    fig.savefig(OUT / "selection_boundary.pdf")
    plt.close(fig)


def host_activity(workloads):
    """Record concurrent known acquisition without estimating its timing effect."""
    projects = OUT.parent.parent / "real_trace_pilot_v2" / "sources"
    runs = [
        read(f"runs/{name}_r{round_no}_{arch}.json")
        for name in workloads for round_no in (1, 2, 3) for arch in ARCH
    ]
    observed = []
    for pack in sorted(projects.glob("*/.git/objects/pack/*.pack")):
        when = datetime.fromtimestamp(pack.stat().st_mtime, timezone.utc)
        overlapping = [
            r["id"] for r in runs
            if datetime.fromisoformat(r["started_utc"]) <= when <= datetime.fromisoformat(r["finished_utc"])
        ]
        observed.append({"mirror": pack.parents[3].name, "pack_mtime_utc": when.isoformat(),
                         "benchmark_runs_overlapping_pack_mtime": overlapping})
    return {
        "user_supplied_mirrors": observed,
        "interpretation": "Pack modification times are local evidence of overlapping activity, not clone start/end times or measurements of resource interference. Latin-square rotation controls order positions; it does not remove co-load, thermal drift or cache effects.",
    }


def main():
    verification = read("verification.json")
    assert verification["complete"] and verification["total_proofs_verified"] == 900
    assert verification["unreferenced_proof_files"] == 0 and verification["root_mismatches"] == 0
    baseline = read("trusted_signer_baseline.json")
    assert baseline["complete"] and all(r["samples"] == 50 for r in baseline["samples"])
    workloads = {name:evaluate_workload(name) for name in WORKLOADS}
    activity=host_activity(workloads)
    put("m7_summary.json", {"complete":True,"batch":"V","workloads":workloads,
                            "min_two_sided_exact_sign_test_p":.25,
                            "interpretation":"Three matched rounds; results are descriptive for preregistered traces, not a production frequency estimate.",
                            "verification":"verification.json","baseline":"trusted_signer_baseline.json",
                            "host_activity":activity})
    analysis = {}
    for name, workload in workloads.items():
        params = parameters(workload)
        analysis[name] = {"parameters":params,"cells":cells(params)}
    put("selection_boundary.json", {"complete":True,"batch":"V","units":"seconds",
         "method":"For each joint route group in each round, subtract the two architectures' median measured step costs. Use the median difference over the three rounds. Integer compatible grid with c and f increments of 0.1. A strictly negative cost difference favors Lock.",
         "scope":"Eq. (7) treats LL, CC, FF and FL. Any other joint groups are accounted by Eq. (6), not by this scenario surface. Hardware, routes, and circuit capacities are specific to Batch V.",
         "workloads":analysis})
    plot_boundary(analysis)
    print("Wrote Batch V paired, threshold, and vector plot outputs.")


if __name__ == "__main__":
    main()
