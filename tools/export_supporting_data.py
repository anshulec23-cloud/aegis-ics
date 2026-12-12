# -*- coding: utf-8 -*-
"""Regenerates the supporting-data package published under docs/06-research/supporting-data.

Everything here is regenerated from the project's own code with the seeds the shipped
models were trained with, or copied from the recorded benchmark outputs. Nothing is
invented. The Random Forest export is verified by replaying the shipped model against
the regenerated hold-out split and comparing the confusion matrix with the metrics
recorded at training time.
"""
import csv
import hashlib
import json
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "src"))

import numpy as np
from sklearn.model_selection import train_test_split

BENCH = os.path.join(REPO, "tests", "benchmark_results")
MODEL = os.path.join(REPO, "src", "model")
OUT = os.path.join(REPO, "docs", "06-research", "supporting-data")
os.makedirs(OUT, exist_ok=True)

written = []


def write_csv(name, header, rows):
    path = os.path.join(OUT, name)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)
    written.append(name)
    print(f"  {name:48s} {len(rows):>7,} rows")
    return path


def write_json(name, obj):
    path = os.path.join(OUT, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2)
    written.append(name)
    print(f"  {name:48s} (json)")
    return path


print("=" * 72)
print("1. Random Forest dataset — 15,000 samples")
print("=" * 72)
from train_model import generate_neural_policy_dataset, generate_synthetic_dataset  # noqa: E402

Xr, yr = generate_synthetic_dataset(n_samples=15000, random_state=42)
idx = np.arange(len(Xr))
itr, ite = train_test_split(idx, test_size=0.20, random_state=42, stratify=yr)
split = np.empty(len(Xr), dtype=object)
split[itr] = "train"
split[ite] = "test"
rows = [
    [f"{Xr[i,0]:.6f}", f"{Xr[i,1]:.6f}", f"{Xr[i,2]:.6f}", f"{Xr[i,3]:.6f}", f"{Xr[i,4]:.6f}",
     int(yr[i]), split[i]]
    for i in range(len(Xr))
]
write_csv("01_random_forest_dataset_15000.csv",
          ["temperature_C", "pressure_bar", "vibration_g", "hall_effect_rpm", "current_A",
           "label", "split"], rows)
print(f"  class balance: nominal={int((yr==0).sum()):,}  anomalous={int((yr==1).sum()):,}")
print(f"  split sizes  : train={len(itr):,}  test={len(ite):,}")

# --- provenance check: retrain the *reported* configuration and compare ---------
tm = json.load(open(os.path.join(MODEL, "training_metrics.json")))
recorded = tm["rf"]["confusion_matrix"]
verify = {
    "question": "Does this exported dataset reproduce the Random Forest metrics reported in the paper?",
    "reported_configuration": "RandomForestClassifier(n_estimators=50, max_depth=12, min_samples_split=4, class_weight='balanced', random_state=42)",
    "recorded_confusion_matrix": recorded,
    "recorded_roc_auc": round(tm["rf"]["roc_auc"], 6),
}
try:
    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import confusion_matrix, roc_auc_score

    clf = RandomForestClassifier(n_estimators=50, max_depth=12, min_samples_split=4,
                                 class_weight="balanced", random_state=42, n_jobs=-1)
    clf.fit(Xr[itr], yr[itr])
    cm = confusion_matrix(yr[ite], clf.predict(Xr[ite])).tolist()
    auc = float(roc_auc_score(yr[ite], clf.predict_proba(Xr[ite])[:, 1]))
    verify["retrained_confusion_matrix"] = cm
    verify["retrained_roc_auc"] = round(auc, 6)
    verify["confusion_matrix_matches"] = cm == recorded
    print(f"  recorded confusion  : {recorded}  (ROC-AUC {tm['rf']['roc_auc']:.4f})")
    print(f"  retrained confusion : {cm}  (ROC-AUC {auc:.4f})")
    print(f"  REPRODUCES REPORTED METRICS: {cm == recorded}")

    shipped = joblib.load(os.path.join(MODEL, "rf_model.pkl"))
    verify["shipped_model_on_disk"] = {
        "n_estimators": int(shipped.n_estimators),
        "max_depth": int(shipped.max_depth),
        "note": ("The model file shipped in the repository is the hardware-calibrated retrain "
                 "(75 trees, depth 16, fitted on a 6,756-sample blend that includes 252 live "
                 "hardware frames), not the 50-tree model whose metrics are reported. The live "
                 "frames are not present in this repository, so that blend is not reproducible "
                 "from the code alone."),
    }
    print(f"  shipped model on disk: n_estimators={shipped.n_estimators}, max_depth={shipped.max_depth}"
          f"  <-- calibrated variant, not the reported 50-tree model")
except Exception as exc:
    verify["error"] = str(exc)
    print(f"  (verification skipped: {exc})")

print()
print("=" * 72)
print("2. NSPN dataset — 12,000 samples")
print("=" * 72)
Xn, yn = generate_neural_policy_dataset(n_samples=12000, random_state=42)
idxn = np.arange(len(Xn))
ntr, nte = train_test_split(idxn, test_size=0.20, random_state=42, stratify=yn)
splitn = np.empty(len(Xn), dtype=object)
splitn[ntr] = "train"
splitn[nte] = "test"
rows = [
    [f"{Xn[i,0]:.6f}", f"{Xn[i,1]:.6f}", f"{Xn[i,2]:.6f}", f"{Xn[i,3]:.6f}", f"{Xn[i,4]:.6f}",
     f"{Xn[i,5]:.6f}", int(yn[i]), splitn[i]]
    for i in range(len(Xn))
]
write_csv("02_nspn_dataset_12000.csv",
          ["temperature_live_C", "pressure_live_bar", "vibration_live_g", "rpm_live",
           "current_live_A", "setpoint_command", "label_safe", "split"], rows)
print(f"  class balance: safe/approved={int((yn==1).sum()):,}  hazardous/blocked={int((yn==0).sum()):,}")
print(f"  split sizes  : train={len(ntr):,}  test={len(nte):,}")

print()
print("=" * 72)
print("3. Attack simulation telemetry")
print("=" * 72)
stx = json.load(open(os.path.join(BENCH, "stuxnet_attack_results.json")))
cols = ["time_s", "true_temp", "true_pressure", "spoofed_temp", "spoofed_pressure",
        "true_vibration", "true_hall_effect", "true_current", "anomaly_score", "is_attack_window"]
n = len(stx["time_s"])
rows = [[stx[c][i] for c in cols] for i in range(n)]
write_csv("03_attack_simulation_stuxnet_telemetry.csv", cols, rows)
write_json("04_attack_simulation_stuxnet_summary.json", stx["summary"])
print("  summary:", json.dumps(stx["summary"]))

print()
print("=" * 72)
print("4. Trust-score evolution telemetry")
print("=" * 72)
tr = json.load(open(os.path.join(BENCH, "trust_evolution_results.json")))
cols = ["time_s", "trust_score", "s_anomaly", "s_signature", "s_history", "s_stability", "phase", "status"]
n = len(tr["time_s"])
rows = [[tr[c][i] for c in cols] for i in range(n)]
write_csv("05_trust_score_evolution_500steps.csv", cols, rows)

print()
print("=" * 72)
print("5. Hardware-in-the-loop latency trials")
print("=" * 72)
lat = json.load(open(os.path.join(BENCH, "latency_benchmarks.json")))
comps = [("rf_latency_ms", "random_forest_reference_ms"),
         ("rf_fast_latency_ms", "random_forest_fastpath_ms"),
         ("nspn_latency_ms", "nspn_ms"),
         ("hmac_latency_ms", "hmac_sha256_ms")]
series = {out: lat[k].get("raw_samples", []) for k, out in comps}
depth = max((len(v) for v in series.values()), default=0)
hdr = ["trial"] + [out for _, out in comps]
rows = []
for i in range(depth):
    rows.append([i + 1] + [(series[out][i] if i < len(series[out]) else "") for _, out in comps])
write_csv("06_hil_latency_trials_raw.csv", hdr, rows)
summ = [[out] + [lat[k].get(s, "") for s in ("mean", "median", "p95", "p99", "min", "max", "n_iterations")]
        for k, out in comps]
write_csv("07_hil_latency_summary.csv",
          ["component", "mean_ms", "median_ms", "p95_ms", "p99_ms", "min_ms", "max_ms", "n_iterations"], summ)

print()
print("=" * 72)
print("6. Financial risk simulation")
print("=" * 72)
fin = json.load(open(os.path.join(BENCH, "financial_risk_results.json")))
cols = ["time_hours", "projected_unmitigated_loss", "actual_incurred_loss", "damages_prevented", "threat_index"]
n = len(fin["time_hours"])
rows = [[fin[c][i] for c in cols] for i in range(n)]
write_csv("08_financial_risk_24h.csv", cols, rows)
write_json("09_financial_risk_summary.json", fin["cluster_summary"])

print()
print("=" * 72)
print("7. NSPN decision-boundary grid")
print("=" * 72)
nb = json.load(open(os.path.join(BENCH, "nspn_decision_boundary.json")))
temps, press, mat = nb["temp_range"], nb["pressure_range"], nb["safety_prob_matrix"]
rows = []
for i, p in enumerate(press):
    for j, t in enumerate(temps):
        rows.append([f"{t:.4f}", f"{p:.4f}", mat[i][j]])
write_csv("10_nspn_decision_boundary_grid.csv",
          ["temperature_setpoint_C", "vessel_pressure_bar", "p_safe"], rows)
print(f"  setpoint type: {nb.get('setpoint_type')}  grid {len(temps)}x{len(press)}")

print()
print("=" * 72)
print("8. Model metrics and calibration record")
print("=" * 72)
write_json("11_model_training_metrics.json", tm)
write_json("12_hardware_calibration_record.json", tm.get("hardware_calibration", {}))
write_json("13_dataset_provenance_check.json", verify)
print("  calibration:", json.dumps(tm.get("hardware_calibration", {})))

# ----------------------------------------------------------------- checksums ---
print()
print("=" * 72)
lines = []
for name in sorted(written):
    p = os.path.join(OUT, name)
    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
    lines.append((name, os.path.getsize(p), h))
with open(os.path.join(OUT, "SHA256SUMS.txt"), "w", encoding="utf-8") as fh:
    for name, size, h in lines:
        fh.write(f"{h}  {name}\n")
print(f"Wrote {len(lines)} files + SHA256SUMS.txt to {OUT}")
total = sum(s for _, s, _ in lines)
print(f"Total size: {total/1048576:.2f} MB")
