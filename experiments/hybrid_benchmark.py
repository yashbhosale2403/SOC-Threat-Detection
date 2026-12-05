"""
CyberSentinel - Reproducible Comparative Benchmark (measured, not simulated)

Evaluates three detection stacks on the SAME labelled dataset of
5-minute behavioural windows (one window = activity of one source entity):

  1. Rule-Based only      -> RULE-01..RULE-05 exactly as in core/engine/rules.py
  2. Isolation Forest only -> the trained core/ml_models/isolation_forest.pkl
                              + feature_scaler.pkl, score mapping from ml_detector.py
  3. CyberSentinel Hybrid  -> composite risk score from core/engine/risk_scorer.py
                              (+ multi-stage correlation bonus from correlation.py)

Every prediction comes from running the detection logic on the generated
windows. Nothing is drawn from preset detection probabilities.

Usage:  python hybrid_benchmark.py [path/to/ml_models] [--seeds 5]
"""
import json
import os
import sys
import time

import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression

# --------------------------------------------------------------------------
# Constants copied from the CyberSentinel source code
# --------------------------------------------------------------------------
ASSET_CRITICALITY = {"Domain-Controller": 15, "Database-Server": 15, "SSH-Server": 12,
                     "Web-Portal": 10, "Core-Network": 10, "Endpoint-PC": 6}
IOC_IPS = ["185.220.101.5", "198.51.100.23", "203.0.113.195", "45.146.164.110"]
ML_THRESHOLD_DEPLOYED = 0.60          # ml_detector.py: is_anomaly = score >= 0.60
HIGH_TIER = 51                        # risk_scorer.py: 51-75 HIGH, 76-100 CRITICAL

BENIGN_MIX = [  # (profile, share of benign windows)
    ("normal_internal", 0.52), ("normal_external", 0.20), ("forgot_password", 0.05),
    ("admin_maintenance", 0.06), ("night_shift_login", 0.04), ("it_inventory_scan", 0.015),
    ("backup_transfer", 0.04), ("legit_admin_portal", 0.025), ("traffic_spike", 0.05),
]
ATTACK_MIX = [
    ("ssh_brute_force", 0.20), ("slow_brute_force", 0.10), ("fast_port_scan", 0.12),
    ("stealth_port_sweep", 0.10), ("privilege_escalation", 0.12), ("data_exfiltration", 0.10),
    ("web_admin_attack", 0.10), ("apt_kill_chain", 0.16),
]


def _w(rng, profile, label):
    """Generate one behavioural window for a given traffic profile."""
    r = rng
    w = dict(profile=profile, label=label, failed=int(r.poisson(0.2)), req=float(np.clip(r.normal(18, 6), 1, 45)),
             ports=int(r.choice([1, 2, 3], p=[0.75, 0.2, 0.05])), data=float(np.clip(r.normal(400, 180), 20, 2500)),
             ext=0, admin_flag=0, hour=int(r.integers(8, 21)), login_success=bool(r.random() < 0.4),
             sudo_kw=False, admin_path=False, ioc=False, asset=str(r.choice(
                 ["Endpoint-PC", "Web-Portal", "SSH-Server", "Core-Network"], p=[0.5, 0.25, 0.15, 0.1])))
    if profile == "normal_external":
        w.update(ext=1, asset=str(r.choice(["Web-Portal", "SSH-Server"], p=[0.8, 0.2])))
    elif profile == "forgot_password":
        w.update(failed=int(r.integers(3, 7)), login_success=True, asset="SSH-Server")
    elif profile == "admin_maintenance":
        w.update(sudo_kw=True, admin_flag=1, req=float(r.uniform(10, 40)),
                 asset=str(r.choice(["SSH-Server", "Database-Server", "Domain-Controller"])))
    elif profile == "night_shift_login":
        w.update(hour=int(r.integers(0, 6)), login_success=True)
    elif profile == "it_inventory_scan":
        w.update(ports=int(r.integers(6, 25)), req=float(r.uniform(30, 90)), asset="Core-Network")
    elif profile == "backup_transfer":
        w.update(data=float(r.uniform(4000, 60000)), req=float(r.uniform(20, 80)), asset="Database-Server")
    elif profile == "legit_admin_portal":
        w.update(admin_path=True, admin_flag=1, asset="Web-Portal", ext=int(r.random() < 0.3))
    elif profile == "traffic_spike":
        w.update(req=float(r.uniform(60, 260)), ext=1, asset="Web-Portal")
    # ------------------------------ attacks ------------------------------
    elif profile == "ssh_brute_force":
        w.update(failed=int(r.integers(5, 30)), req=float(r.uniform(40, 220)), ext=int(r.random() < 0.7),
                 ioc=bool(r.random() < 0.35), login_success=False, asset="SSH-Server",
                 admin_flag=int(r.random() < 0.6))
    elif profile == "slow_brute_force":
        w.update(failed=int(r.integers(2, 4)), req=float(r.uniform(5, 25)), ext=1, ioc=bool(r.random() < 0.3),
                 login_success=False, asset="SSH-Server", admin_flag=int(r.random() < 0.6))
    elif profile == "fast_port_scan":
        w.update(ports=int(r.integers(8, 60)), req=float(r.uniform(80, 600)), ext=int(r.random() < 0.6),
                 ioc=bool(r.random() < 0.35), login_success=False, asset="Core-Network")
    elif profile == "stealth_port_sweep":
        w.update(ports=int(r.integers(3, 6)), req=float(r.uniform(4, 20)), ext=1, ioc=bool(r.random() < 0.3),
                 login_success=False, asset="Core-Network")
    elif profile == "privilege_escalation":
        w.update(sudo_kw=True, admin_flag=1, failed=int(r.integers(0, 3)), hour=int(r.integers(0, 24)),
                 asset=str(r.choice(["SSH-Server", "Database-Server", "Domain-Controller"])),
                 data=float(r.uniform(300, 5000)))
    elif profile == "data_exfiltration":
        w.update(data=float(r.uniform(15000, 150000)), req=float(r.uniform(30, 300)), ext=int(r.random() < 0.4),
                 ioc=bool(r.random() < 0.2), hour=int(r.integers(0, 24)), asset="Database-Server")
    elif profile == "web_admin_attack":
        w.update(admin_path=True, admin_flag=1, req=float(r.uniform(90, 600)), ext=1, ports=int(r.integers(1, 3)),
                 ioc=bool(r.random() < 0.35), failed=int(r.integers(0, 6)), asset="Web-Portal", login_success=False)
    elif profile == "apt_kill_chain":
        w.update(ports=int(r.integers(6, 20)), failed=int(r.integers(4, 12)), login_success=True, sudo_kw=True,
                 admin_flag=1, ext=1, ioc=bool(r.random() < 0.5), req=float(r.uniform(40, 200)),
                 data=float(r.uniform(500, 40000)), hour=int(r.integers(0, 24)),
                 asset=str(r.choice(["SSH-Server", "Domain-Controller", "Database-Server"])))
    return w


def generate_dataset(seed, n_total=10000, n_attack=1200):
    rng = np.random.default_rng(seed)
    n_benign = n_total - n_attack
    rows = []
    for mix, n, label in ((BENIGN_MIX, n_benign, 0), (ATTACK_MIX, n_attack, 1)):
        counts = [int(round(share * n)) for _, share in mix]
        counts[0] += n - sum(counts)
        for (profile, _), c in zip(mix, counts):
            rows += [_w(rng, profile, label) for _ in range(c)]
    return rows


# --------------------------------------------------------------------------
# Detector 1: Rule engine (faithful to core/engine/rules.py)
# --------------------------------------------------------------------------
def run_rules(w):
    hits = []  # (rule, category, weight) in the same order as run_all_rules()
    if w["failed"] >= 4:
        hits.append(("RULE-01", "BRUTE_FORCE", 35))
    if w["ports"] >= 6:
        hits.append(("RULE-02", "PORT_SCAN", 30))
    if w["login_success"]:
        if w["failed"] >= 3:
            hits.append(("RULE-03A", "SUSPICIOUS_LOGIN", 40))
        elif 0 <= w["hour"] <= 5:
            hits.append(("RULE-03B", "SUSPICIOUS_LOGIN", 25))
    if w["sudo_kw"]:
        hits.append(("RULE-04", "PRIVILEGE_ESCALATION", 40))
    if w["admin_path"]:
        hits.append(("RULE-05", "WEB_ATTACK", 25))
    return hits


# --------------------------------------------------------------------------
# Detector 2: Isolation Forest (trained artefacts + ml_detector.py mapping)
# --------------------------------------------------------------------------
def ml_scores(rows, model, scaler):
    X = np.array([[w["failed"], w["req"], w["ports"], w["data"], w["ext"], w["admin_flag"]] for w in rows])
    raw = model.decision_function(scaler.transform(X))
    return np.clip(1.0 / (1.0 + np.exp(raw * 5.0)), 0.01, 0.99)


# --------------------------------------------------------------------------
# Detector 3: CyberSentinel composite risk (risk_scorer.py + correlation.py)
# --------------------------------------------------------------------------
def composite_risk(w, hits, ml, ml_flag):
    rule_weight = hits[0][2] if hits else (15 if ml_flag else 0)
    score = min(rule_weight, 35) + int(round(ml * 35)) + (15 if w["ioc"] else 0) + ASSET_CRITICALITY.get(w["asset"], 8)
    cats = {h[1] for h in hits}
    multi_stage = bool(cats & {"BRUTE_FORCE", "PORT_SCAN"}) and bool(cats & {"SUSPICIOUS_LOGIN", "PRIVILEGE_ESCALATION"})
    return min(score + (10 if multi_stage else 0), 100), multi_stage


def metrics(y, p):
    y, p = np.asarray(y), np.asarray(p).astype(int)
    tp = int(((y == 1) & (p == 1)).sum()); fp = int(((y == 0) & (p == 1)).sum())
    tn = int(((y == 0) & (p == 0)).sum()); fn = int(((y == 1) & (p == 0)).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, precision=prec * 100, recall=rec * 100, f1=f1 * 100,
                fpr=fp / (fp + tn) * 100 if fp + tn else 0.0, accuracy=(tp + tn) / len(y) * 100)


def auc(y, s):
    y = np.asarray(y); s = np.asarray(s, dtype=float)
    order = np.argsort(s, kind="mergesort"); ranks = np.empty(len(s)); ranks[order] = np.arange(1, len(s) + 1)
    # average ranks for ties
    for v in np.unique(s):
        idx = s == v
        if idx.sum() > 1:
            ranks[idx] = ranks[idx].mean()
    n1 = (y == 1).sum(); n0 = (y == 0).sum()
    return (ranks[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0)


def evaluate(rows, model, scaler, ml_thr_cal=None, risk_thr=HIGH_TIER):
    y = np.array([w["label"] for w in rows])
    t0 = time.perf_counter()
    ml = ml_scores(rows, model, scaler)
    t_ml = time.perf_counter() - t0
    t0 = time.perf_counter()
    hits = [run_rules(w) for w in rows]
    t_rules = time.perf_counter() - t0
    t0 = time.perf_counter()
    risk, multi = zip(*[composite_risk(w, h, s, s >= ML_THRESHOLD_DEPLOYED) for w, h, s in zip(rows, hits, ml)])
    t_risk = time.perf_counter() - t0
    risk = np.array(risk)
    rule_pred = np.array([len(h) > 0 for h in hits])
    out = {
        "rule_based": metrics(y, rule_pred),
        "ml_deployed_thr": metrics(y, ml >= ML_THRESHOLD_DEPLOYED),
        "naive_or_union": metrics(y, rule_pred | (ml >= ML_THRESHOLD_DEPLOYED) | np.array([w["ioc"] for w in rows])),
        "hybrid": metrics(y, risk >= risk_thr),
        "auc": {"rules_binary": auc(y, rule_pred.astype(float)), "ml_score": auc(y, ml), "composite_risk": auc(y, risk)},
        "timing_ms_per_event": {"ml": t_ml / len(rows) * 1e3, "rules": t_rules / len(rows) * 1e3,
                                "risk": t_risk / len(rows) * 1e3},
    }
    if ml_thr_cal is not None:
        out["ml_calibrated_thr"] = metrics(y, ml >= ml_thr_cal)
    return out, y, ml, risk, hits, rule_pred


RULE_IDS = ["RULE-01", "RULE-02", "RULE-03A", "RULE-03B", "RULE-04", "RULE-05"]
FUSION_FEATURES = RULE_IDS + ["ml_score", "ioc_hit", "asset_criticality", "multi_stage"]


def fusion_matrix(rows, ml, drop=()):
    """Evidence vector for learned fusion: rule hits, ML score, IOC, asset weight, correlation flag."""
    X = []
    for w, s in zip(rows, ml):
        h = run_rules(w); ids = {x[0] for x in h}; cats = {x[1] for x in h}
        ms = bool(cats & {"BRUTE_FORCE", "PORT_SCAN"}) and bool(cats & {"SUSPICIOUS_LOGIN", "PRIVILEGE_ESCALATION"})
        X.append([int(r in ids) for r in RULE_IDS] + [s, int(w["ioc"]), ASSET_CRITICALITY.get(w["asset"], 8) / 15, int(ms)])
    X = np.array(X, dtype=float)
    keep = [i for i, f in enumerate(FUSION_FEATURES) if not any(f.startswith(d) for d in drop)]
    return X[:, keep]


def best_threshold(y, scores, candidates):
    best = max(candidates, key=lambda t: metrics(y, scores >= t)["f1"])
    return float(best)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    mdir = sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else \
        os.path.join(here, "..", "core", "ml_models")
    n_seeds = int(sys.argv[sys.argv.index("--seeds") + 1]) if "--seeds" in sys.argv else 5
    model = joblib.load(os.path.join(mdir, "isolation_forest.pkl"))
    scaler = joblib.load(os.path.join(mdir, "feature_scaler.pkl"))

    # ---- Calibration split (seed 7): thresholds and fusion weights are fitted here only ----
    cal = generate_dataset(7)
    _, yc, mlc, riskc, _, _ = evaluate(cal, model, scaler)
    ml_thr = best_threshold(yc, mlc, np.round(np.arange(0.30, 0.70, 0.005), 3))
    risk_thr = best_threshold(yc, riskc, range(30, 90))
    ablations = {"full": (), "no_ml": ("ml_score",), "no_rules": ("RULE",), "no_ioc": ("ioc_hit",),
                 "no_asset": ("asset_criticality",), "no_correlation": ("multi_stage",)}
    fusers, fuse_thr = {}, {}
    for name, drop in ablations.items():
        lr = LogisticRegression(max_iter=2000).fit(fusion_matrix(cal, mlc, drop), yc)
        fusers[name] = (lr, drop)
        fuse_thr[name] = best_threshold(yc, lr.predict_proba(fusion_matrix(cal, mlc, drop))[:, 1] * 100, range(5, 96))

    results = []
    for seed in range(42, 42 + n_seeds):
        rows = generate_dataset(seed)
        res, y, ml, risk, hits, rule_pred = evaluate(rows, model, scaler, ml_thr_cal=ml_thr, risk_thr=HIGH_TIER)
        res["hybrid_calibrated"] = metrics(y, risk >= risk_thr)
        t0 = time.perf_counter()
        fused = fusers["full"][0].predict_proba(fusion_matrix(rows, ml))[:, 1] * 100
        res["timing_ms_per_event"]["fusion"] = (time.perf_counter() - t0) / len(rows) * 1e3
        res["learned_fusion"] = metrics(y, fused >= fuse_thr["full"])
        res["auc"]["learned_fusion"] = auc(y, fused)
        res["ablation"] = {}
        for name, (lr, drop) in fusers.items():
            p = lr.predict_proba(fusion_matrix(rows, ml, drop))[:, 1] * 100
            res["ablation"][name] = dict(metrics(y, p >= fuse_thr[name]), auc=auc(y, p))
        res["seed"] = seed
        if seed == 42:  # per-profile detail and curves for the primary run
            prof = {}
            for w, r, s, k, f in zip(rows, rule_pred, ml, risk, fused):
                d = prof.setdefault(w["profile"], {"label": w["label"], "n": 0, "rule": 0, "ml": 0, "hyb": 0, "fusion": 0})
                d["n"] += 1; d["rule"] += int(r); d["ml"] += int(s >= ml_thr)
                d["hyb"] += int(k >= HIGH_TIER); d["fusion"] += int(f >= fuse_thr["full"])
            res["per_profile"] = prof
            res["scores"] = {"y": y.tolist(), "ml": ml.round(4).tolist(), "risk": risk.tolist(),
                             "fusion": fused.round(3).tolist(), "rule": rule_pred.astype(int).tolist()}
        results.append(res)

    keys = ["rule_based", "ml_deployed_thr", "ml_calibrated_thr", "naive_or_union", "hybrid", "hybrid_calibrated",
            "learned_fusion"]
    summary = {}
    for k in keys:
        summary[k] = {m: (float(np.mean([r[k][m] for r in results])), float(np.std([r[k][m] for r in results])))
                      for m in ["precision", "recall", "f1", "fpr", "accuracy"]}
    summary["auc"] = {k: float(np.mean([r["auc"][k] for r in results])) for k in results[0]["auc"]}
    summary["ablation"] = {a: {m: float(np.mean([r["ablation"][a][m] for r in results]))
                               for m in ["precision", "recall", "f1", "fpr", "auc"]} for a in ablations}
    summary["thresholds"] = {"ml_calibrated": ml_thr, "risk_calibrated": risk_thr, "risk_high_tier": HIGH_TIER,
                             "fusion": fuse_thr["full"]}
    lr = fusers["full"][0]
    summary["fusion_weights"] = dict(zip(FUSION_FEATURES, lr.coef_[0].round(3).tolist()),
                                     intercept=round(float(lr.intercept_[0]), 3))
    summary["latency_ms_per_event"] = {k: float(np.mean([r["timing_ms_per_event"][k] for r in results]))
                                       for k in results[0]["timing_ms_per_event"]}

    print("=" * 90)
    print(f" CyberSentinel measured benchmark | {n_seeds} test seeds x 10,000 windows (8,800 benign / 1,200 attack)")
    print("=" * 90)
    print(f"{'Detector':<46}{'Precision':>11}{'Recall':>10}{'F1':>10}{'FPR':>9}")
    names = {"rule_based": "1. Rule-Based only (RULE-01..05)",
             "ml_deployed_thr": "2a. Isolation Forest only (thr 0.60)",
             "ml_calibrated_thr": f"2b. Isolation Forest only (thr {ml_thr:.3f})",
             "naive_or_union": "    Naive OR (Rule | ML | IOC)",
             "hybrid": "3a. Composite risk v1 (35/35/15/15, >=51)",
             "hybrid_calibrated": f"3b. Composite risk v1 (>= {risk_thr})",
             "learned_fusion": "4.  CyberSentinel learned fusion (proposed)"}
    for k in keys:
        s = summary[k]
        print(f"{names[k]:<46}{s['precision'][0]:>10.2f}%{s['recall'][0]:>9.2f}%{s['f1'][0]:>9.2f}%{s['fpr'][0]:>8.2f}%")
    print("ROC-AUC:", {k: round(v, 4) for k, v in summary["auc"].items()})
    print("Ablation (F1 / FPR):", {k: (round(v["f1"], 2), round(v["fpr"], 2)) for k, v in summary["ablation"].items()})
    print("Fusion weights:", summary["fusion_weights"])
    print("Latency ms/event:", {k: round(v, 4) for k, v in summary["latency_ms_per_event"].items()})
    with open(os.path.join(here, "benchmark_results.json"), "w") as f:
        json.dump({"summary": summary, "runs": results}, f)


if __name__ == "__main__":
    main()
