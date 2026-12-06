# Reproducible Experimental Evaluation (`experiments/hybrid_benchmark.py`)

## Benchmark Overview

`experiments/hybrid_benchmark.py` runs the actual CyberSentinel detection stack—deterministic rules (`RULE-01`..`RULE-05`), the trained `IsolationForest` model (`core/ml_models/isolation_forest.pkl` and `feature_scaler.pkl`), IOC matching, fixed-weight composite risk scoring (`35/35/15/15`), and learned logistic-regression evidence fusion—on a labelled dataset of 5-minute behavioural windows:

- **Evaluation scale:** 5 independent test sets × 10,000 labelled windows each (50,000 total test windows).
- **Class balance per test set:** 8,800 benign windows (including realistic false-positive confounders such as forgotten passwords, admin maintenance, night-shift logins, IT inventory scans, backup transfers, and traffic spikes) and 1,200 attack windows (including low-and-slow stealth variants).
- **Strict train/test separation:** All thresholds and learned fusion weights are fitted solely on a separate calibration seed (`7`), and evaluated across test seeds `42`–`46`.

## Reproduction Command

Run from the project root:

```bash
python experiments/hybrid_benchmark.py core/ml_models --seeds 5
```

## Measured Results (Mean across 5 test seeds × 10,000 windows)

| Detector | Precision | Recall | F1-Score | FPR |
| :--- | :---: | :---: | :---: | :---: |
| 1. Rule-Based only (`RULE-01`..`05`) | 33.64% | 70.78% | 45.60% | 19.04% |
| 2a. Isolation Forest only (thr `0.60`) | 100.00% | 23.93% | 38.62% | 0.00% |
| 2b. Isolation Forest only (calibrated thr `0.505`) | 74.37% | 75.25% | 74.80% | 3.54% |
| Naive OR (`Rule \| ML \| IOC`) | 36.01% | 78.58% | 49.39% | 19.04% |
| 3a. Composite risk v1 (`35/35/15/15`, `>= 51`) | 39.08% | 70.87% | 50.38% | 15.06% |
| 3b. Composite risk v1 (`>= 54.0`) | 43.03% | 70.77% | 53.52% | 12.78% |
| **4. CyberSentinel learned fusion (proposed)** | **81.07%** | **80.28%** | **80.67%** | **2.56%** |

### Additional Measured Metrics

- **ROC-AUC:** Rules (binary) `0.7587` | Isolation Forest score `0.9573` | Composite risk `0.9045` | **Learned fusion `0.9737`**
- **Ablation (F1 / FPR):** Full `(80.67, 2.56)` | No ML `(72.43, 1.50)` | No Rules `(79.76, 1.84)` | No IOC `(77.63, 3.01)` | No Asset `(80.82, 1.74)` | No Correlation `(79.78, 1.42)`
- **Per-event detection latency:** Rules `0.0003 ms`, ML `0.0056 ms`, Risk `0.0027 ms`, Learned fusion `0.0024 ms` (automated detection logic costs under 10 microseconds per event; any manual triage times cited in documentation are indicative estimates, not measured).

## Limitations

The evaluation dataset is synthetically generated to model enterprise benign confounders and multi-vector attack patterns under controlled conditions. While all predictions are produced by executing the real detection models and rules rather than preset probabilities, the reported absolute precision, recall, F1, and false-positive numbers reflect this synthetic distribution and should not be interpreted as production performance on live enterprise network traffic.
