"""
PhishGuard Phase 1 — Model Validation Script (Step 4)
=======================================================
Loads the ensemble prediction service directly and verifies:

  - Model files exist and load (RF / XGBoost / DNN)
  - Input feature count matches the trained feature_names (14)
  - Per-model predictions (P(phishing)) for safe + suspicious URLs
  - Ensemble combination (stacking or weighted voting) + confidence
  - Voting weights: RF=0.25, XGB=0.50, DNN=0.25
  - Risk score + SHAP explanation availability

Run from the project root:
    cd phishguard && venv/Scripts/python.exe scripts/phase1_ml_validation.py
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))
os.environ.setdefault("PHISHGUARD_LOG_LEVEL", "WARNING")

RESULTS: list[dict] = []


def record(name: str, ok: bool, note: str = "") -> None:
    RESULTS.append({"name": name, "ok": ok, "note": note})
    print(f"[{'PASS' if ok else 'FAIL'}] {name}  {note}")


def main() -> int:
    t0 = time.time()
    print("=" * 80)
    print("PHISHGUARD PHASE 1 — MODEL VALIDATION")
    print("=" * 80)

    # ── 1. Model artifact existence ──────────────────────────────────────
    models = {
        "random_forest": ROOT / "models/random_forest/rf_model.joblib",
        "xgboost": ROOT / "models/xgboost/xgb_model.joblib",
        "dnn": ROOT / "models/dnn/dnn_best.keras",
        "dnn_scaler": ROOT / "models/dnn/dnn_scaler.joblib",
        "feature_names": ROOT / "models/feature_names.joblib",
        "ensemble/meta_learner": ROOT / "models/ensemble/meta_learner.joblib",
    }
    for name, p in models.items():
        record(f"artifact {name}", p.exists(), f"{'found' if p.exists() else 'MISSING'}")

    # ── 2. Load service + feature names ──────────────────────────────────
    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    svc = EnsemblePredictionService.get_instance()
    feature_names = EnsemblePredictionService._feature_names
    record("feature_names count", len(feature_names) == 14, f"n={len(feature_names)}")
    record(
        "feature_names expected set",
        feature_names == [
            "url_length", "url_dot_count", "url_hyphen_count", "url_digit_count",
            "url_special_char_count", "url_has_at_symbol", "url_has_https",
            "url_subdomain_count", "url_path_depth", "url_query_param_count",
            "url_has_ip_address", "url_has_port", "url_length_hostname", "url_entropy",
        ],
        str(feature_names),
    )

    loader = svc.get_loaded_model("rf")
    loaded_names = sorted(EnsemblePredictionService._loader._cache.keys()) if EnsemblePredictionService._loader else []
    record("loaded models", set(loaded_names) >= {"rf", "xgb", "dnn"}, f"loaded={loaded_names}")

    # ── 3. Voting weights check ──────────────────────────────────────────
    voting = EnsemblePredictionService._voting
    weights = dict(voting.weights) if voting else {}
    record(
        "voting weights rf/xgb/dnn",
        abs(weights.get("rf", 0) - 0.25) < 1e-6 and abs(weights.get("xgb", 0) - 0.50) < 1e-6
        and abs(weights.get("dnn", 0) - 0.25) < 1e-6,
        f"weights={weights}",
    )

    # ── 4. Prediction on test URLs ───────────────────────────────────────
    from app.features.extractors.url_extractor import URLFeatureExtractor

    test_urls = [
        ("SAFE", "https://google.com"),
        ("SAFE", "https://youtube.com"),
        ("SAFE", "https://github.com"),
        ("SAFE", "https://wikipedia.org"),
        ("SUSPICIOUS", "http://paypal-security-check.example.com"),
        ("SUSPICIOUS", "http://verify-account-login.example.net"),
        ("MALICIOUS-SIM", "http://secure-paypal-login-verify.xyz/account/signin"),
        ("MALICIOUS-SIM", "https://bankofamerica-verification.com@evil-ip-192.168.1.1/update"),
    ]

    extractor = URLFeatureExtractor()
    predictions_out = []
    for label, url in test_urls:
        feats = extractor.extract(url).model_dump()
        feats["url"] = url
        result = svc.predict(feats, threat_intel={}, raw_features=feats, compute_shap=True)
        d = result.to_dict()
        base = {p["model_name"]: p for p in d["base_predictions"]}
        predictions_out.append({
            "label": label,
            "url": url,
            "prediction": d["prediction"],
            "confidence": d["confidence"],
            "ensemble_method": d["ensemble_method"],
            "risk_score": d["risk_score"].get("score"),
            "risk_band": d["risk_score"].get("band"),
            "model_results": {
                "random_forest": {"verdict": base.get("Random Forest", {}).get("verdict"),
                                  "confidence": base.get("Random Forest", {}).get("confidence")},
                "xgboost": {"verdict": base.get("XGBoost", {}).get("verdict"),
                            "confidence": base.get("XGBoost", {}).get("confidence")},
                "dnn": {"verdict": base.get("DNN", {}).get("verdict"),
                        "confidence": base.get("DNN", {}).get("confidence")},
            },
            "top_shap": d["top_shap_features"][:5],
            "inference_time_ms": d["inference_time_ms"],
        })
        print("-" * 70)
        print(f"[{label}] {url}")
        print(f"  ensemble={d['ensemble_method']} prediction={d['prediction']} "
              f"confidence={d['confidence']:.4f} risk={d['risk_score'].get('score')} "
              f"({d['risk_score'].get('band')}) time={d['inference_time_ms']:.1f}ms")
        for p in d["base_predictions"]:
            print(f"    {p['model_name']:<14} verdict={p['verdict']:<11} P(phish)={p['confidence']:.4f}")
        print(f"    top SHAP: " + "; ".join(
            f"{f['feature_name']}={f['shap_value']:.3f}" for f in d["top_shap_features"][:4]))

    # ── 5. Behavioural assertions ────────────────────────────────────────
    safe_preds = [p for p in predictions_out if p["label"] == "SAFE"]
    susp_preds = [p for p in predictions_out if p["label"] in ("SUSPICIOUS", "MALICIOUS-SIM")]

    safe_ok = all(p["prediction"] == "legitimate" for p in safe_preds)
    record("safe URLs classified legitimate", safe_ok,
           f"{sum(1 for p in safe_preds if p['prediction']=='legitimate')}/{len(safe_preds)}")

    suspicious_flagged = sum(1 for p in susp_preds if p["prediction"] == "phishing")
    record("suspicious/malicious URLs flagged phishing", suspicious_flagged >= 2,
           f"{suspicious_flagged}/{len(susp_preds)} flagged")

    risk_range_ok = all(0 <= (p["risk_score"] or 0) <= 100 for p in predictions_out)
    record("risk scores within 0-100", risk_range_ok)

    confidence_ok = all(0.0 <= p["confidence"] <= 1.0 for p in predictions_out)
    record("confidence within 0-1", confidence_ok)

    # ── 6. Report ────────────────────────────────────────────────────────
    summary = {
        "models": {name: str(p.exists()) for name, p in models.items()},
        "feature_names": feature_names,
        "voting_weights": weights,
        "ensemble_method_used": predictions_out[0]["ensemble_method"] if predictions_out else None,
        "results": predictions_out,
    }
    out = ROOT / "reports" / "phase1_model_validation.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    print("=" * 80)
    print(f"Model validation results saved to {out}")
    print(f"Elapsed: {time.time() - t0:.1f}s")
    passed = sum(1 for r in RESULTS if r["ok"])
    print(f"SUMMARY: {passed}/{len(RESULTS)} checks passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
