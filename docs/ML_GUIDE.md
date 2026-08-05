# PhishGuard — Machine Learning Guide

> Ensemble phishing detection: architecture, training, validation, explainability,
> and operationalizing the models.

---

## 1. Ensemble Architecture

PhishGuard uses a **stacking ensemble** of three base learners:

| Base model | Artifact                          | Framework    | Role                         |
|------------|-----------------------------------|--------------|------------------------------|
| Random Forest | `models/random_forest/rf_model.joblib` | scikit-learn | Tabular/linear robust       |
| XGBoost    | `models/xgboost/xgb_model.joblib` | XGBoost 2.x  | Gradient-boosted trees       |
| DNN        | `models/dnn/dnn_best.keras`       | TensorFlow/Keras | Non-linear feature interactions |

A **logistic meta-learner** (`models/ensemble/meta_learner.joblib`,
`meta_coefficients.joblib`) combines base probabilities. A weighted-voting
variant is also evaluated. The optimal decision threshold is stored in
`models/ensemble/optimal_threshold.json`.

### Pipeline steps (see `ml/train_all.py`)

1. Load and merge labeled datasets (PhishTank/OpenPhish positive, Tranco negative).
2. Extract 80 features per URL.
3. Split (stratified): 80% train / 20% holdout.
4. Train each base model with hyperparameter tuning + cross-validation.
5. Fit stacking meta-learner on out-of-fold probabilities.
6. Optimize the decision threshold on validation.
7. **Calibrate** probabilities (isotonic/Platt) for calibrated confidence.
8. Evaluate and persist reports + artifacts to the registry.

---

## 2. Feature Set (80 features)

Extraction lives in `backend/app/features/`:

| Group         | Examples                                                       |
|---------------|----------------------------------------------------------------|
| Lexical       | URL/domain length, path depth, digit count, special-char ratio, **URL & domain entropy** |
| Structural    | subdomain count, port presence, redirect count, punycode, **homograph detection** |
| Suspicion     | **suspicious keyword count**, **TLD risk**, **brand similarity** (edit distance), tokens |
| DNS/TLS       | IP literal, A-record presence, TLS validity                     |
| WHOIS         | domain age (lifetime), registrar presence                      |
| Hosting       | ASN, IP reputation flags, hosting provider markers             |
| HTML/JS       | iframe detection, hidden elements, external resource count, form & credential indicators |
| Domain        | label count, **domain entropy**, hyphen/digit ratios           |

> **Additive safety:** the ML preprocessor reindexes feature vectors to the
> trained feature-name list, so new features can be added without breaking
> existing models (`ml/preprocessing/preprocessor.py`).

---

## 3. Training

### Prerequisites

```bash
cd ml
pip install -r ../backend/requirements.txt   # tensorflow, xgboost, sklearn, joblib
```

### Retrain everything

```bash
python ml/train_all.py
```

### Configuration

`configs/pipeline_config.yaml` — data sources, retries, splits, seeds.
`ml/ml_config.py` — model hyperparameters (trees, depth, DNN layers, epochs,
early stopping patience, learning rate).

---

## 4. Validation

Holdout evaluation (17,987 samples, stratified) generates
`reports/model_evaluation/*.json` and `reports/evaluation_report.md`:

| Metric             | RF      | XGB     | DNN     | **Stacking** | Voting  |
|--------------------|---------|---------|---------|--------------|---------|
| Accuracy           | 99.13%  | 99.18%  | 99.15%  | **99.22%**   | 99.21%  |
| Precision          | 99.36%  | 99.56%  | 99.80%  | **99.57%**   | 99.64%  |
| Recall             | 98.56%  | 98.48%  | 98.18%  | **98.55%**   | 98.47%  |
| F1                 | 98.96%  | 99.02%  | 98.98%  | **99.06%**   | 99.05%  |
| ROC-AUC            | 0.9963  | 0.9969  | 0.9970  | **0.9972**   | 0.9972  |
| PR-AUC             | 0.9965  | 0.9974  | 0.9973  | **0.9976**   | 0.9976  |
| Balanced accuracy  | 99.05%  | 99.08%  | 99.02%  | **99.12%**   | 99.11%  |
| MCC                | 0.9822  | 0.9832  | 0.9827  | **0.9839**   | 0.9838  |

Per-model reports include **confusion matrices, ROC curves, and PR curves**
(`reports/model_evaluation/{dnn,rf,xgb,stacking,voting}_report.json`).

### Phase 2 DNN remediation

The Phase 1 DNN produced near-constant probability. Phase 2 addressed this by:
- Retraining with proper **feature scaling** (standard scaler persisted)
- **Class balancing** (SMOTE-style weighting)
- **Early stopping** on validation loss
- **Hyperparameter optimization** (layers/units/dropout/learning rate)
- **Probability calibration** and **threshold optimization**

Result: DNN now yields 99.15% accuracy, 0.997 ROC-AUC, and variance comparable
to tree models.

---

## 5. Explainability

### SHAP

- `GET /api/v1/shap/{analysis_id}` — per-prediction SHAP values.
- `GET /api/v1/shap/global/{model_name}` — global feature importance.
- Summary plots available in `reports/shap_*` artifacts and the frontend
  explanation panel.

### LIME

Local surrogate explanations are produced for individual URLs and surfaced in
the analysis detail view alongside SHAP.

---

## 6. Model Registry & Operations

- `models/registry.json` maps model → active version → artifact path.
- `backend/app/ml/registry/model_registry.py` provides versioned lookup.
- `/api/v1/admin/models` exposes registry state to admins.
- **Inference** (`backend/app/ml/prediction/`) loads artifacts lazily, applies
  the persisted scaler, runs all base models, and combines via the meta-learner
  with the optimal threshold.

### Serving notes

- Inference is synchronous and fast (<50 ms typical); batch endpoints can
  parallelize with `asyncio.gather`.
- Models are cached in memory after first load.
- If a model artifact is missing, the service falls back to available models
  (graceful degradation), never crashing the scan.

---

## 7. Validation Commands

```bash
# Retrain + full evaluation
python ml/train_all.py

# Validate a single model
python -m pytest tests/phase1/test_ml_ensemble.py -q

# ML validation report generator (see ML_VALIDATION_REPORT.md)
python scripts/phase1_ml_validation.py
```
