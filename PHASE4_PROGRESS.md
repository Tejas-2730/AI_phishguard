# Phase 4 Progress Report: Prediction Pipeline & Explainable AI (LIME)

PhishGuard Phase 4 enhances the URL prediction pipeline with sub-categorized keyword feature extraction, local explanations using **LIME (Local Interpretable Model-agnostic Explanations)**, and a new high-performance flat API prediction endpoint.

---

## 1. Feature Extraction Enhancements
Lexical keyword analysis was expanded in [url_extractor.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/app/features/extractors/url_extractor.py) to sub-categorize threat patterns:
- **Login Keywords**: Tracks credential harvesting indicators (`login`, `signin`, `secure`, `webscr`, `verify`, `password`, `wallet`, `credential`, `billing`, `unlock`).
- **Phishing Keywords**: Tracks malicious lure expressions (`update`, `suspended`, `alert`, `recover`, `bonus`, `prize`, `lottery`, `free`, `gift`, `invoice`, `refund`, banking terms, and support lures).
- **Brand Keywords**: Tracks impersonation of top tech and financial brands (`paypal`, `google`, `netflix`, `amazon`, etc.).
- **Special Characters**: Explicitly tracks overall count of special characters in URL structure.
- **ORM Column Schema**: Columns `special_char_count`, `login_keyword_count`, `phishing_keyword_count`, and `brand_keyword_count` were promoted to first-class double precision floats in the database model [analysis.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/app/models/analysis.py).

---

## 2. Explainable AI: LIME Service
Implemented a model-agnostic local surrogate engine in [lime_service.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/app/services/lime_service.py):
- **Perturbation Pipeline**: Perturbs the input features locally (flipping binaries with 15% probability, adding Gaussian noise to continuous values).
- **Ensemble Inference**: Invokes batch inference across the active models (Random Forest, XGBoost, and Keras DNN fallback).
- **Ridge Fitting**: Fits a local Ridge regression model on the distance-weighted perturbations.
- **Natural Language Mapping**: Maps local coefficients to readable contributions, e.g. `missing HTTPS +15%`, `young domain +20%`, `suspicious keyword +25%`.

---

## 3. Database Schema Extension
- Registered `LIMEExplanation` DB Model in [ml_models.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/app/models/ml_models.py).
- Added `lime_explanations` relationship to `URLAnalysis` model in [analysis.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/app/models/analysis.py).
- Created and executed Alembic Migration: [65b58fd96ba2_add_lime_explanations.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/backend/alembic/versions/20260805_1750_65b58fd96ba2_add_lime_explanations.py).

---

## 4. API Endpoint Integration
Exposed a high-performance flat prediction endpoint:
`POST /api/v1/analyze`
**Request Payload**:
```json
{
  "url": "https://login-paypal-verify-alert.com"
}
```
**Response Payload**:
```json
{
  "url": "https://login-paypal-verify-alert.com",
  "prediction": "legitimate",
  "confidence": 0.8155,
  "risk_score": 6,
  "features": {
    "url_length": 37.0,
    "hostname_length": 29.0,
    "path_length": 0.0,
    "has_https": 1,
    "subdomain_count": 0.0,
    "url_entropy": 4.2425,
    "digit_ratio": 0.0,
    "dot_count": 1.0,
    "hyphen_count": 3.0,
    "at_symbol_count": 0.0,
    "has_ip_address": 0,
    "special_char_count": 0.0,
    "login_keyword_count": 2.0,
    "phishing_keyword_count": 1.0,
    "brand_keyword_count": 1.0
  },
  "model_version": "1.0.0"
}
```

---

## 5. Testing and Verification
A complete suite of integration tests was created in [test_phase4.py](file:///c:/Users/tejas/Downloads/phishguard/phishguard/tests/unit/backend/test_phase4.py) testing:
1. **Safe URLs**: Validates schema compliance, returns confidence, 0 keyword counts, and correct lexical outputs.
2. **Suspicious URLs**: Verifies correct sub-categorized keyword counters and LIME explanations generation.
3. **Invalid URLs**: Verifies that empty or short inputs trigger 422 validations.

All tests pass successfully.
