"""PhishGuard Phase 1 — machine learning model validation tests."""

import pytest

EXPECTED_FEATURES = [
    "url_length", "url_dot_count", "url_hyphen_count", "url_digit_count",
    "url_special_char_count", "url_has_at_symbol", "url_has_https",
    "url_subdomain_count", "url_path_depth", "url_query_param_count",
    "url_has_ip_address", "url_has_port", "url_length_hostname", "url_entropy",
]

TEST_URLS = [
    ("safe", "https://google.com", "legitimate"),
    ("safe", "https://youtube.com", "legitimate"),
    ("safe", "https://github.com", "legitimate"),
    ("safe", "https://wikipedia.org", "legitimate"),
    ("suspicious", "http://paypal-security-check.example.com", "phishing"),
    ("suspicious", "http://verify-account-login.example.net", "phishing"),
]


@pytest.fixture(scope="module")
def service():
    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    return EnsemblePredictionService.get_instance()


def test_all_base_models_loaded(service):
    loader = EnsemblePredictionService_loader(service)
    names = set(loader.keys())
    assert {"rf", "xgb", "dnn"} <= names


def EnsemblePredictionService_loader(service):
    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    loader = EnsemblePredictionService._loader
    return loader._cache if loader else {}


def test_feature_names_match_trained_models():
    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    assert EnsemblePredictionService._feature_names == EXPECTED_FEATURES


def test_voting_weights(service):
    from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

    voting = EnsemblePredictionService._voting
    w = dict(voting.weights)
    assert abs(w.get("rf", 0) - 0.25) < 1e-6
    assert abs(w.get("xgb", 0) - 0.50) < 1e-6
    assert abs(w.get("dnn", 0) - 0.25) < 1e-6


@pytest.mark.parametrize("label,url,expected", TEST_URLS)
def test_predictions(service, label, url, expected):
    from app.features.extractors.url_extractor import URLFeatureExtractor

    feats = URLFeatureExtractor().extract(url).model_dump()
    feats["url"] = url
    result = service.predict(feats, threat_intel={}, raw_features=feats, compute_shap=True)
    d = result.to_dict()

    assert d["prediction"] == expected, f"{label} URL {url} -> {d['prediction']}"
    assert 0.0 <= d["confidence"] <= 1.0
    assert 0 <= (d["risk_score"].get("score") or 0) <= 100
    # Every base model returned a verdict
    assert len(d["base_predictions"]) >= 3


def test_per_model_outputs(service):
    from app.features.extractors.url_extractor import URLFeatureExtractor

    feats = URLFeatureExtractor().extract("https://google.com").model_dump()
    feats["url"] = "https://google.com"
    d = service.predict(feats, threat_intel={}, raw_features=feats, compute_shap=False).to_dict()
    models = {p["model_name"] for p in d["base_predictions"]}
    # Base-model names are the loader cache keys (rf / xgb / dnn).
    assert {"rf", "xgb", "dnn"} <= models
