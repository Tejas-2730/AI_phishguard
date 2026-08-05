import os
import sys
import time
import numpy as np

# Set environment variables to avoid database issues
os.environ["PHISHGUARD_DATABASE_URL"] = "postgresql+asyncpg://postgres:postgres@localhost:5432/postgres"
os.environ["PHISHGUARD_SECRET_KEY"] = "mysecretkey12345678901234567890"

project_root = r"c:\Users\tejas\Downloads\phishguard\phishguard"
if project_root not in sys.path:
    sys.path.insert(0, project_root)
backend_path = os.path.join(project_root, "backend")
if backend_path not in sys.path:
    sys.path.insert(0, backend_path)

from ml.ensemble.prediction.ensemble_predictor import EnsemblePredictionService

def profile():
    service = EnsemblePredictionService.get_instance()
    
    # Fake feature vector with 54 features
    num_features = len(service._feature_names)
    print(f"Number of features expected: {num_features}")
    
    # Create a feature dict with dummy values
    feature_dict = {name: 0.0 for name in service._feature_names}
    # Set a few features to look realistic
    feature_dict["url_length"] = 50.0
    feature_dict["url_has_https"] = 1.0
    feature_dict["url_entropy"] = 4.2
    
    X = service._to_array(feature_dict)
    
    # 1. Profile Base Model Inference
    print("\n--- Profiling Base Models Inference ---")
    t0 = time.monotonic()
    base_preds = service._run_base_models(X)
    print(f"Base models took: {time.monotonic() - t0:.4f}s")
    for name, p in base_preds.items():
        print(f"  {name}: verdict={p.verdict}, confidence={p.confidence:.4f}, time={p.inference_time_ms:.2f}ms")
        
    # 2. Profile Tree Model SHAP (e.g. RF or XGB)
    print("\n--- Profiling Tree SHAP (XGBoost) ---")
    xgb_loaded = service.get_loaded_model("xgb")
    if xgb_loaded:
        from ml.ensemble.explainability.shap.shap_engine import SHAPEngine
        engine = SHAPEngine(service._feature_names)
        t0 = time.monotonic()
        res = engine.explain_local(xgb_loaded.model, X[0], model_name="xgb", model_type="tree")
        print(f"Tree SHAP (XGBoost) completed in {time.monotonic() - t0:.4f}s")
        print(f"  Top feature: {res.feature_ranking[0] if res.feature_ranking else 'None'}")
        
    # 3. Profile DNN Model SHAP
    print("\n--- Profiling DNN SHAP (using PermutationExplainer) ---")
    dnn_loaded = service.get_loaded_model("dnn")
    if dnn_loaded:
        from ml.ensemble.explainability.shap.shap_engine import SHAPEngine
        engine = SHAPEngine(service._feature_names)
        
        # Check if background exists/loads
        print("Starting explain_local for DNN...")
        t0 = time.monotonic()
        try:
            res = engine.explain_local(dnn_loaded.model, X[0], model_name="dnn", model_type="dnn")
            print(f"DNN SHAP completed in {time.monotonic() - t0:.4f}s")
            print(f"  Top feature: {res.feature_ranking[0] if res.feature_ranking else 'None'}")
        except Exception as e:
            print(f"DNN SHAP failed: {e}")

if __name__ == "__main__":
    profile()
