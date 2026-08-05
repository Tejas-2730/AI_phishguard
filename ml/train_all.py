try:
    import tensorflow as tf
except ImportError:
    pass

import os
import sys
import logging
import joblib
import pandas as pd
import numpy as np

# Setup path and logging
project_root = os.path.abspath(".")
sys.path.append(project_root)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

from ml.ensemble.stacking.stacking_ensemble import StackingEnsemble

def train_and_fit():
    logger.info("Starting PhishGuard Base Model Training & Stacking fit...")
    
    # Try importing tensorflow and DNN training modules
    has_tf = False
    try:
        import tensorflow as tf
        from ml.dnn.dnn_config import DNNConfig
        from ml.dnn.training.dnn_data_prep import DNNDataPreparator
        from ml.dnn.training.dnn_trainer import DNNTrainer
        has_tf = True
    except Exception as e:
        import traceback
        logger.warning("TensorFlow import failed: %s", e)
        traceback.print_exc()
        logger.warning("Skipping DNN training and fitting Stacking on RF/XGB only.")

    # Load Random Forest and XGBoost base models
    logger.info("Loading Random Forest and XGBoost base models...")
    rf_model = joblib.load("models/random_forest/rf_model.joblib")
    xgb_model = joblib.load("models/xgboost/xgb_model.joblib")
    
    feature_names = joblib.load("models/feature_names.joblib")
    
    train_df = pd.read_parquet("data/datasets/train/train.parquet")
    X_train_raw = train_df[feature_names].fillna(0).values.astype(float)
    y_train = train_df["label"].values.astype(int)
    
    base_models = {
        "rf": rf_model,
        "xgb": xgb_model
    }
    
    dnn_X_train = None
    
    if has_tf:
        # Prepare DNN Data and Scaler
        config = DNNConfig()
        config.paths.data_dir = "data/datasets"
        config.paths.model_dir = "models/dnn"
        config.paths.scaler_dir = "models/dnn"
        config.paths.best_model_name = "dnn_best.keras"
        config.paths.scaler_name = "dnn_scaler.joblib"
        
        preparator = DNNDataPreparator(config)
        X_train_scaled, _, X_val_scaled, y_val, X_test_scaled, y_test = preparator.prepare()
        class_weights = preparator.get_class_weights(y_train)
        
        # Save the fitted scaler
        preparator.save_scaler()
        
        # Train DNN Model
        from pathlib import Path
        model_path = Path(config.paths.model_dir) / config.paths.best_model_name
        trainer = DNNTrainer(config)
        if model_path.exists():
            logger.info("Loading existing DNN model from %s...", model_path)
            trainer.model = tf.keras.models.load_model(str(model_path))
        else:
            logger.info("Training DNN model...")
            trainer.train(X_train_scaled, y_train, X_val_scaled, y_val, class_weights=class_weights)
        
        base_models["dnn"] = trainer.model
        dnn_X_train = X_train_scaled
        
    # Fit Stacking Ensemble meta-learner
    logger.info("Fitting Stacking Ensemble with models: %s", list(base_models.keys()))
    stacker = StackingEnsemble(n_folds=5, random_state=42)
    stacker.fit(
        base_models=base_models,
        X_train=X_train_raw,
        y_train=y_train,
        dnn_X_train=dnn_X_train
    )
    
    # Save stacking ensemble
    stacker.save("models/ensemble")
    logger.info("Successfully completed training/orchestration and saved all artifacts.")

if __name__ == "__main__":
    train_and_fit()
