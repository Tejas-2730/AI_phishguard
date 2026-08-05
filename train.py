from src.models.preprocessing.preprocessor import DataPreprocessor
from src.models.training.model_trainer import ModelTrainer
from src.models.evaluation.evaluator import ModelEvaluator

import pandas as pd
import joblib
import os


def prepare_features(df, feature_columns=None):
    """
    Prepare dataframe for ML.
    Keeps only numeric engineered features.
    """

    X = df.drop(columns=["label"], errors="ignore")

    # Remove metadata columns
    remove_columns = [
        "url",
        "source",
        "domain",
        "phish_id",
        "verified",
        "online",
        "submission_time",
        "rank",
    ]

    X = X.drop(
        columns=[c for c in remove_columns if c in X.columns],
        errors="ignore",
    )

    # Convert bool → int
    for col in X.columns:
        if X[col].dtype == bool:
            X[col] = X[col].astype(int)

    X = X.fillna(0)

    # Make validation/test use EXACTLY the same columns as training
    if feature_columns is not None:
        X = X.reindex(columns=feature_columns, fill_value=0)

    y = df["label"]

    return X, y


def main():

    print("=" * 60)
    print("PHISHGUARD MACHINE LEARNING")
    print("=" * 60)

    preprocessor = DataPreprocessor()

    train_df, val_df, test_df = preprocessor.load_data()

    X_train, y_train = prepare_features(train_df)

    feature_columns = X_train.columns

    X_val, y_val = prepare_features(
        val_df,
        feature_columns
    )

    X_test, y_test = prepare_features(
        test_df,
        feature_columns
    )

    trainer = ModelTrainer()

    trained_models = trainer.train(X_train, y_train)

    evaluator = ModelEvaluator()

    results = evaluator.evaluate(
        trained_models,
        X_test,
        y_test
    )

    print("\n")
    print("=" * 60)
    print("MODEL COMPARISON")
    print("=" * 60)

    results_df = pd.DataFrame(results).T

    print(results_df.round(4))

    best_model = results_df["F1 Score"].idxmax()

    print("\nBest Model:", best_model)

    print("=" * 60)
    # ---------------------------------------
    # Save best model
    # ---------------------------------------

    os.makedirs("artifacts/models", exist_ok=True)

    best_model_object = trained_models[best_model]

    joblib.dump(
        best_model_object,
        "artifacts/models/phishguard_model.pkl"
    )

    joblib.dump(
        feature_columns.tolist(),
        "artifacts/models/feature_columns.pkl"
    )

    print("\nModel saved successfully!")
    print("artifacts/models/phishguard_model.pkl")

    print("\nFeature list saved!")
    print("artifacts/models/feature_columns.pkl")

if __name__ == "__main__":
    main()