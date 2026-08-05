import pandas as pd
import joblib

from src.models.explainability.explainer import (
    PhishGuardExplainer
)

X = pd.read_parquet(
    "data/datasets/test/test.parquet"
)

feature_columns = joblib.load(
    "artifacts/models/feature_columns.pkl"
)

X = X.reindex(
    columns=feature_columns,
    fill_value=0
)

explainer = PhishGuardExplainer()

result = explainer.explain(
    X.iloc[[0]]
)

print(result)