from pathlib import Path
from xgboost import XGBClassifier
import json
import pandas as pd
from app.url_utils import extract_ml_features

FOLDER_PATH = Path(__file__).parent.parent / 'ml' / 'trained_models'

with open(FOLDER_PATH / "url_features.json", "r") as file:
    URL_FEATURES = json.load(file)

def load_url_models():
    xgb_model = XGBClassifier()
    xgb_model.load_model(
        FOLDER_PATH / "url_xgboost_model.json"
    )

    return xgb_model

def predict_url_ml(url):
    features = extract_ml_features(url)

    values = [
        features[feature]
        for feature in URL_FEATURES
    ]

    feature_data = pd.DataFrame([values], columns=URL_FEATURES)

    xgb_model= load_url_models()
    xgb_probability = xgb_model.predict_proba(feature_data)[0][1]

    return {
        "xgboost_probability": float(xgb_probability),
    }
