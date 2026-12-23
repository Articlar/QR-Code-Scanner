from pathlib import Path
import json
import pandas as pd
from xgboost import XGBClassifier

from app.url_utils import extract_ml_features

FOLDER_PATH = Path(__file__).parent.parent / "ml" / "trained_models"

# Only file types with an actual xgboost_<type>_baseline.ubj model.
# "Win32" is deliberately excluded — returns None instead of using Win64.
FILE_MODEL_TYPES = ("Win64", "ELF", "APK", "PDF")


def load_url_models():
    xgb_model = XGBClassifier()
    xgb_model.load_model(FOLDER_PATH / "url_xgboost_model.json")
    return xgb_model


def predict_url_ml(url):
    with open(FOLDER_PATH / "url_features.json", "r") as file:
        url_features = json.load(file)

    features = extract_ml_features(url)
    values = [features[feature] for feature in url_features]
    feature_data = pd.DataFrame([values], columns=url_features)

    xgb_model = load_url_models()
    xgb_probability = xgb_model.predict_proba(feature_data)[0][1]

    return {
        "xgboost_probability": float(xgb_probability),
    }


def load_static_file_ml(file_type):
    if file_type not in FILE_MODEL_TYPES:
        return None

    model_path = FOLDER_PATH / f"xgboost_{file_type.lower()}_baseline.ubj"
    if not model_path.is_file():
        return None

    xgb_model = XGBClassifier()
    xgb_model.load_model(model_path)
    return xgb_model


def predict_file_ml(file_path, file_type):
    from app.file_utils import extract_file_features

    xgb_model = load_static_file_ml(file_type)
    if xgb_model is None:
        return None

    feature_data = extract_file_features(file_path)
    if feature_data is None:
        return None

    xgb_probability = xgb_model.predict_proba(feature_data)[0][1]

    return {
        "xgboost_probability": float(xgb_probability),
    }