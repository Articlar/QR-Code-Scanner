from pathlib import Path
from xgboost import XGBClassifier
import json
import joblib
import pandas as pd
from app.url_utils import extract_ml_features
from app.file_utils import detect_file_type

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

# Only file types with an actual xgboost_<type>_baseline.joblib model.
# "Win32" is deliberately excluded - detect_file_type() can identify it,
# but no model was trained for it, so it should return None, not the
# Win64 model.
FILE_MODEL_TYPES = ("Win64", "ELF", "APK", "Net", "PDF")

def load_static_file_ml(file_path):
    file_type = detect_file_type(file_path)

    if file_type not in FILE_MODEL_TYPES:
        return None

    model_path = FOLDER_PATH / f"xgboost_{file_type}_baseline.joblib"

    if not model_path.is_file():
        return None

    return joblib.load(model_path)
