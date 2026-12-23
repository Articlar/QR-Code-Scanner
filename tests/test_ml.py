from unittest.mock import MagicMock, patch
from app.ml import load_static_file_ml

def test_load_static_file_ml_loads_matching_model(tmp_path):
    fake_model = MagicMock()
    model_path = tmp_path / "xgboost_win64_baseline.ubj"
    model_path.write_bytes(b"")

    with patch("app.ml.FOLDER_PATH", tmp_path), \
         patch("app.ml.XGBClassifier", return_value=fake_model):
        result = load_static_file_ml("Win64")

    assert result is fake_model
    fake_model.load_model.assert_called_once_with(model_path)


def test_load_static_file_ml_win32_has_no_model():
    assert load_static_file_ml("Win32") is None


def test_load_static_file_ml_unsupported_type_returns_none():
    assert load_static_file_ml("PNG Image") is None


def test_load_static_file_ml_missing_model_file_returns_none(tmp_path):
    with patch("app.ml.FOLDER_PATH", tmp_path):
        assert load_static_file_ml("ELF") is None