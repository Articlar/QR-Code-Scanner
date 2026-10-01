from unittest.mock import MagicMock, patch

from app.ml import load_static_file_ml


def test_load_static_file_ml_loads_matching_model(tmp_path):
    fake_model = MagicMock()
    (tmp_path / "xgboost_Win64_baseline.joblib").write_bytes(b"")

    with patch("app.ml.FOLDER_PATH", tmp_path), \
         patch("app.ml.detect_file_type", return_value="Win64"), \
         patch("app.ml.joblib.load", return_value=fake_model) as mock_load:
        result = load_static_file_ml("some/path.exe")

    assert result is fake_model
    mock_load.assert_called_once_with(tmp_path / "xgboost_Win64_baseline.joblib")


def test_load_static_file_ml_win32_has_no_model():
    with patch("app.ml.detect_file_type", return_value="Win32"):
        assert load_static_file_ml("some/path.exe") is None


def test_load_static_file_ml_unsupported_type_returns_none():
    with patch("app.ml.detect_file_type", return_value="PNG Image"):
        assert load_static_file_ml("some/path.png") is None


def test_load_static_file_ml_missing_model_file_returns_none(tmp_path):
    with patch("app.ml.FOLDER_PATH", tmp_path), \
         patch("app.ml.detect_file_type", return_value="ELF"):
        assert load_static_file_ml("some/path.elf") is None
