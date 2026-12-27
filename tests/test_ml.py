"""
Unit Tests for Machine Learning Components.
All test artifacts are written to pytest's isolated tmp_path so production models/ are NEVER overwritten.
"""

import os
import numpy as np
import pandas as pd
from app.preprocessing.preprocessor import (
    DataPreprocessor,
    FLOW_OBSERVABLE_FEATURES,
    CONTENT_FEATURES_EXCLUDED,
)
from app.ml.autoencoder import AutoencoderModel


def test_preprocessor_log1p_and_onehot(tmp_path):
    """Verify observable flow-native schema excludes unobservable content features and uses OHE+log1p."""
    rows = []
    for i in range(10):
        row = {f: 0 for f in FLOW_OBSERVABLE_FEATURES}
        row.update({
            "duration": i * 10,
            "protocol_type": "tcp" if i % 2 == 0 else "udp",
            "service": "http" if i % 2 == 0 else "domain_u",
            "flag": "SF",
            "src_bytes": 100 * (i + 1),
            "dst_bytes": 500 * (i + 1),
            "count": i + 1,
        })
        rows.append(row)
    df = pd.DataFrame(rows)
    y = pd.Series(["normal"] * 5 + ["dos"] * 5)

    prep = DataPreprocessor(use_observable_only=True)
    X_enc, y_enc = prep.fit_transform_df(df, y)
    assert X_enc.shape[0] == 10
    assert len(prep.feature_names) == X_enc.shape[1]
    assert prep.schema_name == "flow_observable_28"
    for excluded in CONTENT_FEATURES_EXCLUDED:
        assert excluded not in prep.numeric_features

    # Save & reload inside tmp_path (never touches production models/)
    prep.save_artifacts(model_dir=str(tmp_path))
    prep2 = DataPreprocessor()
    assert prep2.load_artifacts(model_dir=str(tmp_path)) is True

    # Unseen categorical value should be safely ignored (all zeros in OHE block)
    sample = {
        "src_bytes": 99999,
        "dst_bytes": 1200,
        "protocol_type": "unseen_proto",
        "service": "unseen_svc",
        "flag": "SF",
        "count": 5,
    }
    vec = prep2.transform_single_packet(sample)
    assert vec.shape == (1, X_enc.shape[1])


def test_autoencoder_saves_only_to_tmp_path(tmp_path):
    """Ensure training Autoencoder in tests saves to tmp_path and never overwrites models/."""
    rng = np.random.default_rng(42)
    X_normal = rng.normal(size=(60, 16)).astype(np.float32)
    X_val = rng.normal(size=(20, 16)).astype(np.float32)

    ae = AutoencoderModel(input_dim=16)
    res = ae.train_on_normal(
        X_normal,
        X_val_normal=X_val,
        epochs=2,
        batch_size=16,
        save=True,
        model_dir=str(tmp_path),
    )
    assert "threshold" in res
    assert res["threshold"] > 0
    assert res["threshold_source"] == "validation_normal"
    assert os.path.exists(tmp_path / "autoencoder_threshold.pkl")

    # Reload from tmp_path
    ae2 = AutoencoderModel(input_dim=16)
    assert ae2.load_model(model_dir=str(tmp_path)) is True
    mse, is_anom = ae2.predict_reconstruction_error(X_val[:1])
    assert isinstance(mse, float)
    assert isinstance(is_anom, bool)
