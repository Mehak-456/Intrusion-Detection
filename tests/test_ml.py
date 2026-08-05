"""
Unit Tests for Machine Learning Components.
"""

import pytest
import numpy as np
from app.preprocessing.preprocessor import preprocessor
from app.ml.random_forest import RandomForestModel
from app.ml.autoencoder import AutoencoderModel


def test_single_packet_preprocessor_transform():
    preprocessor.load_artifacts()
    raw_packet = {
        "src_bytes": 500,
        "dst_bytes": 1200,
        "protocol_type": "tcp",
        "service": "http",
        "flag": "SF",
        "count": 5
    }
    scaled = preprocessor.transform_single_packet(raw_packet)
    assert scaled.shape == (1, 41)


def test_autoencoder_reconstruction_error():
    X_normal = np.random.randn(50, 41)
    ae = AutoencoderModel(input_dim=41)
    res = ae.train_on_normal(X_normal, epochs=2)
    assert "threshold" in res
    assert res["threshold"] > 0
