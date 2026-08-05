"""
Deep Autoencoder Model Module for Zero-Day Anomaly Detection.
Trained strictly on normal network traffic. Uses reconstruction Mean Squared Error (MSE)
thresholding (95th percentile) to identify novel/unknown zero-day threats.
"""

import os
import joblib
import numpy as np
from typing import Tuple, Dict, Any
from app.config.settings import settings
from app.utils.logger import logger

# Try loading TensorFlow Keras, with fallback to Scikit-learn MLP Autoencoder
HAS_TF = False
try:
    import tensorflow as tf
    from tensorflow.keras import layers, models
    HAS_TF = True
except ImportError:
    from sklearn.neural_network import MLPRegressor
    HAS_TF = False


class AutoencoderModel:
    def __init__(self, input_dim: int = 41):
        self.input_dim = input_dim
        self.model = None
        self.threshold: float = settings.ZERO_DAY_RECONSTRUCTION_THRESHOLD
        self.is_trained: bool = False
        
    def _build_keras_model(self) -> Any:
        """Constructs Keras Neural Network Autoencoder (41 -> 32 -> 16 -> 32 -> 41)."""
        input_layer = layers.Input(shape=(self.input_dim,))
        encoded = layers.Dense(32, activation="relu")(input_layer)
        encoded = layers.Dense(16, activation="relu")(encoded)
        decoded = layers.Dense(32, activation="relu")(encoded)
        output_layer = layers.Dense(self.input_dim, activation="linear")(decoded)
        
        autoencoder = models.Model(inputs=input_layer, outputs=output_layer)
        autoencoder.compile(optimizer="adam", loss="mse")
        return autoencoder

    def _build_sklearn_fallback(self) -> Any:
        """Fallback MLP Autoencoder using Scikit-Learn."""
        return MLPRegressor(
            hidden_layer_sizes=(32, 16, 32),
            activation="relu",
            solver="adam",
            max_iter=100,
            random_state=42
        )

    def train_on_normal(self, X_normal: np.ndarray, epochs: int = 20, batch_size: int = 64) -> Dict[str, Any]:
        """Trains Autoencoder on normal traffic samples and calculates zero-day threshold (95th percentile MSE)."""
        logger.info(f"[Autoencoder] Training on {len(X_normal)} normal traffic samples (TF available: {HAS_TF})...")
        
        if HAS_TF:
            self.model = self._build_keras_model()
            history = self.model.fit(
                X_normal, X_normal,
                epochs=epochs,
                batch_size=batch_size,
                shuffle=True,
                validation_split=0.1,
                verbose=0
            )
            reconstructions = self.model.predict(X_normal, verbose=0)
        else:
            self.model = self._build_sklearn_fallback()
            self.model.fit(X_normal, X_normal)
            reconstructions = self.model.predict(X_normal)
            
        # Calculate Mean Squared Error (MSE) for each sample
        mse_errors = np.mean(np.square(X_normal - reconstructions), axis=1)
        
        # Set zero-day threshold at the 95th percentile of normal traffic MSE
        self.threshold = float(np.percentile(mse_errors, 95))
        self.is_trained = True
        
        self.save_model()
        logger.info(f"[Autoencoder] Training complete. Zero-Day Anomaly Threshold set to: {self.threshold:.6f}")
        
        return {
            "threshold": self.threshold,
            "mean_mse": float(np.mean(mse_errors)),
            "max_mse": float(np.max(mse_errors)),
            "min_mse": float(np.min(mse_errors)),
            "use_tensorflow": HAS_TF
        }

    def save_model(self) -> None:
        """Saves model weights and threshold artifact."""
        if HAS_TF and hasattr(self.model, "save"):
            self.model.save(settings.AUTOENCODER_MODEL_PATH)
        else:
            joblib.dump(self.model, settings.AUTOENCODER_MODEL_PATH + ".pkl")
            
        joblib.dump({"threshold": self.threshold, "has_tf": HAS_TF}, settings.AUTOENCODER_THRESHOLD_PATH)
        logger.info(f"[Autoencoder] Saved model and threshold to {settings.MODEL_DIR}")

    def load_model(self) -> bool:
        """Loads Autoencoder model and threshold artifact."""
        if not os.path.exists(settings.AUTOENCODER_THRESHOLD_PATH):
            return False
            
        try:
            meta = joblib.load(settings.AUTOENCODER_THRESHOLD_PATH)
            self.threshold = meta["threshold"]
            
            if HAS_TF and os.path.exists(settings.AUTOENCODER_MODEL_PATH):
                self.model = models.load_model(settings.AUTOENCODER_MODEL_PATH)
            elif os.path.exists(settings.AUTOENCODER_MODEL_PATH + ".pkl"):
                self.model = joblib.load(settings.AUTOENCODER_MODEL_PATH + ".pkl")
            else:
                return False
                
            self.is_trained = True
            logger.info(f"[Autoencoder] Loaded model successfully. Threshold: {self.threshold:.6f}")
            return True
        except Exception as e:
            logger.error(f"[Autoencoder] Failed to load model: {e}")
            return False

    def predict_reconstruction_error(self, scaled_vector: np.ndarray) -> Tuple[float, bool]:
        """Calculates MSE reconstruction error for single feature vector and checks for zero-day anomaly."""
        if not self.is_trained or self.model is None:
            raise RuntimeError("Autoencoder model is not trained or loaded.")
            
        if HAS_TF and hasattr(self.model, "predict"):
            reconstructed = self.model.predict(scaled_vector, verbose=0)
        else:
            reconstructed = self.model.predict(scaled_vector)
            
        mse = float(np.mean(np.square(scaled_vector - reconstructed)))
        is_anomaly = bool(mse > self.threshold)
        return mse, is_anomaly
