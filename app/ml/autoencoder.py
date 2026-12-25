"""
Deep Autoencoder Model Module for Zero-Day Anomaly Detection.
Trained strictly on normal network traffic. Uses reconstruction Mean Squared Error (MSE)
with threshold calibrated on a held-out validation set (never the test set).
"""

import os
import joblib
import numpy as np
from typing import Tuple, Dict, Any, Optional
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
        """Constructs symmetric Keras Dense Autoencoder adapting to input_dim."""
        h1 = max(32, min(64, self.input_dim))
        bottleneck = max(8, min(16, h1 // 4))
        h2 = max(16, min(32, h1 // 2))

        input_layer = layers.Input(shape=(self.input_dim,))
        encoded = layers.Dense(h1, activation="relu")(input_layer)
        encoded = layers.Dense(h2, activation="relu")(encoded)
        latent = layers.Dense(bottleneck, activation="relu")(encoded)
        decoded = layers.Dense(h2, activation="relu")(latent)
        decoded = layers.Dense(h1, activation="relu")(decoded)
        output_layer = layers.Dense(self.input_dim, activation="linear")(decoded)

        autoencoder = models.Model(inputs=input_layer, outputs=output_layer)
        autoencoder.compile(optimizer="adam", loss="mse")
        return autoencoder

    def _build_sklearn_fallback(self) -> Any:
        """Fallback MLP Autoencoder using Scikit-Learn."""
        return MLPRegressor(
            hidden_layer_sizes=(64, 32, 16, 32, 64),
            activation="relu",
            solver="adam",
            max_iter=100,
            random_state=42
        )

    def compute_mse(self, X: np.ndarray) -> np.ndarray:
        """Computes per-sample reconstruction Mean Squared Error."""
        if not self.is_trained or self.model is None:
            raise RuntimeError("Autoencoder model is not trained or loaded.")
        X = np.asarray(X, dtype=np.float32)
        if HAS_TF and hasattr(self.model, "predict"):
            reconstructions = self.model.predict(X, verbose=0)
        else:
            reconstructions = self.model.predict(X)
        return np.mean(np.square(X - reconstructions), axis=1)

    def train_on_normal(
        self,
        X_normal: np.ndarray,
        X_val_normal: Optional[np.ndarray] = None,
        epochs: int = 20,
        batch_size: int = 128,
        percentile: float = 95.0,
        save: bool = True,
        model_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Trains Autoencoder on normal traffic samples and calibrates threshold.

        If X_val_normal is provided, the reconstruction threshold is chosen strictly
        on the validation normal samples (never the training or test set).
        """
        X_normal = np.asarray(X_normal, dtype=np.float32)
        self.input_dim = int(X_normal.shape[1])
        logger.info(
            f"[Autoencoder] Training on {len(X_normal)} normal samples "
            f"(input_dim={self.input_dim}, TF={HAS_TF})..."
        )

        if HAS_TF:
            self.model = self._build_keras_model()
            fit_kwargs: Dict[str, Any] = {
                "epochs": epochs,
                "batch_size": batch_size,
                "shuffle": True,
                "verbose": 0,
            }
            if X_val_normal is not None and len(X_val_normal) > 0:
                X_val_arr = np.asarray(X_val_normal, dtype=np.float32)
                fit_kwargs["validation_data"] = (X_val_arr, X_val_arr)
            elif len(X_normal) >= 20:
                fit_kwargs["validation_split"] = 0.1
            self.model.fit(X_normal, X_normal, **fit_kwargs)
        else:
            self.model = self._build_sklearn_fallback()
            self.model.fit(X_normal, X_normal)

        self.is_trained = True

        # Choose threshold on validation normal set when provided
        calib_X = np.asarray(X_val_normal, dtype=np.float32) if (
            X_val_normal is not None and len(X_val_normal) > 0
        ) else X_normal
        mse_errors = self.compute_mse(calib_X)
        self.threshold = float(np.percentile(mse_errors, percentile))

        if save:
            self.save_model(model_dir=model_dir)
        logger.info(
            f"[Autoencoder] Training complete. Threshold ({percentile}th pct on "
            f"{'val' if X_val_normal is not None else 'train'} normal): {self.threshold:.6f}"
        )

        return {
            "threshold": self.threshold,
            "threshold_percentile": percentile,
            "threshold_source": "validation_normal" if X_val_normal is not None else "train_normal",
            "input_dim": self.input_dim,
            "mean_mse": float(np.mean(mse_errors)),
            "max_mse": float(np.max(mse_errors)),
            "min_mse": float(np.min(mse_errors)),
            "use_tensorflow": HAS_TF,
        }

    def save_model(self, model_dir: Optional[str] = None) -> None:
        """Saves model weights and threshold artifact to model_dir (defaults to settings.MODEL_DIR)."""
        target_dir = model_dir or settings.MODEL_DIR
        os.makedirs(target_dir, exist_ok=True)
        ae_path = os.path.join(target_dir, "autoencoder.keras")
        thresh_path = os.path.join(target_dir, "autoencoder_threshold.pkl")

        if HAS_TF and hasattr(self.model, "save"):
            self.model.save(ae_path)
        else:
            joblib.dump(self.model, ae_path + ".pkl")

        joblib.dump(
            {"threshold": self.threshold, "has_tf": HAS_TF, "input_dim": self.input_dim},
            thresh_path,
        )
        logger.info(f"[Autoencoder] Saved model and threshold to {target_dir}")

    def load_model(self, model_dir: Optional[str] = None) -> bool:
        """Loads Autoencoder model and threshold artifact from model_dir."""
        target_dir = model_dir or settings.MODEL_DIR
        ae_path = os.path.join(target_dir, "autoencoder.keras")
        thresh_path = os.path.join(target_dir, "autoencoder_threshold.pkl")
        if not os.path.exists(thresh_path):
            return False

        try:
            meta = joblib.load(thresh_path)
            self.threshold = float(meta["threshold"])
            if "input_dim" in meta:
                self.input_dim = int(meta["input_dim"])

            if HAS_TF and os.path.exists(ae_path):
                self.model = models.load_model(ae_path)
            elif os.path.exists(ae_path + ".pkl"):
                self.model = joblib.load(ae_path + ".pkl")
            else:
                return False

            self.is_trained = True
            logger.info(
                f"[Autoencoder] Loaded model successfully (input_dim={self.input_dim}, "
                f"threshold={self.threshold:.6f})."
            )
            return True
        except Exception as e:
            logger.error(f"[Autoencoder] Failed to load model: {e}")
            return False

    def predict_reconstruction_error(self, scaled_vector: np.ndarray) -> Tuple[float, bool]:
        """Calculates MSE reconstruction error for a single feature vector and checks for anomaly."""
        mse = float(self.compute_mse(scaled_vector)[0])
        is_anomaly = bool(mse > self.threshold)
        return mse, is_anomaly
