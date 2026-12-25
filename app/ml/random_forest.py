"""
Supervised Classifier Module for Known Attack Classification.
Supports Random Forest (with optional class weights) and loaded XGBoost / best classifiers.
"""

import os
import joblib
import numpy as np
from typing import Dict, Any, Tuple, Optional
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    precision_recall_fscore_support,
)
from app.config.settings import settings
from app.utils.logger import logger


class RandomForestModel:
    def __init__(self, class_weight: Optional[str] = "balanced_subsample", n_estimators: int = 200, max_depth: Optional[int] = 20):
        self.model: Any = RandomForestClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            class_weight=class_weight,
            random_state=42,
            n_jobs=-1,
        )
        self.model_name: str = "Random Forest"
        self.class_thresholds: Dict[str, float] = {}
        self.is_trained: bool = False

    def train(
        self,
        X_train: np.ndarray,
        y_train: np.ndarray,
        X_test: np.ndarray,
        y_test: np.ndarray,
        target_names: list,
        save: bool = True,
        model_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Trains Random Forest Classifier and evaluates detailed performance metrics."""
        logger.info("[Random Forest] Starting model training...")
        self.model.fit(X_train, y_train)
        self.is_trained = True

        y_pred = self.model.predict(X_test)
        acc = accuracy_score(y_test, y_pred)
        precision_w, recall_w, f1_w, _ = precision_recall_fscore_support(
            y_test, y_pred, average="weighted", zero_division=0
        )
        precision_m, recall_m, f1_m, _ = precision_recall_fscore_support(
            y_test, y_pred, average="macro", zero_division=0
        )
        cm = confusion_matrix(y_test, y_pred).tolist()
        feature_importances = self.model.feature_importances_.tolist()

        metrics = {
            "accuracy": float(acc),
            "precision": float(precision_w),
            "recall": float(recall_w),
            "f1_score": float(f1_w),
            "macro_precision": float(precision_m),
            "macro_recall": float(recall_m),
            "macro_f1": float(f1_m),
            "confusion_matrix": cm,
            "target_names": target_names,
            "feature_importances": feature_importances,
            "classification_report": classification_report(
                y_test, y_pred, target_names=target_names, output_dict=True, zero_division=0
            ),
        }

        if save:
            self.save_model(model_dir=model_dir)
        logger.info(
            f"[Random Forest] Trained. Accuracy: {acc:.4f}, Weighted F1: {f1_w:.4f}, Macro F1: {f1_m:.4f}"
        )
        return metrics

    def save_model(self, model_dir: Optional[str] = None, filename: str = "random_forest.pkl") -> None:
        """Saves trained model to disk."""
        target_dir = model_dir or settings.MODEL_DIR
        os.makedirs(target_dir, exist_ok=True)
        path = os.path.join(target_dir, filename)
        joblib.dump(self.model, path)
        logger.info(f"[Classifier] Saved model to {path}")

    def load_model(self, model_dir: Optional[str] = None, prefer_best: bool = True) -> bool:
        """Loads best_classifier.pkl (if available and prefer_best) or random_forest.pkl."""
        target_dir = model_dir or settings.MODEL_DIR
        candidates = []
        if prefer_best:
            candidates.append(os.path.join(target_dir, "best_classifier.pkl"))
        candidates.append(os.path.join(target_dir, "random_forest.pkl"))

        for path in candidates:
            if not os.path.exists(path):
                continue
            try:
                loaded = joblib.load(path)
                if isinstance(loaded, dict) and "model" in loaded:
                    self.model = loaded["model"]
                    self.model_name = loaded.get("name", "Classifier")
                    self.class_thresholds = loaded.get("class_thresholds", {}) or {}
                else:
                    self.model = loaded
                    self.model_name = type(loaded).__name__
                    self.class_thresholds = {}
                self.is_trained = True
                logger.info(f"[Classifier] Loaded {self.model_name} from {path}.")
                return True
            except Exception as e:
                logger.error(f"[Classifier] Error loading model from {path}: {e}")
        return False

    def predict_single(
        self, scaled_vector: np.ndarray, target_encoder: Any
    ) -> Tuple[str, float, Dict[str, float]]:
        """Predicts attack class and confidence for a single feature vector."""
        if not self.is_trained:
            raise RuntimeError("Classifier model is not trained or loaded.")

        probs = self.model.predict_proba(scaled_vector)[0]
        max_idx = int(np.argmax(probs))
        confidence = float(probs[max_idx])
        predicted_label = str(target_encoder.inverse_transform([max_idx])[0])

        class_probabilities = {
            str(target_encoder.inverse_transform([i])[0]): float(probs[i])
            for i in range(len(probs))
        }

        return predicted_label, confidence, class_probabilities
