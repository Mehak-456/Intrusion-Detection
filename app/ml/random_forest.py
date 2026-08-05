"""
Random Forest Model Module for Known Attack Classification.
Provides model training, evaluation metrics generation, persistence, and inference with confidence scoring.
"""

import os
import joblib
import numpy as np
from typing import Dict, Any, Tuple
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_recall_fscore_support
from app.config.settings import settings
from app.utils.logger import logger


class RandomForestModel:
    def __init__(self):
        self.model: RandomForestClassifier = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            random_state=42,
            n_jobs=-1
        )
        self.is_trained: bool = False

    def train(self, X_train: np.ndarray, y_train: np.ndarray, X_test: np.ndarray, y_test: np.ndarray, target_names: list) -> Dict[str, Any]:
        """Trains Random Forest Classifier and evaluates detailed performance metrics."""
        logger.info("[Random Forest] Starting model training...")
        self.model.fit(X_train, y_train)
        self.is_trained = True
        
        y_pred = self.model.predict(X_test)
        acc = accuracy_score(y_test, y_pred)
        precision, recall, f1, _ = precision_recall_fscore_support(y_test, y_pred, average="weighted")
        cm = confusion_matrix(y_test, y_pred).tolist()
        
        # Feature Importances
        feature_importances = self.model.feature_importances_.tolist()
        
        metrics = {
            "accuracy": float(acc),
            "precision": float(precision),
            "recall": float(recall),
            "f1_score": float(f1),
            "confusion_matrix": cm,
            "target_names": target_names,
            "feature_importances": feature_importances,
            "classification_report": classification_report(y_test, y_pred, target_names=target_names, output_dict=True)
        }
        
        self.save_model()
        logger.info(f"[Random Forest] Model trained successfully. Accuracy: {acc:.4f}, F1: {f1:.4f}")
        return metrics

    def save_model(self) -> None:
        """Saves trained Random Forest model to disk."""
        joblib.dump(self.model, settings.RF_MODEL_PATH)
        logger.info(f"[Random Forest] Saved model to {settings.RF_MODEL_PATH}")

    def load_model(self) -> bool:
        """Loads trained Random Forest model from disk."""
        if not os.path.exists(settings.RF_MODEL_PATH):
            return False
        try:
            self.model = joblib.load(settings.RF_MODEL_PATH)
            self.is_trained = True
            logger.info("[Random Forest] Loaded pre-trained model successfully.")
            return True
        except Exception as e:
            logger.error(f"[Random Forest] Error loading model: {e}")
            return False

    def predict_single(self, scaled_vector: np.ndarray, target_encoder: Any) -> Tuple[str, float, Dict[str, float]]:
        """Predicts attack class and confidence for a single feature vector [1, 41]."""
        if not self.is_trained:
            raise RuntimeError("Random Forest model is not trained or loaded.")
            
        probs = self.model.predict_proba(scaled_vector)[0]
        max_idx = int(np.argmax(probs))
        confidence = float(probs[max_idx])
        predicted_label = str(target_encoder.inverse_transform([max_idx])[0])
        
        class_probabilities = {
            str(target_encoder.inverse_transform([i])[0]): float(probs[i])
            for i in range(len(probs))
        }
        
        return predicted_label, confidence, class_probabilities
