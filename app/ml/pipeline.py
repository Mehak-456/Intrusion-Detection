"""
Hybrid Machine Learning Prediction Pipeline for RNIDS.
Integrates supervised signature detection (best of Random Forest / XGBoost with
validation-calibrated rare-class thresholds) and Deep Autoencoder zero-day anomaly detection.
"""

from typing import Dict, Any, Tuple, Optional
from app.preprocessing.preprocessor import preprocessor
from app.ml.random_forest import RandomForestModel
from app.ml.autoencoder import AutoencoderModel
from app.services.risk_engine import calculate_risk_score
from app.utils.logger import logger


def hybrid_decide(
    rf_label: str,
    rf_confidence: float,
    ae_is_anomaly: bool,
    confidence_threshold: float = 0.65,
    class_probabilities: Optional[Dict[str, float]] = None,
    class_thresholds: Optional[Dict[str, float]] = None,
) -> Tuple[str, bool, str]:
    """Combines supervised classifier prediction with Autoencoder anomaly verdict.

    If validation-calibrated rare-class thresholds (e.g., for 'u2r' / 'r2l') are provided,
    a rare attack class whose probability meets its calibrated threshold is surfaced
    directly even when the majority 'normal' class has higher raw probability.

    Returns:
        (final_classification, is_threat, threat_category)
    """
    # Check rare-class calibrated thresholds first (most severe first)
    if class_probabilities and class_thresholds:
        for rare_cls in ("u2r", "r2l"):
            thresh = class_thresholds.get(rare_cls)
            if thresh is not None and class_probabilities.get(rare_cls, 0.0) >= float(thresh):
                return rare_cls.upper(), True, f"Signature Attack ({rare_cls.upper()})"

    label_lower = rf_label.lower()

    if label_lower == "normal":
        if ae_is_anomaly:
            return "Zero-Day Anomaly", True, "Zero-Day Threat"
        return "normal", False, "Normal Traffic"

    if rf_confidence >= confidence_threshold:
        return rf_label.upper(), True, f"Signature Attack ({rf_label.upper()})"
    if ae_is_anomaly:
        return "Zero-Day Anomaly", True, "Zero-Day Threat"
    return rf_label.upper(), True, f"Low Confidence Attack ({rf_label.upper()})"


class HybridInferencePipeline:
    def __init__(self):
        self.rf_model = RandomForestModel()
        self.autoencoder_model = AutoencoderModel()
        self.is_ready = False

    def load_pipeline(self) -> bool:
        """Loads preprocessor, supervised classifier, and Autoencoder artifacts."""
        prep_ok = preprocessor.load_artifacts()
        rf_ok = self.rf_model.load_model(prefer_best=True)
        ae_ok = self.autoencoder_model.load_model()

        self.is_ready = prep_ok and rf_ok and ae_ok
        if self.is_ready:
            logger.info(
                f"[Hybrid Pipeline] Ready (Classifier: {self.rf_model.model_name}, "
                f"Features: {len(preprocessor.feature_names)}, "
                f"AE Threshold: {self.autoencoder_model.threshold:.6f}, "
                f"Rare thresholds: {self.rf_model.class_thresholds})."
            )
        else:
            logger.warning("[Hybrid Pipeline] ML artifacts missing or incomplete. Training required.")
        return self.is_ready

    def predict_packet(self, raw_features: Dict[str, Any]) -> Dict[str, Any]:
        """Runs hybrid inference on single packet feature dictionary."""
        if not self.is_ready:
            if not self.load_pipeline():
                raise RuntimeError("ML Pipeline artifacts are missing. Run training script first.")

        # 1. Transform raw packet into log1p + scaled + one-hot encoded vector
        scaled_vector = preprocessor.transform_single_packet(raw_features)

        # 2. Supervised Classifier Inference (Known Attacks)
        rf_label, rf_confidence, class_probs = self.rf_model.predict_single(
            scaled_vector, preprocessor.target_encoder
        )

        # 3. Autoencoder Inference (Zero-Day Anomaly Detection)
        ae_mse, ae_is_anomaly = self.autoencoder_model.predict_reconstruction_error(scaled_vector)

        # 4. Hybrid Decision Logic (with validation-calibrated rare-class thresholds)
        final_classification, is_threat, threat_category = hybrid_decide(
            rf_label=rf_label,
            rf_confidence=rf_confidence,
            ae_is_anomaly=ae_is_anomaly,
            confidence_threshold=0.65,
            class_probabilities=class_probs,
            class_thresholds=self.rf_model.class_thresholds,
        )

        # 5. Calibrated Risk Assessment Calculation (0-100 Score, non-saturating)
        dst_port = int(raw_features.get("dst_port", 0))
        src_bytes = int(raw_features.get("src_bytes", 0))
        eff_conf = class_probs.get(final_classification.lower(), rf_confidence)

        risk_result = calculate_risk_score(
            classification=final_classification,
            rf_confidence=eff_conf,
            ae_mse=ae_mse,
            ae_threshold=self.autoencoder_model.threshold,
            dst_port=dst_port,
            src_bytes=src_bytes,
        )

        return {
            "final_classification": final_classification,
            "threat_category": threat_category,
            "is_threat": is_threat,
            "rf_prediction": rf_label,
            "rf_confidence": round(rf_confidence, 4),
            "classifier_name": self.rf_model.model_name,
            "autoencoder_mse": round(ae_mse, 6),
            "autoencoder_threshold": round(self.autoencoder_model.threshold, 6),
            "is_zero_day": bool(final_classification == "Zero-Day Anomaly"),
            "risk_score": risk_result["risk_score"],
            "severity": risk_result["severity"],
            "recommendation": risk_result["recommendation"],
            "class_probabilities": class_probs,
        }


pipeline = HybridInferencePipeline()
