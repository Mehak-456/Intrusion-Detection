"""
Hybrid Machine Learning Prediction Pipeline for RNIDS.
Integrates Random Forest signature detection and Autoencoder anomaly detection.
Executes end-to-end inference from raw packet dictionary to final risk-assessed verdict.
"""

from typing import Dict, Any
from app.preprocessing.preprocessor import preprocessor
from app.ml.random_forest import RandomForestModel
from app.ml.autoencoder import AutoencoderModel
from app.services.risk_engine import calculate_risk_score
from app.utils.logger import logger


class HybridInferencePipeline:
    def __init__(self):
        self.rf_model = RandomForestModel()
        self.autoencoder_model = AutoencoderModel()
        self.is_ready = False

    def load_pipeline(self) -> bool:
        """Loads preprocessor, Random Forest, and Autoencoder artifacts."""
        prep_ok = preprocessor.load_artifacts()
        rf_ok = self.rf_model.load_model()
        ae_ok = self.autoencoder_model.load_model()
        
        self.is_ready = prep_ok and rf_ok and ae_ok
        if self.is_ready:
            logger.info("[Hybrid Pipeline] All ML artifacts loaded successfully. System ready for inference.")
        else:
            logger.warning("[Hybrid Pipeline] ML artifacts missing or incomplete. Training required.")
        return self.is_ready

    def predict_packet(self, raw_features: Dict[str, Any]) -> Dict[str, Any]:
        """Runs hybrid inference on single packet feature dictionary."""
        if not self.is_ready:
            # Try reloading pipeline if not initialized
            if not self.load_pipeline():
                raise RuntimeError("ML Pipeline artifacts are missing. Run training script first.")

        # 1. Transform raw packet into 41-feature scaled vector
        scaled_vector = preprocessor.transform_single_packet(raw_features)

        # 2. Random Forest Inference (Known Attacks)
        rf_label, rf_confidence, class_probs = self.rf_model.predict_single(
            scaled_vector, preprocessor.target_encoder
        )

        # 3. Autoencoder Inference (Zero-Day Anomaly Detection)
        ae_mse, ae_is_anomaly = self.autoencoder_model.predict_reconstruction_error(scaled_vector)

        # 4. Hybrid Decision Logic
        # If RF classifies as normal, but Autoencoder MSE exceeds threshold => Zero-Day Anomaly!
        # If RF confidence is low (< 0.70) and AE is anomaly => Zero-Day Anomaly!
        final_classification = rf_label
        is_threat = False
        threat_category = "Normal"

        if rf_label == "normal":
            if ae_is_anomaly:
                final_classification = "Zero-Day Anomaly"
                is_threat = True
                threat_category = "Zero-Day Threat"
            else:
                is_threat = False
                threat_category = "Normal Traffic"
        else:
            if rf_confidence >= 0.65:
                final_classification = rf_label.upper()
                is_threat = True
                threat_category = f"Signature Attack ({rf_label.upper()})"
            elif ae_is_anomaly:
                final_classification = "Zero-Day Anomaly"
                is_threat = True
                threat_category = "Zero-Day Threat"
            else:
                final_classification = rf_label.upper()
                is_threat = True
                threat_category = f"Low Confidence Attack ({rf_label.upper()})"

        # 5. Risk Assessment Calculation (0-100 Score)
        dst_port = int(raw_features.get("dst_port", 0))
        src_bytes = int(raw_features.get("src_bytes", 0))
        
        risk_result = calculate_risk_score(
            classification=final_classification,
            rf_confidence=rf_confidence,
            ae_mse=ae_mse,
            ae_threshold=self.autoencoder_model.threshold,
            dst_port=dst_port,
            src_bytes=src_bytes
        )

        return {
            "final_classification": final_classification,
            "threat_category": threat_category,
            "is_threat": is_threat,
            "rf_prediction": rf_label,
            "rf_confidence": round(rf_confidence, 4),
            "autoencoder_mse": round(ae_mse, 6),
            "autoencoder_threshold": round(self.autoencoder_model.threshold, 6),
            "is_zero_day": bool(final_classification == "Zero-Day Anomaly"),
            "risk_score": risk_result["risk_score"],
            "severity": risk_result["severity"],
            "recommendation": risk_result["recommendation"],
            "class_probabilities": class_probs
        }


pipeline = HybridInferencePipeline()
