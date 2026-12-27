"""
Hybrid Machine Learning Prediction Pipeline for RNIDS.
Supports vectorized batched inference (`predict_batch`) for high-throughput connection
classification combining supervised signatures (RF/XGBoost with validation-calibrated
rare-class thresholds) and Deep Autoencoder zero-day anomaly detection.
"""

import numpy as np
from typing import Dict, Any, Tuple, Optional, List
from app.preprocessing.preprocessor import preprocessor
from app.ml.random_forest import RandomForestModel
from app.ml.autoencoder import AutoencoderModel
from app.services.risk_engine import calculate_risk_score
from app.services.behavioral_rules import evaluate_behavioral_rules
from app.utils.logger import logger


def hybrid_decide(
    rf_label: str,
    rf_confidence: float,
    ae_is_anomaly: bool,
    confidence_threshold: float = 0.65,
    class_probabilities: Optional[Dict[str, float]] = None,
    class_thresholds: Optional[Dict[str, float]] = None,
    ae_raises_alert: bool = False,
) -> Tuple[str, bool, str]:
    """Combines supervised classifier prediction with Autoencoder anomaly verdict.

    Until Autoencoder false alarms drop on real live traffic, `ae_raises_alert` defaults
    to False: when the classifier predicts `normal` and the Autoencoder flags an anomaly,
    the result is labeled `"Unusual Traffic"` with `is_threat=False` (shown for analyst
    visibility without raising an Alert).

    Rare-class threshold overrides are only applied if explicitly configured with a
    meaningful threshold (caller opt-in). Low cut-offs like 0.02 are intentionally NOT
    enabled by default for live traffic because they misclassify normal HTTPS/HTTP as U2R/R2L.
    """
    if class_probabilities and class_thresholds:
        for rare_cls in ("u2r", "r2l"):
            thresh = class_thresholds.get(rare_cls)
            if thresh is not None and class_probabilities.get(rare_cls, 0.0) >= float(thresh):
                return rare_cls.upper(), True, f"Signature Attack ({rare_cls.upper()})"

    label_lower = rf_label.lower()

    if label_lower == "normal":
        if ae_is_anomaly:
            if ae_raises_alert:
                return "Zero-Day Anomaly", True, "Zero-Day Threat"
            return "Unusual Traffic", False, "Unusual Traffic (AE Only)"
        return "normal", False, "Normal Traffic"

    if rf_confidence >= confidence_threshold:
        return rf_label.upper(), True, f"Signature Attack ({rf_label.upper()})"
    if ae_is_anomaly:
        if ae_raises_alert:
            return "Zero-Day Anomaly", True, "Zero-Day Threat"
        return "Unusual Traffic", False, "Unusual Traffic (AE Only)"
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
                f"[Hybrid Pipeline] Ready (Schema: {preprocessor.schema_name}, "
                f"Classifier: {self.rf_model.model_name}, "
                f"Encoded features: {len(preprocessor.feature_names)}, "
                f"AE Threshold: {self.autoencoder_model.threshold:.6f}, "
                f"Rare thresholds: {self.rf_model.class_thresholds})."
            )
        else:
            logger.warning("[Hybrid Pipeline] ML artifacts missing or incomplete. Training required.")
        return self.is_ready

    def predict_batch(self, raw_flows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Runs vectorized hybrid inference across a batch of completed flow dictionaries."""
        if not raw_flows:
            return []
        if not self.is_ready:
            if not self.load_pipeline():
                raise RuntimeError("ML Pipeline artifacts are missing. Run training script first.")

        # 1. Vectorized preprocessing
        X_batch = preprocessor.transform_batch(raw_flows)

        # 2. Vectorized supervised classifier inference
        probs_batch = self.rf_model.model.predict_proba(X_batch)
        classes = [str(c) for c in preprocessor.target_encoder.classes_]

        # 3. Vectorized Autoencoder MSE computation (ONE forward pass for entire batch)
        mse_batch = self.autoencoder_model.compute_mse(X_batch)
        ae_thresh = float(self.autoencoder_model.threshold)
        rare_thresholds = self.rf_model.class_thresholds

        results: List[Dict[str, Any]] = []
        for i, raw in enumerate(raw_flows):
            probs = probs_batch[i]
            max_idx = int(np.argmax(probs))
            rf_label = classes[max_idx]
            rf_confidence = float(probs[max_idx])
            class_probs = {classes[j]: float(probs[j]) for j in range(len(classes))}

            ae_mse = float(mse_batch[i])
            ae_is_anomaly = bool(ae_mse > ae_thresh)

            final_classification, is_threat, threat_category = hybrid_decide(
                rf_label=rf_label,
                rf_confidence=rf_confidence,
                ae_is_anomaly=ae_is_anomaly,
                confidence_threshold=0.65,
                class_probabilities=class_probs,
                class_thresholds=rare_thresholds,
            )
            detection_source = "ml_hybrid"

            # Apply protocol-level behavioral detectors (robust across LAN/WAN RTTs & padding).
            # A confirmed multi-flow behavioral attack takes precedence over ambiguous per-flow labels
            # (e.g. a 200-port scan stays grouped as one PROBE alert instead of splitting into DOS).
            beh_hit = evaluate_behavioral_rules(raw)
            if beh_hit is not None and (not is_threat or beh_hit["label"] == "PROBE"):
                final_classification = beh_hit["label"]
                is_threat = True
                threat_category = f"Behavioral Detection ({beh_hit['reason']})"
                detection_source = "behavioral_rule"
                eff_conf = max(float(beh_hit["confidence"]), class_probs.get(final_classification.lower(), 0.0))
            else:
                eff_conf = class_probs.get(final_classification.lower(), rf_confidence)

            dst_port = int(raw.get("dst_port", raw.get("Destination Port", 0)) or 0)
            src_bytes = int(raw.get("src_bytes", raw.get("Total Length of Fwd Packets", 0)) or 0)

            risk_result = calculate_risk_score(
                classification=final_classification,
                rf_confidence=eff_conf,
                ae_mse=ae_mse,
                ae_threshold=ae_thresh,
                dst_port=dst_port,
                src_bytes=src_bytes,
            )

            results.append({
                "final_classification": final_classification,
                "threat_category": threat_category,
                "is_threat": is_threat,
                "detection_source": detection_source,
                "rf_prediction": rf_label,
                "rf_confidence": round(rf_confidence, 4),
                "classifier_name": self.rf_model.model_name,
                "autoencoder_mse": round(ae_mse, 6),
                "autoencoder_threshold": round(ae_thresh, 6),
                "ae_is_anomaly": ae_is_anomaly,
                "is_unusual_traffic": bool(final_classification == "Unusual Traffic"),
                "is_zero_day": bool(final_classification == "Zero-Day Anomaly"),
                "risk_score": risk_result["risk_score"],
                "severity": risk_result["severity"],
                "recommendation": risk_result["recommendation"],
                "class_probabilities": class_probs,
            })

        return results

    def predict_packet(self, raw_features: Dict[str, Any]) -> Dict[str, Any]:
        """Single-flow convenience wrapper delegating to `predict_batch`."""
        return self.predict_batch([raw_features])[0]


pipeline = HybridInferencePipeline()
