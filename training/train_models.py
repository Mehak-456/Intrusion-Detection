"""
Model Training & Evaluation Script for RNIDS.
Downloads/Generates NSL-KDD dataset, executes preprocessing, trains Random Forest Classifier & Deep Autoencoder,
evaluates metrics, and exports reports & binary artifacts.
"""

import os
import sys
import json
import numpy as np

# Add project root directory to path
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from datasets.download_dataset import download_or_generate_dataset
from app.preprocessing.preprocessor import preprocessor
from app.ml.random_forest import RandomForestModel
from app.ml.autoencoder import AutoencoderModel
from app.config.settings import settings
from app.utils.logger import logger


def run_training_pipeline():
    print("=========================================================")
    print(" Starting RNIDS Hybrid Machine Learning Training Pipeline ")
    print("=========================================================")
    
    # 1. Download or Generate Dataset
    train_file, test_file = download_or_generate_dataset()
    
    # 2. Preprocess & Scale Dataset
    X_train, y_train, X_test, y_test = preprocessor.fit_transform_dataset(train_file, test_file)
    target_names = list(preprocessor.target_encoder.classes_)
    print(f"[1/4] Preprocessing Complete. Features shape: {X_train.shape}, Classes: {target_names}")

    # 3. Train Random Forest (Known Attack Classifier)
    rf_model = RandomForestModel()
    rf_metrics = rf_model.train(X_train, y_train, X_test, y_test, target_names)
    print(f"[2/4] Random Forest Trained. Accuracy: {rf_metrics['accuracy'] * 100:.2f}%, F1-Score: {rf_metrics['f1_score']:.4f}")

    # 4. Train Autoencoder (Zero-Day Anomaly Detector on Normal Traffic)
    normal_class_idx = int(preprocessor.target_encoder.transform(["normal"])[0])
    normal_mask = (y_train == normal_class_idx)
    X_train_normal = X_train[normal_mask]
    
    print(f"[3/4] Filtering normal traffic samples for Autoencoder ({len(X_train_normal)} normal samples)...")
    ae_model = AutoencoderModel(input_dim=X_train.shape[1])
    ae_metrics = ae_model.train_on_normal(X_train_normal, epochs=15, batch_size=64)
    print(f"[3/4] Autoencoder Trained. Reconstruction Threshold (95th percentile): {ae_metrics['threshold']:.6f}")

    # 5. Export Summary Report
    top_features = []
    feat_importances = rf_metrics.get("feature_importances", [])
    for idx, imp in enumerate(feat_importances):
        if idx < len(preprocessor.feature_names):
            top_features.append({
                "feature": preprocessor.feature_names[idx],
                "importance": round(float(imp), 4)
            })
    top_features = sorted(top_features, key=lambda x: x["importance"], reverse=True)[:10]

    report = {
        "dataset": "NSL-KDD Subset",
        "total_train_samples": len(X_train),
        "total_test_samples": len(X_test),
        "random_forest": {
            "accuracy": rf_metrics["accuracy"],
            "precision": rf_metrics["precision"],
            "recall": rf_metrics["recall"],
            "f1_score": rf_metrics["f1_score"],
            "confusion_matrix": rf_metrics["confusion_matrix"],
            "target_names": target_names,
            "top_features": top_features
        },
        "autoencoder": ae_metrics
    }

    report_path = os.path.join(settings.REPORT_DIR, "metrics_summary.json")
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2)

    print("=========================================================")
    print(f"[4/4] Training Complete! Summary Report saved to {report_path}")
    print(f"      Model artifacts saved to {settings.MODEL_DIR}")
    print("=========================================================")


if __name__ == "__main__":
    run_training_pipeline()
