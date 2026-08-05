"""
Data Preprocessing Engine for RNIDS.
Handles NSL-KDD dataset loading, cleaning, categorical encoding, feature scaling,
and single-packet real-time feature vector transformation.
"""

import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, Tuple
from sklearn.preprocessing import StandardScaler, LabelEncoder
from app.config.settings import settings
from app.utils.logger import logger

# 41 feature columns of NSL-KDD dataset
FEATURE_NAMES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate"
]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]

# Attack category mappings
ATTACK_MAP = {
    "normal": "normal",
    "neptune": "dos", "back": "dos", "land": "dos", "pod": "dos", "smurf": "dos", "teardrop": "dos",
    "mailbomb": "dos", "apache2": "dos", "processtable": "dos", "udpstorm": "dos",
    "ipsweep": "probe", "nmap": "probe", "portsweep": "probe", "satan": "probe", "mscan": "probe", "saint": "probe",
    "ftp_write": "r2l", "guess_passwd": "r2l", "imap": "r2l", "multihop": "r2l", "phf": "r2l",
    "spy": "r2l", "warezclient": "r2l", "warezmaster": "r2l", "sendmail": "r2l", "named": "r2l",
    "snmpgetattack": "r2l", "snmpguess": "r2l", "xlock": "r2l", "xsnoop": "r2l", "worm": "r2l",
    "buffer_overflow": "u2r", "loadmodule": "u2r", "perl": "u2r", "rootkit": "u2r",
    "httptunnel": "u2r", "ps": "u2r", "sqlattack": "u2r", "xterm": "u2r"
}


class DataPreprocessor:
    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoders: Dict[str, LabelEncoder] = {}
        self.target_encoder = LabelEncoder()
        self.feature_names = FEATURE_NAMES
        
    def fit_transform_dataset(self, train_path: str, test_path: str) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """Loads NSL-KDD raw files, cleans, encodes, normalizes features, and saves transformers."""
        logger.info(f"[Preprocessor] Loading raw datasets from {train_path} and {test_path}...")
        
        # Load CSVs (NSL-KDD has 43 columns: 41 features + label + difficulty score)
        train_df = pd.read_csv(train_path, header=None)
        test_df = pd.read_csv(test_path, header=None)
        
        columns = FEATURE_NAMES + ["label", "difficulty"]
        train_df.columns = columns
        test_df.columns = columns
        
        # Map specific attack labels to macro classes ("normal", "dos", "probe", "r2l", "u2r")
        train_df["macro_label"] = train_df["label"].str.lower().map(lambda x: ATTACK_MAP.get(x, "dos" if x != "normal" else "normal"))
        test_df["macro_label"] = test_df["label"].str.lower().map(lambda x: ATTACK_MAP.get(x, "dos" if x != "normal" else "normal"))
        
        X_train = train_df[FEATURE_NAMES].copy()
        y_train = train_df["macro_label"].copy()
        
        X_test = test_df[FEATURE_NAMES].copy()
        y_test = test_df["macro_label"].copy()
        
        # Fit Categorical Encoders
        for col in CATEGORICAL_FEATURES:
            le = LabelEncoder()
            # Combine categories to handle unseen values gracefully
            combined = pd.concat([X_train[col], X_test[col]]).astype(str)
            le.fit(combined)
            X_train[col] = le.transform(X_train[col].astype(str))
            X_test[col] = le.transform(X_test[col].astype(str))
            self.label_encoders[col] = le
            
        # Fit Target Encoder
        y_train_encoded = self.target_encoder.fit_transform(y_train)
        y_test_encoded = self.target_encoder.transform(y_test)
        
        # Fit StandardScaler
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Save Artifacts
        self.save_artifacts()
        logger.info(f"[Preprocessor] Preprocessing complete. Target classes: {list(self.target_encoder.classes_)}")
        
        return X_train_scaled, y_train_encoded, X_test_scaled, y_test_encoded

    def save_artifacts(self) -> None:
        """Saves fitted scaler, encoders, and feature list to disk."""
        joblib.dump(self.scaler, settings.SCALER_PATH)
        joblib.dump({
            "categorical": self.label_encoders,
            "target": self.target_encoder
        }, settings.ENCODER_PATH)
        joblib.dump(self.feature_names, settings.FEATURE_NAMES_PATH)
        logger.info(f"[Preprocessor] Artifacts saved to {settings.MODEL_DIR}")

    def load_artifacts(self) -> bool:
        """Loads fitted transformers from disk."""
        try:
            if not os.path.exists(settings.SCALER_PATH) or not os.path.exists(settings.ENCODER_PATH):
                return False
            self.scaler = joblib.load(settings.SCALER_PATH)
            encoders = joblib.load(settings.ENCODER_PATH)
            self.label_encoders = encoders["categorical"]
            self.target_encoder = encoders["target"]
            self.feature_names = joblib.load(settings.FEATURE_NAMES_PATH)
            return True
        except Exception as e:
            logger.error(f"[Preprocessor] Failed to load preprocessor artifacts: {e}")
            return False

    def transform_single_packet(self, raw_features: Dict[str, Any]) -> np.ndarray:
        """Transforms a single raw packet feature dictionary into scaled 2D numpy array [1, 41]."""
        row = []
        for feat in FEATURE_NAMES:
            val = raw_features.get(feat, 0)
            if feat in CATEGORICAL_FEATURES and feat in self.label_encoders:
                le = self.label_encoders[feat]
                str_val = str(val)
                if str_val in le.classes_:
                    val = le.transform([str_val])[0]
                else:
                    val = 0
            row.append(float(val))
            
        df_row = pd.DataFrame([row], columns=FEATURE_NAMES)
        scaled_vector = self.scaler.transform(df_row)
        return scaled_vector


preprocessor = DataPreprocessor()
