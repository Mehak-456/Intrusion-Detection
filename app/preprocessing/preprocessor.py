"""
Data Preprocessing Engine for RNIDS.
Handles NSL-KDD dataset loading, cleaning, log1p transformation of skewed byte/duration
features, One-Hot Encoding of categorical features (fit strictly on training data),
StandardScaler normalization, and single-packet real-time feature vector transformation.
"""

import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, Tuple, List, Optional
from sklearn.preprocessing import StandardScaler, OneHotEncoder, LabelEncoder
from app.config.settings import settings
from app.utils.logger import logger

# 41 raw feature columns of NSL-KDD dataset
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
NUMERIC_FEATURES = [f for f in FEATURE_NAMES if f not in CATEGORICAL_FEATURES]
LOG_TRANSFORM_FEATURES = ["duration", "src_bytes", "dst_bytes"]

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


def load_nsl_kdd_dataframe(path: str) -> pd.DataFrame:
    """Loads an NSL-KDD CSV file (43 columns) and adds macro_label column."""
    df = pd.read_csv(path, header=None)
    columns = FEATURE_NAMES + ["label", "difficulty"]
    df.columns = columns
    df["label_clean"] = df["label"].astype(str).str.strip().str.lower().str.rstrip(".")
    df["macro_label"] = df["label_clean"].map(
        lambda x: ATTACK_MAP.get(x, "dos" if x != "normal" else "normal")
    )
    return df


def _apply_log1p(df_num: pd.DataFrame) -> pd.DataFrame:
    """Applies log1p to heavy-tailed non-negative features (duration, src_bytes, dst_bytes)."""
    out = df_num.copy()
    for col in LOG_TRANSFORM_FEATURES:
        if col in out.columns:
            vals = pd.to_numeric(out[col], errors="coerce").fillna(0.0).clip(lower=0.0)
            out[col] = np.log1p(vals)
    return out


class DataPreprocessor:
    def __init__(self):
        self.scaler = StandardScaler()
        self.ohe = OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32)
        self.target_encoder = LabelEncoder()
        self.raw_feature_names: List[str] = list(FEATURE_NAMES)
        self.numeric_features: List[str] = list(NUMERIC_FEATURES)
        self.categorical_features: List[str] = list(CATEGORICAL_FEATURES)
        self.log_features: List[str] = list(LOG_TRANSFORM_FEATURES)
        self.feature_names: List[str] = list(FEATURE_NAMES)
        self.encoding_mode: str = "onehot_log1p"
        # Legacy fallback for older saved LabelEncoder artifacts
        self.label_encoders: Dict[str, LabelEncoder] = {}
        self.is_fitted: bool = False

    def fit_transform_df(
        self, X_train_df: pd.DataFrame, y_train: pd.Series
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Fits log1p + StandardScaler + OneHotEncoder strictly on training data and transforms it."""
        X_num = _apply_log1p(X_train_df[self.numeric_features].apply(pd.to_numeric, errors="coerce").fillna(0.0))
        X_num_scaled = self.scaler.fit_transform(X_num.values.astype(np.float64)).astype(np.float32)

        X_cat = X_train_df[self.categorical_features].astype(str)
        X_cat_ohe = self.ohe.fit_transform(X_cat).astype(np.float32)

        X_combined = np.hstack([X_num_scaled, X_cat_ohe])
        ohe_names = list(self.ohe.get_feature_names_out(self.categorical_features))
        self.feature_names = list(self.numeric_features) + ohe_names
        self.encoding_mode = "onehot_log1p"

        y_encoded = self.target_encoder.fit_transform(y_train)
        self.is_fitted = True
        return X_combined, y_encoded

    def transform_df(self, X_df: pd.DataFrame) -> np.ndarray:
        """Transforms a DataFrame using the already-fitted scaler and OneHotEncoder."""
        if not self.is_fitted:
            raise RuntimeError("DataPreprocessor is not fitted or loaded.")
        X_num = _apply_log1p(X_df[self.numeric_features].apply(pd.to_numeric, errors="coerce").fillna(0.0))
        X_num_scaled = self.scaler.transform(X_num.values.astype(np.float64)).astype(np.float32)
        X_cat = X_df[self.categorical_features].astype(str)
        X_cat_ohe = self.ohe.transform(X_cat).astype(np.float32)
        return np.hstack([X_num_scaled, X_cat_ohe])

    def fit_transform_dataset(
        self, train_path: str, test_path: str, save: bool = True, model_dir: Optional[str] = None
    ) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
        """Loads NSL-KDD train/test CSVs, fits strictly on train, transforms test, and saves artifacts."""
        logger.info(f"[Preprocessor] Loading raw datasets from {train_path} and {test_path}...")
        train_df = load_nsl_kdd_dataframe(train_path)
        test_df = load_nsl_kdd_dataframe(test_path)

        X_train, y_train = self.fit_transform_df(train_df[FEATURE_NAMES], train_df["macro_label"])
        X_test = self.transform_df(test_df[FEATURE_NAMES])
        y_test = self.target_encoder.transform(test_df["macro_label"])

        if save:
            self.save_artifacts(model_dir=model_dir)
        logger.info(
            f"[Preprocessor] Complete. Encoded features: {X_train.shape[1]}, "
            f"Target classes: {list(self.target_encoder.classes_)}"
        )
        return X_train, y_train, X_test, y_test

    def save_artifacts(self, model_dir: Optional[str] = None) -> None:
        """Saves fitted scaler, encoders, and transformed feature names to disk."""
        target_dir = model_dir or settings.MODEL_DIR
        os.makedirs(target_dir, exist_ok=True)
        joblib.dump(self.scaler, os.path.join(target_dir, "scaler.pkl"))
        joblib.dump({
            "encoding_mode": self.encoding_mode,
            "ohe": self.ohe,
            "target": self.target_encoder,
            "numeric_features": self.numeric_features,
            "categorical_features": self.categorical_features,
            "log_features": self.log_features,
        }, os.path.join(target_dir, "label_encoder.pkl"))
        joblib.dump(self.feature_names, os.path.join(target_dir, "feature_names.pkl"))
        logger.info(f"[Preprocessor] Artifacts saved to {target_dir}")

    def load_artifacts(self, model_dir: Optional[str] = None) -> bool:
        """Loads fitted transformers from disk (supports both new OHE+log1p and legacy LabelEncoder)."""
        target_dir = model_dir or settings.MODEL_DIR
        scaler_path = os.path.join(target_dir, "scaler.pkl")
        encoder_path = os.path.join(target_dir, "label_encoder.pkl")
        feat_path = os.path.join(target_dir, "feature_names.pkl")
        try:
            if not os.path.exists(scaler_path) or not os.path.exists(encoder_path):
                return False
            self.scaler = joblib.load(scaler_path)
            encoders = joblib.load(encoder_path)
            self.target_encoder = encoders["target"]
            if encoders.get("encoding_mode") == "onehot_log1p" and "ohe" in encoders:
                self.encoding_mode = "onehot_log1p"
                self.ohe = encoders["ohe"]
                self.numeric_features = encoders.get("numeric_features", list(NUMERIC_FEATURES))
                self.categorical_features = encoders.get("categorical_features", list(CATEGORICAL_FEATURES))
                self.log_features = encoders.get("log_features", list(LOG_TRANSFORM_FEATURES))
                self.label_encoders = {}
            else:
                self.encoding_mode = "legacy_label"
                self.label_encoders = encoders.get("categorical", {})
            if os.path.exists(feat_path):
                self.feature_names = joblib.load(feat_path)
            self.is_fitted = True
            return True
        except Exception as e:
            logger.error(f"[Preprocessor] Failed to load preprocessor artifacts: {e}")
            return False

    def transform_single_packet(self, raw_features: Dict[str, Any]) -> np.ndarray:
        """Transforms a single raw packet feature dictionary into scaled 2D numpy array [1, n_features]."""
        if not self.is_fitted:
            raise RuntimeError("DataPreprocessor is not fitted or loaded.")

        if self.encoding_mode == "onehot_log1p":
            num_vals = []
            for feat in self.numeric_features:
                val = float(raw_features.get(feat, 0.0) or 0.0)
                if feat in self.log_features:
                    val = float(np.log1p(max(0.0, val)))
                num_vals.append(val)
            X_num_scaled = self.scaler.transform(np.array([num_vals], dtype=np.float64)).astype(np.float32)

            cat_vals = [[str(raw_features.get(feat, "")) for feat in self.categorical_features]]
            cat_df = pd.DataFrame(cat_vals, columns=self.categorical_features)
            X_cat_ohe = self.ohe.transform(cat_df).astype(np.float32)
            return np.hstack([X_num_scaled, X_cat_ohe])

        # Legacy LabelEncoder fallback
        row = []
        for feat in FEATURE_NAMES:
            val = raw_features.get(feat, 0)
            if feat in CATEGORICAL_FEATURES and feat in self.label_encoders:
                le = self.label_encoders[feat]
                str_val = str(val)
                val = le.transform([str_val])[0] if str_val in le.classes_ else 0
            row.append(float(val))
        df_row = pd.DataFrame([row], columns=FEATURE_NAMES)
        return self.scaler.transform(df_row)


preprocessor = DataPreprocessor()
