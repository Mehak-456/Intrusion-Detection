"""
Data Preprocessing Engine for RNIDS.
Uses the 28 flow-native observable features (zero always-0 host/login content features
like `logged_in`, `hot`, or `root_shell`), so training and live Scapy capture share
the exact same observable feature schema.

Includes vectorized batch transformation (`transform_batch`) for high-throughput inference.
"""

import os
import joblib
import pandas as pd
import numpy as np
from typing import Dict, Any, Tuple, List, Optional
from sklearn.preprocessing import StandardScaler, OneHotEncoder, LabelEncoder
from app.config.settings import settings
from app.utils.logger import logger

# Full 41 raw feature columns of NSL-KDD CSV files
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

# Host/application content features that cannot be observed from live packet headers
CONTENT_FEATURES_EXCLUDED = [
    "hot", "num_failed_logins", "logged_in", "num_compromised", "root_shell",
    "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login",
]

# 28 observable flow-native features matching training and live FlowAggregator 1-to-1
FLOW_OBSERVABLE_FEATURES = [f for f in FEATURE_NAMES if f not in CONTENT_FEATURES_EXCLUDED]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]
NUMERIC_FEATURES = [f for f in FLOW_OBSERVABLE_FEATURES if f not in CATEGORICAL_FEATURES]
LOG_TRANSFORM_FEATURES = ["duration", "src_bytes", "dst_bytes"]

# 21 exact CICIDS2017 / CICFlowMeter flow features computed identically in FlowAggregator.
# The 6 binary `*_Flag Count` columns are intentionally excluded because CICFlowMeter's
# original CICIDS2017 CSV export has a well-known flag-recording quirk (e.g., PSH=1,ACK=0
# on 131k+ Monday benign flows vs PSH=1,ACK=1 on 13; FIN=1,SYN=1 on 0) that does not
# match standard bidirectional TCP flow state tracking.
CICIDS_LIVE_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Average Packet Size",
]

CICIDS_LOG_FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Average Packet Size",
]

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
    def __init__(self, use_observable_only: bool = True):
        self.scaler = StandardScaler()
        self.ohe = OneHotEncoder(handle_unknown="ignore", sparse_output=False, dtype=np.float32)
        self.target_encoder = LabelEncoder()
        self.use_observable_only: bool = use_observable_only
        self.raw_feature_names: List[str] = (
            list(FLOW_OBSERVABLE_FEATURES) if use_observable_only else list(FEATURE_NAMES)
        )
        self.numeric_features: List[str] = [f for f in self.raw_feature_names if f not in CATEGORICAL_FEATURES]
        self.categorical_features: List[str] = list(CATEGORICAL_FEATURES)
        self.log_features: List[str] = list(LOG_TRANSFORM_FEATURES)
        self.feature_names: List[str] = list(self.raw_feature_names)
        self.encoding_mode: str = "onehot_log1p"
        self.schema_name: str = "flow_observable_28" if use_observable_only else "nsl_kdd_41"
        self.label_encoders: Dict[str, LabelEncoder] = {}
        self.is_fitted: bool = False

    def fit_transform_df(
        self, X_train_df: pd.DataFrame, y_train: pd.Series
    ) -> Tuple[np.ndarray, np.ndarray]:
        """Fits log1p + StandardScaler + OneHotEncoder strictly on training data and transforms it."""
        num_df = X_train_df[self.numeric_features].apply(pd.to_numeric, errors="coerce").fillna(0.0)
        X_num = _apply_log1p(num_df)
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
        num_df = X_df[self.numeric_features].apply(pd.to_numeric, errors="coerce").fillna(0.0)
        X_num = _apply_log1p(num_df)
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

        X_train, y_train = self.fit_transform_df(train_df[self.raw_feature_names], train_df["macro_label"])
        X_test = self.transform_df(test_df[self.raw_feature_names])
        y_test = self.target_encoder.transform(test_df["macro_label"])

        if save:
            self.save_artifacts(model_dir=model_dir)
        logger.info(
            f"[Preprocessor] Complete ({self.schema_name}). Encoded features: {X_train.shape[1]}, "
            f"Target classes: {list(self.target_encoder.classes_)}"
        )
        return X_train, y_train, X_test, y_test

    def save_artifacts(self, model_dir: Optional[str] = None) -> None:
        """Saves fitted scaler, encoders, schema metadata, and transformed feature names to disk."""
        target_dir = model_dir or settings.MODEL_DIR
        os.makedirs(target_dir, exist_ok=True)
        joblib.dump(self.scaler, os.path.join(target_dir, "scaler.pkl"))
        joblib.dump({
            "encoding_mode": self.encoding_mode,
            "schema_name": self.schema_name,
            "ohe": self.ohe,
            "target": self.target_encoder,
            "numeric_features": self.numeric_features,
            "categorical_features": self.categorical_features,
            "log_features": self.log_features,
        }, os.path.join(target_dir, "label_encoder.pkl"))
        joblib.dump(self.feature_names, os.path.join(target_dir, "feature_names.pkl"))
        logger.info(f"[Preprocessor] Artifacts saved to {target_dir} (schema={self.schema_name})")

    def load_artifacts(self, model_dir: Optional[str] = None) -> bool:
        """Loads fitted transformers from disk."""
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
            if encoders.get("encoding_mode") == "numeric_log1p":
                self.encoding_mode = "numeric_log1p"
                self.ohe = None
                self.numeric_features = encoders.get("numeric_features", list(CICIDS_LIVE_FEATURES))
                self.categorical_features = []
                self.log_features = encoders.get("log_features", list(CICIDS_LOG_FEATURES))
                self.schema_name = encoders.get("schema_name", "cicids2017_live_21")
                self.raw_feature_names = list(self.numeric_features)
                self.label_encoders = {}
            elif encoders.get("encoding_mode") == "onehot_log1p" and "ohe" in encoders:
                self.encoding_mode = "onehot_log1p"
                self.ohe = encoders["ohe"]
                self.numeric_features = encoders.get("numeric_features", list(NUMERIC_FEATURES))
                self.categorical_features = encoders.get("categorical_features", list(CATEGORICAL_FEATURES))
                self.log_features = encoders.get("log_features", list(LOG_TRANSFORM_FEATURES))
                self.schema_name = encoders.get("schema_name", "flow_observable_28")
                self.raw_feature_names = list(self.numeric_features) + list(self.categorical_features)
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

    def transform_batch(self, raw_features_list: List[Dict[str, Any]]) -> np.ndarray:
        """Vectorized transformation of a batch of flow dictionaries -> [N, n_features] float32."""
        if not self.is_fitted:
            raise RuntimeError("DataPreprocessor is not fitted or loaded.")
        if not raw_features_list:
            return np.empty((0, len(self.feature_names)), dtype=np.float32)

        if self.encoding_mode == "numeric_log1p":
            num_cols = self.numeric_features
            log_set = set(self.log_features)
            num_arr = np.empty((len(raw_features_list), len(num_cols)), dtype=np.float64)
            for i, raw in enumerate(raw_features_list):
                for j, feat in enumerate(num_cols):
                    v = raw.get(feat, 0.0)
                    try:
                        vf = float(v if v is not None else 0.0)
                    except (TypeError, ValueError):
                        vf = 0.0
                    if not np.isfinite(vf):
                        vf = 0.0
                    if feat in log_set:
                        vf = np.log1p(vf if vf > 0.0 else 0.0)
                    num_arr[i, j] = vf
            return self.scaler.transform(num_arr).astype(np.float32)

        if self.encoding_mode == "onehot_log1p":
            num_cols = self.numeric_features
            log_set = set(self.log_features)
            num_arr = np.empty((len(raw_features_list), len(num_cols)), dtype=np.float64)
            for i, raw in enumerate(raw_features_list):
                for j, feat in enumerate(num_cols):
                    v = float(raw.get(feat, 0.0) or 0.0)
                    if feat in log_set:
                        v = np.log1p(v if v > 0.0 else 0.0)
                    num_arr[i, j] = v
            X_num_scaled = self.scaler.transform(num_arr).astype(np.float32)

            cat_cols = self.categorical_features
            cat_rows = [
                [str(raw.get(feat, "")) for feat in cat_cols]
                for raw in raw_features_list
            ]
            # Avoid pandas overhead for small/medium batches by passing numpy object array when fitted on DF names
            cat_df = pd.DataFrame(cat_rows, columns=cat_cols)
            X_cat_ohe = self.ohe.transform(cat_df).astype(np.float32)
            return np.hstack([X_num_scaled, X_cat_ohe])

        # Legacy fallback
        rows = []
        for raw in raw_features_list:
            row = []
            for feat in FEATURE_NAMES:
                val = raw.get(feat, 0)
                if feat in CATEGORICAL_FEATURES and feat in self.label_encoders:
                    le = self.label_encoders[feat]
                    sv = str(val)
                    val = le.transform([sv])[0] if sv in le.classes_ else 0
                row.append(float(val))
            rows.append(row)
        df = pd.DataFrame(rows, columns=FEATURE_NAMES)
        return self.scaler.transform(df)

    def transform_single_packet(self, raw_features: Dict[str, Any]) -> np.ndarray:
        """Transforms a single flow dictionary into scaled 2D numpy array [1, n_features]."""
        return self.transform_batch([raw_features])


preprocessor = DataPreprocessor()
