"""
Safe Model Directory Manager for RNIDS (Kaggle-to-local integration).

Commands:
  python scripts/manage_models.py --status
  python scripts/manage_models.py --backup
  python scripts/manage_models.py --switch models_cicids2017
  python scripts/manage_models.py --switch models
  python scripts/manage_models.py --import-zip path/to/rnids_cicids2017_bundle.zip
"""

import argparse
import os
import re
import shutil
import sys
import zipfile
from typing import Dict, List, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

REQUIRED_FILES: Tuple[str, ...] = (
    "best_classifier.pkl",
    "scaler.pkl",
    "label_encoder.pkl",
    "feature_names.pkl",
    "autoencoder.keras",
    "autoencoder_threshold.pkl",
)
ALLOWED_REPORT_FILES = {"metrics_cicids2017.json", "ctu_idseval6_eval.json"}
MAX_ZIP_EXTRACT_BYTES = 500 * 1024 * 1024  # 500 MB safety guard for the 10 GB laptop limit


def _read_env_value(env_path: str, key: str) -> str:
    if not os.path.exists(env_path):
        return ""
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=\s*(.*)\s*$")
    with open(env_path, "r", encoding="utf-8") as f:
        for line in f:
            m = pattern.match(line)
            if m:
                return m.group(1).strip()
    return ""


def _set_env_value(env_path: str, key: str, value: str) -> None:
    lines: List[str] = []
    if os.path.exists(env_path):
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    replaced = False
    new_lines: List[str] = []
    for line in lines:
        if pattern.match(line):
            new_lines.append(f"{key}={value}\n")
            replaced = True
        else:
            new_lines.append(line)
    if not replaced:
        if new_lines and not new_lines[-1].endswith("\n"):
            new_lines.append("\n")
        new_lines.append(f"{key}={value}\n")
    with open(env_path, "w", encoding="utf-8") as f:
        f.writelines(new_lines)


def _check_dir(path: str) -> Dict[str, object]:
    exists = os.path.isdir(path)
    missing = [f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(path, f))]
    size_bytes = 0
    if exists:
        for name in os.listdir(path):
            fp = os.path.join(path, name)
            if os.path.isfile(fp):
                size_bytes += os.path.getsize(fp)
    return {
        "exists": exists,
        "ready": exists and len(missing) == 0,
        "missing": missing,
        "size_mb": round(size_bytes / (1024 * 1024), 2),
    }


def backup_models(base_dir: str = BASE_DIR, force: bool = False) -> str:
    src = os.path.join(base_dir, "models")
    dst = os.path.join(base_dir, "models_backup")
    if not os.path.isdir(src):
        raise FileNotFoundError(f"Source directory not found: {src}")
    os.makedirs(dst, exist_ok=True)
    for name in sorted(os.listdir(src)):
        sp = os.path.join(src, name)
        dp = os.path.join(dst, name)
        if os.path.isfile(sp) and (force or not os.path.exists(dp)):
            shutil.copy2(sp, dp)
    return dst


def switch_model_dir(target_name: str, base_dir: str = BASE_DIR) -> str:
    target_path = target_name if os.path.isabs(target_name) else os.path.join(base_dir, target_name)
    info = _check_dir(target_path)
    if not info["ready"]:
        raise RuntimeError(
            f"Cannot switch to '{target_name}': missing required files {info['missing']}."
        )
    env_path = os.path.join(base_dir, ".env")
    _set_env_value(env_path, "MODEL_DIR", target_name)
    return env_path


def import_bundle_zip(zip_path: str, base_dir: str = BASE_DIR) -> Dict[str, List[str]]:
    """Safely extracts a Kaggle RNIDS bundle zip into models_cicids2017/ and reports/."""
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Zip file not found: {zip_path}")

    models_out = os.path.join(base_dir, "models_cicids2017")
    reports_out = os.path.join(base_dir, "reports")
    os.makedirs(models_out, exist_ok=True)
    os.makedirs(reports_out, exist_ok=True)

    extracted_models: List[str] = []
    extracted_reports: List[str] = []
    total_size = 0

    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            # Guard against zip-slip / path traversal
            norm = member.filename.replace("\\", "/")
            if norm.startswith("/") or ".." in norm.split("/"):
                raise ValueError(f"Unsafe zip member path rejected: {member.filename}")
            total_size += int(member.file_size)
            if total_size > MAX_ZIP_EXTRACT_BYTES:
                raise ValueError("Zip bundle exceeds 500 MB safety cap; refusing to extract.")

            base = os.path.basename(norm)
            if base in REQUIRED_FILES:
                dst = os.path.join(models_out, base)
                with zf.open(member, "r") as src_f, open(dst, "wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                extracted_models.append(base)
            elif base in ALLOWED_REPORT_FILES:
                dst = os.path.join(reports_out, base)
                with zf.open(member, "r") as src_f, open(dst, "wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                extracted_reports.append(base)

    ok, missing = (len([f for f in REQUIRED_FILES if f not in extracted_models]) == 0), [
        f for f in REQUIRED_FILES if not os.path.isfile(os.path.join(models_out, f))
    ]
    if not ok and missing:
        raise RuntimeError(f"Imported bundle is missing required model files: {missing}")

    return {"models": sorted(extracted_models), "reports": sorted(extracted_reports)}


def print_status(base_dir: str = BASE_DIR) -> None:
    env_path = os.path.join(base_dir, ".env")
    active = _read_env_value(env_path, "MODEL_DIR") or "models"
    print(f"Active MODEL_DIR (.env): {active}")
    for name in ("models", "models_backup", "models_cicids2017"):
        info = _check_dir(os.path.join(base_dir, name))
        state = "READY" if info["ready"] else ("MISSING" if not info["exists"] else f"INCOMPLETE (missing {info['missing']})")
        print(f"  {name:18s}: {state} ({info['size_mb']} MB)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Back up, import, and switch RNIDS model directories")
    parser.add_argument("--status", action="store_true", help="Show status of model directories")
    parser.add_argument("--backup", action="store_true", help="Back up models/ to models_backup/")
    parser.add_argument("--force", action="store_true", help="Overwrite existing files in models_backup/")
    parser.add_argument("--switch", metavar="DIR", help="Set MODEL_DIR in .env (e.g. models_cicids2017 or models)")
    parser.add_argument("--import-zip", metavar="ZIP", help="Safely import Kaggle bundle zip into models_cicids2017/ and reports/")
    args = parser.parse_args()

    if args.backup:
        dst = backup_models(force=args.force)
        print(f"Backup complete: {dst}")
    if args.import_zip:
        backup_models(force=False)
        res = import_bundle_zip(args.import_zip)
        print(f"Imported models:  {res['models']}")
        print(f"Imported reports: {res['reports']}")
        print("Next: python scripts/manage_models.py --switch models_cicids2017  (then restart backend)")
    if args.switch:
        env_path = switch_model_dir(args.switch)
        print(f"Updated MODEL_DIR={args.switch} in {env_path}. Restart the backend server to load it.")
    if args.status or not (args.backup or args.import_zip or args.switch):
        print_status()


if __name__ == "__main__":
    main()
