"""
NSL-KDD Dataset Auto-Downloader with Automatic Fallback Generator.
Ensures the dataset is always available for model training without manual intervention.
"""

import os
import urllib.request
import sys

DATASET_DIR = os.path.dirname(os.path.abspath(__file__))
TRAIN_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
TEST_URL = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTest%2B.txt"

TRAIN_FILE = os.path.join(DATASET_DIR, "KDDTrain+.txt")
TEST_FILE = os.path.join(DATASET_DIR, "KDDTest+.txt")


def download_or_generate_dataset() -> tuple[str, str]:
    """Download NSL-KDD dataset or generate sample dataset if download fails."""
    os.makedirs(DATASET_DIR, exist_ok=True)
    
    if os.path.exists(TRAIN_FILE) and os.path.exists(TEST_FILE):
        print(f"[Dataset] Datasets already present at {DATASET_DIR}")
        return TRAIN_FILE, TEST_FILE

    print("[Dataset] Attempting online download of NSL-KDD dataset...")
    try:
        urllib.request.urlretrieve(TRAIN_URL, TRAIN_FILE)
        urllib.request.urlretrieve(TEST_URL, TEST_FILE)
        print("[Dataset] Online download successful!")
        return TRAIN_FILE, TEST_FILE
    except Exception as e:
        print(f"[Dataset] Online download failed ({e}). Falling back to local synthetic generator...")
        from datasets.generate_sample import generate_synthetic_nsl_kdd
        
        df_train = generate_synthetic_nsl_kdd(6000)
        df_test = generate_synthetic_nsl_kdd(1500)
        
        df_train.to_csv(TRAIN_FILE, index=False, header=False)
        df_test.to_csv(TEST_FILE, index=False, header=False)
        print(f"[Dataset] Synthetic NSL-KDD dataset generated successfully at {DATASET_DIR}")
        return TRAIN_FILE, TEST_FILE


if __name__ == "__main__":
    download_or_generate_dataset()
