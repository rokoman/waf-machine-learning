#!/usr/bin/env python3

"""
predict.py

สคริปต์สำหรับ:
- โหลดโมเดลจาก waf_model.pkl
- ทำนายว่าคำขอ (request) มีโอกาสเป็น malicious แค่ไหน
  ผ่าน 2 โหมด:
    1) ใช้ sample จากไฟล์ waf_dataset.parquet
    2) รับค่าจาก argument (--status, --bytes_sent, --body_bytes_sent, --request_time)
"""

import argparse
from pathlib import Path

import joblib
import pandas as pd

MODEL_PATH = Path("waf_model.pkl")
DATASET_PATH = Path("waf_dataset.parquet")


def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")
    payload = joblib.load(MODEL_PATH)
    model = payload["model"]
    feature_cols = payload["feature_cols"]
    print(f"Loaded model from {MODEL_PATH}")
    print("Feature columns:", feature_cols)
    return model, feature_cols


def predict_from_args(model, feature_cols, args):
    """
    ใช้ค่าที่ผู้ใช้ส่งมาจาก command line ทำนาย 1 แถว
    """
    # สร้าง DataFrame 1 แถวจาก argument
    data = {col: 0 for col in feature_cols}  # default = 0
    if "status" in feature_cols:
        data["status"] = args.status
    if "bytes_sent" in feature_cols:
        data["bytes_sent"] = args.bytes_sent
    if "body_bytes_sent" in feature_cols:
        data["body_bytes_sent"] = args.body_bytes_sent
    if "request_time" in feature_cols:
        data["request_time"] = args.request_time

    df = pd.DataFrame([data])

    # ทำนาย
    proba = model.predict_proba(df)[0][1]  # โอกาสเป็น class=1 (malicious)
    pred = int(proba >= 0.5)

    print("\n=== Prediction from CLI args ===")
    print("Input features:", data)
    print(f"Predicted label: {pred} (0=benign, 1=malicious)")
    print(f"Malicious probability: {proba:.4f}")


def predict_from_dataset_sample(model, feature_cols, n=10):
    """
    โหลด sample จาก dataset แล้วลองทำนายดู
    """
    if not DATASET_PATH.exists():
        print(f"Dataset {DATASET_PATH} not found, skip sample prediction.")
        return

    df = pd.read_parquet(DATASET_PATH, engine="pyarrow")
    # ให้แน่ใจว่ามี request_time เป็นตัวเลขเหมือนตอน train
    if "request_time" in feature_cols:
        df["request_time"] = pd.to_numeric(df["request_time"], errors="coerce").fillna(0.0)

    sample = df.head(n).copy()
    X = sample[feature_cols]
    proba = model.predict_proba(X)[:, 1]
    pred = (proba >= 0.5).astype(int)

    sample["ml_pred"] = pred
    sample["ml_proba"] = proba

    print(f"\n=== Prediction on first {n} rows from dataset ===")
    cols_to_show = ["ts", "ip", "full_uri"] if all(c in sample.columns for c in ["ts", "ip", "full_uri"]) else []
    cols_to_show += feature_cols + ["ml_pred", "ml_proba"]
    print(sample[cols_to_show])


def main():
    parser = argparse.ArgumentParser(description="WAF ML Predictor")
    parser.add_argument("--status", type=int, help="HTTP status code", default=200)
    parser.add_argument("--bytes_sent", type=int, help="Total bytes sent", default=0)
    parser.add_argument("--body_bytes_sent", type=int, help="Body bytes sent", default=0)
    parser.add_argument("--request_time", type=float, help="Request time (seconds)", default=0.0)
    parser.add_argument(
        "--no-sample",
        action="store_true",
        help="ไม่ต้องทดสอบกับ sample จาก dataset, ใช้เฉพาะค่า args ที่ส่งมา",
    )

    args = parser.parse_args()

    model, feature_cols = load_model()

    # 1) ทำนายจาก args ที่ส่งมา
    predict_from_args(model, feature_cols, args)

    # 2) ทดสอบกับ sample จาก dataset (ถ้าไม่ได้ปิดด้วย --no-sample)
    if not args.no_sample:
        predict_from_dataset_sample(model, feature_cols, n=10)


if __name__ == "__main__":
    main()
