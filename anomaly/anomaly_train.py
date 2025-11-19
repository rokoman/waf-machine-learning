#!/usr/bin/env python3
"""
anomaly_train.py
ฝึก Isolation Forest จาก anomaly_features.parquet
"""

import argparse
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib

# ใช้ feature ตาม rule 1–6 (+ UA)
FEATURES = [
    "req_count",        # 1
    "uniq_uri",         # 2
    "err_ratio",        # 3
    "url_entropy_avg",  # 5
    "avg_rt",           # 6
    "max_rt",           # 6 (extreme slow)
    "ua_count",         # 4
    "ua_len_avg",       # 4
    "ua_switch",        # 4
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="anomaly_features.parquet")
    ap.add_argument("--model", default="anomaly_iforest.pkl")
    ap.add_argument("--contamination", type=float, default=0.01,
                    help="expected anomaly ratio (default=0.01)")
    args = ap.parse_args()

    df = pd.read_parquet(args.input)
    if df.empty:
        print("No data in input parquet")
        return

    X = df[FEATURES].fillna(0)

    model = IsolationForest(
        n_estimators=200,
        contamination=args.contamination,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X)

    joblib.dump(model, args.model)
    print(f"[OK] model saved → {args.model}")
    print(f"Features used: {FEATURES}")


if __name__ == "__main__":
    main()
