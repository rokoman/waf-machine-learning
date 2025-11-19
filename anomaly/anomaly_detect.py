#!/usr/bin/env python3
"""
anomaly_detect.py
โหลด anomaly_iforest.pkl มาตรวจ anomaly ใน anomaly_features.parquet

output:
  anomaly_result.parquet   (เพิ่ม anomaly_score + is_anomaly)
"""

import argparse
import pandas as pd
import joblib

FEATURES = [
    "req_count",
    "uniq_uri",
    "err_ratio",
    "url_entropy_avg",
    "avg_rt",
    "max_rt",
    "ua_count",
    "ua_len_avg",
    "ua_switch",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="anomaly_features.parquet")
    ap.add_argument("--model", default="anomaly_iforest.pkl")
    ap.add_argument("--output", default="anomaly_result.parquet")
    ap.add_argument("--threshold-quantile", type=float, default=0.99,
                    help="quantile for is_anomaly (default=0.99 = top 1%)")
    args = ap.parse_args()

    df = pd.read_parquet(args.input)
    if df.empty:
        print("No data in input parquet")
        return

    model = joblib.load(args.model)

    X = df[FEATURES].fillna(0)
    # IsolationForest: score_samples → ค่าเยอะ = ปกติ, น้อย = แปลก
    raw_scores = model.score_samples(X)
    # แปลงให้ค่าเยอะ = แปลก (จะได้คิดง่าย)
    df["anomaly_score"] = -raw_scores

    thresh = df["anomaly_score"].quantile(args.threshold_quantile)
    df["is_anomaly"] = (df["anomaly_score"] >= thresh).astype(int)

    df.to_parquet(args.output, index=False)
    print(f"[OK] anomaly result → {args.output}")
    print("Top anomalies:")
    print(df.sort_values("anomaly_score", ascending=False).head())


if __name__ == "__main__":
    main()
