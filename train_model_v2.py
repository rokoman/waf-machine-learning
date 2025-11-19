#!/usr/bin/env python3
"""
train_model_v2.py

เทรนโมเดลเวอร์ชัน 2 จากไฟล์ waf_dataset_v2.parquet
โดยใช้ Feature Engineering จาก URI, UA, Country, Status

จะเซฟโมเดลเป็น waf_model_v2.pkl
"""

from pathlib import Path

import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.ensemble import HistGradientBoostingClassifier
import joblib

DATASET_PATH = Path("waf_dataset_v2.parquet")
MODEL_PATH = Path("waf_model_v2.pkl")


def load_dataset(path: Path) -> pd.DataFrame:
    print(f"Loading dataset from {path} ...")
    df = pd.read_parquet(path, engine="pyarrow")
    print("Total rows:", len(df))
    print("Columns:", df.columns.tolist())
    print("\nLabel distribution (is_malicious):")
    print(df["is_malicious"].value_counts())
    return df


def preprocess(df: pd.DataFrame):
    """
    เลือก features ที่เป็น numeric และมีประโยชน์ต่อการแยก benign / malicious
    """
    # ให้แน่ใจว่า is_malicious เป็น int 0/1
    y = df["is_malicious"].astype(int)

    feature_cols = [
        "status",
        "status_class",
        "bytes_sent",
        "body_bytes_sent",
        "request_time",
        "url_length",
        "path_depth",
        "is_php",
        "is_sus_ext",
        "has_traversal",
        "has_percent_encoding",
        "has_sql_keyword",
        "ua_length",
        "ua_is_bot",
        "is_high_risk_country",
    ]

    # เผื่อบาง column หาย (ป้องกัน error)
    missing = [c for c in feature_cols if c not in df.columns]
    if missing:
        raise ValueError(f"Missing feature columns in dataset: {missing}")

    X = df[feature_cols].copy()

    # เติม NaN ด้วย 0 (ถ้าเหลือ)
    X = X.fillna(0)

    return X, y, feature_cols


def train_and_evaluate(X, y, feature_cols):
    X_train, X_test, Y_train, Y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,
    )

    print("\nTraining HistGradientBoostingClassifier (v2) ...")
    clf = HistGradientBoostingClassifier(
        max_depth=8,
        learning_rate=0.1,
        max_iter=200,
        random_state=42,
    )

    clf.fit(X_train, Y_train)

    print("\nEvaluating ...")
    Y_pred = clf.predict(X_test)

    print("\nClassification report (v2):")
    print(classification_report(Y_test, Y_pred, digits=4))

    print("Confusion matrix:")
    print(confusion_matrix(Y_test, Y_pred))

    # เซฟโมเดล
    payload = {
        "model": clf,
        "feature_cols": feature_cols,
    }
    joblib.dump(payload, MODEL_PATH)
    print(f"\nSaved v2 model to {MODEL_PATH}")

    return clf


def main():
    df = load_dataset(DATASET_PATH)
    X, y, feature_cols = preprocess(df)
    train_and_evaluate(X, y, feature_cols)


if __name__ == "__main__":
    main()
