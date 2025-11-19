#!/usr/bin/env python3

"""
train_model.py

เทรนโมเดล RandomForest จากไฟล์ waf_dataset.parquet
แล้วพิมพ์ผลการประเมิน + เซฟโมเดลเป็น waf_model.pkl
"""

import pandas as pd
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
import joblib

DATASET_PATH = Path("waf_dataset.parquet")
MODEL_PATH = Path("waf_model.pkl")


def load_dataset(path: Path) -> pd.DataFrame:
    print(f"Loading dataset from {path} ...")
    df = pd.read_parquet(path, engine="pyarrow")
    print("Total rows:", len(df))
    print("Columns:", df.columns.tolist())
    print(df[["is_malicious"]].value_counts().rename("count"))
    return df


def preprocess(df: pd.DataFrame):
    """
    เลือกฟีเจอร์แบบง่าย ๆ ก่อน:
    - status
    - bytes_sent
    - body_bytes_sent
    - request_time (แปลงเป็น float)

    แล้วคืน (X, y, feature_names)
    """
    # แปลง request_time ให้เป็นตัวเลข (วินาที)
    df["request_time"] = pd.to_numeric(df["request_time"], errors="coerce").fillna(0.0)

    feature_cols = ["status", "bytes_sent", "body_bytes_sent", "request_time"]

    X = df[feature_cols].copy()
    y = df["is_malicious"].astype(int)

    return X, y, feature_cols


def train_and_evaluate(X, y, feature_cols):
    # แบ่ง train / test
    X_train, X_test, Y_train, Y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y,  # ให้สัดส่วน class ใกล้เคียงกันใน train/test
    )

    print("\nTraining RandomForestClassifier ...")
    clf = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
        class_weight="balanced",  # ถ้า class 0/1 ไม่เท่ากัน จะช่วยบาลานซ์
    )

    clf.fit(X_train, Y_train)

    print("\nEvaluating ...")
    Y_pred = clf.predict(X_test)

    print("\nClassification report:")
    print(classification_report(Y_test, Y_pred, digits=4))

    print("Confusion matrix:")
    print(confusion_matrix(Y_test, Y_pred))

    # เซฟโมเดล + รายชื่อฟีเจอร์เผื่อใช้ตอน predict
    payload = {
        "model": clf,
        "feature_cols": feature_cols,
    }
    joblib.dump(payload, MODEL_PATH)
    print(f"\nSaved model to {MODEL_PATH}")

    return clf


def main():
    df = load_dataset(DATASET_PATH)
    X, y, feature_cols = preprocess(df)
    train_and_evaluate(X, y, feature_cols)


if __name__ == "__main__":
    main()
