#!/usr/bin/env python3

"""
dataset_v2.py

อ่านไฟล์ waf_dataset.parquet แล้วทำ Feature Engineering เพิ่ม
โดยใช้ข้อมูลจาก full_uri, ua, country_code ฯลฯ
แล้วบันทึกเป็นไฟล์ใหม่ waf_dataset_v2.parquet
"""

from pathlib import Path
import re

import pandas as pd

INPUT_DATASET = Path("waf_dataset.parquet")
OUTPUT_DATASET = Path("waf_dataset_v2.parquet")


def add_features(df: pd.DataFrame) -> pd.DataFrame:
    # ---------- เตรียมพื้นฐาน ----------
    # request_time -> float (วินาที)
    if "request_time" in df.columns:
        df["request_time"] = pd.to_numeric(df["request_time"], errors="coerce").fillna(0.0)
    else:
        df["request_time"] = 0.0

    # ให้แน่ใจว่าคอลัมน์ที่ใช้ str.* ไม่มี NaN
    for col in ["full_uri", "ua", "country_code"]:
        if col in df.columns:
            df[col] = df[col].fillna("")
        else:
            df[col] = ""

    # ---------- แยก path / query จาก full_uri ----------
    # full_uri เช่น: /index.php?id=1&name=abc
    uri_series = df["full_uri"].astype(str)

    # path = ส่วนก่อนเครื่องหมาย ?
    df["uri_path"] = uri_series.str.split("?", n=1).str[0]
    # query = ส่วนหลัง ?
    df["uri_query"] = uri_series.str.split("?", n=1).str[1].fillna("")

    # ---------- ความลึกของ path (depth) ----------
    # ตัวอย่าง:
    #  "/"                -> depth = 0
    #  "/a"               -> depth = 1
    #  "/a/b/c.php"       -> depth = 3
    def compute_depth(path: str) -> int:
        if not path or path == "/":
            return 0
        # ตัด / ด้านท้ายออกก่อน
        s = path.rstrip("/")
        return s.count("/")

    df["path_depth"] = df["uri_path"].apply(compute_depth).astype("int16")

    # ---------- ส่วนขยายไฟล์ (extension) ----------
    # ดึง text หลัง dot สุดท้าย ถ้ามีและอยู่หลัง / ท้ายสุด
    df["file_ext"] = df["uri_path"].str.extract(r'\.([A-Za-z0-9]+)$', expand=False).str.lower().fillna("")

    # flag ว่าเป็น PHP หรือเปล่า
    df["is_php"] = (df["file_ext"] == "php").astype("int8")

    # ส่วนขยายที่มักเจอใน probing / leak
    sus_exts = {
        "php", "asp", "aspx", "jsp", "jspx",
        "env", "bak", "backup", "old", "log",
        "git", "sql", "ini", "cfg", "config", "conf",
        "zip", "tar", "gz", "tgz", "7z", "rar",
        "db", "sqlite",
    }
    df["is_sus_ext"] = df["file_ext"].isin(sus_exts).astype("int8")

    # ---------- Pattern ที่น่าสงสัยใน URI ----------
    # ความยาว URL
    df["url_length"] = uri_series.str.len().astype("int32")

    # มี ../ (path traversal)
    df["has_traversal"] = uri_series.str.contains(r"\.\./").astype("int8")

    # มี percent-encoding (%xx)
    df["has_percent_encoding"] = uri_series.str.contains(r"%[0-9A-Fa-f]{2}").astype("int8")

    # มี keyword ที่ดูเหมือน SQLi
    sql_pattern = re.compile(
        r"(?i)(union(\s+all)?\s+select|select\s+.*\s+from|sleep\(|benchmark\(|information_schema|or\s+1=1|and\s+1=1)"
    )
    df["has_sql_keyword"] = uri_series.apply(lambda s: 1 if sql_pattern.search(s) else 0).astype("int8")

    # ---------- Feature จาก User-Agent ----------
    ua_series = df["ua"].astype(str)
    df["ua_length"] = ua_series.str.len().astype("int16")

    # bot / crawl / spider ฯลฯ
    bot_pattern = re.compile(
        r"(?i)(bot|spider|crawler|crawl|slurp|bingpreview|curl|wget|python-requests|httpclient)"
    )
    df["ua_is_bot"] = ua_series.apply(lambda s: 1 if bot_pattern.search(s) else 0).astype("int8")

    # ---------- Feature จาก Country ----------
    cc_series = df["country_code"].str.upper().str.strip()

    high_risk = {"CN", "RU", "IR", "KP", "SY"}  # แล้วแต่นโยบาย
    df["is_high_risk_country"] = cc_series.isin(high_risk).astype("int8")

    # ---------- Status class ----------
    # 2xx, 3xx, 4xx, 5xx
    df["status_class"] = (df["status"] // 100).astype("int8")

    # ---------- เติมค่า missing สำหรับ numeric ----------
    for col in ["bytes_sent", "body_bytes_sent", "status"]:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype("int64")
        else:
            df[col] = 0

    return df


def main():
    if not INPUT_DATASET.exists():
        raise FileNotFoundError(f"Input dataset not found: {INPUT_DATASET}")

    print(f"Loading {INPUT_DATASET} ...")
    df = pd.read_parquet(INPUT_DATASET, engine="pyarrow")
    print("Rows:", len(df))
    print("Columns:", df.columns.tolist())

    if "is_malicious" not in df.columns:
        raise ValueError("Column 'is_malicious' not found in dataset. Please check your waf_dataset.parquet")

    print("Value counts for is_malicious:")
    print(df["is_malicious"].value_counts())

    print("\nAdding features (v2) ...")
    df = add_features(df)

    print("New columns added:")
    new_cols = [
        "uri_path", "uri_query", "path_depth", "file_ext", "is_php", "is_sus_ext",
        "url_length", "has_traversal", "has_percent_encoding", "has_sql_keyword",
        "ua_length", "ua_is_bot", "is_high_risk_country", "status_class", "request_time",
    ]
    print([c for c in new_cols if c in df.columns])

    print(f"\nSaving to {OUTPUT_DATASET} ...")
    df.to_parquet(OUTPUT_DATASET, engine="pyarrow")
    print("Done.")


if __name__ == "__main__":
    main()
