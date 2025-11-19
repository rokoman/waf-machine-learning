#!/usr/bin/env python3

"""
predict_access_log.py

อ่านไฟล์ access.log (แบบ key=value ของ Nginx ที่คุณใช้)
แล้วให้โมเดล RandomForest จาก waf_model.pkl ทำนายทีละ chunk

ผลลัพธ์:
- เขียนเฉพาะรายการที่โมเดลมองว่า "malicious" (proba >= threshold)
  ลงไฟล์ CSV หรือ Parquet

การใช้งานตัวอย่าง:
  python3 predict_access_log.py \
    --log-file logs/access.log-2025-11-13 \
    --output suspicious_2025-11-13.csv \
    --threshold 0.7
"""

import re
import argparse
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import joblib


# ------------------ Config พื้นฐาน ------------------

MODEL_PATH = Path("waf_model.pkl")

# regex access log แบบเดียวกับ dataset.py
re_access = re.compile(
    r'\[(?P<ts>.*?)\]\s+'
    r'request_time=(?P<request_time>.*?),'
    r'remote_ipaddr=(?P<ip>.*?),'
    r'remote_user=(?P<remote_user>.*?),'
    r'request_hostname=(?P<host>.*?),'
    r'http_method=(?P<method>.*?),'
    r'http_scheme=(?P<scheme>.*?),'
    r'http_request_uri=(?P<full_uri>.*?),'
    r'http_server_protocol=(?P<proto>.*?),'
    r'http_status=(?P<status>\d+),'
    r'http_referer=(?P<referer>.*?),'
    r'http_user_agent="(?P<ua>.*?)",'
    r'body_bytes_sent=(?P<body_bytes_sent>\d+),'
    r'bytes_sent=(?P<bytes_sent>\d+),'
    r'limit_req_status=(?P<limit_req_status>.*?),'
    r'upstream_cache_status=(?P<upstream_cache_status>.*?),'
    r'http_x_forward_for=(?P<xff>.*?),'
    r'http_x_real_ip=(?P<x_real_ip>.*?),'
    r'country_code=(?P<country_code>.*?),'
    r'country_name=(?P<country_name>.*)'
)


# ------------------ ฟังก์ชันหลัก ------------------

def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")
    payload = joblib.load(MODEL_PATH)
    model = payload["model"]
    feature_cols = payload["feature_cols"]
    print(f"Loaded model from {MODEL_PATH}")
    print("Feature columns:", feature_cols)
    return model, feature_cols


def stream_predict_access(
    log_file: Path,
    model,
    feature_cols,
    threshold: float,
    output: Path,
    chunk_size: int = 50_000,
):
    """
    อ่าน log_file ทีละบรรทัด → parse → ทำเป็น DataFrame ทีละ chunk
    → ให้ model.predict_proba → เก็บเฉพาะที่ proba >= threshold
    → เขียนลง CSV หรือ Parquet ตามนามสกุล output
    """
    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    print(f"Scanning access log: {log_file}")
    suspicious_rows = []  # ถ้าเป็น CSV เล็ก ๆ จะใช้ list นี้ได้

    # สำหรับ Parquet (เขียนแบบ streaming)
    writer = None
    use_parquet = output.suffix.lower() in [".parquet", ".pq"]

    total = 0
    sus_total = 0
    buffer = []

    with log_file.open(errors="ignore") as f:
        for line in f:
            m = re_access.search(line)
            if not m:
                continue
            d = m.groupdict()
            buffer.append(d)
            total += 1

            if len(buffer) >= chunk_size:
                sus = process_chunk(
                    buffer, model, feature_cols, threshold
                )
                sus_total += len(sus)

                if use_parquet:
                    writer = write_parquet_chunk(sus, output, writer)
                else:
                    suspicious_rows.extend(sus)

                buffer.clear()
                print(f"  processed={total:,}  suspicious={sus_total:,}")

        # flush chunk สุดท้าย
        if buffer:
            sus = process_chunk(buffer, model, feature_cols, threshold)
            sus_total += len(sus)
            if use_parquet:
                writer = write_parquet_chunk(sus, output, writer)
            else:
                suspicious_rows.extend(sus)
            buffer.clear()
            print(f"  processed={total:,}  suspicious={sus_total:,} (final)")

    if writer is not None:
        writer.close()

    # ถ้าเป็น CSV → เขียนทีเดียวตอนจบ
    if not use_parquet:
        if suspicious_rows:
            df_out = pd.DataFrame(suspicious_rows)
            df_out.to_csv(output, index=False)
            print(f"Saved suspicious requests to {output} (rows={len(df_out)})")
        else:
            print("No suspicious rows found. Nothing written.")
    else:
        print(f"Saved suspicious requests to {output} (parquet, rows≈{sus_total})")


def process_chunk(buffer, model, feature_cols, threshold: float):
    """
    แปลง list[dict] → DataFrame → ทำฟีเจอร์ → predict_proba → return เฉพาะ suspicious rows
    """
    if not buffer:
        return []

    df = pd.DataFrame(buffer)

    # type conversion ให้เหมือนตอน train
    df["request_time"] = pd.to_numeric(df["request_time"], errors="coerce").fillna(0.0)
    df["status"] = df["status"].astype(int)
    df["body_bytes_sent"] = df["body_bytes_sent"].astype(int)
    df["bytes_sent"] = df["bytes_sent"].astype(int)

    # เตรียม feature ตามที่โมเดลใช้
    X = df[feature_cols]

    proba = model.predict_proba(X)[:, 1]
    pred = (proba >= threshold).astype(int)

    df["ml_proba"] = proba
    df["ml_pred"] = pred

    # เฉพาะแถวที่น่าสงสัย
    sus = df[df["ml_pred"] == 1].copy()

    # เลือก column ที่น่าสนใจออกไป เช่น ts, ip, full_uri, status, proba
    if not sus.empty:
        cols = ["ts", "ip", "full_uri", "status", "request_time", "bytes_sent", "body_bytes_sent", "ml_proba"]
        sus = sus[[c for c in cols if c in sus.columns]]

    return sus.to_dict(orient="records")


def write_parquet_chunk(sus_rows, output: Path, writer):
    if not sus_rows:
        return writer
    df_out = pd.DataFrame(sus_rows)
    table = pa.Table.from_pandas(df_out)

    if writer is None:
        writer = pq.ParquetWriter(output, table.schema)
    writer.write_table(table)
    return writer


def main():
    parser = argparse.ArgumentParser(description="Predict malicious requests from access.log")
    parser.add_argument(
        "--log-file",
        type=str,
        required=True,
        help="path ของ access.log เช่น logs/access.log-2025-11-13",
    )
    parser.add_argument(
        "--output",
        type=str,
        required=True,
        help="ไฟล์ผลลัพธ์ เช่น suspicious.csv หรือ suspicious.parquet",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.5,
        help="เกณฑ์ probability (0–1) ที่จะถือว่าเป็น malicious (default=0.5)",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=50_000,
        help="จำนวน row ต่อ chunk (default=50,000)",
    )

    args = parser.parse_args()

    model, feature_cols = load_model()

    stream_predict_access(
        log_file=Path(args.log_file),
        model=model,
        feature_cols=feature_cols,
        threshold=args.threshold,
        output=Path(args.output),
        chunk_size=args.chunk_size,
    )


if __name__ == "__main__":
    main()
