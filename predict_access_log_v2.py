#!/usr/bin/env python3
"""
predict_access_log_v2.py

ใช้โมเดล v2 (waf_model_v2.pkl) ยิงกับ access.log แบบ key=value ของ Nginx

- ทำ Feature Engineering แบบเดียวกับ dataset_v2.py แบบ on-the-fly
- ให้ model.predict_proba เพื่อได้ ml_proba
- เลือกเฉพาะ request ที่ ml_proba >= threshold
- เขียนออก CSV/Parquet พร้อม field เพิ่มเติม:
    - has_traversal
    - has_sql_keyword
    - is_php
    - is_sus_ext
    - ua_is_bot
    - is_high_risk_country
    - attack_type (จัดประเภทคร่าว ๆ จาก pattern)

การใช้งานตัวอย่าง:

  python3 predict_access_log_v2.py \
    --log-file logs/access.log-2025-11-13 \
    --output suspicious_v2_2025-11-13.csv \
    --threshold 0.9
"""

import re
import argparse
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import joblib


# ---------- CONFIG พื้นฐาน ----------

MODEL_PATH = Path("waf_model_v2.pkl")

# regex access log แบบ key=value ตาม format ที่คุณใช้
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


# ---------- โหลดโมเดล v2 ----------

def load_model():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")
    payload = joblib.load(MODEL_PATH)
    model = payload["model"]
    feature_cols = payload["feature_cols"]
    print(f"Loaded v2 model from {MODEL_PATH}")
    print("Feature columns:", feature_cols)
    return model, feature_cols


# ---------- Feature Engineering v2 (บน DataFrame chunk) ----------

def add_features_v2(df: pd.DataFrame) -> pd.DataFrame:
    # เตรียม field string
    for col in ["full_uri", "ua", "country_code"]:
        if col not in df.columns:
            df[col] = ""
        df[col] = df[col].fillna("").astype(str)

    # request_time -> float
    df["request_time"] = pd.to_numeric(df.get("request_time", 0.0), errors="coerce").fillna(0.0)

    # numeric basic fields
    df["status"] = pd.to_numeric(df.get("status", 0), errors="coerce").fillna(0).astype("int64")
    df["bytes_sent"] = pd.to_numeric(df.get("bytes_sent", 0), errors="coerce").fillna(0).astype("int64")
    df["body_bytes_sent"] = pd.to_numeric(df.get("body_bytes_sent", 0), errors="coerce").fillna(0).astype("int64")

    # path + query
    uri_series = df["full_uri"].astype(str)
    df["uri_path"] = uri_series.str.split("?", n=1).str[0]
    df["uri_query"] = uri_series.str.split("?", n=1).str[1].fillna("")

    # path depth
    def compute_depth(path: str) -> int:
        if not path or path == "/":
            return 0
        s = path.rstrip("/")
        return s.count("/")

    df["path_depth"] = df["uri_path"].apply(compute_depth).astype("int16")

    # file extension
    df["file_ext"] = df["uri_path"].str.extract(r'\.([A-Za-z0-9]+)$', expand=False).str.lower().fillna("")
    df["is_php"] = (df["file_ext"] == "php").astype("int8")

    sus_exts = {
        "php", "asp", "aspx", "jsp", "jspx",
        "env", "bak", "backup", "old", "log",
        "git", "sql", "ini", "cfg", "config", "conf",
        "zip", "tar", "gz", "tgz", "7z", "rar",
        "db", "sqlite",
    }
    df["is_sus_ext"] = df["file_ext"].isin(sus_exts).astype("int8")

    # URL length
    df["url_length"] = uri_series.str.len().astype("int32")

    # has_traversal: ../
    df["has_traversal"] = uri_series.str.contains(r"\.\./").astype("int8")

    # percent encoding
    df["has_percent_encoding"] = uri_series.str.contains(r"%[0-9A-Fa-f]{2}").astype("int8")

    # SQL keyword pattern
    sql_pattern = re.compile(
        r"(?i)(union(\s+all)?\s+select|select\s+.*\s+from|sleep\(|benchmark\(|information_schema|or\s+1=1|and\s+1=1)"
    )
    df["has_sql_keyword"] = uri_series.apply(lambda s: 1 if sql_pattern.search(s) else 0).astype("int8")

    # User-Agent features
    ua_series = df["ua"].astype(str)
    df["ua_length"] = ua_series.str.len().astype("int16")

    bot_pattern = re.compile(
        r"(?i)(bot|spider|crawler|crawl|slurp|bingpreview|curl|wget|python-requests|httpclient)"
    )
    df["ua_is_bot"] = ua_series.apply(lambda s: 1 if bot_pattern.search(s) else 0).astype("int8")

    # Country features
    cc_series = df["country_code"].str.upper().str.strip()
    high_risk = {"CN", "RU", "IR", "KP", "SY"}
    df["is_high_risk_country"] = cc_series.isin(high_risk).astype("int8")

    # status_class
    df["status_class"] = (df["status"] // 100).astype("int8")

    return df


# ---------- Attack Type (heuristic) ----------

def classify_attack(row: pd.Series) -> str:
    """
    จัดประเภทโจมตีคร่าว ๆ จาก feature / URI
    ไม่ใช่ perfect แต่ช่วยให้ SOC อ่านง่ายขึ้น
    """
    uri = str(row.get("full_uri", "")).lower()
    path = str(row.get("uri_path", "")).lower()

    has_trav = int(row.get("has_traversal", 0)) == 1
    has_sql = int(row.get("has_sql_keyword", 0)) == 1
    is_php = int(row.get("is_php", 0)) == 1
    is_sus_ext = int(row.get("is_sus_ext", 0)) == 1
    ua_bot = int(row.get("ua_is_bot", 0)) == 1
    high_risk = int(row.get("is_high_risk_country", 0)) == 1
    status = int(row.get("status", 0))

    # SQL injection pattern
    if has_sql:
        return "SQLi_candidate"

    # Path traversal / LFI style
    if has_trav or "../" in uri or "/etc/passwd" in uri or "..%2f" in uri:
        return "Traversal/LFI_candidate"

    # WordPress probing
    if "wp-login.php" in uri or "xmlrpc.php" in uri or "/wp-" in uri:
        return "WP_Scan"

    # phpinfo / old backup / config
    if is_php and ("phpinfo" in uri or "test" in uri or "old" in uri or "backup" in uri):
        return "PHP_Scan"

    # sensitive extension scan
    sus_ext_keywords = [".env", ".git", ".sql", ".bak", ".backup", ".old", ".ini", ".cfg", ".config", ".conf"]
    if any(k in uri for k in sus_ext_keywords):
        return "Sensitive_File_Scan"

    # แสกนกว้าง ๆ จาก bot ที่ดูไม่ใช่ search engine
    if ua_bot and status in (403, 404, 500):
        return "Scanner/Bot_Probe"

    # High-risk country + error status
    if high_risk and status in (403, 404, 500):
        return "HighRisk_Probe"

    return "Unknown_Suspicious"


# ---------- ประมวลผลทีละ chunk + เขียน suspicious ออกไฟล์ ----------

def process_chunk(df_chunk: pd.DataFrame, model, feature_cols, threshold: float):
    # เพิ่ม feature v2
    df_chunk = add_features_v2(df_chunk)

    # เตรียม feature matrix ตามที่โมเดลใช้
    X = df_chunk[feature_cols].fillna(0)

    proba = model.predict_proba(X)[:, 1]
    df_chunk["ml_proba"] = proba
    df_chunk["ml_pred"] = (proba >= threshold).astype("int8")

    # จัด attack_type แบบ heuristic
    df_chunk["attack_type"] = df_chunk.apply(classify_attack, axis=1)

    # เลือกเฉพาะ suspicious rows
    sus = df_chunk[df_chunk["ml_pred"] == 1].copy()

    if sus.empty:
        return []

    # เลือก column ที่จะเขียนออก
    cols = [
        "ts",
        "ip",
        "full_uri",
        "status",
        "request_time",
        "bytes_sent",
        "body_bytes_sent",
        "country_code",
        "ua",
        # feature ช่วยอธิบาย
        "has_traversal",
        "has_sql_keyword",
        "is_php",
        "is_sus_ext",
        "ua_is_bot",
        "is_high_risk_country",
        # ผล ML
        "ml_proba",
        "attack_type",
    ]
    cols = [c for c in cols if c in sus.columns]
    sus = sus[cols]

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


def stream_predict_access_v2(
    log_file: Path,
    model,
    feature_cols,
    threshold: float,
    output: Path,
    chunk_size: int = 50_000,
):
    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    print(f"Scanning access log (v2): {log_file}")
    use_parquet = output.suffix.lower() in [".parquet", ".pq"]

    total = 0
    sus_total = 0
    buffer = []
    writer = None
    suspicious_rows = []

    with log_file.open(errors="ignore") as f:
        for line in f:
            m = re_access.search(line)
            if not m:
                continue
            d = m.groupdict()
            buffer.append(d)
            total += 1

            if len(buffer) >= chunk_size:
                df_chunk = pd.DataFrame(buffer)
                buffer.clear()

                sus = process_chunk(df_chunk, model, feature_cols, threshold)
                sus_total += len(sus)

                if use_parquet:
                    writer = write_parquet_chunk(sus, output, writer)
                else:
                    suspicious_rows.extend(sus)

                print(f"  processed={total:,}  suspicious={sus_total:,}")

        # flush ชุดสุดท้าย
        if buffer:
            df_chunk = pd.DataFrame(buffer)
            buffer.clear()
            sus = process_chunk(df_chunk, model, feature_cols, threshold)
            sus_total += len(sus)
            if use_parquet:
                writer = write_parquet_chunk(sus, output, writer)
            else:
                suspicious_rows.extend(sus)
            print(f"  processed={total:,}  suspicious={sus_total:,} (final)")

    if writer is not None:
        writer.close()

    if not use_parquet:
        if suspicious_rows:
            df_out = pd.DataFrame(suspicious_rows)
            df_out.to_csv(output, index=False)
            print(f"Saved suspicious requests to {output} (rows={len(df_out)})")
        else:
            print("No suspicious rows found. Nothing written.")
    else:
        print(f"Saved suspicious requests to {output} (parquet, rows≈{sus_total})")


# ---------- main ----------

def main():
    parser = argparse.ArgumentParser(description="Predict malicious requests from access.log using v2 model/features")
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
        help="ไฟล์ผลลัพธ์ เช่น suspicious_v2_2025-11-13.csv หรือ suspicious_v2_2025-11-13.parquet",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.8,
        help="เกณฑ์ probability (0–1) ที่จะถือว่าเป็น malicious (default=0.8)",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=50_000,
        help="จำนวน row ต่อ chunk (default=50,000)",
    )

    args = parser.parse_args()

    model, feature_cols = load_model()

    stream_predict_access_v2(
        log_file=Path(args.log_file),
        model=model,
        feature_cols=feature_cols,
        threshold=args.threshold,
        output=Path(args.output),
        chunk_size=args.chunk_size,
    )


if __name__ == "__main__":
    main()
