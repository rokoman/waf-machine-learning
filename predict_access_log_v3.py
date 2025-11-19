#!/usr/bin/env python3
"""
predict_access_log_v3.py

เวอร์ชัน 3:

- ใช้โมเดล v2 (waf_model_v2.pkl) ยิงกับ access.log (key=value format)
- ทำ Feature Engineering แบบ v2:
    - has_traversal, has_sql_keyword, is_php, is_sus_ext,
      ua_is_bot, is_high_risk_country, ...
- สร้าง attack_type (heuristic)
- ผูกข้อมูล ModSecurity จาก error.log เข้ามา:
    - modsec_rule_id
    - modsec_msg

การใช้งานตัวอย่าง:

  python3 predict_access_log_v3.py \
    --log-file logs/access.log-2025-11-13 \
    --error-log logs/error.log-2025-11-12 logs/error.log-2025-11-13 \
    --output suspicious_v3_2025-11-13.csv \
    --threshold 0.9
"""

import re
import argparse
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import joblib


# ---------- CONFIG ----------

MODEL_PATH = Path("waf_model_v2.pkl")

# regex access log (key=value format)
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

# regex ModSecurity error.log
# ตัวอย่างบรรทัด:
# 2025/11/12 11:00:36 [alert] ... ModSecurity: Warning. ... [id "930110"] ... [msg "Path Traversal Attack (/../) or (/.../)"] ... [uri "/.../download/298/10918/26.html"] ... client: 27.145.5.126, ... request: "GET /... HTTP/2.0"
re_error = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) .*?ModSecurity: .*?'
    r'\[id "(?P<rule_id>\d+)"\].*?'
    r'\[msg "(?P<msg>[^"]+)"\].*?'
    r'\[uri "(?P<uri>[^"]+)"\].*?'
    r'client: (?P<ip>[^,]+),.*?'
    r'request: "(?P<method>\S+) (?P<full_uri>\S+)'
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


# ---------- Feature Engineering v2 ----------

def add_features_v2(df: pd.DataFrame) -> pd.DataFrame:
    for col in ["full_uri", "ua", "country_code"]:
        if col not in df.columns:
            df[col] = ""
        df[col] = df[col].fillna("").astype(str)

    df["request_time"] = pd.to_numeric(df.get("request_time", 0.0), errors="coerce").fillna(0.0)

    df["status"] = pd.to_numeric(df.get("status", 0), errors="coerce").fillna(0).astype("int64")
    df["bytes_sent"] = pd.to_numeric(df.get("bytes_sent", 0), errors="coerce").fillna(0).astype("int64")
    df["body_bytes_sent"] = pd.to_numeric(df.get("body_bytes_sent", 0), errors="coerce").fillna(0).astype("int64")

    uri_series = df["full_uri"].astype(str)
    df["uri_path"] = uri_series.str.split("?", n=1).str[0]
    df["uri_query"] = uri_series.str.split("?", n=1).str[1].fillna("")

    def compute_depth(path: str) -> int:
        if not path or path == "/":
            return 0
        s = path.rstrip("/")
        return s.count("/")

    df["path_depth"] = df["uri_path"].apply(compute_depth).astype("int16")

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

    df["url_length"] = uri_series.str.len().astype("int32")

    df["has_traversal"] = uri_series.str.contains(r"\.\./").astype("int8")

    df["has_percent_encoding"] = uri_series.str.contains(r"%[0-9A-Fa-f]{2}").astype("int8")

    sql_pattern = re.compile(
        r"(?i)(union(\s+all)?\s+select|select\s+.*\s+from|sleep\(|benchmark\(|information_schema|or\s+1=1|and\s+1=1)"
    )
    df["has_sql_keyword"] = uri_series.apply(lambda s: 1 if sql_pattern.search(s) else 0).astype("int8")

    ua_series = df["ua"].astype(str)
    df["ua_length"] = ua_series.str.len().astype("int16")

    bot_pattern = re.compile(
        r"(?i)(bot|spider|crawler|crawl|slurp|bingpreview|curl|wget|python-requests|httpclient)"
    )
    df["ua_is_bot"] = ua_series.apply(lambda s: 1 if bot_pattern.search(s) else 0).astype("int8")

    cc_series = df["country_code"].str.upper().str.strip()
    high_risk = {"CN", "RU", "IR", "KP", "SY"}
    df["is_high_risk_country"] = cc_series.isin(high_risk).astype("int8")

    df["status_class"] = (df["status"] // 100).astype("int8")

    return df


# ---------- Attack Type heuristic ----------

def classify_attack(row: pd.Series) -> str:
    uri = str(row.get("full_uri", "")).lower()
    path = str(row.get("uri_path", "")).lower()

    has_trav = int(row.get("has_traversal", 0)) == 1
    has_sql = int(row.get("has_sql_keyword", 0)) == 1
    is_php = int(row.get("is_php", 0)) == 1
    is_sus_ext = int(row.get("is_sus_ext", 0)) == 1
    ua_bot = int(row.get("ua_is_bot", 0)) == 1
    high_risk = int(row.get("is_high_risk_country", 0)) == 1
    status = int(row.get("status", 0))

    if has_sql:
        return "SQLi_candidate"

    if has_trav or "../" in uri or "/etc/passwd" in uri or "..%2f" in uri:
        return "Traversal/LFI_candidate"

    if "wp-login.php" in uri or "xmlrpc.php" in uri or "/wp-" in uri:
        return "WP_Scan"

    if is_php and ("phpinfo" in uri or "test" in uri or "old" in uri or "backup" in uri):
        return "PHP_Scan"

    sus_ext_keywords = [".env", ".git", ".sql", ".bak", ".backup", ".old", ".ini", ".cfg", ".config", ".conf"]
    if any(k in uri for k in sus_ext_keywords):
        return "Sensitive_File_Scan"

    if ua_bot and status in (403, 404, 500):
        return "Scanner/Bot_Probe"

    if high_risk and status in (403, 404, 500):
        return "HighRisk_Probe"

    return "Unknown_Suspicious"


# ---------- Parse ModSecurity error.log + prepare mapping ----------

def parse_error_logs(error_files):
    """
    คืนค่า DataFrame เล็ก df_err_small:
      merge_key, modsec_rule_id, modsec_msg
    """
    rows = []
    for fpath in error_files:
        path = Path(fpath)
        if not path.exists():
            print(f"[WARN] error log not found: {path}")
            continue

        print(f"Parsing error log: {path}")
        with path.open(errors="ignore") as f:
            for line in f:
                m = re_error.search(line)
                if not m:
                    continue
                d = m.groupdict()
                rows.append(
                    {
                        "ts_raw": d["ts"],  # 2025/11/12 03:24:19
                        "ip": d["ip"].strip(),
                        "full_uri": d["full_uri"],
                        "rule_id": d["rule_id"],
                        "msg": d["msg"],
                    }
                )

    if not rows:
        print("[INFO] No ModSecurity events parsed from error logs.")
        return pd.DataFrame(columns=["merge_key", "modsec_rule_id", "modsec_msg"])

    df_err = pd.DataFrame(rows)
    print(f"Parsed ModSecurity events: {len(df_err)}")

    # ts_key: YYYY-MM-DDTHH:MM:SS
    df_err["ts_key"] = pd.to_datetime(
        df_err["ts_raw"], format="%Y/%m/%d %H:%M:%S", errors="coerce"
    ).dt.strftime("%Y-%m-%dT%H:%M:%S")

    df_err["short_uri"] = df_err["full_uri"].str.split("?", n=1).str[0]

    df_err["merge_key"] = df_err["ts_key"] + "|" + df_err["ip"] + "|" + df_err["short_uri"]

    df_err = df_err.drop_duplicates(subset=["merge_key"])

    df_err_small = df_err[["merge_key", "rule_id", "msg"]].rename(
        columns={"rule_id": "modsec_rule_id", "msg": "modsec_msg"}
    )

    return df_err_small


# ---------- process chunk ----------

def process_chunk(df_chunk: pd.DataFrame, model, feature_cols, threshold: float, df_err_small: pd.DataFrame):
    # เพิ่ม feature v2
    df_chunk = add_features_v2(df_chunk)

    # เตรียม feature matrix
    X = df_chunk[feature_cols].fillna(0)

    proba = model.predict_proba(X)[:, 1]
    df_chunk["ml_proba"] = proba
    df_chunk["ml_pred"] = (proba >= threshold).astype("int8")

    # attack_type heuristic
    df_chunk["attack_type"] = df_chunk.apply(classify_attack, axis=1)

    # เตรียม key สำหรับ join กับ ModSec
    df_chunk["ts_key"] = pd.to_datetime(df_chunk["ts"], errors="coerce").dt.strftime("%Y-%m-%dT%H:%M:%S")
    df_chunk["short_uri"] = df_chunk["uri_path"].astype(str).str.split("?", n=1).str[0]
    df_chunk["merge_key"] = df_chunk["ts_key"] + "|" + df_chunk["ip"].astype(str) + "|" + df_chunk["short_uri"]

    # เลือกเฉพาะ suspicious rows
    sus = df_chunk[df_chunk["ml_pred"] == 1].copy()
    if sus.empty:
        return []

    # join กับ ModSec mapping
    if not df_err_small.empty:
        sus = sus.merge(df_err_small, on="merge_key", how="left")
    else:
        sus["modsec_rule_id"] = ""
        sus["modsec_msg"] = ""

    sus["modsec_rule_id"] = sus["modsec_rule_id"].fillna("")
    sus["modsec_msg"] = sus["modsec_msg"].fillna("")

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
        "has_traversal",
        "has_sql_keyword",
        "is_php",
        "is_sus_ext",
        "ua_is_bot",
        "is_high_risk_country",
        "ml_proba",
        "attack_type",
        "modsec_rule_id",
        "modsec_msg",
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


def stream_predict_access_v3(
    log_file: Path,
    model,
    feature_cols,
    threshold: float,
    output: Path,
    df_err_small: pd.DataFrame,
    chunk_size: int = 50_000,
):
    if not log_file.exists():
        raise FileNotFoundError(f"Log file not found: {log_file}")

    print(f"Scanning access log (v3): {log_file}")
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

                sus = process_chunk(df_chunk, model, feature_cols, threshold, df_err_small)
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
            sus = process_chunk(df_chunk, model, feature_cols, threshold, df_err_small)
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
    parser = argparse.ArgumentParser(
        description="Predict malicious requests from access.log using v2 model/features and enrich with ModSecurity logs (v3)"
    )
    parser.add_argument(
        "--log-file",
        type=str,
        required=True,
        help="path ของ access.log เช่น logs/access.log-2025-11-13",
    )
    parser.add_argument(
        "--error-log",
        type=str,
        nargs="+",
        required=True,
        help="ไฟล์ error.log ของ ModSecurity (รับได้หลายไฟล์)",
    )
    parser.add_argument(
        "--output",
        type=str,
        required=True,
        help="ไฟล์ผลลัพธ์ เช่น suspicious_v3_2025-11-13.csv หรือ suspicious_v3_2025-11-13.parquet",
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

    # parse ModSecurity error logs → mapping สำหรับ join
    df_err_small = parse_error_logs(args.error_log)

    stream_predict_access_v3(
        log_file=Path(args.log_file),
        model=model,
        feature_cols=feature_cols,
        threshold=args.threshold,
        output=Path(args.output),
        df_err_small=df_err_small,
        chunk_size=args.chunk_size,
    )


if __name__ == "__main__":
    main()
