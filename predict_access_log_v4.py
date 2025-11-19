#!/usr/bin/env python3
"""
predict_access_log_v4.py
เพิ่ม Threat Intelligence จาก AbuseIPDB + Tor IPs
"""

import re
import argparse
from pathlib import Path
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
import joblib

# ==========================================
# CONFIG
# ==========================================

MODEL_PATH = Path("waf_model_v2.pkl")

BLACKLIST_DIR = Path("blacklist")
ABUSE_FILE = BLACKLIST_DIR / "abuseipdb-s100-90d.ipv4"
TOR_FILE = BLACKLIST_DIR / "tor_ips.txt"

# ==========================================
# REGEX: ACCESS + ERROR LOG (ModSecurity)
# ==========================================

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

re_error = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) .*?ModSecurity: .*?'
    r'\[id "(?P<rule_id>\d+)"\].*?'
    r'\[msg "(?P<msg>[^"]+)"\].*?'
    r'\[uri "(?P<uri>[^"]+)"\].*?'
    r'client: (?P<ip>[^,]+),.*?'
    r'request: "(?P<method>\S+) (?P<full_uri>\S+)'
)


# ==========================================
# LOAD MODEL
# ==========================================

def load_model():
    payload = joblib.load(MODEL_PATH)
    return payload["model"], payload["feature_cols"]


# ==========================================
# LOAD Threat Intel
# ==========================================

def load_threat_intel():
    abuse = set()
    tor = set()

    def load_file(path, target_set):
        if not path.exists():
            print(f"[WARN] Missing TI file: {path}")
            return
        with path.open() as f:
            for line in f:
                line=line.strip()
                if not line or line.startswith("#"): 
                    continue
                ip = line.split()[0]
                target_set.add(ip)

    load_file(ABUSE_FILE, abuse)
    load_file(TOR_FILE, tor)

    print(f"[TI] AbuseIPDB loaded: {len(abuse):,} IPs")
    print(f"[TI] Tor nodes loaded: {len(tor):,} IPs")
    return abuse, tor


# ==========================================
# ADD FEATURES (reuse from v2)
# ==========================================

from predict_access_log_v3 import add_features_v2, classify_attack, parse_error_logs  # reuse functions from v3


# ==========================================
# Processing chunk (ADD TI fields)
# ==========================================

def process_chunk(df, model, feature_cols, threshold, df_err, abuse_set, tor_set):
    df = add_features_v2(df)

    X = df[feature_cols].fillna(0)
    proba = model.predict_proba(X)[:, 1]
    df["ml_proba"] = proba
    df["ml_pred"] = (proba >= threshold).astype("int8")
    df["attack_type"] = df.apply(classify_attack, axis=1)

    # Join with ModSec events
    df["ts_key"] = pd.to_datetime(df["ts"], errors="coerce").dt.strftime("%Y-%m-%dT%H:%M:%S")
    df["short_uri"] = df["uri_path"].astype(str).str.split("?", n=1).str[0]
    df["merge_key"] = df["ts_key"] + "|" + df["ip"] + "|" + df["short_uri"]

    if not df_err.empty:
        df = df.merge(df_err, on="merge_key", how="left")
    else:
        df["modsec_rule_id"] = ""
        df["modsec_msg"] = ""

    # === Add Threat Intel ===
    def set_ti_flags(ip):
        a = 1 if ip in abuse_set else 0
        t = 1 if ip in tor_set else 0
        if a and t:
            lbl = "BOTH"
        elif a:
            lbl = "ABUSE"
        elif t:
            lbl = "TOR"
        else:
            lbl = "NONE"
        return a, t, (a + t), lbl

    ti = df["ip"].apply(lambda ip: set_ti_flags(ip))
    df["ti_abuse"] = ti.apply(lambda x: x[0])
    df["ti_tor"] = ti.apply(lambda x: x[1])
    df["ti_score"] = ti.apply(lambda x: x[2])
    df["ti_label"] = ti.apply(lambda x: x[3])

    # Keep suspicious only
    sus = df[df["ml_pred"] == 1].copy()

    cols = [
        "ts","ip","full_uri","status","request_time","bytes_sent",
        "body_bytes_sent","country_code","ua","ml_proba","attack_type",
        "modsec_rule_id","modsec_msg","ti_abuse","ti_tor","ti_score","ti_label"
    ]
    return sus[cols].to_dict(orient="records")


# ==========================================
# STREAM PREDICT
# ==========================================

def stream_predict_v4(log_file, model, feature_cols, threshold, output, df_err, abuse_set, tor_set):
    writer = None
    buffer = []
    total = 0
    found = 0
    chunk_size = 50_000
    use_parquet = output.suffix.lower() in (".parquet",".pq")

    with log_file.open(errors="ignore") as f:
        for line in f:
            m = re_access.search(line)
            if not m:
                continue
            buffer.append(m.groupdict())
            total += 1

            if len(buffer) >= chunk_size:
                df = pd.DataFrame(buffer)
                buffer.clear()
                rows = process_chunk(df, model, feature_cols, threshold, df_err, abuse_set, tor_set)
                found += len(rows)

                if use_parquet:
                    writer = write_parquet_chunk(rows, output, writer)
                else:
                    save_csv_append(rows, output)

                print(f"Processed={total:,} Suspicious={found:,}")

        if buffer:
            df = pd.DataFrame(buffer)
            rows = process_chunk(df, model, feature_cols, threshold, df_err, abuse_set, tor_set)
            found += len(rows)
            if use_parquet:
                writer = write_parquet_chunk(rows, output, writer)
            else:
                save_csv_append(rows, output)

    if writer: writer.close()
    print(f"=== DONE v4 === Total Suspicious={found:,}")


# ==========================================
# CSV/Parquet writing
# ==========================================

def save_csv_append(rows, output):
    if not rows:
        return
    df = pd.DataFrame(rows)
    header = not output.exists()
    df.to_csv(output, mode="a", index=False, header=header)


def write_parquet_chunk(rows, output, writer):
    if not rows:
        return writer
    df = pd.DataFrame(rows)
    table = pa.Table.from_pandas(df)
    if writer is None:
        writer = pq.ParquetWriter(output, table.schema)
    writer.write_table(table)
    return writer


# ==========================================
# MAIN
# ==========================================

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--log-file", required=True)
    ap.add_argument("--error-log", nargs="+", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--threshold", type=float, default=0.85)
    args = ap.parse_args()

    model, feature_cols = load_model()
    abuse_set, tor_set = load_threat_intel()
    df_err = parse_error_logs(args.error_log)

    stream_predict_v4(
        Path(args.log_file), model, feature_cols, args.threshold, Path(args.output),
        df_err, abuse_set, tor_set
    )


if __name__ == "__main__":
    main()
