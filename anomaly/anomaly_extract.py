#!/usr/bin/env python3
"""
anomaly_extract.py
สร้าง Behavioral Window ราย IP สำหรับ Anomaly Detection

รองรับ input:
  --access-log   ไฟล์ access.log (raw Nginx ที่คุณใช้)
  --csv          ไฟล์ suspicious_v4_YYYY-MM-DD.csv

output:
  anomaly_features.parquet

ครอบคลุม anomaly rule:
  1. req_count (request spike)
  2. uniq_uri (URI enumeration)
  3. err_ratio (4xx/5xx spike)
  4. UA rotation (ua_count, ua_switch, ua_len_avg)
  5. url_entropy_avg (high entropy URL)
  6. avg_rt / max_rt (slow HTTP)
"""

import re
import pandas as pd
import argparse
import numpy as np
from pathlib import Path
import math


# ---------- URL entropy ----------
def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    freq = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    entropy = 0.0
    ln = len(data)
    for c in freq.values():
        p = c / ln
        entropy -= p * math.log2(p)
    return entropy


# ---------- Parse access.log line ----------

ACCESS_RE = re.compile(
    r'\[(?P<ts>[^]]+)\]\s+request_time=(?P<rt>[\d\.]+),remote_ipaddr=(?P<ip>[^,]+)'
    r'.*?http_request_uri=(?P<uri>[^,]+),'
    r'.*?http_status=(?P<status>\d+),'
    r'.*?http_user_agent="(?P<ua>[^"]*)"'
)

def parse_access_line(line: str):
    m = ACCESS_RE.search(line)
    if not m:
        return None
    return {
        "ts": m.group("ts"),
        "ip": m.group("ip"),
        "uri": m.group("uri"),
        "status": int(m.group("status")),
        "rt": float(m.group("rt")),
        "ua": m.group("ua") or "",
    }


def load_access_log(path: str) -> pd.DataFrame:
    rows = []
    with open(path, encoding="utf-8", errors="ignore") as f:
        for line in f:
            p = parse_access_line(line)
            if p:
                rows.append(p)
    if not rows:
        return pd.DataFrame(columns=["ts","ip","uri","status","rt","ua"])
    return pd.DataFrame(rows)


def load_csv(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    # normalise columns
    rename_map = {}
    if "ts" in df.columns:
        rename_map["ts"] = "ts"
    if "ip" in df.columns:
        rename_map["ip"] = "ip"
    if "full_uri" in df.columns:
        rename_map["full_uri"] = "uri"
    if "status" in df.columns:
        rename_map["status"] = "status"
    if "request_time" in df.columns:
        rename_map["request_time"] = "rt"
    if "ua" in df.columns:
        rename_map["ua"] = "ua"

    df = df.rename(columns=rename_map)

    # ให้มีคอลัมน์ที่เราต้องใช้
    for col in ["ts", "ip", "uri", "status", "rt"]:
        if col not in df.columns:
            raise ValueError(f"Input CSV missing required column: {col}")

    if "ua" not in df.columns:
        df["ua"] = ""

    return df[["ts", "ip", "uri", "status", "rt", "ua"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--access-log", help="path to access.log")
    ap.add_argument("--csv", help="path to suspicious_v4_*.csv")
    ap.add_argument("--out", default="anomaly_features.parquet")
    ap.add_argument("--window", type=int, default=300,
                    help="window seconds (default 300s = 5min)")
    args = ap.parse_args()

    if not args.access_log and not args.csv:
        ap.error("Require either --access-log or --csv")

    if args.access_log:
        df = load_access_log(args.access_log)
    else:
        df = load_csv(args.csv)

    if df.empty:
        print("No log data parsed")
        return

    # parse timestamp
    df["ts"] = pd.to_datetime(df["ts"], errors="coerce")
    df = df.dropna(subset=["ts"])
    if df.empty:
        print("No valid timestamps after parsing")
        return

    df = df.sort_values("ts")

    # bucket time window (per ip, per window)
    df["bucket"] = (df["ts"].astype("int64") // 10**9 // args.window)

    # URL entropy
    df["uri_entropy"] = df["uri"].astype(str).apply(shannon_entropy)

    # UA length
    df["ua"] = df["ua"].fillna("").astype(str)
    df["ua_len"] = df["ua"].str.len()

    # aggregate per ip+bucket
    def uniq_count(series):
        return len(set(series))

    agg = df.groupby(["ip", "bucket"]).agg(
        req_count=("ip", "count"),                         # 1. request spike
        uniq_uri=("uri", uniq_count),                      # 2. enumeration
        err_ratio=("status", lambda x: np.mean(x >= 400)), # 3. 4xx/5xx
        url_entropy_avg=("uri_entropy", "mean"),           # 5. avg entropy
        avg_rt=("rt", "mean"),                             # 6. slow http
        max_rt=("rt", "max"),
        ua_count=("ua", uniq_count),                       # 4. UA rotation
        ua_len_avg=("ua_len", "mean"),
        start_time=("ts", "min"),
        end_time=("ts", "max"),
    ).reset_index()

    # simple UA suspicious flag:
    # - มี UA มากกว่า 3 แบบใน window เดียว หรือ
    # - avg length < 15 (เช่น "python-requests", "curl/7.8")
    agg["ua_switch"] = ((agg["ua_count"] > 3) | (agg["ua_len_avg"] < 15)).astype(int)

    # fill NaN
    agg = agg.fillna(0)

    agg.to_parquet(args.out, index=False)
    print(f"[OK] Saved anomaly features → {args.out}")
    print(agg.head())


if __name__ == "__main__":
    main()
