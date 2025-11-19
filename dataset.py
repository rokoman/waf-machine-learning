#!/usr/bin/env python3

# dataset.py
# อ่าน logs/error.log-* เพื่อดึงเหตุการณ์โจมตี (label)
# แล้ว stream logs/access.log-* เป็นก้อน ๆ พร้อมใส่ is_malicious และเขียนเป็น Parquet
# ทำงานได้แม้ log ใหญ่มาก โดยไม่กิน RAM ทั้งก้อน

import re
from pathlib import Path

import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

# โฟลเดอร์เก็บ log
LOG_DIR = Path("logs")

# ไฟล์ output ที่จะได้
OUTPUT_DATASET = Path("waf_dataset.parquet")


# ========== 1) PARSER สำหรับ error.log (ModSecurity) ==========

# regex ย่อยสำหรับดึงข้อมูลจาก 1 บรรทัด
re_rule_id = re.compile(r'\[id "(?P<rule_id>\d+)"\]')
re_msg     = re.compile(r'\[msg "(?P<msg>[^"]*)"\]')
re_sev     = re.compile(r'\[severity "(?P<severity>\d)"\]')
re_uri     = re.compile(r'\[uri "(?P<uri>[^"]*)"\]')
re_client  = re.compile(r'client:\s(?P<ip>[^,]+)')
re_req     = re.compile(r'request: "(?P<method>[A-Z]+) (?P<full_uri>[^"]*) HTTP')


def parse_error_line(line: str):
    """รับ 1 บรรทัดจาก error.log แล้วคืน dict ข้อมูล หรือ None ถ้าไม่ใช่ ModSecurity"""
    if "ModSecurity:" not in line:
        return None

    # เวลา = 19 ตัวแรก "YYYY/MM/DD hh:mm:ss"
    ts = line[:19]

    m_id = re_rule_id.search(line)
    m_msg = re_msg.search(line)
    m_sev = re_sev.search(line)
    m_uri = re_uri.search(line)
    m_cli = re_client.search(line)
    m_req = re_req.search(line)

    if not (m_id and m_msg and m_sev and m_uri and m_cli and m_req):
        return None

    return {
        "ts": ts,
        "rule_id": m_id.group("rule_id"),
        "msg": m_msg.group("msg"),
        "severity": int(m_sev.group("severity")),
        "uri": m_uri.group("uri"),
        "ip": m_cli.group("ip"),
        "method": m_req.group("method"),
        "full_uri": m_req.group("full_uri"),
    }


def load_error_events(log_dir: Path) -> pd.DataFrame:
    """อ่าน error.log-* ทุกไฟล์ แล้วรวมเป็น DataFrame ขนาดไม่ใหญ่มาก"""
    rows = []
    for path in sorted(log_dir.glob("error.log-*")):
        print(f"Parsing error log: {path}")
        with path.open(errors="ignore") as f:
            for line in f:
                parsed = parse_error_line(line)
                if parsed:
                    parsed["source_file"] = path.name
                    parsed["is_malicious"] = 1
                    rows.append(parsed)

    if not rows:
        print("No ModSecurity events found.")
        return pd.DataFrame()

    df = pd.DataFrame(rows)
    df["ts"] = pd.to_datetime(df["ts"], format="%Y/%m/%d %H:%M:%S")
    print("Total error events:", len(df))
    return df


# ========== 2) PARSER สำหรับ access.log (Nginx key=value format) ==========

# ตัวอย่าง:
# [2025-11-18T16:53:34+07:00] request_time=2.235,remote_ipaddr=64.23.155.163,...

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


# ========== 3) Streaming access.log + ใส่ label แล้วเขียนลง Parquet ทีละก้อน ==========

def stream_access_with_labels(
    log_dir: Path,
    err_df: pd.DataFrame,
    out_path: Path,
    chunk_size: int = 50_000,
):
    """
    อ่าน access.log-* ทีละบรรทัด
    - parse field ต่าง ๆ
    - ตรวจว่า (ip, method, full_uri) อยู่ใน error events หรือไม่ → is_malicious
    - สะสมทีละ chunk แล้วเขียนลง Parquet แบบ append
    """
    # สร้าง key set ไว้ lookup เร็ว ๆ จาก error.log
    if err_df.empty:
        malicious_keys = set()
    else:
        malicious_keys = set(
            zip(err_df["ip"], err_df["method"], err_df["full_uri"])
        )
    print(f"Unique malicious keys: {len(malicious_keys)}")

    # ถ้ามีไฟล์เก่าอยู่ ลบก่อน
    if out_path.exists():
        out_path.unlink()

    writer = None
    total_rows = 0

    try:
        for path in sorted(log_dir.glob("access.log-*")):
            print(f"Streaming access log: {path}")
            buffer = []

            with path.open(errors="ignore") as f:
                for line in f:
                    m = re_access.search(line)
                    if not m:
                        continue

                    d = m.groupdict()
                    d["source_file"] = path.name

                    key = (d["ip"], d["method"], d["full_uri"])
                    d["is_malicious"] = 1 if key in malicious_keys else 0

                    buffer.append(d)

                    if len(buffer) >= chunk_size:
                        df_chunk = pd.DataFrame(buffer)
                        buffer.clear()

                        # แปลง type เบื้องต้น
                        df_chunk["ts"] = pd.to_datetime(df_chunk["ts"])
                        df_chunk["status"] = df_chunk["status"].astype(int)
                        df_chunk["body_bytes_sent"] = df_chunk["body_bytes_sent"].astype(int)
                        df_chunk["bytes_sent"] = df_chunk["bytes_sent"].astype(int)

                        table = pa.Table.from_pandas(df_chunk)

                        if writer is None:
                            writer = pq.ParquetWriter(out_path, table.schema)
                        writer.write_table(table)

                        total_rows += len(df_chunk)
                        print(f"  wrote chunk, total_rows={total_rows}")

            # flush ก้อนสุดท้ายของไฟล์
            if buffer:
                df_chunk = pd.DataFrame(buffer)
                buffer.clear()

                df_chunk["ts"] = pd.to_datetime(df_chunk["ts"])
                df_chunk["status"] = df_chunk["status"].astype(int)
                df_chunk["body_bytes_sent"] = df_chunk["body_bytes_sent"].astype(int)
                df_chunk["bytes_sent"] = df_chunk["bytes_sent"].astype(int)

                table = pa.Table.from_pandas(df_chunk)

                if writer is None:
                    writer = pq.ParquetWriter(out_path, table.schema)
                writer.write_table(table)

                total_rows += len(df_chunk)
                print(f"  wrote final chunk, total_rows={total_rows}")

    finally:
        if writer is not None:
            writer.close()

    print(f"Streaming completed → {out_path} (rows={total_rows})")


# ========== 4) main: สร้าง dataset ==========

def build_dataset():
    # 1) โหลด error events (ขนาดไม่ใหญ่)
    df_err = load_error_events(LOG_DIR)

    # 2) stream access + ใส่ label แล้วเขียนเป็น Parquet
    stream_access_with_labels(LOG_DIR, df_err, OUTPUT_DATASET)

    # 3) ทดสอบเปิดอ่านดูแค่ขนาด (ไม่ต้องโหลดหมดก็ได้)
    df_head = pd.read_parquet(OUTPUT_DATASET, engine="pyarrow", columns=["ts", "ip", "full_uri", "status", "is_malicious"]).head()
    print("Sample rows:")
    print(df_head)


if __name__ == "__main__":
    build_dataset()
