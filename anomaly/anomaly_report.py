#!/usr/bin/env python3
"""
anomaly_report.py

อ่าน anomaly_result.parquet แล้วสรุป "พฤติกรรมต่อ IP" ในรูปแบบ:
- JSON (machine-readable + มี summary ภาษาไทย)
- Text (อ่านง่ายสำหรับคน)

เพิ่ม:
- สามารถดึงข้อมูล meta จาก suspicious_v4 CSV:
  - country_code  → country
  - attack_type   → attack_types (list)
  - ti_label      → ti_labels (list)

usage example:

  python3 anomaly_report.py \
    --input anomaly_result.parquet \
    --suspicious ../suspicious_v4_2025-11-13.csv \
    --json anomaly_report.json \
    --text anomaly_report.txt \
    --only-anomaly-ip
"""

import argparse
import json
from datetime import datetime

import pandas as pd


def classify_ip_behavior(ip_df):
    """
    รับ DataFrame (กรองเฉพาะ IP เดียว) แล้วคืน dict:
      {
        "risk_level": "low/medium/high/critical",
        "behavior_label": "...",
        "reasons": [ ... ],
        "stats": { ... },
        "summary_th": "..."
      }
    """

    total_windows = len(ip_df)
    anomaly_windows = int(ip_df["is_anomaly"].sum()) if "is_anomaly" in ip_df.columns else 0
    max_score = float(ip_df["anomaly_score"].max()) if "anomaly_score" in ip_df.columns else 0.0

    max_req = int(ip_df["req_count"].max())
    avg_req = float(ip_df["req_count"].mean())

    max_uniq_uri = int(ip_df["uniq_uri"].max())
    max_err_ratio = float(ip_df["err_ratio"].max())

    max_avg_rt = float(ip_df["avg_rt"].max())
    max_max_rt = float(ip_df["max_rt"].max())

    max_ua_count = int(ip_df["ua_count"].max())
    ua_switch_windows = int(ip_df["ua_switch"].sum())
    ua_switch_ratio = ua_switch_windows / total_windows if total_windows > 0 else 0.0

    first_seen = ip_df["start_time"].min()
    last_seen = ip_df["end_time"].max()

    # --------------------------
    # Rule-based classification
    # --------------------------
    reasons = []
    behavior_label = "normal"
    risk_level = "low"

    # 1) ดูความรุนแรงโดยรวมจาก anomaly windows + score + req_count
    if anomaly_windows >= 10 or max_score >= 0.8 or max_req >= 2000:
        risk_level = "critical"
    elif anomaly_windows >= 5 or max_score >= 0.7 or max_req >= 1000:
        risk_level = "high"
    elif anomaly_windows >= 2 or max_score >= 0.6 or max_req >= 300:
        risk_level = "medium"
    else:
        risk_level = "low"

    # 2) จำแนก behavior
    # Aggressive scanner / attack bot
    if max_req >= 1000 or (anomaly_windows >= 5 and max_uniq_uri >= 100):
        behavior_label = "aggressive_scanner_or_attack_bot"
        reasons.append("จำนวน request ต่อ window สูงมาก (>=1000) หรือ anomaly หลาย window ร่วมกับ URI ที่หลากหลาย")

    # Content scraper / crawler
    elif max_uniq_uri >= 100 and max_err_ratio < 0.5:
        behavior_label = "content_scraper_or_crawler"
        reasons.append("มีจำนวน URI ไม่ซ้ำสูงมาก (>=100) แต่ error ratio ไม่ได้สูงมาก แสดงลักษณะคล้าย bot เก็บข้อมูล / crawler")

    # Bruteforce / enumeration / fuzzing
    elif max_err_ratio >= 0.7 and max_uniq_uri >= 50:
        behavior_label = "bruteforce_or_enum"
        reasons.append("สัดส่วน HTTP 4xx/5xx สูง (>=70%) และมี URI ไม่ซ้ำจำนวนมาก แสดงลักษณะสุ่มลอง path / fuzzing / brute force")

    # Slow / heavy requests
    elif max_avg_rt >= 2.0 or max_max_rt >= 10.0:
        behavior_label = "slow_or_heavy_requests"
        reasons.append("มีค่า average/max request_time สูงกว่าปกติ (>=2s หรือ >=10s) อาจเป็น heavy query หรือ slow attack")

    else:
        # default
        behavior_label = "normal_or_low_signal"
        reasons.append("ไม่มี pattern ที่ชัดเจนมากจากมุมมอง behavior-based anomaly")

    # 3) UA rotation / suspicious UA
    if ua_switch_ratio >= 0.3 or max_ua_count >= 3:
        reasons.append("พบการเปลี่ยน User-Agent ในหลาย window (ua_switch สูง หรือ ua_count >=3) มีแนวโน้มว่าเป็นสคริปต์ที่พยายามเลี่ยงการตรวจจับ")

    # 4) สรุปภาษาไทย
    summary_parts = []
    summary_parts.append(
        f"IP นี้ถูกตรวจพบใน {total_windows} time-window และมี {anomaly_windows} window ที่ถูกจัดว่าเป็น anomaly "
        f"(anomaly_score สูงสุด ~ {max_score:.3f})."
    )
    summary_parts.append(
        f"ใน window ที่รุนแรงที่สุด พบ req_count สูงสุด {max_req} ครั้ง, URI ไม่ซ้ำสูงสุด {max_uniq_uri} รายการ, "
        f"error ratio สูงสุด {max_err_ratio:.2f}, และค่า request_time สูงสุดเฉลี่ย {max_avg_rt:.2f}s (max {max_max_rt:.2f}s)."
    )
    summary_parts.append(
        f"มีการสลับ User-Agent ใน {ua_switch_windows} window (คิดเป็น {ua_switch_ratio:.2%} ของทั้งหมด, "
        f"UA ไม่ซ้ำสูงสุด {max_ua_count} แบบ)."
    )

    if behavior_label == "aggressive_scanner_or_attack_bot":
        summary_parts.append(
            "พฤติกรรมโดยรวมเข้าข่าย 'Aggressive Scanner / Attack Bot' คือยิง request จำนวนมากต่อช่วงเวลา "
            "และไล่เรียกหลาย URI เหมือนเครื่องมือสแกนช่องโหว่หรือ bot ที่วิ่งสำรวจระบบ."
        )
    elif behavior_label == "content_scraper_or_crawler":
        summary_parts.append(
            "พฤติกรรมเข้าข่าย 'Content Scraper / Crawler' คือไล่เก็บเนื้อหาหรือหน้าเว็บจำนวนมาก "
            "โดยไม่ทำให้ error code สูงผิดปกติ คล้าย bot ของ search engine หรือสคริปต์เก็บข้อมูล."
        )
    elif behavior_label == "bruteforce_or_enum":
        summary_parts.append(
            "พฤติกรรมเข้าข่าย 'Bruteforce / Enumeration' คือยิงไปยัง path/endpoint ที่หลากหลาย "
            "และส่วนใหญ่ได้ HTTP 4xx/5xx กลับมา แสดงถึงการลองผิดลองถูกหรือสุ่มเดา URL."
        )
    elif behavior_label == "slow_or_heavy_requests":
        summary_parts.append(
            "พฤติกรรมเข้าข่าย 'Slow / Heavy Requests' มี request_time ค่อนข้างสูง อาจเป็น query หนัก, "
            "report ขนาดใหญ่ หรือรูปแบบ slow attack ที่เน้นใช้ทรัพยากร."
        )
    else:
        summary_parts.append(
            "จากมุมมอง anomaly model พฤติกรรมของ IP นี้ยังไม่ชัดว่ารุนแรงมากนัก แต่อาจใช้เพื่อ monitoring ต่อเนื่อง "
            "หรือ cross-check ร่วมกับ log WAF / IDS."
        )

    if ua_switch_ratio >= 0.3 or max_ua_count >= 3:
        summary_parts.append(
            "นอกจากนี้ยังพบการเปลี่ยน User-Agent บ่อยครั้ง ซึ่งเป็นสัญญาณที่พบได้ใน bot/scraper "
            "ที่พยายามทำให้ request ดูคล้ายผู้ใช้จริงหลายรูปแบบ."
        )

    summary_text = " ".join(summary_parts)

    stats = {
        "total_windows": total_windows,
        "anomaly_windows": anomaly_windows,
        "max_anomaly_score": max_score,
        "max_req_count": max_req,
        "avg_req_count": avg_req,
        "max_uniq_uri": max_uniq_uri,
        "max_err_ratio": max_err_ratio,
        "max_avg_rt": max_avg_rt,
        "max_max_rt": max_max_rt,
        "max_ua_count": max_ua_count,
        "ua_switch_windows": ua_switch_windows,
        "ua_switch_ratio": ua_switch_ratio,
        "first_seen": None if pd.isna(first_seen) else first_seen.isoformat(),
        "last_seen": None if pd.isna(last_seen) else last_seen.isoformat(),
    }

    return {
        "risk_level": risk_level,
        "behavior_label": behavior_label,
        "reasons": reasons,
        "stats": stats,
        "summary_th": summary_text,
    }


def build_suspicious_meta(suspicious_path: str):
    """
    อ่าน suspicious_v4_*.csv แล้วสรุป meta ต่อ IP:
      meta[ip] = {
        "country": "TH",
        "attack_types": [...],
        "ti_labels": [...]
      }
    """
    df = pd.read_csv(suspicious_path)
    if "ip" not in df.columns:
        raise ValueError("Suspicious CSV must contain 'ip' column")

    cols = df.columns

    meta = {}
    for ip, grp in df.groupby("ip"):
        # country
        country = None
        if "country_code" in cols and not grp["country_code"].isna().all():
            try:
                country = grp["country_code"].mode().iat[0]
            except Exception:
                country = str(grp["country_code"].dropna().iloc[0])

        # attack_types
        attack_types = []
        if "attack_type" in cols:
            vals = [str(x) for x in grp["attack_type"].dropna().unique() if str(x).strip()]
            attack_types = sorted(vals)

        # ti_labels
        ti_labels = []
        if "ti_label" in cols:
            vals = [str(x) for x in grp["ti_label"].dropna().unique() if str(x).strip()]
            ti_labels = sorted(vals)

        meta[ip] = {
            "country": country,
            "attack_types": attack_types,
            "ti_labels": ti_labels,
        }

    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="anomaly_result.parquet",
                    help="anomaly_result.parquet จาก anomaly_detect.py")
    ap.add_argument("--suspicious", help="ไฟล์ suspicious_v4_*.csv สำหรับเติม meta (country/attack_type/ti_label)")
    ap.add_argument("--json", default="anomaly_report.json")
    ap.add_argument("--text", default="anomaly_report.txt")
    ap.add_argument("--only-anomaly-ip", action="store_true",
                    help="ถ้ากำหนด จะรายงานเฉพาะ IP ที่เคยมี is_anomaly=1")
    args = ap.parse_args()

    df = pd.read_parquet(args.input)

    if df.empty:
        print("No data in anomaly_result.parquet")
        return

    # โหลด suspicious meta ถ้ามีระบุไฟล์
    suspicious_meta = {}
    if args.suspicious:
        print(f"[INFO] Loading suspicious meta from {args.suspicious}")
        suspicious_meta = build_suspicious_meta(args.suspicious)
        print(f"[INFO] Suspicious meta IP count: {len(suspicious_meta)}")

    # ถ้าอยากรายงานเฉพาะ IP ที่เคยขึ้น anomaly
    if args.only_anomaly_ip and "is_anomaly" in df.columns:
        df_ip_list = df.groupby("ip")["is_anomaly"].sum()
        anomaly_ips = df_ip_list[df_ip_list > 0].index.tolist()
        df = df[df["ip"].isin(anomaly_ips)]
        print(f"[INFO] Filtered to IPs with anomaly only: {len(anomaly_ips)} IPs")

    ip_reports = {}
    for ip, ip_df in df.groupby("ip"):
        info = classify_ip_behavior(ip_df)

        # แนบ meta จาก suspicious_v4 เข้ามาด้วย (ถ้ามี)
        meta = suspicious_meta.get(ip, {})
        info["meta"] = meta

        # ถ้ามี meta เอาไปต่อท้าย summary ภาษาไทยสั้น ๆ
        extra_parts = []
        country = meta.get("country")
        if country:
            extra_parts.append(f"ประเทศที่พบจาก suspicious_v4 คือ {country}.")
        atk = meta.get("attack_types") or []
        if atk:
            extra_parts.append("จาก suspicious_v4 พบ attack_type ที่เกี่ยวข้อง เช่น " +
                               ", ".join(atk[:5]) + ("..." if len(atk) > 5 else "") + ".")
        ti = meta.get("ti_labels") or []
        if ti:
            extra_parts.append("Threat Intel (ti_label) จาก suspicious_v4: " +
                               ", ".join(ti[:5]) + ("..." if len(ti) > 5 else "") + ".")

        if extra_parts:
            info["summary_th"] += " " + " ".join(extra_parts)

        ip_reports[ip] = info

    report = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "total_ips": len(ip_reports),
        "ips": ip_reports,
    }

    # JSON output
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"[OK] JSON report saved → {args.json}")

    # Text output
    lines = []
    lines.append(f"Anomaly Behavior Report (generated_at={report['generated_at']}, total_ips={report['total_ips']})")
    lines.append("=" * 80)

    for ip, info in ip_reports.items():
        stats = info["stats"]
        meta = info.get("meta", {}) or {}

        lines.append(f"\nIP: {ip}")
        lines.append(f"  Risk Level     : {info['risk_level']}")
        lines.append(f"  Behavior Label : {info['behavior_label']}")

        country = meta.get("country") or "-"
        lines.append(f"  Country (TI)   : {country}")

        atk = meta.get("attack_types") or []
        ti = meta.get("ti_labels") or []

        if atk:
            lines.append(f"  Attack Types   : {', '.join(atk)}")
        else:
            lines.append("  Attack Types   : -")

        if ti:
            lines.append(f"  TI Labels      : {', '.join(ti)}")
        else:
            lines.append("  TI Labels      : -")

        lines.append(f"  First Seen     : {stats['first_seen']}")
        lines.append(f"  Last Seen      : {stats['last_seen']}")
        lines.append(f"  Total Windows  : {stats['total_windows']}")
        lines.append(f"  Anomaly Windows: {stats['anomaly_windows']}")
        lines.append(f"  Max Anom Score : {stats['max_anomaly_score']:.3f}")
        lines.append(f"  Max Req Count  : {stats['max_req_count']}")
        lines.append(f"  Max Uniq URI   : {stats['max_uniq_uri']}")
        lines.append(f"  Max Err Ratio  : {stats['max_err_ratio']:.2f}")
        lines.append(f"  Max Avg RT     : {stats['max_avg_rt']:.2f}s")
        lines.append(f"  Max Max RT     : {stats['max_max_rt']:.2f}s")
        lines.append(f"  UA Switch Win  : {stats['ua_switch_windows']} ({stats['ua_switch_ratio']:.2%})")
        lines.append("  Reasons:")
        for r in info["reasons"]:
            lines.append(f"    - {r}")
        lines.append("  Summary (TH):")
        lines.append(f"    {info['summary_th']}")
        lines.append("-" * 80)

    with open(args.text, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"[OK] Text report saved → {args.text}")


if __name__ == "__main__":
    main()
