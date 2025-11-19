#!/usr/bin/env python3
import pandas as pd
import json
import argparse
import sqlite3
from datetime import datetime, timedelta

DB_FILE = "smartban_state.db"


# ---------------------- Config & DB ---------------------- #

def load_config(cfg_file: str):
    with open(cfg_file) as f:
        return json.load(f)


def get_db():
    conn = sqlite3.connect(DB_FILE)
    # ตารางหลัก เก็บ state การแบน
    conn.execute("""
        CREATE TABLE IF NOT EXISTS banned_ips (
            ip TEXT PRIMARY KEY,
            first_seen TEXT,
            last_seen TEXT,
            smart_score REAL,
            ban_level TEXT,
            expires_at TEXT,
            src TEXT
        )
    """)
    # ตารางสำหรับ summary การตัดสินใจล่าสุด
    conn.execute("""
        CREATE TABLE IF NOT EXISTS smartban_decisions (
            ip TEXT PRIMARY KEY,
            country TEXT,
            smart_score REAL,
            decision TEXT,
            expires_at TEXT,
            updated_at TEXT
        )
    """)
    return conn


def now_utc():
    return datetime.utcnow()


def apply_decay(score: float, days: int, decay_per_day: float) -> float:
    """ลดคะแนนตามจำนวนวัน (ถ้ามีข้อมูลเดิม)"""
    return max(score - days * decay_per_day, 0.0)


# ---------------------- Scoring Logic ---------------------- #

def decide_action(score: float, cfg: dict) -> str:
    """
    ใช้ cfg['threshold']:
      - ban
      - limit
      - monitor
    """
    t = cfg["threshold"]
    if score >= t["ban"]:
        return "BAN"
    elif score >= t["limit"]:
        return "LIMIT"
    elif score >= t["monitor"]:
        return "MONITOR"
    return "ALLOW"


def calc_expiry(action: str, cfg: dict):
    """
    ใช้ cfg['actions']:
      - ban: { ban_days }
      - limit: { ban_hours }
      - monitor: { ban_hours (optional) }
    """
    actions = cfg.get("actions", {})
    if action == "BAN":
        days = actions.get("ban", {}).get("ban_days", 30)
        return timedelta(days=days)
    elif action == "LIMIT":
        hours = actions.get("limit", {}).get("ban_hours", 24)
        return timedelta(hours=hours)
    elif action == "MONITOR":
        hours = actions.get("monitor", {}).get("ban_hours", 0)
        return timedelta(hours=hours)
    return None


# ---------------------- Main ---------------------- #

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True,
                        help="suspicious_*.csv")
    parser.add_argument("--config", default="smart_config.json",
                        help="smart_config.json path")
    parser.add_argument("--output", default="smartban_decision.csv",
                        help="output CSV")
    args = parser.parse_args()

    cfg = load_config(args.config)
    df = pd.read_csv(args.input)

    # ต้องมี column: ip, ml_proba, attack_type, country_code, ti_label
    grouped = df.groupby("ip").agg(
        events=("ip", "count"),
        ml_avg=("ml_proba", "mean"),
        attack_types=("attack_type", lambda x: ",".join(sorted(set(x)))),
        country=("country_code", lambda x: x.mode().iat[0] if not x.mode().empty else ""),
        ti=("ti_label", lambda x: x.mode().iat[0] if not x.mode().empty else "NONE"),
    ).reset_index()

    conn = get_db()
    cur = conn.cursor()

    results = []
    decay_per_day = cfg.get("score_decay_per_day", 0.5)
    now_iso = now_utc().isoformat()

    for _, row in grouped.iterrows():
        ip = row["ip"]
        ml = float(row["ml_avg"])
        events = int(row["events"])
        atk = str(row["attack_types"]).lower()
        ti = str(row["ti"])
        country = str(row["country"])

        # ---------- Base Score ---------- #
        score = 0.0

        # ML probability
        if ml >= cfg["ml_score"]["high"]:
            score += 3.0
        elif ml >= cfg["ml_score"]["mid"]:
            score += 2.0
        elif ml >= cfg["ml_score"]["low"]:
            score += 1.0

        # Attack pattern
        if any(x in atk for x in ["sqli", "traversal", "lfi", "rce"]):
            score += cfg["attack_score"]["critical"]
        elif any(x in atk for x in ["php", "wp", "sensitive"]):
            score += cfg["attack_score"]["medium"]

        # Threat intel
        score += cfg["ti_score"].get(ti, 0.0)

        # Frequency
        if events >= cfg["frequency"]["high"]:
            score += 2.0
        elif events >= cfg["frequency"]["mid"]:
            score += 1.0

        # ---------- Previous state / decay ---------- #
        cur.execute(
            "SELECT first_seen, last_seen, smart_score, ban_level, expires_at FROM banned_ips WHERE ip=?",
            (ip,)
        )
        prev = cur.fetchone()
        if prev:
            prev_first_seen, prev_last_seen, prev_score, prev_level, prev_expires = prev
            first_seen = prev_first_seen or now_iso

            if prev_expires:
                try:
                    exp_dt = datetime.fromisoformat(prev_expires)
                    diff_days = abs((now_utc() - exp_dt).days)
                except ValueError:
                    diff_days = 0
            else:
                diff_days = 0

            score = apply_decay(score, diff_days, decay_per_day)
        else:
            first_seen = now_iso

        # ---------- Decide action & expiry ---------- #
        action = decide_action(score, cfg)
        expiry_delta = calc_expiry(action, cfg)
        expires_at = (now_utc() + expiry_delta).isoformat() if expiry_delta else None

        # เก็บ result สำหรับ export CSV
        results.append([ip, country, round(score, 3), action, expires_at])

        # ---------- Update banned_ips (เฉพาะ BAN/LIMIT/MONITOR) ---------- #
        if action in ("BAN", "LIMIT", "MONITOR"):
            cur.execute(
                """
                INSERT OR REPLACE INTO banned_ips
                (ip, first_seen, last_seen, smart_score, ban_level, expires_at, src)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ip,
                    first_seen,
                    now_utc().isoformat(),
                    float(score),
                    action,
                    expires_at,
                    "ML+TI+BEHAVIOR",
                ),
            )

        # ---------- Update smartban_decisions (ทุกราย) ---------- #
        cur.execute(
            """
            INSERT OR REPLACE INTO smartban_decisions
            (ip, country, smart_score, decision, expires_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                country,
                float(score),
                action,
                expires_at,
                now_iso,
            ),
        )

    conn.commit()
    conn.close()

    out = pd.DataFrame(
        results,
        columns=["ip", "country", "smart_score", "decision", "expires_at"]
    )
    out.to_csv(args.output, index=False)
    print(f"Saved: {args.output}")
    print(out.sort_values("smart_score", ascending=False).head(10))


if __name__ == "__main__":
    main()
