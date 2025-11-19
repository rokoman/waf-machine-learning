#!/usr/bin/env python3
"""
analyze_threats.py
วิเคราะห์ suspicious CSV แล้วสร้าง block suggestion list
"""

import pandas as pd
from datetime import datetime
import argparse
from pathlib import Path

HIGH_RISK_COUNTRIES = {"CN", "RU", "IR", "KP", "SY"}

def score_row(row):
    score = 0.0
    ml = float(row.get("ml_proba", 0.0))
    attack = str(row.get("attack_type", ""))
    modsec = str(row.get("modsec_rule_id", ""))
    ti = str(row.get("ti_label", "NONE"))
    cc = str(row.get("country_code", "")).upper()

    # ML Probability
    if ml >= 0.95:
        score += 2.0
    elif ml >= 0.90:
        score += 1.0

    # Attack types
    if any(a in attack for a in ["SQLi", "Traversal", "LFI", "RCE"]):
        score += 1.5
    elif any(a in attack for a in ["Sensitive", "PHP_Scan", "WP_Scan"]):
        score += 1.0

    # ModSecurity triggered
    if modsec and modsec.strip() not in ("", "0"):
        score += 1.0

    # Threat Intel
    if ti == "BOTH":
        score += 2.0
    elif ti in ("ABUSE", "TOR"):
        score += 1.2

    # Country risk
    if cc in HIGH_RISK_COUNTRIES:
        score += 1.0

    return score


def summarize(df):
    grouped = df.groupby("ip").agg(
        events=("ip", "count"),
        ml_avg=("ml_proba", "mean"),
        attack_types=("attack_type", lambda x: ",".join(sorted(set(x)))),
        modsec=("modsec_rule_id", lambda x: ",".join(sorted(set(str(v) for v in x if str(v) not in ["", "nan"])))),
        country=("country_code", lambda x: x.mode().iat[0] if len(x.mode()) else ""),
        ti=("ti_label", lambda x: x.mode().iat[0] if len(x.mode()) else "NONE"),
    ).reset_index()

    grouped["score"] = grouped["ip"].map(
        lambda ip: df[df.ip == ip].apply(score_row, axis=1).sum()
    )

    # Normalize final score by number of events a bit
    grouped["score"] = (grouped["score"] / grouped["events"]).round(3)

    # Build suggestion text
    def build_reason(r):
        reasons = []
        if r.score >= 4.0:
            reasons.append("PERMA-BLOCK")
        elif r.score >= 3.0:
            reasons.append("TEMP-BLOCK")
        if r.ti != "NONE":
            reasons.append(f"ThreatIntel:{r.ti}")
        if r.modsec:
            reasons.append("ModSec")
        if r.attack_types:
            reasons.append(r.attack_types)
        return ", ".join(reasons)

    grouped["reason"] = grouped.apply(build_reason, axis=1)
    return grouped[["ip","country","score","events","ti","reason"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True, help="path suspicious_v4_YYYY-MM-DD.csv")
    ap.add_argument("--output", help="output CSV for block recommendation")
    args = ap.parse_args()

    input_path = Path(args.input)
    df = pd.read_csv(input_path)

    summary = summarize(df)
    summary = summary.sort_values("score", ascending=False)

    if not args.output:
        date_tag = datetime.now().strftime("%Y%m%d")
        args.output = f"threat_blocklist_{date_tag}.csv"

    summary.to_csv(args.output, index=False)
    print(f"Saved {len(summary)} rows → {args.output}")
    print(summary.head(10))


if __name__ == "__main__":
    main()
