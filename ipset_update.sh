#!/usr/bin/env bash
#
# ipset_update_v5.sh
# นำ IP จาก threat_blocklist.csv ใส่เข้า ipset เพื่อบล็อค
#

BLOCK_SCORE="${BLOCK_SCORE:-4.0}"
CSV_FILE="$1"

if [[ -z "$CSV_FILE" || ! -f "$CSV_FILE" ]]; then
    echo "Usage: $0 <threat_blocklist.csv>"
    exit 1
fi

IPSET_NAME="waf_blocklist"

echo "[INFO] Using CSV: $CSV_FILE"
echo "[INFO] Block threshold score: $BLOCK_SCORE"

# ตรวจว่ามี ipset นี้หรือยัง ถ้าไม่สร้างใหม่
if ! ipset list "$IPSET_NAME" &>/dev/null; then
    echo "[INFO] Creating ipset: $IPSET_NAME"
    ipset create "$IPSET_NAME" hash:ip timeout 0 -exist
fi

# Import IP
COUNT=0

while IFS=',' read -r ip country score events ti reason; do
    # ข้าม header
    if [[ "$ip" == "ip" ]]; then
        continue
    fi

    # เอาเฉพาะค่า score เป็นตัวเลข
    score_num=$(printf "%.2f" "$score" 2>/dev/null)

    # เปรียบเทียบคะแนน
    awk -v s="$score_num" -v t="$BLOCK_SCORE" 'BEGIN{exit !(s>=t)}'
    if [[ $? -eq 0 ]]; then
        if ipset test "$IPSET_NAME" "$ip" &>/dev/null; then
            echo "[SKIP] Already blocked: $ip (score $score_num)"
        else
            ipset add "$IPSET_NAME" "$ip" -exist
            echo "[BLOCK] $ip (score $score_num, reason=$reason)"
            ((COUNT++))
        fi
    fi

done < "$CSV_FILE"

echo "[DONE] Total added to ipset: $COUNT"
echo "[INFO] ipset name: $IPSET_NAME"
