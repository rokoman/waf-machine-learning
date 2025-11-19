#!/usr/bin/env bash
# ==========================================================
# SmartBan → ipset updater (BAN + LIMIT, auto-unban by timeout)
# ใช้ SQLite: smartban_state.db → smartban_decisions
# ==========================================================

DB_FILE="smartban_state.db"

IPSET_BAN="smartban_ban"
IPSET_LIMIT="smartban_limit"

# LIMIT ที่ไม่มี expires_at ให้ timeout เริ่มต้น (4 ชั่วโมง)
LIMIT_DEFAULT_TIMEOUT_SEC=$((4 * 3600))

# ==========================================================
# ตรวจสอบ environment
# ==========================================================
if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "ERROR: sqlite3 not found. Please install sqlite3." >&2
    exit 1
fi

if ! command -v ipset >/dev/null 2>&1; then
    echo "ERROR: ipset not found. Please install ipset." >&2
    exit 1
fi

if [ ! -f "$DB_FILE" ]; then
    echo "ERROR: DB file '$DB_FILE' not found in $(pwd)" >&2
    exit 1
fi

# ==========================================================
# สร้าง ipset ถ้ายังไม่มี
# ใช้ timeout 0 เป็นค่า default (entry แต่ละตัวสามารถ override timeout เองได้)
# ==========================================================
if ! ipset list "$IPSET_BAN" >/dev/null 2>&1; then
    echo "[INFO] Creating ipset: $IPSET_BAN"
    ipset create "$IPSET_BAN" hash:ip timeout 0 -exist
fi

if ! ipset list "$IPSET_LIMIT" >/dev/null 2>&1; then
    echo "[INFO] Creating ipset: $IPSET_LIMIT"
    ipset create "$IPSET_LIMIT" hash:ip timeout 0 -exist
fi

NOW_EPOCH=$(date +%s)

# ==========================================================
# ดึง IP+decision จาก SQLite
# ==========================================================
SQL="
SELECT ip, expires_at, smart_score, decision
FROM smartban_decisions
WHERE decision IN ('BAN','LIMIT');
"

echo "[INFO] Loading BAN/LIMIT decisions from $DB_FILE ..."

sqlite3 -csv "$DB_FILE" "$SQL" | while IFS=',' read -r ip expires_at smart_score decision; do
    [ -z "$ip" ] && continue

    # เตรียม TIMEOUT_SEC
    TIMEOUT_SEC=0

    if [ -n "$expires_at" ] && [ "$expires_at" != "None" ]; then
        EXP_EPOCH=$(date -d "$expires_at" +%s 2>/dev/null)
        if [ -z "$EXP_EPOCH" ]; then
            # รองรับกรณีมี microseconds เช่น 2025-11-18T14:30:40.690869
            EXP_CUT=$(echo "$expires_at" | cut -d'.' -f1)
            EXP_EPOCH=$(date -d "$EXP_CUT" +%s 2>/dev/null)
        fi

        if [ -n "$EXP_EPOCH" ]; then
            if [ "$EXP_EPOCH" -le "$NOW_EPOCH" ]; then
                echo "[SKIP-EXPIRED] $ip (score=$smart_score, decision=$decision)"
                # ไม่ add/refresh → ให้ ipset ปล่อย timeout/ลบเอนทรีเดิมไปเอง
                continue
            fi
            TIMEOUT_SEC=$((EXP_EPOCH - NOW_EPOCH))
        fi
    fi

    # ถ้าเป็น LIMIT แต่ไม่มี expires_at → ใช้ default timeout
    if [ "$decision" = "LIMIT" ] && [ "$TIMEOUT_SEC" -le 0 ]; then
        TIMEOUT_SEC=$LIMIT_DEFAULT_TIMEOUT_SEC
    fi

    case "$decision" in
        BAN)
            if [ "$TIMEOUT_SEC" -gt 0 ]; then
                ipset add "$IPSET_BAN" "$ip" timeout "$TIMEOUT_SEC" -exist
                echo "[BAN]    $ip  timeout=${TIMEOUT_SEC}s  score=$smart_score"
            else
                ipset add "$IPSET_BAN" "$ip" -exist
                echo "[BAN]    $ip  permanent  score=$smart_score"
            fi
            ;;
        LIMIT)
            if [ "$TIMEOUT_SEC" -gt 0 ]; then
                ipset add "$IPSET_LIMIT" "$ip" timeout "$TIMEOUT_SEC" -exist
                echo "[LIMIT]  $ip  timeout=${TIMEOUT_SEC}s  score=$smart_score"
            else
                ipset add "$IPSET_LIMIT" "$ip" -exist
                echo "[LIMIT]  $ip  permanent  score=$smart_score"
            fi
            ;;
        *)
            # shouldn't happen (filter ไว้แล้วใน SQL)
            ;;
    esac

done

echo "[DONE] ipset updated: $IPSET_BAN, $IPSET_LIMIT"
