### test parser error.log

```code
python3 test_error_parser.py 
=== Testing file: logs/error.log-2025-11-13 ===
MATCH: {'ts': '2025/11/12 03:14:09', 'rule_id': '930110', 'msg': 'Path Traversal Attack (/../) or (/.../)', 'severity': 2, 'uri': '/.../7013-2022-03-03-08-26-16.html...', 'ip': '216.73.216.214', 'method': 'GET', 'full_uri': '/.../7013-2022-03-03-08-26-16.html...'}
MATCH: {'ts': '2025/11/12 03:24:15', 'rule_id': '930130', 'msg': 'Restricted File Access Attempt', 'severity': 2, 'uri': '/phpinfo.php', 'ip': '157.230.45.162', 'method': 'GET', 'full_uri': '/phpinfo.php'}
MATCH: {'ts': '2025/11/12 03:24:18', 'rule_id': '930130', 'msg': 'Restricted File Access Attempt', 'severity': 2, 'uri': '/internal/phpinfo.php', 'ip': '157.230.45.162', 'method': 'GET', 'full_uri': '/internal/phpinfo.php'}
Total matched in preview: 3
```

### เช็คว่าไฟล์ Parquet มีข้อมูลจริงไหม

```code
python3 - << 'EOF'
import pandas as pd

df = pd.read_parquet("waf_dataset.parquet", engine="pyarrow")

print("Total rows:", len(df))
print("\nColumns:", df.columns.tolist())
print("\nSample:")
print(df.head())
EOF

Total rows: 927495

Columns: ['ts', 'request_time', 'ip', 'remote_user', 'host', 'method', 'scheme', 'full_uri', 'proto', 'status', 'referer', 'ua', 'body_bytes_sent', 'bytes_sent', 'limit_req_status', 'upstream_cache_status', 'xff', 'x_real_ip', 'country_code', 'country_name', 'source_file', 'is_malicious']

Sample:
                         ts request_time              ip  ...    country_name            source_file is_malicious
0 2025-11-12 02:00:02+07:00        0.000  104.197.30.241  ...   United States  access.log-2025-11-13            0
1 2025-11-12 02:00:02+07:00        0.209      87.124.9.5  ...        Thailand  access.log-2025-11-13            0
2 2025-11-12 02:00:05+07:00        0.207      87.124.9.5  ...        Thailand  access.log-2025-11-13            0
3 2025-11-12 02:00:05+07:00        2.048     74.7.227.68  ...  United Kingdom  access.log-2025-11-13            0
4 2025-11-12 02:00:06+07:00        2.499  104.197.30.241  ...   United States  access.log-2025-11-13            0

[5 rows x 22 columns]
```


## ตรวจสอบสัดส่วน benign vs malicious

```code
python3 - << 'EOF'
import pandas as pd

df = pd.read_parquet("waf_dataset.parquet", engine="pyarrow")
print(df["is_malicious"].value_counts())
EOF


output:
0    712055
1    215440
Name: count, dtype: int64
```


### เริ่มเทรนโมเดล ต่อด้วยไฟล์ train_model.py
```code
Loading dataset from waf_dataset.parquet ...
Total rows: 927495
Columns: ['ts', 'request_time', 'ip', 'remote_user', 'host', 'method', 'scheme', 'full_uri', 'proto', 'status', 'referer', 'ua', 'body_bytes_sent', 'bytes_sent', 'limit_req_status', 'upstream_cache_status', 'xff', 'x_real_ip', 'country_code', 'country_name', 'source_file', 'is_malicious']
is_malicious
0               712055
1               215440
Name: count, dtype: int64

Training RandomForestClassifier ...

Evaluating ...

Classification report:
              precision    recall  f1-score   support

           0     0.9873    0.9764    0.9818    142411
           1     0.9246    0.9586    0.9413     43088

    accuracy                         0.9722    185499
   macro avg     0.9560    0.9675    0.9616    185499
weighted avg     0.9728    0.9722    0.9724    185499

Confusion matrix:
[[139043   3368]
 [  1784  41304]]

Saved model to waf_model.pkl
```

### Test predict
```code
python3 predict.py
Loaded model from waf_model.pkl
Feature columns: ['status', 'bytes_sent', 'body_bytes_sent', 'request_time']

=== Prediction from CLI args ===
Input features: {'status': 200, 'bytes_sent': 0, 'body_bytes_sent': 0, 'request_time': 0.0}
Predicted label: 0 (0=benign, 1=malicious)
Malicious probability: 0.0000

=== Prediction on first 10 rows from dataset ===
                         ts              ip  ... ml_pred  ml_proba
0 2025-11-12 02:00:02+07:00  104.197.30.241  ...       0  0.000923
1 2025-11-12 02:00:02+07:00      87.124.9.5  ...       0  0.000000
2 2025-11-12 02:00:05+07:00      87.124.9.5  ...       0  0.000000
3 2025-11-12 02:00:05+07:00     74.7.227.68  ...       0  0.000000
4 2025-11-12 02:00:06+07:00  104.197.30.241  ...       0  0.000000
5 2025-11-12 02:00:06+07:00    52.255.111.2  ...       0  0.050000
6 2025-11-12 02:00:06+07:00   66.249.65.200  ...       0  0.000000
7 2025-11-12 02:00:06+07:00   18.138.13.230  ...       0  0.166099
8 2025-11-12 02:00:07+07:00     74.7.227.68  ...       0  0.000000
9 2025-11-12 02:00:08+07:00   66.249.65.199  ...       0  0.000000

[10 rows x 9 columns]
```

## Test predict access log file
```code 
python3 predict_access_log.py \
  --log-file logs/access.log-2025-11-13 \
  --output suspicious_2025-11-13.csv \
  --threshold 0.7
Loaded model from waf_model.pkl
Feature columns: ['status', 'bytes_sent', 'body_bytes_sent', 'request_time']
Scanning access log: logs/access.log-2025-11-13
  processed=50,000  suspicious=116
  processed=100,000  suspicious=131
  processed=150,000  suspicious=143
  processed=200,000  suspicious=158
  processed=250,000  suspicious=195
  processed=300,000  suspicious=211
  processed=350,000  suspicious=223
  processed=400,000  suspicious=2,546
  processed=450,000  suspicious=10,438
  processed=500,000  suspicious=17,902
  processed=550,000  suspicious=26,003
  processed=600,000  suspicious=34,379
  processed=650,000  suspicious=42,220
  processed=700,000  suspicious=51,111
  processed=750,000  suspicious=80,398
  processed=800,000  suspicious=111,038
  processed=850,000  suspicious=151,965
  processed=900,000  suspicious=192,483
  processed=927,495  suspicious=215,077 (final)
Saved suspicious requests to suspicious_2025-11-13.csv (rows=215077)
```

### เช็คผลลัพธ์แบบเร็ว
```code
python3 - << 'EOF'
import pandas as pd
df = pd.read_csv("suspicious_2025-11-13.csv")
print("Suspicious rows:", len(df))
print(df.head())
EOF
Suspicious rows: 215077
                          ts              ip  ... body_bytes_sent  ml_proba
0  2025-11-12T02:01:01+07:00   66.249.73.195  ...             274  0.973270
1  2025-11-12T02:04:55+07:00  216.73.216.214  ...           32744  0.790000
2  2025-11-12T02:10:34+07:00   213.188.68.95  ...             194  0.777123
3  2025-11-12T02:26:15+07:00   66.249.65.200  ...             280  0.939964
4  2025-11-12T02:26:54+07:00  216.73.216.214  ...           28011  0.755000

[5 rows x 8 columns]
```

### Top 10 IP ที่โดน flag บ่อยสุด
```code
python3 - << 'EOF'
import pandas as pd

df = pd.read_csv("suspicious_2025-11-13.csv")

print("Top 10 IP ที่โดน flag บ่อยสุด:")
print(df["ip"].value_counts().head(10))
EOF

Top 10 IP ที่โดน flag บ่อยสุด:
ip
45.80.184.7        214522
87.124.9.5            149
157.230.45.162         64
182.253.54.98          61
103.86.49.88           60
23.184.48.137          25
139.59.96.209          17
66.249.65.199          12
216.73.216.214         11
103.189.207.156        11
Name: count, dtype: int64
```

### Top 10 URI ที่โดน flag บ่อยสุด:
```code
python3 - << 'EOF'
import pandas as pd

df = pd.read_csv("suspicious_2025-11-13.csv")

print("Top 10 URI ที่โดน flag บ่อยสุด:")
print(df["full_uri"].value_counts().head(10))
EOF

Top 10 URI ที่โดน flag บ่อยสุด:
full_uri
/administrator/index.php                                                        3097
/index.php                                                                      3069
/index.php/component/tags/                                                      1921
/index.php?option=com_ampz&task=storeShareCount                                 1276
/index.php/content_page/search.html                                             1230
/index.php/component/mailto/?task=send                                          1200
administrator/                                                                  1184
/menu-listing-layout/menuitems                                                  1156
/index.php/news-and-announce-all/news-all/category/121-minister-sudawan.html    1135
/administrator/components/com_installer/access.xml                              1112
Name: count, dtype: int64
```

### Analyzer
```code
python3 analyze_threats.py \
  --input suspicious_v4_2025-11-13.csv \
  --output threat_blocklist_2025-11-13.csv
```

### เกณฑ์ให้คะแนน (Scoring Model)
```
| เงื่อนไข                                         | คะแนน |
| ------------------------------------------------ | ----- |
| `ml_proba >= 0.95`                               | +2.0  |
| `ml_proba >= 0.90`                               | +1.0  |
| attack_type SQLi/LFI/RCE                         | +1.5  |
| attack_type Sensitive_File/PHP_Scan/WP_Scan      | +1.0  |
| ModSecurity triggered (modsec_rule_id not empty) | +1.0  |
| ti_label = ABUSE                                 | +1.2  |
| ti_label = TOR                                   | +1.2  |
| ti_label = BOTH                                  | +2.0  |
| จำนวนเหตุการณ์มากกว่า 10 ครั้ง                   | +1.0  |
| มากกว่า 50 ครั้ง                                 | +2.0  |
| Country high risk (CN/RU/IR/KP/SY)               | +1.0  |


จากคะแนนรวม → จัดระดับเป็น

| Score Range | Decision                                |
| ----------- | --------------------------------------- |
| ≥ 4.0       | 🔥 แนะนำบล็อคถาวร (PERMA-BLOCK)         |
| >= 3.0      | ⚠ บล็อคชั่วคราว (TEMP BAN / RATE LIMIT) |
| < 3.0       | 👀 เฝ้าระวัง                            |


IP ควรบล็อคหรือไม่?
| Score      | การแนะนำ                              |
| ---------- | ------------------------------------- |
| ≥ 4.0      | Block ถาวร (Firewall / WAF Denylist)  |
| 3.0 – 3.99 | Block ชั่วคราว + Captcha / Rate Limit |
| 2.0 – 2.99 | เฝ้าระวัง (Alert SOC / SIEM)          |
| < 2.0      | อาจปล่อยผ่าน แต่ monitor              |

```


### IPSET & IPTABLES
```
chmod +x ipset_update.sh
./ipset_update.sh threat_blocklist_2025-11-13.csv
ipset list waf_blocklist

# ปรับ threshold 
BLOCK_SCORE=3.5 ./ipset_update.sh threat_blocklist_2025-11-13.csv

## iptables
iptables -I INPUT -m set --match-set waf_blocklist src -j DROP

## cron
0 2 * * * /usr/local/bin/ipset_update.sh /data/threat_blocklist_latest.csv >> /var/log/ipset_update.log
```





## แนวคิด WAF Smart Auto Ban (v1)
```
ระบบบล็อค IP อัตโนมัติ ที่อิงคะแนนความเสี่ยงจาก 3 แหล่ง:

| แหล่งข้อมูล          | ยกตัวอย่าง                              |
| -------------------- | --------------------------------------- |
| AI ML Score          | `ml_proba >= 0.90`                      |
| Threat Intel         | `ti_label = ABUSE / TOR / BOTH`         |
| Frequency / Behavior | จำนวนเหตุการณ์จาก IP เดียวกันสูงผิดปกติ |


สูตรคะแนน SmartBan Score
smart_score = base(ai_score) + threat_score + frequency_score

| เงื่อนไข                               | คะแนน |
| -------------------------------------- | ----- |
| **ML Score** >= 0.98                   | +3.0  |
| ML Score >= 0.95                       | +2.0  |
| ML Score >= 0.90                       | +1.0  |
| Threat Intel: BOTH                     | +3.0  |
| Threat Intel: ABUSE หรือ TOR           | +2.0  |
| Attack Type SQLi/LFI/RCE               | +1.5  |
| Attack Type Sensitive/PHP Scan/WP Scan | +1.0  |
| จำนวนเหตุการณ์ >= 20                   | +1.0  |
| จำนวนเหตุการณ์ >= 100                  | +2.0  |

Policy ตัดสินใจ Auto BAN

| Smart Score | Action                           |
| ----------- | -------------------------------- |
| >= **6.0**  | 🔥 Block ทันที (ipset permanent) |
| 4.0 – 5.9   | ⚠ Rate Limit / Captcha           |
| 3.0 – 3.9   | 👀 Monitor, alert SOC            |
| < 3.0       | Allow, but record evidence       |


```

### แนวคิด SmartBan v6 – Expiring & Decay Score
```
| ฟีเจอร์                    | อธิบาย                                                           |
| -------------------------- | ---------------------------------------------------------------- |
| ⏳ Expiring Ban             | บล็อก IP ตามระยะเวลา (1h, 6h, 24h, 7d, 30d)                      |
| 📉 Score Decay / Aging     | ลดคะแนนความเสี่ยงลงเมื่อเวลาผ่านไป หากไม่มี incident ใหม่        |
| 🔄 Auto Refresh Ban        | ถ้าพบการโจมตีใหม่ระหว่างที่โดนบล็อกอยู่ จะขยายเวลาบล็อกอัตโนมัติ |
| 🧪 Evidence Cooling Period | ถ้าไม่มีความผิดซ้ำ ปล่อยกลับเข้าสู่สถานะ Monitor                 |

Policy การปรับระดับโทษ
| Smart Score | Action                 | Ban Duration |
| ----------- | ---------------------- | ------------ |
| ≥ 8.0       | 🚫 BAN-CRITICAL        | 30 days      |
| 6.0 – 7.9   | 🔥 BAN-HIGH            | 7 days       |
| 4.0 – 5.9   | ⚠ LIMIT (Captcha/Rate) | 24 hours     |
| 3.0 – 3.9   | 👀 MONITOR             | none         |
| < 3.0       | Allow                  | none         |


```

## โครงสร้างไฟล์ Expiring Ban Database
```
ตัวอย่างไฟล์: smartban_state.db (SQLite)

ตาราง: banned_ips

| field       | type                        |
| ----------- | --------------------------- |
| ip          | TEXT PRIMARY KEY            |
| first_seen  | DATETIME                    |
| last_seen   | DATETIME                    |
| smart_score | REAL                        |
| ban_level   | TEXT                        |
| expires_at  | DATETIME                    |
| src         | TEXT (ML/MODSEC/THREAT/MIX) |

```

## วิธีใช้
```
cd smartban
python3 smartban_analyze.py --input ../suspicious_v4_2025-11-13.csv --output smartban_decision.csv

./smartban_update_ipset.sh smartban_decision.csv

ipset list waf_smartban

column -t -s, smartban_decision.csv | head
sqlite3 smartban_state.db "SELECT ip, smart_score, ban_level, expires_at FROM banned_ips LIMIT 10;"
sqlite3 smartban_state.db ".schema banned_ips"

grep -c "BAN" smartban_decision.csv
grep -c "ESCALATE" smartban_decision.csv
grep -c "WATCH" smartban_decision.csv

# ดู Top IP เสี่ยงสูงสุด
sqlite3 smartban_state.db "SELECT ip, country, smart_score, decision, expires_at FROM smartban_decisions ORDER BY smart_score DESC LIMIT 20;"

# ดูเฉพาะ IP ที่ต้อง BAN
sqlite3 smartban_state.db "SELECT ip, country, smart_score, expires_at FROM smartban_decisions WHERE decision='BAN' ORDER BY smart_score DESC;"

# ดู MONITOR ทั้งหมด
sqlite3 smartban_state.db "SELECT ip, country, smart_score FROM smartban_decisions WHERE decision='MONITOR' ORDER BY smart_score DESC LIMIT 50;"

# ดูประวัติใน banned_ips
sqlite3 smartban_state.db "SELECT ip, first_seen, last_seen, smart_score, ban_level, expires_at FROM banned_ips ORDER BY last_seen DESC LIMIT 20;"

# iptables
iptables -I INPUT -m set --match-set waf_smartban src -j DROP

# cron
*/5 * * * * /usr/bin/bash /opt/smartban/smartban_update_ipset.sh --cleanup


```