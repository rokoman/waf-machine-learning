## คำสั่งในการใช้งาน
---

#### ใช้งานผ่าน venv (Python Virtual Environment)
```bash
# รันเฉพาะครั้งแรก
python3 -m venv venv

# เรียกเข้าใช้งานทุกครั้ง
source venv/bin/activate

# เวลาจะออกจาก venv
deactivate

# upgrade pip
pip install --upgrade pip

# ติดตั้งครั้งแรก
pip install -r requirements.txt

# กรณีมีใช้ library ใหม่ เช่น scikit-learn ฯลฯ แล้วต้องการใส่ไว้ใน requirements.txt
pip freeze > requirements.txt

# การรันไฟล์ python ทดสอบ
# เนื่องจากไฟล์มีการกำหนดโหมด execute ไว้แล้ว และมีประกาศ env
./test.py   # ถ้ารันไม่ได้ให้ใส่ python / python3 นำหน้า 
python3 test.py
```

#### ทดลองแยก field category ออกมาดู
```bash
python3 parser_category_error.py

### Output ###
Found 'logs' directory at: /home/rokoman/Workspaces/waf-machine-learning/logs
All files in 'logs' folder: ['error.log-2025-11-13', 'access.log-2025-11-13']

✅ พบไฟล์เป้าหมายจำนวน 1 ไฟล์: ['./logs/error.log-2025-11-13']
------------------------------------------------------------------------------------------
Reading: ./logs/error.log-2025-11-13...
   -> อ่านไป 71910 บรรทัด
------------------------------------------------------------------------------------------
Debug Info: อ่านทั้งหมด 71910 บรรทัด, พบ Pattern 68773 จุด
------------------------------------------------------------------------------------------
สรุปผล: พบข้อความ [msg] ที่ไม่ซ้ำกันจำนวน 36 รายการ
------------------------------------------------------------------------------------------
Detects MSSQL code execution and information gathering attempts
Detects MySQL and PostgreSQL stored procedure/function injections
Detects MySQL charset switch and MSSQL DoS attempts
Detects Postgres pg_sleep injection, waitfor delay attacks and database shutdown attempts
Detects SQL benchmark and sleep injection attempts including conditional queries
Detects blind sqli tests using sleep() or benchmark()
Detects concatenated basic SQL injection and SQLLFI attempts
Detects conditional SQL injection attempts
Finds basic MongoDB SQL injection attempts
HTTP Header Injection Attack via payload (CR/LF detected)
Javascript method detected
NoScript XSS InjectionChecker: Attribute Injection
NoScript XSS InjectionChecker: HTML Injection
OS File Access Attempt
PCRE match limits were exceeded. error flagged: TX:MSC_PCRE_LIMITS_EXCEEDED
PHP Injection Attack: High-Risk PHP Function Call Found
PHP Injection Attack: PHP Open Tag Found
PHP Injection Attack: Serialized Object Injection
PHP Injection Attack: Variable Access Found
Path Traversal Attack (/../) or (/.../)
Possible Remote File Inclusion (RFI) Attack: URL Parameter using IP Address
Remote Command Execution: Direct Unix Command Execution
Remote Command Execution: Java process spawn (CVE-2017-9805)
Remote Command Execution: Java serialization (CVE-2015-4852)
Remote Command Execution: Suspicious Java class detected
Remote Command Execution: Unix Command Injection (2-3 chars)
Remote Command Execution: Unix Command Injection (command without evasion)

```
<br>

#### เริ่มทดสอบการทำ Machine learning กับ nginx log 
> <br>
> 
> nginx log : 
>  - access.log
>  - error.log (Compile nginx with modsecurity + owasp core rule set)
> <br>

<br>

### สร้างไฟล์ Dataset
```bash
# สร้างไฟล์ waf_dataset.parguet 
# Parser log  มาวิเคราะห์ โดยใช้ error.log เทียบกับ access.log
# และทำ label: is_malicious เมื่อพบเหตุการณ์
python3 dataset.py

### Output ###
Parsing error log: logs/error.log-2025-11-13
Total error events: 64148
Unique malicious keys: 10039
Streaming access log: logs/access.log-2025-11-13
  wrote chunk, total_rows=50000
  wrote chunk, total_rows=850000
  wrote chunk, total_rows=900000
  wrote final chunk, total_rows=927495
Streaming completed → waf_dataset.parquet (rows=927495)

# view dataset
python3 ./view_dataset.py

### Output ###
Total rows: 927495

Columns: ['ts', 'request_time', 'ip', 'remote_user', 'host', 'method', 'scheme', 'full_uri', 'proto', 'status', 'referer', 'ua', 'body_bytes_sent', 'bytes_sent', 'limit_req_status', 'upstream_cache_status', 'xff', 'x_real_ip', 'country_code', 'country_name', 'source_file', 'is_malicious']

Sample:
                         ts request_time              ip  ...    country_name            source_file is_malicious
0 2025-11-12 02:00:02+07:00        0.000  104.197.30.241  ...   United States  access.log-2025-11-13            0
1 2025-11-12 02:00:02+07:00        0.209      87.124.9.5  ...        Thailand  access.log-2025-11-13            0


python3 ./dataset_v2.py

### Output ###
Loading waf_dataset.parquet ...
Rows: 927495
Columns: ['ts', 'request_time', 'ip', 'remote_user', 'host', 'method', 'scheme', 'full_uri', 'proto', 'status', 'referer', 'ua', 'body_bytes_sent', 'bytes_sent', 'limit_req_status', 'upstream_cache_status', 'xff', 'x_real_ip', 'country_code', 'country_name', 'source_file', 'is_malicious']
Value counts for is_malicious:
is_malicious
0    712055
1    215440
Name: count, dtype: int64

Adding features (v2) ...
New columns added:
['uri_path', 'uri_query', 'path_depth', 'file_ext', 'is_php', 'is_sus_ext', 'url_length', 'has_traversal', 'has_percent_encoding', 'has_sql_keyword', 'ua_length', 'ua_is_bot', 'is_high_risk_country', 'status_class', 'request_time']

Saving to waf_dataset_v2.parquet ...
Done.

```

### Training Dataset & Test predict
```bash

# Train model : RandomForest จากไฟล์ waf_dataset.parquet
python3 train_model.py

### Output ###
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

# Predict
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

# Test predict model กับ access.log
# Output : suspicious_xxxx.csv   
python3 predict_access_log.py \
    --log-file logs/access.log-2025-11-13 \
    --output suspicious_2025-11-13.csv \
    --threshold 0.7  / 0.95

### Output ###
Loaded model from waf_model.pkl
Feature columns: ['status', 'bytes_sent', 'body_bytes_sent', 'request_time']
Scanning access log: logs/access.log-2025-11-13
  processed=50,000  suspicious=116
  processed=100,000  suspicious=131
  processed=150,000  suspicious=143
  processed=200,000  suspicious=158
  .....
  processed=800,000  suspicious=111,038
  processed=850,000  suspicious=151,965
  processed=900,000  suspicious=192,483
  processed=927,495  suspicious=215,077 (final)
Saved suspicious requests to suspicious_2025-11-13.csv (rows=215077)

# View suspicious_xxx.csv
python3 - << 'EOF'
import pandas as pd
df = pd.read_csv("suspicious_2025-11-13.csv")
print("Suspicious rows:", len(df))
print(df.head())
EOF

### Output ###
Suspicious rows: 215077
                          ts              ip  ... body_bytes_sent  ml_proba
0  2025-11-12T02:01:01+07:00   66.249.73.195  ...             274  0.973270
1  2025-11-12T02:04:55+07:00  216.73.216.214  ...           32744  0.790000
2  2025-11-12T02:10:34+07:00   213.188.68.95  ...             194  0.777123
3  2025-11-12T02:26:15+07:00   66.249.65.200  ...             280  0.939964
4  2025-11-12T02:26:54+07:00  216.73.216.214  ...           28011  0.755000

[5 rows x 8 columns]
```
<br>

### ดูไฟล์ suspicious แยกเป็นเรื่องๆ หลังจาก predict แล้ว
```code
## Top 10 IP ที่โดน flag บ่อยสุด
python3 - << 'EOF'
import pandas as pd

df = pd.read_csv("suspicious_2025-11-13.csv")

print("Top 10 IP ที่โดน flag บ่อยสุด:")
print(df["ip"].value_counts().head(10))
EOF

### Output ###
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
----------------------------------------

## Top 10 URI ที่โดน flag บ่อยสุด:
python3 - << 'EOF'
import pandas as pd

df = pd.read_csv("suspicious_2025-11-13.csv")

print("Top 10 URI ที่โดน flag บ่อยสุด:")
print(df["full_uri"].value_counts().head(10))
EOF

### Output ###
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
----------------------------------------

```


### Training Dataset V2 & Test predict
```bash

# Train model : RandomForest จากไฟล์ waf_dataset_v2.parquet
python3 train_model_v2.py

### Output ###
Loading dataset from waf_dataset_v2.parquet ...
Total rows: 927495
Columns: ['ts', 'request_time', 'ip', 'remote_user', 'host', 'method', 'scheme', 'full_uri', 'proto', 'status', 'referer', 'ua', 'body_bytes_sent', 'bytes_sent', 'limit_req_status', 'upstream_cache_status', 'xff', 'x_real_ip', 'country_code', 'country_name', 'source_file', 'is_malicious', 'uri_path', 'uri_query', 'path_depth', 'file_ext', 'is_php', 'is_sus_ext', 'url_length', 'has_traversal', 'has_percent_encoding', 'has_sql_keyword', 'ua_length', 'ua_is_bot', 'is_high_risk_country', 'status_class']

Label distribution (is_malicious):
is_malicious
0    712055
1    215440
Name: count, dtype: int64

Training HistGradientBoostingClassifier (v2) ...

Evaluating ...

Classification report (v2):
              precision    recall  f1-score   support

           0     0.9942    0.9926    0.9934    142411
           1     0.9756    0.9807    0.9782     43088

    accuracy                         0.9898    185499
   macro avg     0.9849    0.9867    0.9858    185499
weighted avg     0.9899    0.9898    0.9898    185499

Confusion matrix:
[[141356   1055]
 [   831  42257]]

Saved v2 model to waf_model_v2.pkl


# Test predict model กับ access.log
# Output : suspicious_xxxx.csv   
python3 predict_access_log_v2.py \
    --log-file logs/access.log-2025-11-13 \
    --output suspicious_v2_2025-11-13.csv \
    --threshold 0.9

python3 predict_access_log_v3.py \
    --log-file logs/access.log-2025-11-13 \
    --error-log logs/error.log-2025-11-13 \
    --output suspicious_v3_2025-11-13.csv \
    --threshold 0.9

python3 predict_access_log_v4.py \
    --log-file logs/access.log-2025-11-13 \
    --error-log logs/error.log-2025-11-13 \
    --output suspicious_v4_2025-11-13.csv \
    --threshold 0.9

# เอา suspicious มาวิเคราะห์ภัยคุกคามต่อ เพื่อเอาไปใช้ในการแจ้งเตือน บล็อก
# ใช้ได้กับข้อมูลของ predict_access_log_v4.py
python3 analyze_threats.py \
  --input suspicious_v4_2025-11-13.csv \
  --output threat_blocklist_2025-11-13.csv
```