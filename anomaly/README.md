```code

python3 anomaly_extract.py --csv ../suspicious_v4_2025-11-13.csv
python3 anomaly_extract.py --access-log ../logs/access.log-2025-11-13

python3 anomaly_train.py --input anomaly_features.parquet --model anomaly_iforest.pkl --contamination 0.01

python3 anomaly_detect.py \
  --input anomaly_features.parquet \
  --model anomaly_iforest.pkl \
  --output anomaly_result.parquet \
  --threshold-quantile 0.99


python3 - << 'EOF'
import pandas as pd
df = pd.read_parquet("anomaly_result.parquet")
anom = df[df["is_anomaly"] == 1].sort_values("anomaly_score", ascending=False)

print("Total windows:", len(df))
print("Anomaly windows:", len(anom))
print(anom.head(20)[["ip","start_time","end_time","req_count","uniq_uri","err_ratio","avg_rt","max_rt","ua_count","ua_switch","anomaly_score"]])
EOF


python3 - << 'EOF'
import pandas as pd
df = pd.read_parquet("anomaly_result.parquet")
anom = df[df["is_anomaly"]==1].sort_values("anomaly_score", ascending=False)

out = anom[["ip","start_time","end_time","req_count","uniq_uri","err_ratio","avg_rt","max_rt","ua_count","ua_switch","anomaly_score"]]
out.to_csv("anomaly_top.csv", index=False)
print("saved → anomaly_top.csv, total =", len(out))
EOF


python3 anomaly_report.py \
  --input anomaly_result.parquet \
  --suspicious ../suspicious_v4_2025-11-13.csv \
  --json anomaly_report.json \
  --text anomaly_report.txt \
  --only-anomaly-ip


python3 - << 'EOF'
import json
with open("anomaly_report.json", encoding="utf-8") as f:
    rep = json.load(f)

for ip in ["183.88.232.133", "45.80.184.7"]:
    if ip in rep["ips"]:
        info = rep["ips"][ip]
        print("IP:", ip)
        print("  Risk:", info["risk_level"])
        print("  Label:", info["behavior_label"])
        print("  Meta:", info.get("meta", {}))
        print("  Summary:", info["summary_th"])
        print()
    else:
        print("IP", ip, "not found")
EOF


```

### สรุป
```code
# 1) Extract จาก access log
python3 anomaly_extract.py --access-log ../logs/access.log-2025-11-13

# 2) Train (ถ้าอยาก train จากวันนั้น หรือจากช่วงที่คิดว่าปกติ)
python3 anomaly_train.py --input anomaly_features.parquet

# 3) Detect anomalies
python3 anomaly_detect.py \
  --input anomaly_features.parquet \
  --model anomaly_iforest.pkl \
  --output anomaly_result.parquet

# 4) สร้าง behavior report
python3 anomaly_report.py \
  --input anomaly_result.parquet \
  --json anomaly_report.json \
  --text anomaly_report.txt \
  --only-anomaly-ip

```