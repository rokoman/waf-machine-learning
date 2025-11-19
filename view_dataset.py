#!/usr/bin/env python3

import pandas as pd

df = pd.read_parquet("waf_dataset.parquet", engine="pyarrow")

print("Total rows:", len(df))
print("\nColumns:", df.columns.tolist())
print("\nSample:")
print(df.head())
print("\n")


print("-" * 50)
print("\nสัดส่วน Benign vs Malicious")
df = pd.read_parquet("waf_dataset.parquet", engine="pyarrow")
print(df["is_malicious"].value_counts())
print("")