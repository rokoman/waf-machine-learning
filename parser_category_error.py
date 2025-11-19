#!/usr/bin/env python3

import re
import glob
import os

def extract_unique_messages_from_files(log_pattern):
    # แสดงตำแหน่งที่สคริปต์ทำงานอยู่ปัจจุบัน
    current_dir = os.getcwd()
    # print(f"Current Working Directory: {current_dir}")
    
    # ตรวจสอบว่าโฟลเดอร์ logs มีอยู่จริงหรือไม่
    logs_dir = os.path.join(current_dir, 'logs')
    if os.path.exists(logs_dir):
        print(f"Found 'logs' directory at: {logs_dir}")
        # ลองแสดงไฟล์ทั้งหมดใน logs เพื่อดูชื่อไฟล์จริง
        all_files_in_logs = os.listdir(logs_dir)
        print(f"All files in 'logs' folder: {all_files_in_logs}")
    else:
        print(f"WARNING: Directory 'logs' NOT found at {logs_dir}")
        print(f"Files in current dir: {os.listdir(current_dir)}")

    # Pattern สำหรับจับคู่ [msg "..."]
    regex_pattern = r'\[msg "(.*?)"\]'
    unique_messages = set()
    
    # ค้นหาไฟล์
    files = glob.glob(log_pattern)
    
    if not files:
        print(f"\n❌ ไม่พบไฟล์ที่ตรงกับ Pattern: {log_pattern}")
        print("คำแนะนำ: ตรวจสอบว่ารัน script ถอยออกมา 1 ชั้นจาก folder logs หรือไม่")
        return unique_messages

    print(f"\n✅ พบไฟล์เป้าหมายจำนวน {len(files)} ไฟล์: {files}")
    print("-" * 90)

    total_lines_read = 0
    total_matches_found = 0

    for filepath in files:
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                print(f"Reading: {filepath}...")
                lines_in_file = 0
                for line in f:
                    lines_in_file += 1
                    matches = re.findall(regex_pattern, line)
                    if matches:
                        for match in matches:
                            unique_messages.add(match)
                            total_matches_found += 1
                
                print(f"   -> อ่านไป {lines_in_file} บรรทัด")
                total_lines_read += lines_in_file
                
        except Exception as e:
            print(f"Error reading {filepath}: {e}")
            
    print("-" * 90)
    print(f"Debug Info: อ่านทั้งหมด {total_lines_read} บรรทัด, พบ Pattern {total_matches_found} จุด")
    return unique_messages

# --- Config ---
# ปรับ Pattern ให้กว้างขึ้นเล็กน้อย เผื่อกรณี path เป็น absolute หรือ relative
# ถ้าไฟล์ error.log อยู่โฟลเดอร์เดียวกับ script ให้แก้เป็น './error.log-*'
log_path_pattern = './logs/error.log-*' 

messages = extract_unique_messages_from_files(log_path_pattern)

print("-" * 90)
if len(messages) > 0:
    print(f"สรุปผล: พบข้อความ [msg] ที่ไม่ซ้ำกันจำนวน {len(messages)} รายการ")
    print("-" * 90)
    for msg in sorted(messages):
        print(msg)
else:
    print("❌ ไม่พบข้อมูล [msg] เลย กรุณาตรวจสอบ Path หรือเนื้อหาไฟล์ Log")