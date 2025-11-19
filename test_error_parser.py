#!/usr/bin/env python3

# test_error_parser.py
# ทดสอบ parse error.log แบบแยก field ทีละตัว (ไม่ใช้ regex ยาว)

import re
from pathlib import Path

LOG_DIR = Path("logs")

# regex ย่อยสำหรับแต่ละ field
re_rule_id = re.compile(r'\[id "(?P<rule_id>\d+)"\]')
re_msg     = re.compile(r'\[msg "(?P<msg>[^"]*)"\]')
re_sev     = re.compile(r'\[severity "(?P<severity>\d)"\]')
re_uri     = re.compile(r'\[uri "(?P<uri>[^"]*)"\]')
re_client  = re.compile(r'client:\s(?P<ip>[^,]+)')
re_req     = re.compile(r'request: "(?P<method>[A-Z]+) (?P<full_uri>[^"]*) HTTP')

def parse_line(line: str):
    if "ModSecurity:" not in line:
        return None

    # เวลา: เอา 19 ตัวแรก "YYYY/MM/DD hh:mm:ss"
    ts = line[:19]

    m_id = re_rule_id.search(line)
    m_msg = re_msg.search(line)
    m_sev = re_sev.search(line)
    m_uri = re_uri.search(line)
    m_cli = re_client.search(line)
    m_req = re_req.search(line)

    if not (m_id and m_msg and m_sev and m_uri and m_cli and m_req):
        return None

    return {
        "ts": ts,
        "rule_id": m_id.group("rule_id"),
        "msg": m_msg.group("msg"),
        "severity": int(m_sev.group("severity")),
        "uri": m_uri.group("uri"),
        "ip": m_cli.group("ip"),
        "method": m_req.group("method"),
        "full_uri": m_req.group("full_uri"),
    }

def main():
    for path in sorted(LOG_DIR.glob("error.log-*")):
        print(f"=== Testing file: {path} ===")
        count = 0
        with path.open(errors="ignore") as f:
            for line in f:
                parsed = parse_line(line)
                if parsed:
                    print("MATCH:", parsed)
                    count += 1
                    if count >= 3:
                        break
        print("Total matched in preview:", count, "\n")

if __name__ == "__main__":
    main()
