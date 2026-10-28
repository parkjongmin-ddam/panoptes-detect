"""정규화 결과 미리보기 (P3-3 파이프라인 정규화 시험용).

수집 파이프라인(Vector)을 넣기 전에, 정규화된 로그가 Wazuh에서 어떻게 해석되는지
logtest로 먼저 확인하기 위한 도구. 원본 JSON은 그대로 두고 공통 필드만 덧붙인다.

  srcip            : 출발지 IP (WAF: transaction.client_ip, 앱: client_ip)
  panoptes_schema  : 정규화 스키마 버전 표시

사용:
  python3 scripts/normalize_sample.py < 원본.jsonl > 정규화.jsonl
"""
import json
import sys

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    rec = json.loads(line)
    if "transaction" in rec:
        ip = rec["transaction"].get("client_ip")
    else:
        ip = rec.get("client_ip")
    if ip:
        rec["srcip"] = ip
    rec["panoptes_schema"] = "v1"
    print(json.dumps(rec, ensure_ascii=False, separators=(",", ":")))
