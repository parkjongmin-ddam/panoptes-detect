"""P0 smoke test: WAF 경유 응답과 감사 로그 기록을 확인한다.

사용:
  python3 scripts/p0_smoke.py                       # 기본 http://127.0.0.1:8080
  python3 scripts/p0_smoke.py http://<Mac-IP>:8080   # Windows 등 다른 호스트에서

표준 라이브러리만 사용 (macOS / Windows 공용).
"""
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8080"
AUDIT_LOG = Path(__file__).resolve().parent.parent / "logs" / "modsec" / "audit.log"

# CRS SQLi 룰(942xxx) 매칭을 유도하는 무해한 테스트 문자열
PROBE_QUERY = "?id=1%27%20OR%20%271%27%3D%271"
MARKER = f"panoptes-p0-{int(time.time())}"


def get(path: str) -> int:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": MARKER})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def main() -> int:
    ok = True

    status = get("/")
    print(f"[1] 정상 요청          {status}  (기대: 200)")
    ok &= status == 200

    status = get("/" + PROBE_QUERY)
    print(f"[2] 탐지 유도 요청     {status}  (기대: 200, DetectionOnly)")
    ok &= status == 200

    if not AUDIT_LOG.exists():
        print(f"[3] 감사 로그 없음: {AUDIT_LOG}")
        print("    원격 호스트에서 실행했다면 Mac에서 로그를 확인하세요.")
        return 1

    time.sleep(1)
    rule_ids = set()
    for line in AUDIT_LOG.read_text(encoding="utf-8", errors="replace").splitlines():
        if MARKER not in line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        for msg in entry.get("transaction", {}).get("messages", []):
            rid = msg.get("details", {}).get("ruleId")
            if rid:
                rule_ids.add(rid)

    sqli = sorted(r for r in rule_ids if r.startswith("942"))
    print(f"[3] 감사 로그 매칭 룰  {sorted(rule_ids) or '없음'}")
    print(f"    SQLi(942xxx)      {sqli or '없음'}  (기대: 1개 이상)")
    ok &= bool(sqli)

    print("결과:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
