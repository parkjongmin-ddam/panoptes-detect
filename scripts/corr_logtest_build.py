"""교차 상관 룰(100330) logtest 입력 생성 (P3-3).

정규화 로그에서 WAF 가상 패치 적중 1줄과 앱 로그인 실패 1줄을 가져와
srcip·panoptes_source·event를 바꿔 음성·양성 케이스를 만든다.

  A 음성: 같은 IP 계정 잠금 2회           → 100330 없음 (같은 출처)
  B 양성: WAF 공격 → 같은 IP 계정 잠금     → 2번째에 100330
  C 음성: WAF 공격 → 다른 IP 계정 잠금     → 100330 없음
  D 양성: 계정 잠금 → 같은 IP WAF 공격     → 2번째에 100330

사용:
  python3 scripts/corr_logtest_build.py > wazuh/tests/p3_3_corr_logtest.jsonl
"""
import json
import sys


def pick(path, pred):
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if pred(r):
                return r
    sys.exit(f"샘플 없음: {path}")


# 가상 패치 적중 줄(1000201 또는 1000100). 둘 다 panoptes_corr 그룹(100221/100211)
waf = pick("logs/normalized/modsec.log",
           lambda r: any(m["details"]["ruleId"] in ("1000201", "1000100") for m in r["transaction"]["messages"]))
print("WAF 샘플 ruleId:", [m["details"]["ruleId"] for m in waf["transaction"]["messages"]], file=sys.stderr)
app = pick("logs/normalized/app.log", lambda r: r.get("event") == "auth.login.failure")


def waf_ev(ip):
    r = json.loads(json.dumps(waf))
    r["transaction"]["client_ip"] = ip
    r["srcip"] = ip
    r["panoptes_source"] = "modsecurity"
    return r


def lock_ev(ip):
    r = json.loads(json.dumps(app))
    r["client_ip"] = ip
    r["srcip"] = ip
    r["panoptes_source"] = "app"
    r["event"] = "auth.lockout"
    r["user"] = "alice"
    r["minutes"] = 10
    r.pop("reason", None)
    r.pop("attempts", None)
    return r


cases = [
    lock_ev("203.0.113.201"), lock_ev("203.0.113.201"),          # A
    waf_ev("203.0.113.210"), lock_ev("203.0.113.210"),           # B
    waf_ev("203.0.113.220"), lock_ev("203.0.113.221"),           # C
    lock_ev("203.0.113.230"), waf_ev("203.0.113.230"),           # D
]
for c in cases:
    print(json.dumps(c, ensure_ascii=False, separators=(",", ":")))
