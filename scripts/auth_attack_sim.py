"""인증·API 공격 시나리오 시뮬레이터 (P3-2 탐지 검증용).

본인 소유 검증 환경에만 전송한다. 목적은 계정 탈취가 아니라
"현재 탐지 룰이 어떤 패턴을 놓치는지"를 측정하는 것이다.
비밀번호는 모두 틀린 값만 사용한다.

출발지 IP 재현: WAF가 신뢰 프록시(OrbStack 게이트웨이)의 X-Forwarded-For를
원 IP로 인정하므로(P3-1), 요청마다 XFF를 바꿔 여러 출발지를 흉내 낸다.
IP는 문서용 예약 대역(RFC 5737)만 사용한다.

시나리오
  stuffing : 여러 IP(12개) → 한 계정(alice), IP당 1회 실패   (IP 기준 룰 우회)
  spray    : 한 IP → 여러 계정(7개), 계정당 1회 실패         (계정 잠금·IP 임계 우회)
  apikey   : 한 IP → 잘못된 API 키 15회                       (개별 이벤트만 존재)
  idor     : 한 IP·정상 로그인(bob) → 주문 ID 1~30 순차 조회 + 관리자 API 3회
             (100305 IP 기준, 100309 계정 기준 → panoptes-guard 2f 계정 일시 정지)
             (객체 권한 위반·권한 상승 시도, all에는 포함하지 않음)
  xcorr    : 한 IP → /debug/config(가상 패치 차단) → bob 잠금(최대 5회)     (100330)
  xcorr-rev: 한 IP → alice 잠금(최대 5회) → 15초 대기 → /debug/config (100330, WAF 이벤트로 발화)
  waf-only : 한 IP → /debug/config 1회                                     (음성: 100221만)
             (xcorr 계열은 panoptes-guard 2d 검증용, all에는 포함하지 않음.
              app.log·modsec.log는 따로 수집되어 처리 순서가 요청 순서와 다를 수 있음.
              bob·alice가 10분 잠기므로 idor는 그 뒤에 실행)

사용:
  python3 scripts/auth_attack_sim.py stuffing
  python3 scripts/auth_attack_sim.py spray
  python3 scripts/auth_attack_sim.py apikey
  python3 scripts/auth_attack_sim.py idor
  python3 scripts/auth_attack_sim.py xcorr | xcorr-rev | waf-only
  python3 scripts/auth_attack_sim.py all      # stuffing·spray·apikey
"""
import http.client
import json
import os
import secrets
import sys
import time

ADDR = os.getenv("ADDR", "127.0.0.1")
PORT = int(os.getenv("PORT", "8080"))
HOST = os.getenv("HOST", "shop.panoptes.lab")
DELAY = float(os.getenv("DELAY", "0.3"))


def send(method, path, xff, ua, body=None, headers=None, want_cookie=False):
    conn = http.client.HTTPConnection(ADDR, PORT, timeout=5)
    h = {"Host": HOST, "User-Agent": ua, "X-Forwarded-For": xff}
    data = None
    if body is not None:
        data = json.dumps(body)
        h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    try:
        conn.request(method, path, body=data, headers=h)
        r = conn.getresponse()
        r.read()
        if want_cookie:
            return r.status, r.getheader("Set-Cookie")
        return r.status
    except Exception as e:
        return f"ERR {e}"
    finally:
        conn.close()


def stuffing():
    target = "alice"
    print(f"[stuffing] 12개 IP → 계정 {target}, IP당 1회")
    for i in range(12):
        ip = f"203.0.113.{100 + i}"
        st = send("POST", "/auth/login", ip, "p3-stuffing",
                  body={"username": target, "password": f"wrong-{secrets.token_hex(4)}"})
        print(f"  {st}  {ip}")
        time.sleep(DELAY)


def spray():
    ip = "198.51.100.50"
    users = ["admin", "alice", "bob", "dave", "erin", "frank", "grace"]
    print(f"[spray] IP {ip} → 계정 {len(users)}개, 계정당 1회 (같은 비밀번호)")
    for u in users:
        st = send("POST", "/auth/login", ip, "p3-spray",
                  body={"username": u, "password": "Spring2026!"})
        print(f"  {st}  {u}")
        time.sleep(DELAY)


def apikey():
    ip = "198.51.100.60"
    print(f"[apikey] IP {ip} → 잘못된 API 키 15회")
    for _ in range(15):
        st = send("GET", "/partner/products", ip, "p3-apikey",
                  headers={"X-API-Key": secrets.token_hex(16)})
        print(f"  {st}")
        time.sleep(DELAY)


def idor():
    """정상 계정으로 로그인한 뒤 남의 주문 ID를 순차 조회(IDOR 탐색)."""
    ip = "198.51.100.70"
    # 검증 환경 시드 계정(app/seed.py)의 검증 전용 비밀번호
    st, cookie = send("POST", "/auth/login", ip, "p3-idor",
                      body={"username": "bob", "password": "bob-lab-pw"}, want_cookie=True)
    print(f"[idor] IP {ip} → bob 로그인 {st}")
    if st != 200 or not cookie:
        sys.exit("  로그인 실패: bob 잠금 여부 확인(10분 대기 또는 DB 확인)")
    sess = cookie.split(";")[0]
    codes = {}
    for oid in range(1, 31):
        st = send("GET", f"/orders/{oid}", ip, "p3-idor", headers={"Cookie": sess})
        codes[st] = codes.get(st, 0) + 1
        time.sleep(0.1)
    print(f"  /orders/1~30 응답 분포: {codes}")
    for _ in range(3):
        st = send("GET", "/admin/users", ip, "p3-idor", headers={"Cookie": sess})
        print(f"  /admin/users {st}")
        time.sleep(DELAY)


def waf_hit(ip, ua):
    st = send("GET", "/debug/config", ip, ua)
    print(f"  {st}  GET /debug/config (가상 패치 1000201)")
    time.sleep(DELAY)


def lockout(ip, ua, user):
    # 존재 계정에 틀린 비밀번호 최대 5회(LOCKOUT_THRESHOLD 기본값). 이전 실패 횟수(failed_logins)가
    # 남아 있으면 더 일찍 잠기므로 첫 423(auth.lockout)에서 멈춘다
    for i in range(5):
        st = send("POST", "/auth/login", ip, ua,
                  body={"username": user, "password": f"wrong-{secrets.token_hex(4)}"})
        print(f"  {st}  {user} 실패 {i + 1}")
        time.sleep(DELAY)
        if st == 423:
            break


def xcorr():
    ip = "198.51.100.80"
    print(f"[xcorr] IP {ip} → WAF 차단 요청 → bob 잠금")
    waf_hit(ip, "p3-xcorr")
    lockout(ip, "p3-xcorr", "bob")


def xcorr_rev():
    ip = "198.51.100.81"
    print(f"[xcorr-rev] IP {ip} → alice 잠금 → WAF 차단 요청")
    lockout(ip, "p3-xcorr-rev", "alice")
    # app.log와 modsec.log는 따로 수집되므로, 같은 수집 주기에 들어가면 처리 순서가 요청 순서와
    # 달라질 수 있다(2d 1차 실측). 잠금 이벤트가 먼저 처리되도록 간격을 둔다
    gap = float(os.getenv("XCORR_GAP", "15"))
    print(f"  {gap:.0f}초 대기 (수집 순서 분리)")
    time.sleep(gap)
    waf_hit(ip, "p3-xcorr-rev")


def waf_only():
    ip = "198.51.100.82"
    print(f"[waf-only] IP {ip} → WAF 차단 요청 1회")
    waf_hit(ip, "p3-waf-only")


SCENARIOS = {"stuffing": stuffing, "spray": spray, "apikey": apikey}
EXTRA = {"idor": idor, "xcorr": xcorr, "xcorr-rev": xcorr_rev, "waf-only": waf_only}


def main():
    name = sys.argv[1] if len(sys.argv) > 1 else "all"
    print(f"대상 {ADDR}:{PORT} (Host={HOST})\n")
    if name == "all":
        for fn in SCENARIOS.values():
            fn()
            print()
    elif name in SCENARIOS:
        SCENARIOS[name]()
    elif name in EXTRA:
        EXTRA[name]()
    else:
        sys.exit(f"알 수 없는 시나리오: {name} (stuffing|spray|apikey|idor|xcorr|xcorr-rev|waf-only|all)")


if __name__ == "__main__":
    main()
