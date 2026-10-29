"""오탐 후보 분류 리포트 (P5).

alerts.json(보관 파일 포함)을 stdin으로 받아 오탐 후보를 근거와 함께 Markdown으로 낸다.
룰을 자동으로 끄거나 예외를 넣지 않는다. 판단은 사람이 한다(P1 원칙: 룰 비활성보다 원인 제거, 예외는 좁게).

기준
  A. CRS 룰 매칭 + 요청이 2xx로 종료 + 경로가 정상 흐름 경로 → 정상 요청에 걸린 룰(탐지 모드 통과분)
  B. 허용 목록 출발지(config/allowlist_sources.txt)에서 발생한 상관·고위험 알림
  C. 단일 출발지·단일 계정이 임계값에 딱 맞춰 발생한 잠금(100303)·반복 실패(100302) → 사용자 오입력 가능
  D. 감사 이벤트(100200) 중 룰 매칭 0건 → 오탐이 아니라 수집 노이즈. 비율만 보고

사용:
  ... alerts ... | python3 scripts/fp_triage.py --from 2026-10-26 --to 2026-10-29 [--allowlist config/allowlist_sources.txt]
"""
import argparse
import collections
import ipaddress
import json
import os
import sys

NORMAL_PATHS = ("/health", "/healthz", "/", "/auth/login", "/auth/signup", "/auth/logout",
                "/orders", "/me", "/partner/products", "/me/avatar")


def load_allowlist(path):
    nets = []
    if not path or not os.path.exists(path):
        return nets
    for line in open(path, encoding="utf-8"):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            nets.append(ipaddress.ip_network(line, strict=False))
        except ValueError:
            print(f"<!-- allowlist 무시: {line} -->", file=sys.stderr)
    return nets


def in_allowlist(ip, nets):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def src_of(a):
    d = a.get("data", {})
    return d.get("srcip") or d.get("client_ip") or d.get("transaction", {}).get("client_ip") or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="start", required=True)
    ap.add_argument("--to", dest="end", required=True)
    ap.add_argument("--allowlist", default="config/allowlist_sources.txt")
    args = ap.parse_args()
    lo, hi = args.start, args.end + "T23:59:59"
    nets = load_allowlist(args.allowlist)

    # A
    crs = collections.defaultdict(lambda: {"total": 0, "passed": 0, "normal_path_passed": 0,
                                           "paths": collections.Counter(), "srcs": collections.Counter(),
                                           "msg": ""})
    # B
    allow_hits = collections.Counter()
    # C
    lock_single = []
    # D
    audit_total = audit_nomatch = 0
    total = 0

    for line in sys.stdin:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = a.get("rule", {}).get("id", "")
        if not (rid.startswith("1002") or rid.startswith("1003")):
            continue
        ts = a.get("timestamp", "")
        if not (lo <= ts[:19] <= hi):
            continue
        total += 1
        d = a.get("data", {})
        src = src_of(a)
        lvl = a["rule"].get("level", 0)

        if rid == "100200":
            audit_total += 1
            t = d.get("transaction", {})
            msgs = t.get("messages", [])
            if not msgs:
                audit_nomatch += 1
            code = str(t.get("response", {}).get("http_code", ""))
            uri = t.get("request", {}).get("uri", "")
            path = uri.split("?", 1)[0]
            for m in msgs:
                det = m.get("details", {})
                cid = det.get("ruleId", "?")
                e = crs[cid]
                e["total"] += 1
                e["paths"][path] += 1
                e["srcs"][src] += 1
                e["msg"] = e["msg"] or m.get("message", "")
                if code.startswith("2"):
                    e["passed"] += 1
                    if path in NORMAL_PATHS:
                        e["normal_path_passed"] += 1

        if lvl >= 9 and in_allowlist(src, nets):
            allow_hits[(rid, src)] += 1

        if rid in ("100302", "100303"):
            user = d.get("dstuser", "-")
            lock_single.append((ts[:19].replace("T", " "), rid, src, user))

    print(f"# 오탐 후보 리포트 ({args.start} ~ {args.end})\n")
    print(f"- panoptes 알림 {total}건 기준. 생성: `scripts/fp_triage.py`. 자동 조치 없음")
    print(f"- 허용 목록: {args.allowlist} ({len(nets)}개 대역)\n")

    print("## A. CRS 룰 매칭 — 정상 흐름 경로에서 2xx로 통과한 비율\n")
    print("후보 판단: `정상경로 통과` 비율이 높고 출발지가 내부·점검 대역이면 P1 방식(원인 제거 → 안 되면 경로 단위 예외) 검토.\n")
    print("| CRS 룰 | 메시지 | 매칭 | 2xx 통과 | 정상경로 통과 | 주요 경로 | 주요 출발지 | 판정 힌트 |\n|---|---|---|---|---|---|---|---|")
    for cid, e in sorted(crs.items(), key=lambda x: -x[1]["normal_path_passed"]):
        ratio = e["normal_path_passed"] / e["total"] if e["total"] else 0
        hint = "오탐 후보" if ratio >= 0.5 and e["total"] >= 3 else ("확인" if e["passed"] else "정탐 가능성")
        if cid in ("1000100", "1000201", "1000202"):
            hint = "panoptes 룰(가상 패치·DLP) — 후보 아님"
        paths = ", ".join(f"{p}×{c}" for p, c in e["paths"].most_common(2))
        srcs = ", ".join(f"{s}×{c}" for s, c in e["srcs"].most_common(2))
        print(f"| {cid} | {e['msg'][:40]} | {e['total']} | {e['passed']} | {e['normal_path_passed']} | {paths} | {srcs} | {hint} |")
    if not crs:
        print("| - | 매칭 없음 | | | | | | |")
    print()

    print("## B. 허용 목록 출발지에서 발생한 level ≥ 9 알림\n")
    if allow_hits:
        print("| 룰 | 출발지 | 건수 | 조치 |\n|---|---|---|---|")
        for (rid, src), n in allow_hits.most_common():
            print(f"| {rid} | {src} | {n} | 허용 목록 근거 확인 후 룰 예외(출발지 단위, 좁게) 검토 |")
    else:
        print("- 없음" + (" (허용 목록 비어 있음)" if not nets else ""))
    print()

    print("## C. 단일 출발지·단일 계정 잠금/반복 실패 (사용자 오입력 가능)\n")
    print("판단: 같은 출발지·계정 조합이 하루 1~2회면 오입력 가능성. 같은 시간대에 100310/100311/100330이 없는지 Playbook으로 확인.\n")
    combo = collections.Counter((rid, src, user) for _, rid, src, user in lock_single)
    if combo:
        print("| 룰 | 출발지 | 계정 | 건수 | 힌트 |\n|---|---|---|---|---|")
        for (rid, src, user), n in combo.most_common():
            hint = "오입력 가능(확인)" if n <= 2 else "반복 — 공격 가능성"
            print(f"| {rid} | {src} | {user} | {n} | {hint} |")
    else:
        print("- 없음")
    print()

    print("## D. 감사 이벤트 노이즈\n")
    if audit_total:
        print(f"- 100200 {audit_total}건 중 룰 매칭 없음 {audit_nomatch}건 ({audit_nomatch/audit_total:.0%})")
        print("- 매칭 없는 감사 이벤트는 `SecAuditLogRelevantStatus`(4xx 기록) 때문. 오탐이 아니라 수집 범위 문제")
        print("- 비율이 계속 높으면 Wazuh 100200 level 0 전환 또는 4xx 중 401/423 제외 검토(앱 이벤트로 이미 수집됨)")
    else:
        print("- 100200 없음")
    print()
    print("## 원칙\n")
    print("- 룰 전체 비활성 지양. 예외는 경로·출발지·Host 조합으로 가장 좁게(docs/p1-tuning.md)")
    print("- 후보는 원본 로그(audit.log, app.log)로 재확인한 뒤 결정. 결정과 근거는 docs/에 기록")


if __name__ == "__main__":
    main()
