"""주간 탐지 리포트 생성 (P4-4, P5 자동화의 토대).

Wazuh alerts.json(보관 파일 포함)을 stdin으로 받아 panoptes 룰(1002xx·1003xx) 알림을
기간별로 집계하고 Markdown 리포트를 만든다. 판단·권고는 넣지 않는다(사람이 Playbook으로 판단).

사용(Mac):
  docker exec single-node-wazuh.manager-1 sh -c 'for f in /var/ossec/logs/alerts/2026/Oct/ossec-alerts-*.json*; do case "$f" in *.gz) gzip -dc "$f";; *) cat "$f";; esac; done; cat /var/ossec/logs/alerts/alerts.json' \
    | python3 scripts/weekly_report.py --from 2026-10-26 --to 2026-10-29 > docs/reports/2026-W44.md

집계 기준
  - 기간: --from 00:00 ~ --to 23:59:59 (UTC 기준 timestamp)
  - 출발지: 정규화 필드 srcip 우선, 없으면 앱 client_ip, WAF transaction.client_ip (정규화 이전 알림 보정)
  - 차단/탐지 구분: 1000100·1000201 가상 패치(차단), 100220 DLP(탐지 전용)
"""
import argparse
import collections
import json
import sys

RULE_CLASS = {
    "100200": ("WAF", "감사 이벤트(4xx·매칭)", "-"),
    "100201": ("WAF", "CRS SQLi 매칭", "T1190"),
    "100210": ("WAF", "CRS 경로 탐색 매칭", "T1083"),
    "100211": ("WAF", "가상 패치 차단: /files 경로 탐색", "T1083"),
    "100220": ("WAF", "DLP 탐지(차단 아님): 응답 내 비밀값", "T1552"),
    "100221": ("WAF", "가상 패치 차단: 디버그 엔드포인트", "T1190"),
    "100301": ("앱", "로그인 실패", "T1110"),
    "100302": ("앱", "같은 IP 로그인 실패 반복", "T1110"),
    "100303": ("앱", "계정 잠금", "T1110"),
    "100304": ("앱", "권한 거부", "T1190"),
    "100305": ("앱", "같은 IP 권한 거부 반복(IDOR 탐색)", "T1190"),
    "100306": ("앱", "잘못된 API 키", "T1110"),
    "100307": ("앱", "업로드 거부", "-"),
    "100308": ("앱", "앱 경로 탐색 차단", "T1083"),
    "100310": ("앱", "분산 크리덴셜 스터핑", "T1110.004"),
    "100311": ("앱", "패스워드 스프레이", "T1110.003"),
    "100312": ("앱", "API 키 무차별 대입", "T1110"),
    "100330": ("교차", "WAF 공격 + 계정 잠금 (같은 출발지)", "T1190, T1110"),
}


def src_of(a):
    d = a.get("data", {})
    return d.get("srcip") or d.get("client_ip") or d.get("transaction", {}).get("client_ip") or "-"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="start", required=True, help="YYYY-MM-DD (UTC)")
    ap.add_argument("--to", dest="end", required=True, help="YYYY-MM-DD (UTC)")
    args = ap.parse_args()
    lo, hi = args.start, args.end + "T23:59:59"

    by_rule = collections.Counter()
    by_day_rule = collections.defaultdict(collections.Counter)
    by_src = collections.Counter()
    by_src_rule = collections.defaultdict(collections.Counter)
    by_user = collections.Counter()
    high = []
    levels = {}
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
        lvl = a["rule"].get("level", 0)
        levels[rid] = lvl
        by_rule[rid] += 1
        by_day_rule[ts[:10]][rid] += 1
        s = src_of(a)
        by_src[s] += 1
        by_src_rule[s][rid] += 1
        u = a.get("data", {}).get("dstuser")
        if u:
            by_user[u] += 1
        if lvl >= 10:
            high.append((ts[:19].replace("T", " "), rid, lvl, s, u or "-"))

    days = sorted(by_day_rule)
    print(f"# panoptes-detect 주간 탐지 리포트 ({args.start} ~ {args.end})\n")
    print(f"- 집계 범위: {args.start} 00:00 ~ {args.end} 23:59 (UTC), panoptes 룰 알림 {total}건")
    print("- 생성: `scripts/weekly_report.py` (판단·권고 없음. 대응은 docs/playbook.md 기준)")
    print("- 출발지는 정규화 필드 `srcip` 우선. 정규화 이전 알림은 원본 필드로 보정\n")

    print("## 1. 요약\n")
    blocked = by_rule["100211"] + by_rule["100221"]
    print("| 항목 | 건수 |\n|---|---|")
    print(f"| 전체 알림 | {total} |")
    print(f"| level ≥ 10 (상관·차단·잠금) | {len(high)} |")
    print(f"| 가상 패치 차단 (100211+100221) | {blocked} |")
    print(f"| DLP 탐지, 차단 아님 (100220) | {by_rule['100220']} |")
    print(f"| 교차 상관 WAF+잠금 (100330) | {by_rule['100330']} |")
    print(f"| 계정 잠금 (100303) | {by_rule['100303']} |")
    print(f"| 고유 출발지 | {len(by_src)} |\n")

    print("## 2. 룰별 건수\n")
    print("| 룰 | 계층 | 내용 | level | ATT&CK | 건수 |\n|---|---|---|---|---|---|")
    for rid, n in sorted(by_rule.items(), key=lambda x: (-levels[x[0]], -x[1])):
        layer, desc, att = RULE_CLASS.get(rid, ("?", "(미정의)", "-"))
        print(f"| {rid} | {layer} | {desc} | {levels[rid]} | {att} | {n} |")
    print()

    print("## 3. 일자별 추이 (level ≥ 5)\n")
    rules_sorted = [r for r, _ in sorted(by_rule.items(), key=lambda x: -x[1]) if levels[r] >= 5]
    print("| 일자 | " + " | ".join(rules_sorted) + " |")
    print("|---|" + "---|" * len(rules_sorted))
    for d in days:
        print(f"| {d} | " + " | ".join(str(by_day_rule[d].get(r, 0)) for r in rules_sorted) + " |")
    print()

    print("## 4. 출발지 상위 10\n")
    print("| 출발지 | 건수 | 주요 룰 |\n|---|---|---|")
    for s, n in by_src.most_common(10):
        top = ", ".join(f"{r}×{c}" for r, c in by_src_rule[s].most_common(3))
        print(f"| {s} | {n} | {top} |")
    print()

    if by_user:
        print("## 5. 대상 계정 상위\n")
        print("| 계정 | 건수 |\n|---|---|")
        for u, n in by_user.most_common(10):
            print(f"| {u} | {n} |")
        print()

    print("## 6. 고위험 알림 (level ≥ 10)\n")
    print("| 시각(UTC) | 룰 | level | 출발지 | 계정 |\n|---|---|---|---|---|")
    for row in sorted(high):
        print("| " + " | ".join(str(x) for x in row) + " |")
    print()
    print("## 7. 참고\n")
    print("- 100200(감사 이벤트)은 4xx 응답 기록이 대부분이며 공격 탐지가 아님(docs/p3-auth-detection.md)")
    print("- 100220은 탐지 전용. 응답은 전달됨(docs/p3-pipeline-correlation.md)")
    print("- 출발지 IP 중 203.0.113.0/24, 198.51.100.0/24는 검증용 예약 대역(RFC 5737), 10.77.0.1은 edge 게이트웨이(2026-12-14 이전 기록은 192.168.107.1)")


if __name__ == "__main__":
    main()
