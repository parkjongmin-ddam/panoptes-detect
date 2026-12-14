"""Wazuh alerts.json 요약 (panoptes 룰만).

stdin으로 alerts.json 줄을 받아 panoptes 룰(1002xx·1003xx·1004xx) 알림을
룰별 건수와 대표 필드(client_ip, user)로 요약한다.
1004xx(panoptes-guard 대응 결과, guard 2g)는 guard 기록의 ip·account를 표시한다.

사용(Mac):
  docker exec single-node-wazuh.manager-1 tail -n 2000 /var/ossec/logs/alerts/alerts.json \
    | python3 scripts/alert_summary.py --since 2026-10-28T10:40
"""
import argparse
import collections
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--since", default="", help="이 시각(UTC, ISO 접두) 이후 알림만")
    args = ap.parse_args()

    counts = collections.Counter()
    desc = {}
    samples = collections.defaultdict(list)
    for line in sys.stdin:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            a = json.loads(line)
        except json.JSONDecodeError:
            continue
        rid = a.get("rule", {}).get("id", "")
        if not rid.startswith(("1002", "1003", "1004")):
            continue
        ts = a.get("timestamp", "")
        if args.since and ts[:len(args.since)] < args.since:
            continue
        data = a.get("data", {})
        if rid.startswith("1004"):
            # guard 기록: ip 또는 account (정적 필드가 아닌 키)
            ip = data.get("ip") or "-"
            user = data.get("account") or "-"
        else:
            ip = data.get("client_ip") or data.get("transaction", {}).get("client_ip", "-")
            # Wazuh가 실제로 매핑한 dstuser만 표시(다른 필드로 대체하지 않음)
            user = data.get("dstuser") or "-"
        counts[rid] += 1
        desc[rid] = f'L{a["rule"].get("level")} {a["rule"].get("description", "")}'
        if len(samples[rid]) < 15:
            samples[rid].append(f"{ts[11:19]} ip={ip} user={user}")

    if not counts:
        print("해당 기간 panoptes 알림 없음")
        return
    for rid in sorted(counts):
        print(f"{rid}  x{counts[rid]}  {desc[rid]}")
        for s in samples[rid]:
            print(f"    {s}")


if __name__ == "__main__":
    main()
