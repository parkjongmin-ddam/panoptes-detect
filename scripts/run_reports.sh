#!/bin/sh
# 주간 리포트 + 오탐 후보 리포트 생성 (P5). Mac에서 실행.
#   sh scripts/run_reports.sh                 # 지난 7일(오늘 포함)
#   sh scripts/run_reports.sh 2026-10-26 2026-10-29
# 출력: docs/reports/<YYYY>-W<ww>.md, docs/reports/<YYYY>-W<ww>-fp.md
# cron 예(매주 월 09:10): 10 9 * * 1 cd $HOME/lab/panoptes-detect && sh scripts/run_reports.sh >> logs/reports.log 2>&1
set -e
cd "$(dirname "$0")/.."
M=single-node-wazuh.manager-1
TO=${2:-$(date -u +%Y-%m-%d)}
FROM=${1:-$(date -u -v-6d +%Y-%m-%d 2>/dev/null || date -u -d '6 days ago' +%Y-%m-%d)}
WEEK=$(date -u -j -f %Y-%m-%d "$TO" +%G-W%V 2>/dev/null || date -u -d "$TO" +%G-W%V)
mkdir -p docs/reports
DUMP=$(mktemp)
docker exec "$M" sh -c 'for f in /var/ossec/logs/alerts/*/*/ossec-alerts-*.json*; do case "$f" in *.gz) gzip -dc "$f";; *) cat "$f";; esac; done 2>/dev/null; cat /var/ossec/logs/alerts/alerts.json' > "$DUMP"
python3 scripts/weekly_report.py --from "$FROM" --to "$TO" < "$DUMP" > "docs/reports/$WEEK.md"
python3 scripts/fp_triage.py --from "$FROM" --to "$TO" < "$DUMP" > "docs/reports/$WEEK-fp.md"
rm -f "$DUMP"
echo "generated: docs/reports/$WEEK.md docs/reports/$WEEK-fp.md ($FROM ~ $TO)"
