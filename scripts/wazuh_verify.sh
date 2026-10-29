#!/bin/sh
# Wazuh 매니저 설정 배포 확인 (P4-0). Mac에서 실행.
#   sh scripts/wazuh_verify.sh
# 확인 항목: 룰 파일이 저장소와 동일한지, 룰셋 로드, 그룹 묶음에 수집 대상 존재, agent 수집 파일
M=single-node-wazuh.manager-1
fail=0
check() {
  c=$(docker exec "$M" cat "$2" 2>/dev/null | md5)
  l=$(md5 -q "$1")
  if [ "$c" = "$l" ]; then echo "same     $1"; else echo "DIFF     $1  (container: $2)"; fail=1; fi
}
for f in wazuh/rules/*.xml; do
  check "$f" "/var/ossec/etc/rules/$(basename "$f")"
done
check wazuh/groups/panoptes-waf/agent.conf /var/ossec/etc/shared/panoptes-waf/agent.conf
docker exec "$M" /var/ossec/bin/wazuh-analysisd -t >/dev/null 2>&1 && echo "ok       ruleset load" || { echo "FAIL     ruleset load"; fail=1; }
n=$(docker exec "$M" sh -c 'cat /var/ossec/var/multigroups/*/merged.mg 2>/dev/null | grep -c localfile')
[ "$n" = "4" ] && echo "ok       merged.mg localfile=$n" || { echo "FAIL     merged.mg localfile=$n (expected 4)"; fail=1; }
docker exec "$M" sh -c 'ls /var/ossec/etc/rules/panoptes_*.xml | wc -l' | sed 's/^/rules    /'
exit $fail
