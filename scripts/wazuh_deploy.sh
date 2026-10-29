#!/bin/sh
# 룰·그룹 설정을 매니저에 반영 (컨테이너 재시작 없이). Mac에서 실행.
#   sh scripts/wazuh_deploy.sh          # 전체
#   sh scripts/wazuh_deploy.sh groups   # 그룹 설정(agent.conf)만 — 매니저 프로세스 재시작 없음
# 영구화는 wazuh/docker-compose.override.yml 마운트(다음 컨테이너 기동 시 복원)가 담당한다.
# 이 환경(OrbStack)은 컨테이너 재시작 중 비정상 종료 사례가 있어 Docker 수준 재시작을 피한다.
set -e
cd "$(dirname "$0")/.."
M=single-node-wazuh.manager-1
REF=/var/ossec/etc/shared/default/agent.conf

docker cp wazuh/groups/panoptes-waf/agent.conf "$M":/var/ossec/etc/shared/panoptes-waf/agent.conf > /dev/null
docker exec "$M" sh -c "chown --reference=$REF /var/ossec/etc/shared/panoptes-waf/agent.conf && chmod --reference=$REF /var/ossec/etc/shared/panoptes-waf/agent.conf && touch /var/ossec/etc/shared/panoptes-waf/agent.conf"
echo "groups   deployed (merged.mg는 매니저가 자동 재생성, 수십 초 소요)"

if [ "${1:-all}" = "all" ]; then
  for f in wazuh/rules/*.xml; do docker cp "$f" "$M":/var/ossec/etc/rules/ > /dev/null; done
  docker exec "$M" /var/ossec/bin/wazuh-analysisd -t
  docker exec "$M" /var/ossec/bin/wazuh-control restart > /dev/null 2>&1
  echo "rules    deployed + wazuh-control restart"
fi
