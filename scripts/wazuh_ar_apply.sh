#!/bin/sh
# panoptes-guard Active Response 설정을 manager에 반영 (panoptes-guard spec-stage2c 4절). Mac에서 실행.
#   sh scripts/wazuh_ar_apply.sh            # 삽입(있으면 교체) + 반영
#   sh scripts/wazuh_ar_apply.sh --remove   # 제거 + 반영
# 영구화: upstream wazuh_manager.conf가 compose로 /wazuh-config-mount/etc/ossec.conf에 마운트됨.
# 반영: wazuh_deploy.sh와 같이 docker cp + wazuh-control restart (Docker 수준 재시작 회피).
set -e
cd "$(dirname "$0")/.."
CONF=${WAZUH_MANAGER_CONF:-../wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf}
M=single-node-wazuh.manager-1
REF=/var/ossec/etc/ossec.conf
[ -f "$CONF" ] || { echo "$CONF 없음 (WAZUH_MANAGER_CONF로 지정)"; exit 1; }

python3 - "$CONF" wazuh/manager/panoptes-guard-ar.xml "${1:-}" <<'PY'
import sys
conf, snip, mode = sys.argv[1], sys.argv[2], sys.argv[3]
B = "  <!-- panoptes-guard AR begin -->\n"
E = "  <!-- panoptes-guard AR end -->\n"
t = open(conf, encoding="utf-8").read()
if B in t:
    s = t.index(B)
    e = t.index(E) + len(E)
    t = t[:s] + t[e:]
if mode != "--remove":
    body = "".join(("  " + l) if l.strip() else l for l in open(snip, encoding="utf-8").read().splitlines(True))
    i = t.rindex("</ossec_config>")
    t = t[:i] + B + body + E + t[i:]
open(conf, "w", encoding="utf-8").write(t)
PY

docker cp "$CONF" "$M":/tmp/ossec.conf.new > /dev/null
docker exec "$M" sh -c "cat /tmp/ossec.conf.new > $REF && rm -f /tmp/ossec.conf.new"
docker exec "$M" /var/ossec/bin/wazuh-control restart > /dev/null 2>&1
echo "manager ossec.conf 반영 + wazuh-control restart"
docker exec "$M" sh -c "grep -c -E '<name>panoptes-guard(-account)?</name>' $REF || true"
docker exec "$M" sh -c "tail -n 200 /var/ossec/logs/ossec.log | grep -i -E 'error|critical' | tail -n 5 || true"
