# WAF 차단 목록 연동 (panoptes-guard 2a단계)

- 일자: 2026-12-14
- 상세 설계: panoptes-guard `intents/panoptes-guard/spec-stage2a.md`

## 구성

| 호스트 | 컨테이너 | 용도 |
|---|---|---|
| `waf/conf/guard.conf.template` | `/etc/nginx/templates/conf.d/guard.conf.template` (ro) | 기동 시 `conf.d/guard.conf`로 생성 → http 범위 `include /etc/nginx/guard/*.conf;` |
| `guard/` | `/etc/nginx/guard/` (ro) | panoptes-guard가 `blocklist.conf`(`deny <ip>;`)를 씀 |

- 템플릿 방식: 이미지의 `20-envsubst-on-templates.sh`가 `/etc/nginx/templates/conf.d/*.template`을 conf.d로 생성 (이미지 README의 템플릿 마운트 방식)
- 디렉터리 마운트: guard가 임시 파일 쓰기 후 이름 바꾸기로 교체하므로 단일 파일 마운트는 쓰지 않음
- 반영: `docker exec panoptes-waf-1 nginx -s reload`
- `guard/` 내용은 생성물이라 git 제외 (`.gitkeep`만 추적)

## 검증 (2026-12-14, PC)

- `nginx -T`에 `conf.d/guard.conf`(`include /etc/nginx/guard/*.conf;`) 생성 확인
- `deny 10.77.0.110;` 반영 후 reload → edge 송신 컨테이너 .110은 403, .111은 401
- http 범위 deny가 `location /`에 적용됨 (`/metrics/nginx`만 자체 allow/deny 보유)
- 목록에서 제거 후 reload → .110 다시 401
- `docker exec panoptes-waf-1 nginx -s reload`가 nginx 사용자(uid 101)로 동작
- 상세: panoptes-guard spec-stage2a.md 7절

## 검증 (2026-12-14, Mac mini, P3-1 realip와 함께)

- `deny 203.0.113.10;` 반영 후 reload
  - 호스트 + XFF 203.0.113.10 → 403 (app.log 기록 없음, WAF에서 차단)
  - 호스트 + XFF 203.0.113.11 → 401
- http 수준 realip가 접근 제어보다 먼저 적용되어 deny가 realip 판정 IP(원 IP) 기준으로 동작함을 확인
- 확인 후 차단 목록 비우고 reload

## Wazuh Active Response 연동 (2026-12-14, panoptes-guard 2c)

- manager: `wazuh/manager/panoptes-guard-ar.xml`을 `scripts/wazuh_ar_apply.sh`로 ossec.conf에 삽입 (rules_id 100302, 100311, 100312, 100330 / location local / timeout 없음 = 상태 없는 AR). 100312·100330은 panoptes-guard 2d에서 추가
- agent(Mac 호스트): `/Library/Ossec/active-response/bin/panoptes-guard` → `guard ar` → 이 디렉터리의 `blocklist.conf` 교체 → `docker exec panoptes-waf-1 nginx -s reload`
- 실측: 재생 트래픽의 100302·100311 알림마다 AR 실행, 차단 IP는 이후 요청부터 403. 상세는 panoptes-guard spec-stage2c 9절
- 실측(2d): `auth_attack_sim.py` xcorr·xcorr-rev → 100330, apikey → 100312 알림마다 차단, waf-only(100221 단독)는 차단 없음. WAF 이벤트로 발화한 100330은 `client_ip`가 없어 guard가 `srcip`를 읽음(ar.jsonl `ip_field`). 상세는 panoptes-guard spec-stage2d 7절

## 계정 일시 정지 (panoptes-guard 2f)

- 같은 디렉터리에 `suspended-accounts.txt`(한 줄에 계정 하나, `#` 줄은 설명)를 guard가 원자적으로 교체한다. WAF는 `*.conf`만 include하므로 영향 없음
- 앱: compose로 이 디렉터리를 `/etc/panoptes/guard`에 읽기 전용 마운트, `SUSPENDED_FILE=/etc/panoptes/guard/suspended-accounts.txt`. 요청마다 파일 수정 시각을 확인해 바뀌었을 때만 다시 읽음(`app/suspend.py`). 파일이 없거나 읽기 오류면 정지 없음(fail-open)
- 정지 계정: 모든 요청 403 `account suspended`(이벤트 `authz.suspended`), 로그인 403(`auth.login.failure` reason `suspended`, 실패 횟수 증가 없음). 세션은 유지
- manager: AR 조각에 command `panoptes-guard-account`, rules_id 100309
- 계정 이름 규칙 이중 방어 (panoptes-guard 2h): 앱 가입이 `[A-Za-z0-9._@-]{1,64}`만 허용(위반 시 422, 이벤트 `auth.signup.rejected`, 룰 100313). 로그인은 제한하지 않음(형식 위반 이름의 실패도 탐지에 남기기 위해). guard `Account` 검증은 그대로 유지

## 대응 결과 수집 (panoptes-guard 2g)

- agent 그룹 `panoptes-waf` agent.conf에 `/opt/panoptes/guard/log/ar.jsonl` json 수집 추가 (label `panoptes_source=guard`)
- guard는 ar.jsonl 모든 줄에 `"logger":"panoptes.guard"`를 넣고, sweep의 만료 해제·오류도 `command: "sweep"`으로 남긴다
- 룰 `wazuh/rules/panoptes_guard_rules.xml` (100400번대). AR 대상 아님(되먹임 방지). 정적 필드 이름과 겹치는 `action` 키는 룰 조건에 쓰지 않음
- 영구화: `wazuh/docker-compose.override.yml`에 룰 파일 마운트 추가 (wazuh-docker single-node로 다시 복사해야 다음 기동 때 반영)
- logtest: `wazuh/tests/guard_logtest.jsonl`

