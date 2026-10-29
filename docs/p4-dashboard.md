# P4 SIEM 리포트·Playbook

- 일자: 2026-10-29
- 환경: Wazuh 4.14.9 (OpenSearch Dashboards 2.19.6), Mac mini M4, OrbStack
- 결과: P4-0 매니저 설정 영구화, P4-1 대시보드, P4-2 ATT&CK 매핑, P4-3 Playbook, P4-4 주간 리포트 생성 스크립트

## P4-0 매니저 설정 영구화

- 문제: 룰·그룹 설정을 `docker cp`로 넣었더니 OrbStack 비정상 종료 때 유실됨(P3-3). named volume에 쓴 직후 VM이 죽으면 디스크 반영 전 쓰기가 사라진 것으로 추정
- 조치: 이미지의 `/wazuh-config-mount/` 방식 사용. `/etc/cont-init.d/0-wazuh-init`이 기동 시 `cp -r /wazuh-config-mount/* /var/ossec`를 실행(기존 파일은 소유자·권한 유지, 내용만 교체)
- 구성: `wazuh/docker-compose.override.yml`을 wazuh-docker single-node 디렉터리에 복사. 룰 4개와 그룹 agent.conf를 상대경로로 마운트. 업스트림 compose는 수정하지 않음
- 검증
  - 복사 로그에 5개 파일 확인, `scripts/wazuh_verify.sh`로 매니저 안 파일 = 저장소 파일(md5) 5개 `same`, 룰셋 로드, merged.mg localfile 4
  - 영구화 실측: 매니저 안의 `panoptes_xcorr_rules.xml`을 0바이트로 비운 뒤 재시작 → 저장소 내용으로 복원
- 운영 메모
  - 마운트 복사는 컨테이너 **시작 시**에만 일어난다. `docker compose up -d`는 compose 설정이 바뀌지 않으면 컨테이너를 다시 만들지 않으므로 파일만 고친 경우 반영되지 않는다(실측: `Running`만 출력, agent.conf DIFF)
  - `docker compose restart --no-deps wazuh.manager`로 재시작하자 OrbStack이 비정상 종료(signal 11, 2차). 어제(P3-3)에 이어 두 번째. 컨테이너 재시작 시 가상 네트워크 재연결이 방아쇠로 보임
  - 결론: 운영 중 반영은 Docker 재시작 없이 `scripts/wazuh_deploy.sh`(docker cp + chown/touch, 룰은 컨테이너 안 `wazuh-control restart`). 마운트는 다음 기동 때의 복원 보장용
  - 새 환경에서는 `agent_groups -a -g panoptes-waf`로 그룹 디렉터리를 먼저 만들어야 함(없으면 root 소유로 생성됨)
  - 검증 스크립트 1차 버전은 agent.conf 컨테이너 경로를 잘못 매핑(`etc/groups/` → `etc/shared/`)해 DIFF로 나왔음. 수정 후 same

## P4-1 대시보드

- 방식: UI 클릭이 아니라 저장 객체 NDJSON(`wazuh/dashboard/panoptes-dashboard.ndjson`)을 스크립트(`scripts/build_dashboard.py`)로 생성 → 대시보드 API `_import`로 가져오기. 재현·복원 가능
- 가져오기는 대시보드 로그인 세션의 브라우저에서 `fetch('/api/saved_objects/_import?overwrite=true')`로 수행(비밀번호 불필요). Saved Objects → Import 메뉴로도 가능
- 패널 7개

| 패널 | 유형 | 비고 |
|---|---|---|
| 가상 패치 차단 / DLP 탐지 / 교차 상관 | 숫자 타일(filters 집계) | 9 / 3 / 1 (10/26~10/29) |
| 룰별 알림 추이 | 시간축 누적 막대 | |
| 출처별(WAF/앱) | 도넛 | `data.panoptes_source` |
| 출발지 상위 10 | 가로 막대 | **정규화 필드 `srcip` 기준이라 10/28 21:06 이전 알림은 빠짐**. 전체 집계 1위(198.51.100.60, API 키 대입)가 안 보이는 이유 |
| MITRE 전술 분포 | 가로 막대 | Credential Access > Initial Access > Discovery |
| 룰별 건수 | 표(rule.id, description, count, max level) | |
| 고위험 알림(level ≥ 10) | 저장 검색 | 30건 |

- 숫자 타일 검산: 가상 패치 9 = 100211 6 + 100221 3, DLP 3 = 100220, 교차 1 = 100330
- 캡처: `docs/images/p4/` (사용자명 마스킹)

## P4-2 ATT&CK 매핑

- `docs/attack-mapping.md`: 룰 18개를 전술·기법·계층·동작(차단/탐지/앱 차단)으로 정리, 비어 있는 영역(DoS·봇, 탈취 계정 사용, 스캐닝) 명시

## P4-3 Playbook

- `docs/playbook.md`: 고위험 룰 9종(100330, 100220, 100211/100221, 100310, 100311, 100312, 100302/100303, 100305)
- 형식: 확인 → 판정 → 조치 → 오탐 고려 → 기록. 공통 1단계(출발지·대상 확인, 성공 로그인 여부)
- 원칙: SIEM 알림만으로 판단하지 않고 원본 로그로 재확인. 차단 후 정상 트래픽 403 0건 확인

## P4-4 주간 리포트

- `scripts/weekly_report.py`: alerts.json(보관 파일 포함)을 stdin으로 받아 기간별 Markdown 생성. 판단·권고는 넣지 않음
- 출발지는 `srcip` 우선, 없으면 원본 필드로 보정(정규화 이전 알림 포함)
- 1회분: `docs/reports/2026-W44.md` (10/26~10/29)
- P5에서 이 스크립트를 주기 실행·오탐 후보 분류로 확장

## 알려진 제약

- 대시보드 "출발지 상위"는 정규화 이후 데이터만. 과거 알림까지 보려면 `data.client_ip`·`data.transaction.client_ip` 패널을 따로 두거나 재수집 필요
- 저장 객체의 `version` 필드는 OSD 2.19.6 기준. 버전이 바뀌면 `build_dashboard.py` 인자로 지정
