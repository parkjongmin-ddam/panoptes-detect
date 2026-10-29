# panoptes-detect

웹 서비스 앞단의 WAF와 SIEM으로 탐지 운영(Detection Operations) 흐름을 직접 구성하는 검증 프로젝트입니다.
보호 대상 서비스부터 직접 개발하고, WAF 탐지 → 로그 수집 → 탐지 룰 → 오탐 튜닝 → 가상 패치·차단 전환 → 인증 공격 상관분석 → 로그 정규화·교차 상관까지 단계별로 실측하며 진행합니다.

이름은 그리스 신화에서 모든 것을 보는 감시자 아르고스의 별칭 Panoptes에서 가져왔습니다.

**결과 요약** (2026-10-26 ~ 10-29, 6단계 완료)

| 항목 | 수치 |
| --- | --- |
| 탐지 룰 | WAF 6 + 앱 11 + 교차 상관 1 = 18개 (MITRE ATT&CK 5개 기법 매핑) |
| 가상 패치 | 2개(경로 탐색, 디버그 엔드포인트), 차단 모드에서 정상 트래픽 403 0건 |
| 상관분석 | IP 기준 1, 계정 기준 1, IP×계정 2, API 키 1, WAF–앱 교차 1 — 모두 logtest 음성·양성 + 실트래픽으로 확인 |
| 오탐 조치 | 920350 1종. 룰 비활성 0건, 원인 제거로 해소 |
| 실측으로 뒤집힌 가정 | 응답 단계 WAF 차단 불가, 디코더 정규화 불가, if_matched_group 로드 순서, same_field 정적 필드 미적용 등 |
| 자동화 | 주간 리포트·오탐 후보 리포트 스크립트, 재현성 md5 일치, cron 주 1회 |

## 목표

- 탐지를 전제로 로그를 설계한 보호 대상 서비스 구성
- WAF(ModSecurity + OWASP CRS) 이벤트와 애플리케이션 보안 이벤트를 SIEM(Wazuh)으로 수집
- 단일 요청 탐지(WAF)와 여러 요청을 묶는 상관분석(SIEM) 룰 작성
- 정상 트래픽 기준 오탐 튜닝 후 차단 모드 전환, 취약 엔드포인트 가상 패치
- 모든 판단은 원본 로그 기준 실측으로 검증하고 기록

## 아키텍처

```
client
  │  HTTP (Host: shop.panoptes.lab)
  ▼
waf ── nginx + ModSecurity v3 + OWASP CRS 4.30.0      network: edge, dmz
  │      └ logs/modsec/audit.log (JSON)
  ▼
app ── panoptes-shop (FastAPI)                        network: dmz, internal
  │      └ logs/app/app.log (JSON, 보안 이벤트 코드)
  ▼
db  ── PostgreSQL 16                                   network: internal

pipeline ── Vector: 두 로그 → srcip·panoptes_source 추가 → logs/normalized/   (network: none)

Wazuh agent (Mac) ── 정규화 로그 수집 ──▶ Wazuh manager ─ 룰 평가 ─▶ indexer / dashboard
```

- 외부 포트는 WAF만 공개합니다. DB는 내부 네트워크 전용입니다.
- WAF가 넘긴 `X-Request-ID`를 앱이 그대로 사용해 WAF 로그와 앱 로그를 같은 ID로 연결합니다.
- 원 클라이언트 IP는 WAF(nginx realip)가 한 번만 판정해 `X-Real-IP`로 넘기고, 앱은 이 값만 신뢰합니다.
- 로그 정규화는 원천이 아니라 수집 단계(Vector)에서 합니다. 원본 JSON은 유지하고 공통 필드(`srcip`, `panoptes_source`)만 더해 WAF·앱 로그를 같은 출발지로 엮습니다.
- 수집 경로는 agent 로컬 설정이 아니라 Wazuh 그룹 설정(`agent.conf`)으로 배포합니다.

## 구성 요소

| 구성 요소 | 버전 / 값 |
| --- | --- |
| WAF | owasp/modsecurity-crs (nginx, 다이제스트 고정), ModSecurity v3.0.17, CRS 4.30.0, Paranoia Level 1 |
| 앱 | Python 3.12, FastAPI, SQLAlchemy 2.x, argon2 |
| DB | PostgreSQL 16 |
| SIEM | Wazuh 4.14.9 single-node (manager, indexer, dashboard) |
| 수집 | Wazuh agent 4.14.9 (macOS arm64) |
| 실행 환경 | Mac mini M4 (arm64), OrbStack |

## 진행 단계

| 단계 | 내용 | 상태 |
| --- | --- | --- |
| P0 | WAF(DetectionOnly) + Wazuh 베이스라인, 감사 로그 → alert 전 구간 확인 | 완료 |
| P0.5 | 보호 대상 서비스 개발, 앱 보안 이벤트 수집, 인증 공격 상관분석 | 완료 |
| P1 | 정상 트래픽 기준 오탐 수집·튜닝 | 완료 |
| P2 | 경로 탐색 가상 패치, 차단 모드 전환 | 완료 |
| P3 | 클라이언트 원 IP 보존, 인증·API 공격 탐지 확장, 객체 권한 위반 검증, 응답 내 비밀값 노출 탐지, 로그 정규화 파이프라인·WAF–앱 교차 상관 | 완료 |
| P4 | 매니저 설정 영구화, 대시보드(저장 객체), ATT&CK 매핑, Playbook, 주간 리포트 생성 | 완료 |
| P5 | 오탐 후보 분류·리포트 생성 자동화(스크립트·cron), 재현성 확인 | 완료 |

## 주요 실측 결과

| 단계 | 검증 | 결과 |
| --- | --- | --- |
| P0 | SQLi 테스트 요청 | CRS 942100 탐지 → Wazuh 100201 alert(MITRE T1190) |
| P0.5 | 같은 출발지에서 두 계정 로그인 실패 10회 | 개별 실패(100301), 계정 잠금 2건(100303), 상관분석 1건(100302, 8회/120초) |
| P1 | 특수문자 포함 정상 트래픽 | 실질 오탐은 920350(숫자 IP Host) 1종. 도메인 Host 접속으로 해소, 룰 비활성 없음 |
| P1 | 역검증 | 도메인 Host는 920350 0건, IP Host는 계속 탐지 |
| P2 | 차단 모드 + CRS만 | CRS까지 도달한 경로 탐색 요청 403, 앱 미도달 |
| P2 | 차단 모드 + 가상 패치 | 같은 요청 403, 감사 로그 룰 ID는 가상 패치(1000100)만 기록 |
| P2 | 차단 모드 정상 트래픽 14건 | 200 8건, 201 6건, 403 0건 |
| P3 | 원 IP 보존(realip http 수준) | ModSecurity·앱 로그 client_ip 일치, 신뢰 범위 밖 XFF 위조 무시 |
| P3 | 분산 스터핑·스프레이·API 키 대입 (기존 룰) | 3종 모두 상관 룰 미발생(미탐) |
| P3 | 같은 시나리오 (100310~100312 추가 후) | 100310 2건, 100311 1건, 100312 1건. logtest 음성 케이스 미발생 |
| P3 | 주문 ID 순차 조회 30건 + 관리자 API 3회 | 100304 27건 + 100305 5건 = 32건 |
| P3 | 응답 본문 비밀값, 응답 단계 차단 룰 | 감사 로그는 403, 클라이언트는 200과 본문 수신(차단 실패 실측). 탐지 전용 + 요청 단계 가상 패치로 전환 |
| P3 | 같은 출발지 WAF 가상 패치 적중 + 계정 잠금 | 교차 상관 100330 1건. 출발지가 다르면 미발생 |
| P4 | 매니저 안 룰 파일을 비운 뒤 재기동 | 마운트에서 복원(설정 영구화) |
| P5 | 10/26~10/29 알림 439건 오탐 분류 | 920350 오탐 후보(정상 경로 2xx 통과 36/50), 경로 탐색 룰은 정탐. 두 번 실행 md5 일치 |

## 탐지 룰

**WAF (ModSecurity)**

| ID | 내용 | 파일 |
| --- | --- | --- |
| 1000100 | `/files/` 경로 탐색 가상 패치, phase 1 즉시 403 | `waf/conf/modsecurity-override.conf` |

**Wazuh**

| ID | level | 내용 | 파일 |
| --- | --- | --- | --- |
| 100200 | 3 | ModSecurity 감사 이벤트 | `wazuh/rules/panoptes_rules.xml` |
| 100201 | 6 | CRS SQLi(942xxx) 매칭, T1190 | 〃 |
| 100210 | 7 | CRS 경로 탐색·LFI(930xxx) 매칭, T1083 | `wazuh/rules/panoptes_waf_vpatch_rules.xml` |
| 100211 | 10 | 가상 패치 적중(1000100), T1083 | 〃 |
| 100300 | 0 | 앱 접근 로그(알림 없음) | `wazuh/rules/panoptes_app_rules.xml` |
| 100301 | 5 | 로그인 실패, T1110 | 〃 |
| 100302 | 10 | 같은 IP 로그인 실패 8회/120초(브루트포스·크리덴셜 스터핑), T1110 | 〃 |
| 100303 | 10 | 계정 잠금, T1110 | 〃 |
| 100304 | 6 | 권한 거부(소유자·role), T1190 | 〃 |
| 100305 | 9 | 같은 IP 권한 거부 6회/60초(열거·IDOR 탐색), T1190 | 〃 |
| 100306 | 5 | 잘못된 API 키, T1110 | 〃 |
| 100307 | 5 | 업로드 거부 | 〃 |
| 100308 | 7 | 앱 경로 탐색 차단, T1083 | 〃 |
| 100310 | 10 | 같은 계정·다른 IP 로그인 실패 6회/300초(분산 크리덴셜 스터핑), T1110.004 | 〃 |
| 100311 | 10 | 같은 IP·다른 계정 로그인 실패 5회/300초(패스워드 스프레이), T1110.003 | 〃 |
| 100312 | 10 | 같은 IP 잘못된 API 키 10회/60초, T1110 | 〃 |
| 100220 | 12 | 응답 본문 비밀값 패턴 탐지(차단 아님, 응답 전달됨), T1552 | `wazuh/rules/panoptes_waf_vpatch_rules.xml` |
| 100221 | 10 | 디버그 엔드포인트 가상 패치 차단, T1190 | 〃 |
| 100330 | 13 | 같은 출발지 WAF 공격 탐지 + 계정 잠금 2회/600초(교차 상관), T1190·T1110 | `wazuh/rules/panoptes_xcorr_rules.xml` |

## 보호 대상 서비스: panoptes-shop

가상의 소규모 쇼핑 서비스입니다. 기능 자체보다 탐지할 이벤트가 로그로 남는 것이 목적입니다.

| 영역 | 엔드포인트 | 보안 이벤트 |
| --- | --- | --- |
| 회원 | `/auth/signup`, `/auth/login`, `/auth/logout` | `auth.login.success`, `auth.login.failure`, `auth.lockout` |
| 주문 | `/orders`, `/orders/{id}` (본인 주문만) | `authz.denied` |
| 관리자 | `/admin/users` (admin만) | `authz.denied` |
| 파트너 API | `/partner/products` (`X-API-Key`) | `apikey.invalid` |
| 파일 | `/me/avatar`, `/files/{path}` | `upload.rejected`, `path.traversal` |

- 비밀번호는 argon2, API 키는 SHA-256 해시로만 저장합니다.
- 비밀번호·세션 값·API 키 원문은 로그에 남기지 않습니다(테스트로 확인).
- 시드 계정과 API 키는 검증 전용 값입니다(`app/seed.py`).

## 디렉터리

```
app/                 보호 대상 서비스(FastAPI), Dockerfile
tests/               pytest (기능·보안 동작·로그 위생)
waf/conf/            ModSecurity override(가상 패치·DLP), realip(원 IP 보존)
pipeline/            Vector 정규화 설정
wazuh/groups/        그룹 agent.conf (수집 경로)
wazuh/rules/         Wazuh 커스텀 룰
wazuh/tests/         wazuh-logtest 입력 샘플(음성·양성 케이스)
wazuh/dashboard/     대시보드 저장 객체(NDJSON)
wazuh/docker-compose.override.yml  매니저 설정 마운트(wazuh-docker single-node에 복사)
logs/normalized/     정규화 로그(Wazuh 수집 대상, git 제외)
scripts/             트래픽·검증·리포트 스크립트
config/              허용 출발지 목록(오탐 분류 입력)
docs/                단계별 구성·검증 기록
intents/             목표·범위(intent), 서비스 명세(spec)
compose.yaml         profiles: core(waf·app·db·pipeline), echo(P0 회귀용)
```

## 실행

사전 준비: Docker 엔진(OrbStack 또는 Docker Desktop), Python 3, Wazuh single-node 스택([wazuh-docker](https://github.com/wazuh/wazuh-docker) v4.14.9, 별도 디렉터리).

```bash
cp .env.example .env
# .env: WAF_TAG(다이제스트), SESSION_SECRET(openssl rand -hex 32), MODSEC_RULE_ENGINE 설정
mkdir -p logs/modsec logs/app logs/normalized
docker compose --profile core up -d --build
docker compose --profile core ps
```

Wazuh 룰·그룹 설정 배포(P4-0부터 마운트 방식):

```bash
docker exec single-node-wazuh.manager-1 /var/ossec/bin/agent_groups -a -g panoptes-waf -q
cp wazuh/docker-compose.override.yml ../wazuh-docker/single-node/docker-compose.override.yml
(cd ../wazuh-docker/single-node && docker compose up -d wazuh.manager)
sh scripts/wazuh_verify.sh
```

마운트는 컨테이너가 **시작될 때** 복사하므로 재기동 후에는 항상 저장소 내용으로 복원됩니다. 운영 중 파일을 고친 뒤 바로 반영하려면 Docker 수준 재시작 없이 컨테이너 안에서 반영합니다(이 환경의 OrbStack은 컨테이너 재시작 중 두 차례 비정상 종료됨).

```bash
sh scripts/wazuh_deploy.sh      # docker cp + 소유자·시각 갱신 + 룰 변경 시 wazuh-control restart
sh scripts/wazuh_verify.sh
```

대시보드 저장 객체는 `wazuh/dashboard/panoptes-dashboard.ndjson`을 Dashboards Management → Saved objects → Import 로 가져옵니다.

`agent.conf`의 수집 경로는 `/opt/panoptes/logs/normalized/`로 고정되어 있습니다. 호스트에서 한 번만 링크를 만듭니다.

```bash
sudo mkdir -p /opt/panoptes && sudo ln -s "$PWD/logs" /opt/panoptes/logs
```

## 스크립트

| 스크립트 | 용도 |
| --- | --- |
| `scripts/p0_smoke.py` | P0 베이스라인 확인(DetectionOnly 기준) |
| `scripts/normal_traffic.py` | 정상 사용 흐름 생성, 오탐 수집·차단 모드 영향 확인 |
| `scripts/traversal_probe.py` | `/files` 경로 탐색 가상 패치 검증(본인 검증 환경 대상) |
| `scripts/auth_attack_sim.py` | 분산 스터핑·스프레이·API 키 대입 시나리오(틀린 비밀번호만, 예약 대역 IP) |
| `scripts/alert_summary.py` | alerts.json에서 panoptes 룰 알림을 룰별로 요약 |
| `scripts/corr_logtest_build.py` | 교차 상관 룰(100330) logtest 입력(음성·양성) 생성 |
| `scripts/normalize_sample.py` | Vector 없이 정규화 결과를 만들어 logtest로 미리 확인 |
| `scripts/wazuh_deploy.sh` | 룰·그룹 설정을 컨테이너 재시작 없이 반영 |
| `scripts/wazuh_verify.sh` | 매니저 설정 배포 확인(파일 일치·룰셋 로드·그룹 묶음) |
| `scripts/build_dashboard.py` | 대시보드 저장 객체 NDJSON 생성 |
| `scripts/weekly_report.py` | alerts.json → 주간 리포트 Markdown |
| `scripts/fp_triage.py` | 오탐 후보 분류(4기준, 자동 조치 없음) |
| `scripts/run_reports.sh` | 알림 덤프 → 두 리포트 생성. cron 주 1회 |

테스트 트래픽은 본인이 구성한 검증 환경에만 보냅니다.

## 설계 원칙

- 로그 우선: 탐지할 상황과 이벤트 코드를 먼저 정하고 기능을 그 기준에 맞춥니다.
- 룰 비활성 지양: 오탐은 룰을 끄기보다 원인(예: IP 직접 접속)을 제거해 해소합니다. 예외가 필요하면 경로·출발지 단위로 가장 좁게 둡니다.
- 단계 분리 검증: 효과가 섞이지 않도록 조건을 하나씩 바꿔 확인합니다(예: CRS만 → 가상 패치 추가).
- 원본 로그 기준 판단: SIEM 알림만 보지 않고 감사 로그·앱 로그·nginx 접근 로그로 직접 확인합니다.

## 알려진 제약

| 항목 | 내용 |
| --- | --- |
| 클라이언트 IP | OrbStack 포트 포워딩은 출발지 IP를 게이트웨이 주소로 바꿉니다(외부 기기 포함, 실측). 앞단 프록시 신뢰 모델로 X-Forwarded-For를 원 IP로 인정하며, 신뢰 범위 안에서는 헤더 위조가 가능합니다. |
| 외부 클라이언트 | 같은 Wi-Fi 휴대폰 접속은 확인했습니다. Windows(유선) 호스트에서의 접속은 네트워크 구성 문제로 미완료입니다. |
| 계정 열거 | 실존 계정이 잠기면 423, 미존재 계정은 401로 응답해 계정 존재 여부가 드러납니다(미조치). |
| 응답 단계 차단 | ModSecurity-nginx는 응답 본문(phase 4) 차단 시점에 헤더가 이미 전송되어 실제로 막지 못합니다. 응답 본문 룰은 탐지 전용이고, 알려진 노출 경로는 요청 단계 가상 패치로 막습니다. |
| 감사 로그 응답 본문 | 로그 위생을 위해 응답 본문(part E)을 감사 로그에서 제외했습니다. 응답 본문 조사는 불가합니다. |
| 매니저 설정 영구화 | `/wazuh-config-mount/` 마운트로 전환(P4-0). 새 환경에서는 `panoptes-waf` 그룹을 먼저 만들어야 합니다. |
| 룰 파일 로드 순서 | if_matched_group 룰은 참조 룰 파일보다 뒤에 로드되어야 합니다(`panoptes_xcorr_rules.xml`). |
| 포트 노출 | Wazuh 대시보드·indexer·API가 호스트의 모든 인터페이스에 열려 있습니다. |
| 감사 로그 범위 | `RelevantOnly` 설정이라 룰 매칭이 없는 정상 2xx 요청은 감사 로그에 남지 않습니다. |

## 문서

| 문서 | 내용 |
| --- | --- |
| `intents/panoptes-detect/intent.md` | 목표, 범위, 단계별 완료 기준 |
| `intents/panoptes-detect/spec.md` | 보호 대상 서비스 명세 |
| `docs/p0-setup.md` | P0 베이스라인 구성·트러블슈팅 |
| `docs/p05-app.md` | 보호 대상 서비스 구성 |
| `docs/p05-wazuh-app-rules.md` | 앱 로그 수집, 인증 공격 상관분석 |
| `docs/p1-tuning.md` | 오탐 튜닝 |
| `docs/p2-virtual-patch.md` | 가상 패치, 차단 모드 전환 |
| `docs/p3-client-ip.md` | 원 클라이언트 IP 보존, XFF 위조 취약점 수정 |
| `docs/p3-auth-detection.md` | 인증·API 공격 탐지 확장, Playbook 초안 |
| `docs/p3-pipeline-correlation.md` | 객체 권한 위반 검증, 응답 내 비밀값 노출, 정규화 파이프라인·교차 상관 |
| `docs/p4-dashboard.md` | 매니저 설정 영구화, 대시보드, 리포트 |
| `docs/p5-automation.md` | 오탐 후보 분류·리포트 자동화 |
| `docs/attack-mapping.md` | MITRE ATT&CK 매핑·커버리지 |
| `docs/playbook.md` | 고위험 알림 대응 Playbook |
| `docs/reports/` | 주간 리포트(스크립트 생성) |
| `docs/references.md` | 참고 자료 |

블로그 연재: [panoptes-detect P0 — ModSecurity CRS 감사 로그를 Wazuh alert로 잇는 베이스라인](https://parkjongmin-ddam.github.io/infra/security/panoptes-p0-baseline/)
