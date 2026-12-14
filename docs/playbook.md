# 대응 Playbook (P4-3)

- 대상: panoptes-detect 고위험 알림(level ≥ 9). 대시보드 `panoptes-detect`의 "고위험 알림" 패널에서 시작
- 형식: 확인 → 판정 → 조치 → 오탐 고려 → 기록. 조치 명령은 검증 환경 기준
- 공통 조회: `docker exec single-node-wazuh.manager-1 tail -n 5000 /var/ossec/logs/alerts/alerts.json | python3 scripts/alert_summary.py --since <ISO>`

## 공통 1단계: 출발지·대상 확인

| 확인 | 방법 |
|---|---|
| 출발지가 내부인가 | 10.77.0.1 = edge 게이트웨이(호스트 포트포워딩 경유. XFF가 없으면 원 IP 미보존, guard 허용목록 포함), 10.77.0.2~15 = edge 자동 할당(WAF 등), 10.77.0.100 이상 = 재생용 송신 컨테이너. dmz 등 내부망 대역은 자동 할당이므로 `docker network inspect`로 확인. 근거: compose.yaml `networks`, docs/lab-source-ip.md. 운영에서는 LB·모니터링 대역 목록과 대조 |
| 같은 출발지의 다른 알림 | 대시보드 "출발지 상위" 클릭 → 필터. 또는 `alert_summary.py` 출력에서 ip로 grep |
| WAF와 앱 양쪽 기록 | `request_id`로 `logs/normalized/modsec.log`와 `app.log` 대조 |
| 성공 로그인 여부 | 같은 출발지·계정의 `auth.login.success`가 공격 시간대에 있는지 (`grep '"auth.login.success"' logs/normalized/app.log`) |

## 자동 차단 (panoptes-guard Active Response)

- 대상: **100302, 100311, 100312, 100330**. 알림마다 Mac 호스트 agent에서 `guard ar`가 실행되어 출발지 IP를 WAF 차단 목록에 넣는다 (TTL 600초, 60초당 최대 5건, 허용목록 제외)
- 기준·제외 사유: `wazuh/manager/panoptes-guard-ar.xml` 주석, panoptes-guard spec-stage2d 2절
- 확인: `sudo tail -n 20 /opt/panoptes/guard/log/ar.jsonl` (action block/skip/defer, reason, ip_field), `cat guard/blocklist.conf`
- 해제: TTL 만료 후 launchd `kr.panoptes.guard-sweep`(60초 주기)이 해제. 오탐이면 즉시 수동 해제 `sudo /opt/panoptes/guard/bin/guard unblock --policy /opt/panoptes/guard/policy.toml --ip <IP> --reason "<사유>"` (사유는 ar.jsonl `note`에 남음. 시간 창당 차단 수 상한 기록은 줄지 않음, panoptes-guard spec-stage2e). WAF 적용은 nginx reload 완료 후라 확인 요청은 1~2초 뒤에 보낸다(차단도 같음)
- 아래 각 절의 "출발지 차단"은 자동 차단 대상 룰이면 이미 실행된 상태다. 조치는 차단 확인과 계정 측 조치부터 진행
- 계정 일시 정지: **100309**. `guard ar --target account`가 계정(`dstuser`)을 정지 목록 `guard/suspended-accounts.txt`에 넣고, 앱이 해당 계정의 요청·로그인을 403으로 거부한다 (TTL 600초, 60초당 최대 5건, 허용목록 `admin`, 세션은 유지). reload는 없지만 해제 직후 요청 1건이 아직 403인 사례가 있어 확인은 몇 초 뒤에 한다. 해제: `sudo /opt/panoptes/guard/bin/guard unblock --policy /opt/panoptes/guard/policy.toml --account <계정> --reason "<사유>"` (panoptes-guard spec-stage2f)

### 자동 대응 상태 알림 (100400번대, panoptes-guard spec-stage2g)

guard 기록(ar.jsonl)을 수집해 만든 알림. 대시보드 하단 "guard:" 패널 3개에서도 본다.

| 룰 | level | 의미 | 조치 |
|---|---|---|---|
| 100403 | 12 | **상한 보류: 탐지된 공격 출발지(계정)가 차단되지 않음** | 아래 절차 |
| 100405 | 12 | guard 실행 오류 (AR·sweep·수동 해제) | `sudo tail /opt/panoptes/guard/log/ar.jsonl`·`sweep.log`의 error 확인. sweep의 reload 실패는 차단이 풀리지 않는 상태가 계속됨 → WAF 컨테이너·docker 소켓 확인 |
| 100406 | 12 | 알림의 계정 이름 검증 실패 (정지 목록 주입 시도 가능성) | 원본 앱 로그에서 해당 요청의 `user` 값·출발지 확인, 가입 경로 점검 |
| 100404 | 10 | 시계 차이로 판단 보류 | 매니저·호스트 시계 확인 |
| 100401·100402·100407·100408·100409 | 3~5 | 차단·정지·수동 해제·만료 해제·허용목록 | 기록용 |

100403 (상한 보류)

1. 확인: 알림의 `data.ip`/`data.account`, `data.rule`(원 탐지 룰), 같은 시각의 100401·100402 건수(창 안에서 상한을 채운 차단들)
2. 판정: 한 번에 많은 출발지가 탐지된 것인지(분산 공격), 오탐 대량 발생인지(같은 룰이 정상 트래픽에 반응)
3. 조치: 공격이 계속되면 창(60초)이 지난 뒤 다음 탐지 알림에서 guard가 다시 판단해 차단한다. 분산 공격이 지속되면 상한 상향(`max_blocks_per_window`) 또는 상위 차단(WAF 룰·대역 차단)을 검토. 오탐이면 원 탐지 룰 조정
4. 기록: 보류 대상 목록, 이후 차단 여부

---

## 100330 교차 상관: 같은 출발지에서 WAF 공격 + 계정 잠금 (level 13)

**의미**: 한 출발지가 웹 취약점 공격과 계정 공격을 함께 시도. 표적형 공격 가능성.

1. 확인: 알림의 `srcip`, 잠긴 계정(`dstuser`), 10분 안의 WAF 룰(100211/100221/100201/100220)
2. 성공 여부: 그 계정의 `auth.login.success`가 있으면 **계정 탈취 의심으로 격상**
3. 조치
   - 계정: 세션 무효화(앱 DB `sessions` 삭제), 비밀번호 재설정 유도, MFA 강제(운영)
   - 출발지: 자동 차단됨(guard AR). 장기 차단이 필요하면 검증 환경에서는 override에 `SecRule REMOTE_ADDR "@ipMatch <ip>" "id:1000300,phase:1,deny"` 추가 후 `nginx -t`·재기동
4. 오탐 고려: 보안 점검(스캐너)과 QA 계정이 같은 출발지에서 돌면 발생. 점검 일정·출발지 목록과 대조
5. 기록: 출발지, 계정, 공격 유형, 성공 여부, 조치, 사용자 통지 여부

## 100220 DLP 탐지: 응답 내 비밀값 패턴 (level 12)

**의미**: 응답 본문에 클라우드 키·개인키 형식이 있었고, **응답은 전달됐다**(차단 아님, P3-3 실측).

1. 확인: `request.uri`, `response.http_code`, 요청 출발지. 감사 로그에는 본문이 없으므로(part E 제외) 앱 로그·앱 소스로 어떤 값이 나갔는지 확인
2. 판정: 실제 비밀값인지(검증 환경은 가짜 값). 실제라면 **유출 사고**로 처리
3. 조치
   - 즉시: 해당 경로 요청 단계 가상 패치(100221처럼 `@beginsWith` 룰) → 앱 수정 배포
   - 비밀값: 키 회전(클라우드 콘솔), 개인키 교체
   - 로그: 비밀값이 다른 로그(앱 stdout, 프록시)에 남았는지 점검 후 삭제
4. 오탐 고려: 문서·예시 키(AWS 문서 예시 등), 테스트 픽스처. 패턴 예외는 경로 단위로
5. 기록: 노출 경로, 노출 기간(첫 요청~차단), 키 회전 여부

## 100211 / 100221 가상 패치 차단 (level 10)

**의미**: 알려진 취약 경로(/files 경로 탐색, /debug)를 요청 단계에서 막음. 공격은 앱에 닿지 않았다.

1. 확인: `request.uri`(인코딩 변형 포함), 출발지, 같은 출발지의 반복 횟수
2. 판정: 1~2회면 스캐너 가능성, 반복·변형 시도면 표적 탐색
3. 조치: 반복이면 출발지 차단 후보. 앱 패치가 배포되면 가상 패치 해제 시점 기록
4. 오탐 고려: 정상 파일명에 `..`이 들어가는 경우(없어야 정상). 내부 점검 도구
5. 기록: URI 변형 목록, 출발지, 앱 패치 상태

## 100310 분산 크리덴셜 스터핑 (level 10)

**의미**: 여러 출발지가 한 계정을 공격. IP 기준 룰(100302)을 피하는 패턴.

1. 확인: 대상 계정, 300초 내 출발지 수(`previous_output`), 실패 사유(bad_password/locked)
2. 성공 여부: 같은 계정의 `auth.login.success` → 있으면 탈취 의심 격상
3. 조치: 계정 세션 무효화·비밀번호 재설정 유도·MFA. 출발지 대역이 몰려 있으면 대역 차단 후보
4. 오탐 고려: 모바일 사용자가 셀룰러 전환으로 IP가 바뀌며 오입력 반복. 출발지가 같은 ISP 대역이고 횟수가 임계 근처면 사용자 확인
5. 기록: 출발지 목록, 통지 여부

## 100311 패스워드 스프레이 (level 10)

**의미**: 한 출발지가 여러 계정에 같은 비밀번호 시도. 계정당 1회라 잠금을 피한다.

1. 확인: 출발지, 대상 계정 수, 실존/미존재 비율(`reason` unknown_user 비율이 높으면 계정 목록 기반 공격)
2. 성공 여부: 같은 출발지의 `auth.login.success` → 해당 계정 우선 조치
3. 조치: 출발지 일시 차단(자동 차단됨, guard AR), 공통 비밀번호 정책 점검
4. 오탐 고려: NAT·사내 프록시 뒤 다수 사용자(같은 IP, 여러 계정이 정상). 출발지가 알려진 NAT면 임계 상향 또는 출발지 예외(좁게)
5. 기록: 시도 계정 목록, 성공 계정

## 100312 API 키 무차별 대입 (level 10)

1. 확인: 출발지, 시도 횟수, 엔드포인트
2. 성공 여부: 같은 출발지의 파트너 API 2xx 응답
3. 조치: 출발지 차단(자동 차단됨, guard AR) 또는 레이트리밋. 유효 키 유출 의심 시 키 회전
4. 오탐 고려: 키 교체 직후 구 키를 쓰는 파트너 배치. 파트너 연락처로 확인
5. 기록: 시도 횟수, 키 회전 여부

## 100302 같은 IP 로그인 실패 반복 / 100303 계정 잠금 (level 10)

1. 확인: 출발지, 계정, 10분 내 실패 횟수. 100310/100311/100330이 함께 있으면 그쪽 절차 우선
2. 판정: 단일 계정·단일 출발지면 사용자 오입력 가능성 큼
3. 조치: 잠금은 10분 후 자동 해제. 100302는 출발지 자동 차단됨(guard AR). 반복되면 사용자 확인
4. 오탐 고려: 비밀번호 변경 직후 저장된 구 비밀번호로 재시도하는 클라이언트
5. 기록: 사용자 확인 결과

## 100305 같은 IP 권한 거부 반복 (level 9)

**의미**: 남의 주문 ID를 순차 조회(IDOR 탐색) 또는 관리자 API 반복 호출.

1. 확인: 출발지, 로그인 계정, `reason`(owner/role), 조회한 ID 범위(`order_id`)
2. 판정: ID가 연속 증가하면 탐색. 성공(200) 응답이 섞였는지 확인(앱이 소유자 검사를 하므로 없어야 정상)
3. 조치: 계정 세션 무효화, 출발지 차단 후보. 성공 응답이 있었다면 앱 취약점으로 처리
4. 오탐 고려: 사용자가 북마크한 옛 주문(소유권 이전) 반복 접근. 횟수가 임계 근처이고 ID가 고정이면 정상
5. 기록: 조회 ID 범위, 성공 여부

## 100309 같은 계정 권한 거부 반복 (level 10, 계정 자동 정지)

**의미**: 한 계정이 60초 안에 권한 거부 6회 이상. 출발지가 바뀌어도 계정 기준으로 묶인다(100305는 IP 기준).

1. 확인: 정지 여부(`sudo tail /opt/panoptes/guard/log/ar.jsonl`의 `account`, `cat guard/suspended-accounts.txt`), 같은 계정의 출발지 목록, `reason`(owner/role)
2. 판정: 100305와 같음. 정지 후 같은 계정의 `authz.suspended`(앱 로그)가 계속되면 자동화 도구 사용 가능성 높음
3. 조치: 정지는 이미 실행된 상태. 계정 탈취가 의심되면 비밀번호 재설정·세션 삭제(앱 DB `sessions`)를 추가로 진행
4. 오탐 고려: 100305와 같음. 정상 사용자로 확인되면 즉시 `guard unblock --account`로 해제하고 사유를 남김
5. 기록: 계정, 정지·해제 시각, 사유

---

## 참고: 차단 조치 후 확인

- WAF 차단 룰 추가 후: `docker compose exec waf nginx -t` → `docker compose --profile core up -d --force-recreate waf` → 정상 트래픽(`scripts/normal_traffic.py`) 403 0건 확인
- 모든 조치는 원본 로그(`logs/normalized/*.log`, `logs/modsec/audit.log`)로 재확인. SIEM 알림만으로 판단하지 않는다
