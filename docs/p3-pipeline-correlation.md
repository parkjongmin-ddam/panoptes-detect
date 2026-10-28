# P3-3 객체 권한 위반 검증, 응답 내 비밀값 노출, WAF–앱 교차 상관

- 일자: 2026-10-28
- 환경: Mac mini M4 (arm64), OrbStack, ModSecurity-nginx v1.0.4 + libmodsecurity 3.0.17, Wazuh 4.14.9, Vector 0.59.0
- 결과: 완료 — intent의 P3 완료 기준 잔여 3항목 실측. 정규화 파이프라인(Vector) 도입, 교차 상관 룰 100330 동작

## 1. 배경

P3-1(원 IP), P3-2(인증 공격 상관)를 마친 뒤 intent.md의 P3 완료 기준과 대조하니 세 항목이 남아 있었다.
README에 "완료"로 표시한 것을 "진행 중"으로 되돌리고 이 세 항목을 처리했다.

| 항목 | 결과 |
|---|---|
| 객체 권한 위반 실트래픽 검증 | 기존 룰 100304/100305 정상. role 거부 이벤트의 user 필드 누락 수정 |
| 응답 내 비밀값 노출 탐지 | WAF 응답 단계는 탐지만 가능(차단 불가 실측). 요청 단계 가상 패치로 차단, 로그 위생 조치 |
| 계정 잠금–WAF 탐지 연계 | 수집 파이프라인 정규화(srcip)로 두 로그를 엮어 교차 상관 룰 100330 동작 |

## 2. 객체 권한 위반 (IDOR·권한 상승) 실트래픽

- `scripts/auth_attack_sim.py idor`: bob으로 정상 로그인 → 주문 ID 1~30 순차 조회 → 관리자 API 3회
- 결과: 200 1건(본인 주문), 404 29건(남의 주문, `authz.denied owner`), 403 3건(`authz.denied role`)
- 알림: 100304 ×27 + 100305 ×5 = 32 = owner 29 + role 3. 100305는 6·12·18·24·30번째에 발생
- 발견: role 거부 이벤트에 `user` 필드가 없어 dstuser가 빔(P3-2의 `username` 문제와 같은 종류) → 앱 수정, 테스트 강화
- 코드상 존재하지 않는 주문 ID 조회는 보안 이벤트 없이 404만 반환한다. 이번 실측에서는 정상 트래픽이 만든 주문이 30건 이상이라 전부 실존 ID였고, 이 동작은 실측으로 확인하지 못했다

## 3. 응답 내 비밀값 노출 탐지 (DLP)

### 시나리오
- `/debug/config`: 운영에 실수로 남은 디버그 엔드포인트 재현. `LEAK_DEMO=true`일 때만 응답, 기본 404
- 응답 값은 전부 가짜(AWS 공식 문서 예시 키 `AKIAIOSFODNN7EXAMPLE`, 형식만 흉내 낸 개인키). 실제 설정값이 섞이지 않음을 테스트로 확인

### 단계별 실측

| 단계 | 조치 | 클라이언트 | 감사 로그 | 판정 |
|---|---|---|---|---|
| A | 응답 본문 룰(1000200, phase 4 deny), 검사 MIME 기본값 | 200, 270B, 키 포함 | 1000200 0건 | 미탐: `SecResponseBodyMimeType text/plain text/html text/xml`에 JSON 없음 |
| B | 검사 MIME에 `application/json` 추가 | **200, 270B, 키 포함** | **403, 1000200 적중** | 탐지는 되나 차단 실패. 로그만 차단으로 남음 |
| 실험 | `sanitiseMatched`로 로그 가리기 | - | - | libmodsecurity 3.0.17 미지원(`Action: SanitiseMatched is not yet supported`) |
| C | 탐지 전용(pass) + 표시 변수(1000200 nolog → 1000202 log) + 감사 로그 part E 제외 | 200, 270B | 1000202, 비밀값 0건 | 탐지 로그에 비밀값 미저장 |
| D | 요청 단계 가상 패치 1000201(`/debug/` phase 1 deny) | 403, 146B(대소문자·인코딩 변형 포함) | 1000201 | 실제 차단 |

### B단계 원인
- nginx 오류 로그: `Access denied with code 403 (phase 4) ... while sending to client` 직후 `[alert] header already sent`
- ModSecurity-nginx 커넥터는 응답 본문 검사가 끝날 때까지 응답 헤더를 붙잡지 않는다. phase 4 차단 결정 시점에 헤더는 이미 전송됨. 관련 PR(ModSecurity-nginx#384)은 미병합
- 운영 관점: 감사 로그·Wazuh에는 "403 차단"으로 남는데 실제로는 유출됨. 응답 단계 룰을 deny로 두면 잘못된 안심을 준다

### 로그 위생
- B단계에서 비밀값이 세 곳에 다시 저장됨: 감사 로그 응답 본문(part E), 감사 로그 매칭 메시지, nginx 오류 로그 매칭 값
- 조치: 매칭 룰은 nolog + setvar, 표시 변수를 보는 룰이 기록(매칭 값이 "1"). part E 제외(`WAF_AUDIT_PARTS=ABIJDFHZ`)
- 트레이드오프: 이후 모든 이벤트에서 감사 로그로 응답 본문을 볼 수 없음

### Wazuh
- 100220 (level 12): 1000202 탐지. 설명에 "NOT blocked, response delivered" 명시
- 100221 (level 10): 1000201 가상 패치 차단

## 4. 계정 잠금–WAF 탐지 연계

### 문제
- WAF 로그의 출발지는 `transaction.client_ip`, 앱 로그는 `client_ip`. Wazuh `same_field`는 같은 이름끼리만 비교해 두 로그를 엮을 수 없음

### 설계 검토
| 안 | 내용 | 결과 |
|---|---|---|
| 앱 로그에 WAF 필드 이름 추가 | 확실하지만 앱이 ModSecurity 스키마에 결합 | 보류 |
| Wazuh 자식 디코더로 srcip 추출 | 설정 검사 통과, logtest에서 **JSON 필드 해석이 사라지고 기존 룰 전부 미매칭** | 실패(롤백) |
| 수집 파이프라인 정규화 | 원천 로그를 바꾸지 않고 수집 단계에서 공통 필드 부여 | **채택** |

### 파이프라인 (Vector)
- `pipeline/vector.yaml`: 원본 로그 → JSON 파싱 → `srcip`(WAF: transaction.client_ip, 앱: client_ip), `panoptes_source`(modsecurity/app), `panoptes_schema`(v1) 추가 → `logs/normalized/`. 원본 구조 유지, 파싱 실패 줄은 `dropped.log`
- 네트워크 없음(`network_mode: none`), 원본 읽기 전용, `read_from: end`(전환 시 과거 로그 재수집 방지)
- Wazuh agent 수집 경로를 정규화본으로 전환(`agent.conf`)
- 단계별 확인: ① 정규화 결과를 손으로 만들어 logtest(JSON 해석·기존 룰 유지, `srcip` 채워짐) ② 원본 증가분 = 정규화본 건수(WAF 1, 앱 15) ③ 전환 후 알림의 location이 전부 normalized, srcip·v1 존재

### 룰 100330
- `panoptes_corr` 그룹: WAF 공격 룰(100201/100210/100211/100220/100221) + 앱 잠금(100303)
- `if_matched_group panoptes_corr` + `same_srcip` + `different_field panoptes_source`, 2회/600초, level 13
- 순서 무관(WAF→잠금, 잠금→WAF)

### 룰 옵션 실측 (변형 8종, logtest)
| 조건 | 동작 |
|---|---|
| `same_srcip` (JSON에서 온 srcip) | 동작. json 디코더가 srcip를 정적 필드로 해석 |
| `same_field srcip` / `different_field srcip` | 미동작(정적 필드). different_field는 비교 없이 통과 |
| `same_field` / `different_field panoptes_source` | 동작(동적 필드) |
| if_matched_group + frequency 2 | 현재 + 이전 1건 |

### 발견: 룰 파일 로드 순서
- 같은 조건의 룰이 `panoptes_app_rules.xml` 안에서는 발생하지 않고, 마지막에 로드되는 실험 파일에서는 발생
- if_matched_group 룰은 로드 시점까지 읽힌 그룹 룰에만 연결되는 것으로 보임. WAF 룰 파일이 뒤에 로드되어 연결되지 않았음
- 조치: 교차 상관 룰을 `panoptes_xcorr_rules.xml`로 분리(이름 순 마지막). 룰 내용 변경 없이 동작

### 검증
- logtest 음성·양성: A(같은 IP 잠금 2회) 미발생, B(WAF→같은 IP 잠금) 발생, C(WAF→다른 IP 잠금) 미발생, D(잠금→같은 IP WAF) 발생
- 실트래픽 1차: 가상 패치(.104)와 잠금(.101)의 출발지가 달라 미발생 — 시뮬레이터가 IP를 순서대로 바꿔 잠금 IP가 누적 실패 횟수에 따라 달라지는 것을 고려하지 않은 설계 오류. 룰은 올바르게 동작(음성)
- 실트래픽 2차: 같은 출발지(198.51.100.77)에서 가상 패치 + bob 실패 5회 → 100211 ×1, 100301 ×4, **100330 ×1**

## 5. 트러블슈팅

| 증상 | 원인 | 조치 |
|---|---|---|
| OrbStack 비정상 종료(signal 11), `vmnet unresponsive` | 미확정. 컨테이너 반복 재생성·매니저 반복 재시작 중 발생 | OrbStack 재기동, 컨테이너 재기동 |
| 수집 경로 전환 후 알림 0건. agent `localfile` 0개 | OrbStack 재시작 직후 매니저가 만든 다중 그룹 묶음(merged.mg)에 panoptes-waf 설정 내용이 빔. 이후 `docker cp`로 다시 넣어도 묶음 미갱신 | 소유자·권한을 기본 그룹 파일에 맞추고 touch → 묶음 재생성. 원인이 권한인지 수정 시각인지는 수정 전 상태를 확인하지 않아 미확정 |
| `agent_groups -S`가 synchronized | 묶음 내용과 무관하게 agent가 매니저의 현재 묶음과 같으면 synchronized | 배포 확인은 묶음 내용(`grep localfile merged.mg`)과 agent 쪽 `Analyzing file` 로그로 |
| `Group 'panoptes_corr' was not found` | 생성 스크립트 오류로 100330이 100303 안에 중첩·중복 삽입(XML 문법은 통과) | 파일 재작성, 룰 ID 중복 검사 추가 |
| logtest 샘플 없음 | Vector 시작(read_from: end) 전 요청은 정규화본에 없음 | 샘플 선택 조건 확장 |

## 6. 판단 메모

- 설정 검사(`analysisd -t`, `nginx -t`) 통과 ≠ 동작. 디코더·룰 옵션·파일 순서 모두 logtest 음성·양성으로 확인해야 했다
- 응답 단계 WAF 룰은 탐지까지. 차단은 요청 단계 가상 패치와 앱 수정으로
- 탐지 로그가 비밀값의 2차 유출 경로가 되지 않도록 룰을 설계한다
- 정규화는 원천이 아니라 수집 단계에서. Wazuh 디코더만으로는 JSON 해석과 필드 정규화를 함께 할 수 없었다
- 재발 방지 과제: 매니저 설정(룰·그룹)을 `docker cp`가 아니라 마운트로 영구화하고, 배포 뒤 묶음 내용을 확인하는 절차를 둔다(P4)

## 7. 알려진 약점·제약

- 계정 열거: 잠긴 실존 계정 423 vs 미존재 계정 401(미조치)
- Vector 정규화본에만 `panoptes_source`가 있으므로 원본 로그를 직접 수집하면 100330은 동작하지 않는다
- `read_from: end` 때문에 Vector 재시작 사이의 로그는 정규화본에 없다(검증 환경 전제)
- 응답 본문 검사는 MIME 목록에 있는 형식만. 감사 로그 part E 제외로 응답 본문 조사 불가

## 8. 다음 단계

- P4: 대시보드·주간 리포트·Playbook(100310~100312, 100330, 100220/100221 포함), 매니저 설정 영구화
