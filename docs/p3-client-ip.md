# P3-1 원 클라이언트 IP 보존

- 일자: 2026-10-28
- 환경: Mac mini M4 (arm64), OrbStack, ModSecurity-nginx v1.0.4 + libmodsecurity 3.0.17, CRS 4.30.0
- 결과: 완료 — ModSecurity·앱 로그가 같은 원 IP를 기록, 신뢰 범위 밖 X-Forwarded-For 위조 무시, 앱의 XFF 위조 취약점 수정
- 이후 변경(2026-12-14): edge 대역을 10.77.0.0/24로 고정해 게이트웨이·`WAF_TRUSTED_PROXY` 기본값이 10.77.0.1로 바뀜. 아래 192.168.107.1·192.168.97.x는 당시 실측값 (docs/lab-source-ip.md)

## 1. 문제

- P0부터 WAF·앱 로그의 client_ip가 OrbStack 게이트웨이(192.168.107.1)로 기록됨
- IP 기반 상관분석(100302 브루트포스 등)은 원 IP가 전제 → P3 착수 전 해결 필요

## 2. 원인 실측

출발지별로 같은 요청을 보내 WAF(nginx)와 앱 로그를 대조.

| 출발지 | WAF가 본 IP | 앱 client_ip |
|---|---|---|
| Mac → 127.0.0.1:8080 | 192.168.107.1 | 192.168.107.1 |
| Mac → 자기 LAN IP | 192.168.107.1 | 192.168.107.1 |
| 휴대폰(같은 Wi-Fi) → Mac LAN IP | 192.168.107.1 | - |
| 컨테이너(app) → waf 직접 | 192.168.97.2 | 192.168.97.2 |

- 포트포워딩을 거치지 않은 요청은 정확히 기록 → nginx·앱 문제 아님
- 외부 기기 요청도 게이트웨이로 치환 → OrbStack 포트포워딩이 출발지 IP를 보존하지 않음
- OrbStack 공식 이슈에서도 같은 증상, 미해결 상태(orbstack/orbstack#710)

## 3. 해결 방향: 앞단 프록시 신뢰 모델

- 운영 환경에서 WAF는 CDN/LB 뒤에 있고 원 IP를 X-Forwarded-For로 받음. 같은 구조를 검증 환경에 적용
- 신뢰 프록시(192.168.107.1)에서 온 요청에 한해 X-Forwarded-For를 원 IP로 인정(nginx realip)
- 부가 효과: Mac 한 대에서 여러 출발지 IP를 재현할 수 있어 분산 공격(크리덴셜 스터핑) 시나리오 검증 가능
- 한계: 신뢰 범위 안에서는 헤더 위조 가능. 운영에서는 LB/CDN 대역만 지정

## 4. 발견한 취약점: 앱이 XFF 첫 값을 신뢰

- WAF는 `X-Forwarded-For $proxy_add_x_forwarded_for`로 전달 → 클라이언트가 보낸 값 뒤에 덧붙이므로 첫 값은 클라이언트가 임의 지정 가능
- 앱이 첫 값을 client_ip로 사용 → `X-Forwarded-For: 1.2.3.4` 한 줄로 로그 IP 변조, IP 기반 상관분석 우회 가능
- 기존 테스트가 이 동작을 정상으로 고정하고 있었음(spec 설계 결함)
- 조치: 앱은 WAF가 덮어써 보내는 `X-Real-IP`(realip 판정값 `$remote_addr`)만 신뢰. 판정 주체를 WAF 하나로 통일

## 5. 구성

| 파일 | 내용 |
|---|---|
| compose.yaml (waf) | `SET_REAL_IP_FROM=${WAF_TRUSTED_PROXY:-192.168.107.1}`, `REAL_IP_HEADER=X-Forwarded-For`, `REAL_IP_RECURSIVE=on` |
| waf/conf/realip.conf.template | 같은 지시어를 http 수준에 적용(conf.d 템플릿 경로로 마운트) |
| app/logmw.py | client_ip = X-Real-IP, XFF 미사용. 루프백 `/health`(자체 헬스체크) 로그 제외 |
| tests/test_app.py | X-Real-IP 기록, XFF 위조 무시, XFF·X-Real-IP 동시 시 X-Real-IP 우선 (총 14건 통과) |

## 6. 단계별 검증 (실측)

### 1차: 이미지 환경변수만 변경

| 요청 | ModSecurity | 앱 |
|---|---|---|
| 신뢰 프록시 + XFF 203.0.113.20 | 192.168.107.1 ❌ | 203.0.113.20 ✅ |
| 컨테이너 + 위조 XFF 1.2.3.4 | - | 192.168.97.2 ✅ |

- 이미지는 realip 지시어를 location 안(`includes/proxy_backend.conf`)에 둠
- `modsecurity on`은 http 수준(`conf.d/modsecurity.conf`). location 수준 realip는 요청 처리 후반에 적용되어 ModSecurity는 원래 접속 IP를 봄
- 이대로면 WAF 알림 IP와 앱 알림 IP가 어긋나 WAF·앱 이벤트 IP 상관이 깨짐

### 2차: realip를 http 수준으로 이동

| 요청 | ModSecurity | 앱 | 접근 로그 첫 칸 |
|---|---|---|---|
| 신뢰 프록시 + XFF 203.0.113.10 | (룰 매칭 없음) | 203.0.113.10 ✅ | 192.168.107.1 |
| 컨테이너 + 위조 XFF 1.2.3.4 | - | 192.168.97.2 ✅ | 192.168.97.2 |
| 신뢰 프록시 + XFF 203.0.113.20 (920350 유발) | 203.0.113.20 ✅ | 203.0.113.20 ✅ | 192.168.107.1 |

- 접근 로그 형식이 `$realip_remote_addr`(realip 적용 전 접속 홉 IP) + 마지막 칸 `$http_x_forwarded_for` → 오류가 아니라 접속 홉과 원 IP를 함께 남기는 형식. 변경하지 않음
- 테스트 IP는 문서용 예약 대역(203.0.113.0/24, RFC 5737)

## 7. 판단 메모

- 이미지 환경변수만 바꾸면 "앱 로그는 정상"이라 해결된 것처럼 보임. ModSecurity audit의 client_ip까지 확인해야 드러나는 문제였음
- 신뢰 판정은 한 곳(WAF)에서만. 하위 서비스가 XFF를 각자 해석하면 위조 지점이 늘어남
- http 수준 템플릿은 단일 값만 지원(이미지의 쉼표 분리 처리는 location 파일에만 적용)

## 8. 블로그 포인트

- 로컬 컨테이너 환경(OrbStack)의 포트포워딩 NAT로 IP 기반 탐지가 무력화되는 지점
- "XFF 첫 값 신뢰"라는 흔한 구현이 탐지 우회 경로가 되는 사례
- nginx realip의 적용 위치(location vs http)에 따라 ModSecurity가 보는 IP가 달라짐

## 9. 다음 단계

- P3-2: 인증·API 공격 탐지 확장(분산 IP 크리덴셜 스터핑, 계정 기준 상관분석 등)
