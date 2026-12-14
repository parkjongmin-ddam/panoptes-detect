# edge 대역 고정과 재생용 송신 컨테이너 (P3-1 보완)

- 일자: 2026-12-14
- 환경: Windows PC (Docker Desktop), Mac mini (OrbStack)
- 전제: 원 IP 보존은 P3-1(docs/p3-client-ip.md)의 앞단 프록시 신뢰 모델을 따른다. 이 문서는 그 위에 더한 두 가지를 기록한다
  1. edge 네트워크 대역 고정 → 신뢰 프록시(edge 게이트웨이) 주소를 Mac·Windows 공통 `10.77.0.1`로 통일
  2. 재생용 고정 IP 송신 컨테이너 → XFF 없이 실제 TCP 출발지가 다른 트래픽 재현 (panoptes-guard 재생·차단 검증용)

## 1. 배경

- P3-1: 호스트 포트포워딩으로 들어온 요청은 edge 게이트웨이 주소로 보인다. 신뢰 프록시(`WAF_TRUSTED_PROXY`)에서 온 요청에 한해 XFF를 원 IP로 인정(nginx realip, http 수준), 앱은 WAF가 넘긴 `X-Real-IP`만 신뢰
- edge 게이트웨이는 환경마다 다름 (실측)
  - Mac OrbStack: `panoptes_edge` 192.168.107.0/24, 게이트웨이 192.168.107.1 (대역 고정 전)
  - Windows Docker Desktop: 172.22.0.1 (대역 고정 전)
- Docker Desktop 공식 문서: 공개 포트로 들어오는 연결은 백엔드 프로세스(`com.docker.backend`)를 거쳐 VM으로 포워딩됨

## 2. 구성

- compose.yaml edge 네트워크: subnet `10.77.0.0/24`, gateway `10.77.0.1`, ip_range `10.77.0.0/28`(자동 할당을 앞쪽 16개로 제한해 고정 IP와 겹치지 않게 함)
- `WAF_TRUSTED_PROXY` 기본값 `10.77.0.1` (compose, .env.example)
- 재생 송신 (panoptes-guard `scripts/replay_traffic.py`)
  - 출발지 IP마다 `docker run --rm -i --network panoptes_edge --ip 10.77.0.x python:3.13-alpine`
  - 같은 브리지 안이라 NAT 없이 WAF `$remote_addr` = 컨테이너 IP. 신뢰 프록시가 아니므로 XFF는 무시됨
  - 조작 확인용으로 `X-Forwarded-For: 203.0.113.66`을 함께 넣음

| 주소 | 용도 |
|---|---|
| 10.77.0.1 | edge 게이트웨이 = 신뢰 프록시 (호스트에서 온 요청) |
| 10.77.0.110 | 재생 시나리오 A (반복 실패, 차단 대상) |
| 10.77.0.120 | 재생 시나리오 B (허용목록) |
| 10.77.0.131~136 | 재생 시나리오 C (6개 IP, 상한 보류) |

## 3. 두 재현 방식 비교

| 방식 | 출발지 | 용도 |
|---|---|---|
| 호스트 + XFF (P3-1) | 신뢰 프록시 경유, XFF 값이 원 IP | 분산 IP 시나리오(크리덴셜 스터핑 등), 빠른 반복 |
| 송신 컨테이너 (이 문서) | 실제 TCP 출발지 | 신뢰 범위 밖 XFF 위조가 무시되는지 함께 확인, panoptes-guard 재생 |

## 4. 검증

### 4.1 Windows PC (2026-12-14, P3-1 병합 전 앱 기준)
- 재생 66건 401, app.log client_ip가 송신 컨테이너 IP 그대로(8개), 조작 XFF 기록 0건
- 호스트 직접 요청은 게이트웨이 10.77.0.1로 기록
- 고정 IP가 ip_range 밖이어도 `docker run --ip`로 지정됨

### 4.2 Mac mini (2026-12-14, P3-1 + 대역 고정 병합 후)
- `down` → `up -d`로 재생성: `panoptes_edge` 10.77.0.0/24, ip_range 10.77.0.0/28, gateway 10.77.0.1
- `nginx -T`: `set_real_ip_from 10.77.0.1`, `real_ip_header X-Forwarded-For` (http 수준 realip.conf와 이미지 location 설정 양쪽), guard include 확인
- 출발지별 결과

| 요청 | 응답 | app.log client_ip |
|---|---|---|
| A 호스트 + XFF 203.0.113.10 (신뢰 프록시 경유) | 401 | 203.0.113.10 (XFF 인정) |
| B 송신 컨테이너 10.77.0.111 + 위조 XFF 1.2.3.4 | 401 | 10.77.0.111 (XFF 무시) |

- OrbStack에서도 호스트 포트포워딩 출발지가 edge 게이트웨이를 따라 10.77.0.1로 바뀜 → 신뢰 프록시 값 변경만으로 P3-1 동작 유지

## 5. 한계

- 신뢰 프록시 범위 안(호스트)에서는 XFF 위조 가능 (P3-1과 같음, 랩 전용)
- 대역 변경 시 edge 네트워크 재생성 필요: `docker compose --profile core down` 후 `up -d` (db 볼륨 유지)
- 재생성 직후 app·waf가 healthy 되기 전 요청은 연결 실패 또는 502
