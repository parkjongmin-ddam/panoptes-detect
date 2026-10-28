"""구조화 JSON 로깅 미들웨어 (spec 4절).

요청마다 한 줄 JSON을 stdout에 출력한다. WAF가 넘긴 X-Request-ID와
X-Real-IP를 이어받아 WAF 이벤트와 앱 이벤트를 연결할 수 있게 한다.
비밀번호·세션값·API 키 원문은 절대 남기지 않는다.
"""
from __future__ import annotations

import datetime as dt
import json
import secrets
import time

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

from config import settings


def set_event(request: Request, event: str, **fields) -> None:
    """핸들러가 호출: 이번 요청 로그에 보안 이벤트 코드와 부가 필드를 싣는다.

    BaseHTTPMiddleware는 엔드포인트를 별도 컨텍스트에서 실행하므로 ContextVar는
    미들웨어로 전파되지 않는다. 동일 Request 객체에 공유되는 request.state를 쓴다.
    """
    request.state.sec_event = {"event": event, **fields}


def client_ip(request: Request) -> str:
    """원 클라이언트 IP.

    X-Forwarded-For 첫 값은 클라이언트가 임의로 넣을 수 있으므로 쓰지 않는다.
    WAF(nginx realip)가 신뢰 프록시 기준으로 판정한 $remote_addr를
    X-Real-IP로 덮어써 보내므로, 그 값만 신뢰한다(P3).
    """
    if settings.TRUST_PROXY:
        real = request.headers.get("x-real-ip")
        if real:
            return real.strip()
    return request.client.host if request.client else "-"


_LOOPBACK = {"127.0.0.1", "::1"}


def _is_self_healthcheck(request: Request) -> bool:
    """컨테이너 자체 헬스체크(루프백 → /health)는 로그 노이즈라 기록하지 않는다."""
    peer = request.client.host if request.client else ""
    return request.url.path == "/health" and peer in _LOOPBACK


# 파일 로그 핸들(지연 오픈). 쓰기 실패 시 stdout만 사용한다.
_log_fh = None
_log_file_ok = bool(settings.APP_LOG_FILE)


def _file_handle():
    global _log_fh, _log_file_ok
    if _log_fh is None and _log_file_ok:
        try:
            _log_fh = open(settings.APP_LOG_FILE, "a", encoding="utf-8")
        except OSError as e:
            _log_file_ok = False
            print(json.dumps({"logger": "panoptes.app", "event": "logfile.error",
                              "detail": str(e)}, ensure_ascii=False), flush=True)
    return _log_fh


def _emit(record: dict) -> None:
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    print(line, flush=True)
    if _log_file_ok:
        fh = _file_handle()
        if fh is not None:
            try:
                fh.write(line + "\n")
                fh.flush()
            except OSError:
                pass


class AccessLogMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request.state.sec_event = None
        rid = request.headers.get("x-request-id") or secrets.token_hex(8)
        request.state.request_id = rid
        request.state.client_ip = client_ip(request)
        start = time.perf_counter()

        response = await call_next(request)
        if _is_self_healthcheck(request):
            response.headers["X-Request-ID"] = rid
            return response

        latency_ms = round((time.perf_counter() - start) * 1000, 1)
        record = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "logger": "panoptes.app",
            "request_id": rid,
            "client_ip": request.state.client_ip,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "latency_ms": latency_ms,
        }
        uid = getattr(request.state, "user_id", None)
        if uid is not None:
            record["user_id"] = uid
        ev = getattr(request.state, "sec_event", None)
        if ev:
            record.update(ev)
        _emit(record)
        response.headers["X-Request-ID"] = rid
        return response
