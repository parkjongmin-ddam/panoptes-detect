"""계정 일시 정지 목록 (panoptes-guard spec-stage2f 5절).

panoptes-guard가 정지 계정을 한 줄에 하나씩 쓴 파일(원자적 교체)을 읽기 전용 마운트로 읽는다.
`#`으로 시작하는 줄과 빈 줄은 무시한다. 파일의 (mtime, size, inode)가 바뀔 때만 다시 읽는다.

파일이 없거나 읽을 수 없으면 정지 없음으로 처리한다(fail-open). WAF 차단 목록 include가
빈 디렉터리에서 deny 없이 동작하는 것과 같은 선택이다. 읽기 오류는 같은 오류가 반복되면
한 번만 stdout에 JSON으로 남긴다.
"""
from __future__ import annotations

import json
import os

from config import settings


class SuspendedList:
    def __init__(self, path: str) -> None:
        self.path = path
        self._stamp: tuple[int, int, int] | None = None
        self._names: frozenset[str] = frozenset()
        self._last_error: str | None = None

    def _error(self, detail: str) -> None:
        if detail != self._last_error:
            self._last_error = detail
            print(json.dumps({"logger": "panoptes.app", "event": "suspend.list.error",
                              "detail": detail}, ensure_ascii=False), flush=True)

    def contains(self, username: str) -> bool:
        if not self.path:
            return False
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self._stamp, self._names = None, frozenset()
            return False
        except OSError as e:
            self._error(str(e))
            return False
        stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        if stamp != self._stamp:
            try:
                with open(self.path, encoding="utf-8") as f:
                    names = frozenset(
                        line.strip() for line in f
                        if line.strip() and not line.startswith("#")
                    )
            except (OSError, UnicodeDecodeError) as e:
                self._error(str(e))
                return False
            self._stamp, self._names, self._last_error = stamp, names, None
        return username in self._names


suspended = SuspendedList(settings.SUSPENDED_FILE)
