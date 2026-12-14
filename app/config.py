"""환경변수 기반 설정 (spec 5절)."""
import os


class Settings:
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", "postgresql+psycopg://panoptes:panoptes@db:5432/panoptes"
    )
    SESSION_SECRET: str = os.getenv("SESSION_SECRET", "dev-only-change-me")
    SESSION_COOKIE: str = os.getenv("SESSION_COOKIE", "panoptes_session")
    LOCKOUT_THRESHOLD: int = int(os.getenv("LOCKOUT_THRESHOLD", "5"))
    LOCKOUT_MINUTES: int = int(os.getenv("LOCKOUT_MINUTES", "10"))
    # X-Forwarded-For를 신뢰할지 여부. WAF 뒤에 있을 때만 true.
    TRUST_PROXY: bool = os.getenv("TRUST_PROXY", "true").lower() == "true"
    # 접근 로그를 파일로도 남길 경로(비우면 stdout만). Wazuh 수집용.
    APP_LOG_FILE: str = os.getenv("APP_LOG_FILE", "")
    # 파일 조회 엔드포인트의 베이스 디렉터리(샘플 파일만, 민감정보 없음)
    FILES_DIR: str = os.getenv("FILES_DIR", "/srv/files")
    # 업로드 제한
    AVATAR_MAX_BYTES: int = int(os.getenv("AVATAR_MAX_BYTES", str(512 * 1024)))
    AVATAR_TYPES: tuple = ("image/png", "image/jpeg", "image/webp")
    # P3-3 응답 내 비밀값 노출 시나리오(/debug/config). 검증 환경에서만 true.
    # 응답 값은 전부 가짜(공개 문서 예시 값)이며 실제 설정값을 내보내지 않는다.
    LEAK_DEMO: bool = os.getenv("LEAK_DEMO", "false").lower() == "true"
    # panoptes-guard 계정 일시 정지 목록 (panoptes-guard spec-stage2f). 비우면 기능 꺼짐
    SUSPENDED_FILE: str = os.getenv("SUSPENDED_FILE", "")


settings = Settings()
