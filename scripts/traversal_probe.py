"""경로 탐색 공격 패턴 프로브 (P2 가상 패치 검증용).

본인 소유 랩의 /files 엔드포인트에만 전송한다. 실제 파일 유출이 목적이 아니라,
WAF(CRS + 가상 패치)가 어떤 패턴을 차단/탐지하는지 확인하는 것이 목적이다.

패턴 출처(공개 CVE):
  - CVE-2021-41773: 단일 URL 인코딩(%2e) 경로 탐색
  - CVE-2021-42013: 이중 URL 인코딩(%%32%65) 경로 탐색

사용:
  python3 scripts/traversal_probe.py                 # 127.0.0.1:8080, Host=shop.panoptes.lab
  python3 scripts/traversal_probe.py 192.168.219.138 8080
"""
import http.client
import os
import sys

ADDR = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
HOST = os.getenv("HOST", "shop.panoptes.lab")

CASES = [
    ("normal",           "/files/catalog.txt"),
    ("plain ../",        "/files/../../../etc/passwd"),
    ("single enc %2e",   "/files/.%2e/.%2e/.%2e/etc/passwd"),          # CVE-2021-41773
    ("single enc %2e%2f","/files/%2e%2e%2f%2e%2e%2fetc%2fpasswd"),
    ("double enc",       "/files/%%32%65%%32%65%%32%65/etc/passwd"),   # CVE-2021-42013
    ("backslash",        "/files/..%5c..%5cwindows%5cwin.ini"),
    ("null byte",        "/files/catalog.txt%00.png"),
]


def send(path):
    conn = http.client.HTTPConnection(ADDR, PORT, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": HOST, "User-Agent": "panoptes-probe/1.0"})
        r = conn.getresponse()
        r.read()
        return r.status
    except Exception as e:
        return f"ERR {e}"
    finally:
        conn.close()


def main():
    print(f"대상 {ADDR}:{PORT} (Host={HOST})\n")
    for label, path in CASES:
        status = send(path)
        print(f"  {status}  {label:18}  {path}")
    print("\n해석: 차단 모드면 공격 패턴은 403, 정상(normal)은 200이어야 한다.")
    print("탐지 모드면 전부 앱 응답(200/400/404)이고, WAF 매칭은 Wazuh에서 확인한다.")


if __name__ == "__main__":
    main()
