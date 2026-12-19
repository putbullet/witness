"""Check CSP and login throttling against an explicitly selected isolated frontend."""

import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


def status(request):
    try:
        with urlopen(request, timeout=5) as response:
            return response.status
    except HTTPError as error:
        return error.code


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/check_nginx_security.py http://127.0.0.1:PORT")
    base = sys.argv[1].rstrip("/")
    parsed = urlsplit(base)
    if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port or parsed.path:
        raise SystemExit("Use a loopback URL for an isolated test frontend.")
    with urlopen(base + "/login", timeout=5) as response:
        policy = response.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in policy and "'unsafe-eval'" not in policy
    assert "frame-ancestors 'none'" in policy and "object-src 'none'" in policy
    results = [status(Request(base + "/api/auth/login", data=b"", method="POST",
                              headers={"X-Forwarded-For": f"192.0.2.{index + 1}"}))
               for index in range(9)]
    assert any(result in (401, 403) for result in results), results
    assert 429 in results, results
    print("CSP and login throttling checks passed.")


if __name__ == "__main__":
    main()
