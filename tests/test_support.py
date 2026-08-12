from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Callable


class FakeTransport:
    def __init__(self, responses):
        self.responses = deque(responses)
        self.requests: list[dict[str, object]] = []

    def request(self, method, url, *, headers=None, body=None):
        self.requests.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "body": body,
            }
        )
        response = self.responses.popleft()
        if isinstance(response, Exception):
            raise response
        if callable(response):
            return response(method, url, headers=headers, body=body)
        return response


def fixture_path(name: str) -> Path:
    return Path(__file__).parent / "fixtures" / name


def current_llms() -> str:
    return fixture_path("current_llms.txt").read_text(encoding="utf-8")
