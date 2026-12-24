"""The dashboard's only route to the backend."""
from typing import Any

import requests


class ApiError(RuntimeError):
    pass


def request_json(method: str, base: str, path: str, timeout: int = 60, **kwargs: Any) -> Any:
    session = requests.Session()
    session.trust_env = False  # do not send logs through a system proxy
    try:
        response = session.request(method, base + path, timeout=timeout, **kwargs)
        body = response.json()
    except (requests.RequestException, ValueError) as exc:
        raise ApiError(f"Cannot reach the API at {base}. Start uvicorn. ({exc})") from exc
    if not response.ok:
        raise ApiError(str(body.get("detail", response.status_code)))
    return body
