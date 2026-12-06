"""Thin HTTP client for the VoiceGuard API (the dashboard never touches the database directly)."""
from __future__ import annotations

import os
from typing import Any

import httpx

BASE_URL = os.environ.get("VOICEGUARD_API_URL", "http://127.0.0.1:8000")
API_KEY = os.environ.get("VOICEGUARD_DASHBOARD_API_KEY", "")


class ApiError(Exception):
    pass


def request(method: str, path: str, **kwargs: Any) -> Any:
    headers = {"X-API-Key": API_KEY} if API_KEY else {}
    try:
        r = httpx.request(method, f"{BASE_URL}{path}", headers=headers, timeout=30, **kwargs)
    except httpx.HTTPError as exc:
        raise ApiError(f"Cannot reach the VoiceGuard API at {BASE_URL}: {exc}") from exc
    if r.status_code >= 400 and r.status_code not in (409, 422):
        raise ApiError(f"{method} {path} -> HTTP {r.status_code}: {r.text[:300]}")
    try:
        return r.json()
    except ValueError as exc:
        raise ApiError(f"non-JSON response from {path}") from exc


def get(path: str, **params: Any) -> Any:
    return request("GET", path, params={k: v for k, v in params.items() if v not in (None, "", [])})


def post(path: str, body: Any = None) -> Any:
    return request("POST", path, json=body)


def patch(path: str, body: Any) -> Any:
    return request("PATCH", path, json=body)


def put(path: str, body: Any) -> Any:
    return request("PUT", path, json=body)
