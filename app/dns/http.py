from __future__ import annotations

import logging
import re

import httpx

from app.dns.errors import DnsError

log = logging.getLogger(__name__)

PROXY_RE = re.compile(r"^(https?|socks5h?)://\S+$")


def normalize_proxy(value: str) -> str:
    value = (value or "").strip()
    if not value:
        return ""
    if not PROXY_RE.match(value):
        raise ValueError("代理要以 http://、https://、socks5:// 或 socks5h:// 开头")
    return value


def effective_proxy(site: dict, global_proxy: str) -> str | None:
    chosen = (site.get("proxy") or "").strip() or (global_proxy or "").strip()
    return chosen or None


def _proxy_failure(exc: Exception) -> bool:
    return isinstance(exc, httpx.ProxyError) or type(exc).__module__.startswith("socksio")


def _send(method: str, url: str, proxy: str | None, timeout: float, **kwargs) -> httpx.Response:
    with httpx.Client(proxy=proxy or None, timeout=timeout) as client:
        return client.request(method, url, **kwargs)


def _raise_transport(exc: Exception) -> None:
    if _proxy_failure(exc):
        raise DnsError("代理连接失败，请检查代理地址。", str(exc)) from exc
    if isinstance(exc, httpx.TimeoutException):
        raise DnsError("连接 DNS 服务超时。", str(exc)) from exc
    if isinstance(exc, httpx.TransportError):
        raise DnsError(f"连接失败：{exc}", str(exc)) from exc
    raise exc


def request(method: str, url: str, proxy: str | None = None, timeout: float = 30.0, **kwargs) -> httpx.Response:
    try:
        return _send(method, url, proxy, timeout, **kwargs)
    except Exception as exc:
        if not proxy or not _proxy_failure(exc):
            _raise_transport(exc)
        log.info("代理连接失败，改为直连。")
        try:
            return _send(method, url, None, timeout, **kwargs)
        except Exception as direct_exc:
            _raise_transport(direct_exc)
