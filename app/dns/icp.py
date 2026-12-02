from __future__ import annotations

import re
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

from app import db
from app.dns.aliyun import rpc
from app.dns.http import request

_LICENCE = re.compile(
    r"^(?:[\u4e00-\u9fff]{1,3}ICP[备证]\d{5,12}号(?:-\d+)?|[\u4e00-\u9fff]{1,3}B2-\d{5,12}(?:-\d+)?)$"
)
_TCP = "https://tcp.lc/api/v2/icp/query?domain="
_UAPI = "https://uapis.cn/api/v1/network/icp?domain="
_CDN = "https://cdn.aliyuncs.com/"
_CDN_VERSION = "2018-05-10"


def normalize_domain(value: str) -> str:
    text = (value or "").strip().lower().rstrip(".")
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/")[0].split(":")[0].strip(".")
    if not text or len(text) > 253 or "." not in text:
        return ""
    if not all(ch.isalnum() or ch in ".-" or "\u4e00" <= ch <= "\u9fff" for ch in text):
        return ""
    return text


def licence_text(value: str) -> str:
    text = (value or "").strip()
    return text if _LICENCE.match(text) else ""


def _result(filed: bool, licence: str = "", unit: str = "") -> dict:
    name = (unit or "").strip()
    if "<" in name or ">" in name:
        name = ""
    return {"state": "filed" if filed else "miss", "licence": licence, "unit": name[:80]}


def _from_tcp(payload: dict) -> dict | None:
    if not isinstance(payload, dict) or payload.get("code") != 200:
        message = str((payload or {}).get("msg") or "") if isinstance(payload, dict) else ""
        if message == "api.param.domain.suffix_unsupported":
            return _result(False)
        return None
    data = payload.get("data") or {}
    if not data.get("filed"):
        return _result(False)
    records = data.get("records") or []
    first = records[0] if records and isinstance(records[0], dict) else {}
    licence = licence_text(str(first.get("serviceLicence") or "")) or licence_text(str(first.get("mainLicence") or ""))
    if not licence:
        return None
    return _result(True, licence, str(first.get("unitName") or ""))


def _from_uapi(status: int, payload: dict) -> dict | None:
    if status == 404:
        return _result(False)
    if status != 200 or not isinstance(payload, dict):
        return None
    licence = licence_text(str(payload.get("serviceLicence") or ""))
    if not licence:
        return None
    return _result(True, licence, str(payload.get("unitName") or ""))


def _fetch(url: str):
    response = request("GET", url, timeout=6.0, headers={"Accept": "application/json"})
    try:
        payload = response.json()
    except ValueError:
        payload = {}
    return response.status_code, payload if isinstance(payload, dict) else {}


def cdn_accounts(site_id: int | None = None) -> list[tuple[dict, str | None]]:
    from app.dns.service import proxy_for

    rows = [
        item
        for item in db.list_sites()
        if item.get("provider") == "aliyun"
        and (item.get("access_key") or "").strip()
        and (item.get("secret_key") or "").strip()
    ]
    if site_id:
        rows = [item for item in rows if int(item["id"]) == int(site_id)]
    elif not rows:
        return []
    return [(item, proxy_for(item)) for item in rows]


def _from_cdn(payload: dict) -> dict | None:
    status = str((payload or {}).get("Status") or "")
    if status == "DomainIsRegistration":
        return _result(True)
    if status == "DomainNotRegistration":
        return _result(False)
    return None


def _cdn_check(domain: str, accounts: list[tuple[dict, str | None]]) -> dict | None:
    for site, proxy in accounts:
        try:
            payload = rpc(
                site["access_key"],
                site["secret_key"],
                _CDN,
                _CDN_VERSION,
                "CheckCdnDomainICP",
                {"DomainName": domain},
                proxy,
                timeout=8.0,
            )
        except Exception:
            continue
        found = _from_cdn(payload)
        if found:
            return found
    return None


def query_icp(domain: str, accounts: list[tuple[dict, str | None]] | None = None) -> dict | None:
    name = normalize_domain(domain)
    if not name:
        return None
    target = quote(name, safe="")
    try:
        status, payload = _fetch(_UAPI + target)
    except Exception:
        status, payload = 0, {}
    found = _from_uapi(status, payload)
    if found:
        return found
    try:
        _status, payload = _fetch(_TCP + target)
    except Exception:
        payload = None
    if isinstance(payload, dict):
        found = _from_tcp(payload)
        if found:
            return found
    if not accounts:
        return None
    return _cdn_check(name, accounts)


_mu = threading.Lock()
_inflight: set[str] = set()
_errors: dict[str, dict] = {}


def peek_icp(names: list[str]) -> dict[str, dict | None]:
    return {name: db.read_icp(name) for name in names if name}


def _stored(name: str) -> dict | None:
    known = db.read_icp(name)
    if known:
        return known
    with _mu:
        return _errors.get(name)


def _finish(name: str, item: dict | None) -> None:
    if item:
        db.write_icp(name, item["state"] == "filed", item["licence"], item["unit"])
        with _mu:
            _errors.pop(name, None)
            _inflight.discard(name)
        return
    with _mu:
        _errors[name] = {"state": "error", "licence": "", "unit": ""}
        _inflight.discard(name)


def _query_one(name: str, accounts: list[tuple[dict, str | None]]) -> None:
    item = None
    try:
        item = query_icp(name, accounts)
    except Exception:
        item = None
    try:
        _finish(name, item)
    except Exception:
        with _mu:
            _errors[name] = {"state": "error", "licence": "", "unit": ""}
            _inflight.discard(name)


def _schedule(names: list[str], site_id: int | None) -> None:
    start = []
    with _mu:
        for name in names:
            if name in _inflight or name in _errors:
                continue
            _inflight.add(name)
            start.append(name)
    if not start:
        return
    try:
        accounts = cdn_accounts(site_id)
    except Exception:
        for name in start:
            _finish(name, None)
        return

    def run() -> None:
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [pool.submit(_query_one, name, accounts) for name in start]
            for future in as_completed(futures):
                future.result()

    threading.Thread(target=run, daemon=True).start()


def load_icp(names: list[str], site_id: int | None = None) -> dict:
    missing = [name for name in names if not _stored(name)]
    _schedule(missing, site_id)
    items = {}
    pending = False
    for name in names:
        known = _stored(name)
        if known:
            items[name] = known
            continue
        pending = True
    return {"items": items, "pending": pending}
