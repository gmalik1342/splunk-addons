"""Turns a feed record (IP Context Object) into the flat row stored in the KV Store."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

RESIDENTIAL_RISKS = frozenset({"CALLBACK_PROXY"})


def _list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v not in (None, "")]
    return [str(value)]


def categories(record: Dict[str, Any]) -> List[str]:
    """Plain-language categories, most specific first."""
    tunnels = [t for t in record.get("tunnels") or [] if isinstance(t, dict)]
    types = {str(t.get("type") or "").upper() for t in tunnels}
    risks = {str(r).upper() for r in _list(record.get("risks"))}
    infra = str(record.get("infrastructure") or "").upper()
    out: List[str] = []
    if "TOR" in types or any("TOR" in str(t.get("operator") or "").upper() for t in tunnels):
        out.append("tor")
    if risks & RESIDENTIAL_RISKS or infra == "RESIDENTIAL":
        out.append("residential_proxy")
    if "PROXY" in types:
        out.append("proxy")
    if "VPN" in types:
        out.append("vpn")
    if not out and tunnels:
        out.append("tunnel")
    if infra == "DATACENTER":
        out.append("datacenter")
    return out or ["anonymous"]


def flatten(record: Dict[str, Any], matched_ip: str, feed: str, feed_date: str, now: float,
            network: Optional[str] = None) -> Dict[str, Any]:
    tunnels = [t for t in record.get("tunnels") or [] if isinstance(t, dict)]
    client = record.get("client") if isinstance(record.get("client"), dict) else {}
    as_info = record.get("as") if isinstance(record.get("as"), dict) else {}
    location = record.get("location") if isinstance(record.get("location"), dict) else {}
    operators = sorted({str(t["operator"]) for t in tunnels if t.get("operator")})
    return {
        "_key": matched_ip,
        "ip": matched_ip,
        "network": network or "",
        "feed": feed,
        "feed_date": feed_date,
        "category": categories(record),
        "operator": operators,
        "tunnel_type": sorted({str(t["type"]) for t in tunnels if t.get("type")}),
        "anonymous": any(bool(t.get("anonymous")) for t in tunnels),
        "infrastructure": str(record.get("infrastructure") or ""),
        "organization": str(record.get("organization") or ""),
        "as_number": as_info.get("number") if isinstance(as_info.get("number"), int) else None,
        "as_organization": str(as_info.get("organization") or ""),
        "risks": _list(record.get("risks")),
        "services": _list(record.get("services")),
        "client_types": _list(client.get("types")),
        "client_behaviors": _list(client.get("behaviors")),
        "client_count": client.get("count") if isinstance(client.get("count"), int) else None,
        "client_countries": client.get("countries") if isinstance(client.get("countries"), int) else None,
        "country": str(location.get("country") or ""),
        "region": str(location.get("state") or ""),
        "city": str(location.get("city") or ""),
        "last_seen": int(now),
    }
