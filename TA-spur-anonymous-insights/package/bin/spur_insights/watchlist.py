"""The set of IP addresses seen in your environment, matched against feed records.

Feed records carry either ``ip`` (IPv4 feeds) or ``network`` (CIDR, IPv6 feeds).
Exact IPs are a set lookup. Networks are matched by masking the watched
addresses to each prefix length that occurs in the feed (computed lazily), so a
22-million-line feed is checked in one pass with no per-line loops over the
watchlist.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

# Pulls the key out of a feed line without parsing the JSON; only matching lines are parsed.
IP_RE = re.compile(r'"ip"\s*:\s*"([^"]{2,45})"')
NETWORK_RE = re.compile(r'"network"\s*:\s*"([^"]{2,49})"')


def normalise_ip(value: str) -> Optional[str]:
    """Canonical text form of an IP address, or None when it is not one."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


class WatchList:
    def __init__(self, ips: Iterable[str]):
        self.v4: Set[str] = set()
        self.v6: Set[str] = set()
        self._ints: Dict[int, List[Tuple[int, str]]] = {4: [], 6: []}
        for raw in ips:
            ip = normalise_ip(raw)
            if ip is None:
                continue
            addr = ipaddress.ip_address(ip)
            bucket = self.v4 if addr.version == 4 else self.v6
            if ip not in bucket:
                bucket.add(ip)
                self._ints[addr.version].append((int(addr), ip))
        self._by_prefix: Dict[Tuple[int, int], Dict[int, List[str]]] = {}

    def __len__(self) -> int:
        return len(self.v4) + len(self.v6)

    def _index(self, version: int, prefixlen: int) -> Dict[int, List[str]]:
        key = (version, prefixlen)
        idx = self._by_prefix.get(key)
        if idx is None:
            shift = (32 if version == 4 else 128) - prefixlen
            idx = {}
            for value, ip in self._ints[version]:
                idx.setdefault(value >> shift, []).append(ip)
            self._by_prefix[key] = idx
        return idx

    def match_ip(self, ip: str) -> List[str]:
        canonical = ip if (ip in self.v4 or ip in self.v6) else normalise_ip(ip)
        if canonical and (canonical in self.v4 or canonical in self.v6):
            return [canonical]
        return []

    def match_network(self, cidr: str) -> List[str]:
        try:
            net = ipaddress.ip_network(cidr.strip(), strict=False)
        except ValueError:
            return []
        if not self._ints[net.version]:
            return []
        shift = net.max_prefixlen - net.prefixlen
        return list(self._index(net.version, net.prefixlen).get(int(net.network_address) >> shift, []))

    def match_line(self, line: str) -> Tuple[List[str], Optional[str]]:
        """Watched IPs covered by one feed line, and the network if the line had one."""
        m = IP_RE.search(line)
        if m:
            return self.match_ip(m.group(1)), None
        m = NETWORK_RE.search(line)
        if m:
            return self.match_network(m.group(1)), m.group(1)
        return [], None
