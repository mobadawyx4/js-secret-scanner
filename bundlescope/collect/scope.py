"""Scope parsing and the single network gate used by the collector."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


@dataclass(frozen=True)
class ScopeRule:
    host: str
    port: Optional[int] = None
    wildcard: bool = False
    include_subdomains: bool = False

    def matches(self, host: str, port: Optional[int]) -> bool:
        if self.port is not None and port is not None and self.port != port:
            return False
        if self.port is not None and port is None:
            return False
        if self.wildcard:
            return host.endswith("." + self.host) and host != self.host
        if host == self.host:
            return True
        if self.include_subdomains and host.endswith("." + self.host):
            return True
        return False


@dataclass
class Scope:
    rules: List[ScopeRule] = field(default_factory=list)
    include_subdomains: bool = False
    source: str = ""

    @classmethod
    def from_hosts(cls, hosts: Iterable[str], include_subdomains: bool = False,
                   source: str = "") -> "Scope":
        rules: List[ScopeRule] = []
        errors: List[str] = []
        for raw in hosts:
            rule = parse_host_entry(raw, include_subdomains)
            if rule is None:
                if str(raw).strip():
                    errors.append("Invalid scope host: %r" % (raw,))
                continue
            if rule not in rules:
                rules.append(rule)
        if errors:
            raise ValueError("; ".join(errors))
        return cls(rules=rules, include_subdomains=include_subdomains, source=source)

    @classmethod
    def from_file(cls, path: str, include_subdomains: bool = False) -> "Scope":
        hosts: List[str] = []
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                hosts.append(line)
        return cls.from_hosts(hosts, include_subdomains=include_subdomains, source=path)

    @classmethod
    def from_json_obj(cls, obj: Dict[str, Any], include_subdomains_override: Optional[bool] = None) -> "Scope":
        if not isinstance(obj, dict) or not isinstance(obj.get("hosts"), list):
            raise ValueError("Scope JSON must be an object with a 'hosts' array")
        inc = bool(obj.get("include_subdomains", False))
        if include_subdomains_override is not None:
            inc = bool(include_subdomains_override)
        if not all(isinstance(h, str) for h in obj["hosts"]):
            raise ValueError("Scope JSON 'hosts' entries must be strings")
        return cls.from_hosts(obj["hosts"], include_subdomains=inc, source="json")

    def add_hosts(self, hosts: Iterable[str]) -> None:
        for raw in hosts:
            rule = parse_host_entry(raw, self.include_subdomains)
            if rule is None:
                raise ValueError("Invalid scope host: %r" % (raw,))
            if rule not in self.rules:
                self.rules.append(rule)

    def add_rule(self, rule: ScopeRule) -> None:
        if rule not in self.rules:
            self.rules.append(rule)

    def matches_host_port(self, host: str, port: Optional[int]) -> bool:
        host = (host or "").lower().rstrip(".")
        return any(r.matches(host, port) for r in self.rules)

    def matches(self, url: str) -> bool:
        try:
            p = urlsplit(url)
            port = p.port
        except ValueError:
            return False
        if p.scheme.lower() not in ("http", "https"):
            return False
        host = (p.hostname or "").lower().rstrip(".")
        if not host:
            return False
        return self.matches_host_port(host, port)

    def describe(self) -> List[str]:
        out: List[str] = []
        for r in self.rules:
            base = ("*." if r.wildcard else "") + r.host
            if r.port is not None:
                base += ":%d" % r.port
            if r.include_subdomains and not r.wildcard:
                base += " (+subdomains)"
            out.append(base)
        return out

    def hosts(self) -> List[str]:
        seen: List[str] = []
        for r in self.rules:
            if r.host not in seen:
                seen.append(r.host)
        return seen

    def primary(self) -> str:
        for r in self.rules:
            if not r.wildcard:
                return r.host
        return self.rules[0].host if self.rules else ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "include_subdomains": self.include_subdomains,
            "hosts": self.describe(),
            "effective_hosts": self.describe(),
            "primary": self.primary(),
        }


def parse_host_entry(raw: str, include_subdomains: bool = False) -> Optional[ScopeRule]:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    if "://" in s:
        try:
            p = urlsplit(s)
            host = p.hostname or ""
            port = p.port
        except ValueError:
            return None
        if not host:
            return None
        return _make_rule(host, port, False, include_subdomains)
    if "/" in s or "?" in s or "#" in s or "@" in s:
        return None
    wildcard = s.startswith("*.")
    if wildcard:
        s = s[2:]
    host = s
    port: Optional[int] = None
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            return None
        host = s[1:end]
        rest = s[end + 1:]
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                return None
        elif rest:
            return None
    elif s.count(":") == 1:
        host, port_s = s.rsplit(":", 1)
        if not port_s.isdigit():
            return None
        port = int(port_s)
    elif s.count(":") > 1:
        host = s
    if port is not None and not (1 <= port <= 65535):
        return None
    return _make_rule(host, port, wildcard, include_subdomains)


def _make_rule(host: str, port: Optional[int], wildcard: bool, include_subdomains: bool) -> Optional[ScopeRule]:
    host = host.strip().lower().rstrip(".")
    if not host:
        return None
    try:
        host = host.encode("idna").decode("ascii").lower()
    except Exception:
        return None
    is_ip = host.replace(".", "").isdigit() or ":" in host
    if not is_ip and not _DOMAIN_RE.match(host):
        return None
    return ScopeRule(host=host, port=port, wildcard=wildcard,
                     include_subdomains=bool(include_subdomains and not wildcard))
