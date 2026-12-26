"""Validate the same approved bootstrap bytes in the runtime and updater."""

import ipaddress
import json
import os
import re
import stat
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import idna

from .network import LOCAL_SUFFIXES, normalize_url
from .providers import reject_constant, unique_object


MAX_SNAPSHOT_BYTES = 512 * 1024
MAX_SNAPSHOT_AGE = timedelta(days=120)


def read_snapshot(path: Path) -> bytes:
    expected = path.lstat()
    if not stat.S_ISREG(expected.st_mode):
        raise ValueError("Snapshot deve ser arquivo regular, sem symlink.")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as file:
        opened = os.fstat(file.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(expected, opened):
            raise ValueError("O arquivo de snapshot mudou durante a abertura.")
        data = file.read(MAX_SNAPSHOT_BYTES + 1)
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Snapshot excede o limite de 512 KiB.")
    return data


def service_base(value: str) -> str | None:
    if not isinstance(value, str) or not value.startswith(("https://", "http://")):
        raise ValueError("Esquema de autoridade RDAP inesperado.")
    parts = urlsplit(value)
    if (re.search(r"[^!-~]", value) or any(ch in value for ch in "@?#\\%")
            or parts.port not in (None, 443 if parts.scheme == "https" else 80)
            or not parts.path.endswith("/") or {"..", "."}.intersection(parts.path.split("/"))):
        raise ValueError("Base de serviço RDAP inválida.")
    host = parts.hostname
    if not host or host.endswith((".", *LOCAL_SUFFIXES)):
        raise ValueError("Hostname de serviço RDAP inválido.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("A autoridade RDAP deve usar um hostname DNS.")
    normalized = normalize_url(value)
    return normalized if parts.scheme == "https" else None


def parse_bootstrap(data: bytes) -> tuple[datetime, dict[str, tuple[str, ...]], int]:
    raw = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
    if not isinstance(raw, dict) or raw.get("version") != "1.0":
        raise ValueError("Formato de bootstrap inesperado.")
    if not isinstance(raw.get("description"), str) or "RDAP" not in raw["description"]:
        raise ValueError("Descrição do bootstrap inesperada.")
    stamp = raw.get("publication")
    if not isinstance(stamp, str) or "T" not in stamp:
        raise ValueError("Data de publicação inválida.")
    published = datetime.fromisoformat(stamp)
    if published.tzinfo is None:
        raise ValueError("Data de publicação sem fuso horário.")

    services = raw.get("services")
    if not isinstance(services, list) or len(services) < 100:
        raise ValueError("Cobertura IANA insuficiente para substituir o snapshot.")
    table: dict[str, list[str]] = {}
    distinct: set[str] = set()
    for entry in services:
        if not isinstance(entry, list) or len(entry) != 2:
            raise ValueError("Entrada de serviço inválida.")
        suffixes, urls = entry
        if not isinstance(suffixes, list) or not isinstance(urls, list) or not suffixes or not urls:
            raise ValueError("Entrada de serviço incompleta.")
        approved = [base for raw_url in urls if (base := service_base(raw_url)) is not None]
        distinct.update(approved)
        for suffix in suffixes:
            if not isinstance(suffix, str) or (suffix and idna.encode(suffix).decode("ascii") != suffix):
                raise ValueError("Sufixo inválido.")
            if suffix.endswith(".") or suffix != suffix.lower():
                raise ValueError("Sufixo não canônico.")
            table.setdefault(suffix, []).extend(approved)
    if len(distinct) < 10 or not all(table.get(suffix) for suffix in ("com", "org")):
        raise ValueError("Cobertura HTTPS insuficiente no bootstrap.")
    return published, {suffix: tuple(dict.fromkeys(bases)) for suffix, bases in table.items()}, len(services)


def fresh(published: datetime, now: datetime) -> bool:
    return timedelta() <= now - published <= MAX_SNAPSHOT_AGE
