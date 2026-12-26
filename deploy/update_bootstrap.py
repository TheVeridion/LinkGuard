"""Install an independently approved IANA bootstrap without network access."""

import argparse
import hashlib
import os
import re
import stat
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile


ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "app/data/rdap-dns.json"
if not __package__:
    sys.path.insert(0, str(ROOT))

from app.rdap_bootstrap import fresh, parse_bootstrap, read_snapshot


def check_parent(parent: Path) -> None:
    # Use an operator-controlled tree. Refuse a symlink in the destination lineage.
    for path in (*reversed(parent.parents), parent):
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            break
        if not stat.S_ISDIR(mode):
            raise ValueError("O caminho de instalação deve conter apenas diretórios reais.")


@contextmanager
def installation_lock(target: Path):
    lock = target.with_name(f".{target.name}.lock")
    try:
        lock.touch(exist_ok=False)
    except FileExistsError:
        raise ValueError("Outra atualização está ativa ou deixou um lock de instalação.") from None
    try:
        yield
    finally:
        lock.unlink()


def check_successor(target: Path, published: datetime, data: bytes, rollback_from: str | None) -> bool:
    try:
        current = read_snapshot(target)
    except FileNotFoundError:
        if rollback_from is not None:
            raise ValueError("O snapshot de origem do rollback não existe.") from None
        return True
    current_digest = hashlib.sha256(current).hexdigest()
    if rollback_from is not None and rollback_from != current_digest:
        raise ValueError("O digest instalado não corresponde ao autorizado para rollback.")
    if current == data:
        return False
    previous, _, _ = parse_bootstrap(current)
    if published <= previous and rollback_from is None:
        raise ValueError("O catálogo não é mais recente. Rollback exige autorização do digest instalado.")
    return True


def write_snapshot(target: Path, data: bytes) -> None:
    temporary = None
    try:
        with NamedTemporaryFile(dir=target.parent, prefix=f".{target.name}.", delete=False) as output:
            temporary = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o644)
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def approved_digest(value: str) -> str:
    if not re.fullmatch(r"[a-fA-F0-9]{64}", value):
        raise argparse.ArgumentTypeError("Informe um SHA-256 hexadecimal de 64 caracteres.")
    return value.lower()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Arquivo IANA obtido e revisado pelo operador.")
    parser.add_argument("--digest", type=approved_digest, required=True, help="SHA-256 aprovado para a instalação.")
    parser.add_argument("--target", type=Path, default=TARGET)
    parser.add_argument("--rollback-from-sha256", type=approved_digest,
                        help="Autoriza rollback a partir deste digest atualmente instalado.")
    parser.add_argument("--dry-run", action="store_true", help="Valida sem alterar o destino.")
    args = parser.parse_args()
    target = Path(os.path.abspath(args.target))
    try:
        data = read_snapshot(args.source)
        if hashlib.sha256(data).hexdigest() != args.digest:
            raise ValueError("SHA-256 não confere com o aprovado.")
        published, _, count = parse_bootstrap(data)
        if not fresh(published, datetime.now(timezone.utc)):
            raise ValueError("O snapshot está expirado ou tem data de publicação futura.")
        check_parent(target.parent)
        if args.dry_run:
            check_successor(target, published, data, args.rollback_from_sha256)
            print(f"Válido: {count} serviços, publicação {published.isoformat()}. Modo de simulação.")
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        check_parent(target.parent)
        with installation_lock(target):
            if check_successor(target, published, data, args.rollback_from_sha256):
                write_snapshot(target, data)
        print(f"Instalado {args.digest} em {target}. Publicação {published.isoformat()}.")
    except (OSError, ValueError, RecursionError) as exc:
        raise SystemExit(str(exc)) from None


if __name__ == "__main__":
    main()
