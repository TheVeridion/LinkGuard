"""Issue laboratory mandates after an operator reviews them in a separate terminal."""

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys

from .gateway import Consent, NAVIGATION, Operation, REQUEST_BYTES, issue
from .providers import reject_constant, unique_object


def authorize(operations, config, confirm, *, observed_terminal=False) -> Consent:
    if not 1 <= len(operations) <= 4 or len({op.operation for op in operations}) != len(operations):
        raise ValueError("Select distinct operations.")
    session = operations[0].session
    plans = []
    for op in operations:
        role = "navigation" if op.operation in NAVIGATION else "history"
        if op.session != session:
            raise ValueError("All operations must have the same session.")
        entry = config[role]
        key, generation = entry["key"], entry["generation"]
        if not re.fullmatch(r"[a-f0-9]{64}", key) or not re.fullmatch(r"[a-f0-9]{32}", generation):
            raise ValueError("Invalid authority configuration.")
        plans.append((op, bytes.fromhex(key), generation))
    if confirm(tuple(operations)) is not True:
        raise PermissionError("Consent denied.")
    return Consent(session=session, mandates={
        op.operation: issue(key, generation, op, observed=observed_terminal and op.scope == "final")
        for op, key, generation in plans
    })


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)


def read_keys(path: Path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_size > 1024:
            raise OSError("Private authority key file required.")
        return decode(file.read(1025))


def operator_confirmation(operations):
    # Confirmation and review happen on the authority's terminal, outside the backend UI.
    with (open("/dev/tty", "w", encoding="utf-8") as output,
          open("/dev/tty", encoding="utf-8") as answer):
        output.write("Revise as operações e os objetos abaixo.\n")
        output.write(json.dumps([op.model_dump(mode="json") for op in operations], indent=2) + "\n")
        output.write("Digite AUTORIZO para emitir mandatos de uso único: ")
        output.flush()
        return answer.readline(64).strip() == "AUTORIZO"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key-file", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(REQUEST_BYTES + 1)
        if len(raw) > REQUEST_BYTES:
            raise ValueError("Review data above limit.")
        payload = decode(raw)
        if not isinstance(payload, list) or not 1 <= len(payload) <= 4:
            raise ValueError("Expected an operation list.")
        operations = [Operation.model_validate(entry) for entry in payload]
        bundle = authorize(operations, read_keys(args.key_file), operator_confirmation)
    except (ValueError, OSError, KeyError, TypeError, RecursionError):
        print("Mandatos não emitidos.", file=sys.stderr)
        return 1
    print(bundle.model_dump_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
