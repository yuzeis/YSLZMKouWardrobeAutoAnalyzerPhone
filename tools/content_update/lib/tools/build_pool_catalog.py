import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from mpkg import parse_pools as _parse


def parse_pools(path):
    with open(path, encoding="utf-8") as source:
        rows, _ = _parse(source.read())
    return rows
