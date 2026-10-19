import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from mpkg import parse_pools as _parse


def parse_pools(path):
    rows, _, _ = _parse_any(path)
    return rows


def _parse_any(path):
    result = _parse(open(path, encoding="utf-8").read())
    return result if len(result) == 3 else (result[0], result[1], None)
