from __future__ import annotations

import importlib.util
import sys
from pathlib import Path


_MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "helppeer-collaboration"
    / "scripts"
    / "helppeer_broker.py"
)
_SPEC = importlib.util.spec_from_file_location("helppeer_broker_under_test", _MODULE_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Unable to load broker module from {_MODULE_PATH}")
broker = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = broker
_SPEC.loader.exec_module(broker)
