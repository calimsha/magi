"""A read model as plain JSON. A type without a JSON form here is a bug in the read model, so it raises."""
from __future__ import annotations

import dataclasses
import datetime as dt
from collections.abc import Mapping
from pathlib import PurePath
from typing import Any

from fastapi.responses import JSONResponse
from pydantic import BaseModel


def plain(x: Any) -> Any:
    if x is None or isinstance(x, (bool, int, float, str)):
        return str(x) if type(x) is not str and isinstance(x, str) else x      # Markup and other str subclasses
    if isinstance(x, Mapping):
        return {str(k): plain(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set, frozenset)):
        return [plain(v) for v in x]
    if dataclasses.is_dataclass(x) and not isinstance(x, type):
        return {f.name: plain(getattr(x, f.name)) for f in dataclasses.fields(x)}
    if isinstance(x, BaseModel):
        return plain(x.model_dump(mode="json"))
    if isinstance(x, PurePath):
        return str(x)
    if isinstance(x, (dt.datetime, dt.date)):
        return x.isoformat()
    raise TypeError(f"no JSON form for {type(x).__name__}")


def respond(x: Any, status: int = 200) -> JSONResponse:
    return JSONResponse(plain(x), status_code=status)
