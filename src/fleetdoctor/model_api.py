"""Select the wire model runtime before the installed worker imports any sources."""

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from pydantic import (
        BaseModel as BaseModel,
    )
    from pydantic import (
        ConfigDict as ConfigDict,
    )
    from pydantic import (
        Field as Field,
    )
    from pydantic import (
        StrictInt as StrictInt,
    )
    from pydantic import (
        field_validator as field_validator,
    )
    from pydantic import (
        model_validator as model_validator,
    )

_backend = "pydantic"
_loaded = False
_NAMES = {"BaseModel", "ConfigDict", "Field", "StrictInt", "field_validator", "model_validator"}


def use_compact_models() -> None:
    global _backend
    if _loaded:
        raise RuntimeError("wire models must be configured before loading")
    from fleetdoctor.compact_models import compatible

    if compatible():
        _backend = "fleetdoctor.compact_models"


def __getattr__(name: str) -> Any:
    global _loaded
    if name not in _NAMES:
        raise AttributeError(name)
    _loaded = True
    return getattr(import_module(_backend), name)
