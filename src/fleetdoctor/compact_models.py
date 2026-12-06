"""Use build-time copies of the canonical Pydantic Core validation schemas."""

import copy
import json
from functools import lru_cache
from importlib import import_module
from pathlib import Path
from typing import Any, ClassVar, Self

from pydantic_core import SchemaSerializer, SchemaValidator, __version__, core_schema

SCHEMAS = Path(__file__).with_name("_agent_artifacts") / "schemas"
_UNSET = object()
StrictInt = int
ConfigDict = dict


def compatible() -> bool:
    try:
        manifest = json.loads((SCHEMAS / "manifest.json").read_bytes())
        return manifest["pydantic_core"] == __version__ and (SCHEMAS / "models.json").is_file()
    except (OSError, ValueError, KeyError, TypeError):
        return False


def is_none(value: object) -> bool:
    return value is None


def Field(default: Any = _UNSET, **_settings: Any) -> Any:
    return default


def field_validator(*_fields: str, **_settings: Any) -> Any:
    return lambda function: function


def model_validator(**_settings: Any) -> Any:
    return lambda function: function


def _schema_object(values: dict[str, Any]) -> Any:
    if set(values) != {"__wire_callback__"}:
        return values
    module, path = values["__wire_callback__"]
    if module not in ("builtins", "fleetdoctor.schema", "fleetdoctor.fd", __name__):
        raise ValueError("invalid wire schema callback module")
    value: Any = import_module(module)
    for attr in path.split("."):
        value = getattr(value, attr)
    return value


def _wire_tag(value: object) -> str | None:
    if isinstance(value, BaseModel):
        return value._wire_name
    if isinstance(value, (list, tuple)) and len(value) == 2 and isinstance(value[0], str):
        return value[0]
    return None


@lru_cache(maxsize=1)
def _wire_codec() -> tuple[SchemaValidator, SchemaSerializer]:
    # Compile each canonical definition once per codec across all model entry points.
    with (SCHEMAS / "models.json").open(encoding="utf-8") as source:
        payload = json.load(source, object_hook=_schema_object)
    models, definitions = payload["models"], payload["definitions"]
    tagged_inputs: dict[str, Any] = {
        name: core_schema.tuple_schema([core_schema.literal_schema([name]), model])
        for name, model in models.items()
    }
    return (
        SchemaValidator(
            core_schema.definitions_schema(
                core_schema.tagged_union_schema(tagged_inputs, _wire_tag), definitions
            )
        ),
        SchemaSerializer(
            core_schema.definitions_schema(
                core_schema.tagged_union_schema(models, _wire_tag), definitions
            )
        ),
    )


class BaseModel:
    __slots__ = (
        "__dict__",
        "__pydantic_fields_set__",
        "__pydantic_extra__",
        "__pydantic_private__",
    )
    model_fields: ClassVar[dict[str, None]]
    _wire_name: ClassVar[str]
    model_config: ClassVar[dict[str, Any]] = {}
    __pydantic_fields_set__: set[str]
    __pydantic_extra__: dict[str, Any] | None
    __pydantic_private__: dict[str, Any] | None

    def __init_subclass__(cls) -> None:
        super().__init_subclass__()
        cls._wire_name = f"{cls.__module__}.{cls.__name__}"
        cls.model_fields = dict.fromkeys(cls.__annotations__)

    def __init__(self, **values: Any) -> None:
        _wire_codec()[0].validate_python((self._wire_name, values), self_instance=self)

    @classmethod
    def model_validate(cls, value: Any) -> Self:
        result: Self = _wire_codec()[0].validate_python((cls._wire_name, value))[1]
        return result

    @classmethod
    def model_validate_json(cls, value: str | bytes | bytearray) -> Self:
        payload = value.encode() if isinstance(value, str) else bytes(value)
        framed = b'["' + cls._wire_name.encode("ascii") + b'",' + payload + b"]"
        result: Self = _wire_codec()[0].validate_json(framed)[1]
        return result

    def model_dump(self, **options: Any) -> dict[str, Any]:
        result: dict[str, Any] = _wire_codec()[1].to_python(self, **options)
        return result

    def model_dump_json(self, **options: Any) -> str:
        return _wire_codec()[1].to_json(self, **options).decode()

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False) -> Self:
        target = self.__class__.__new__(self.__class__)
        target.__dict__ = copy.deepcopy(self.__dict__) if deep else self.__dict__.copy()
        target.__pydantic_fields_set__ = self.__pydantic_fields_set__.copy()
        target.__pydantic_extra__ = self.__pydantic_extra__
        target.__pydantic_private__ = self.__pydantic_private__
        if update:
            target.__dict__.update(update)
            target.__pydantic_fields_set__.update(update)
        return target

    def __eq__(self, other: object) -> bool:
        return self.__class__ is type(other) and self.__dict__ == vars(other)
