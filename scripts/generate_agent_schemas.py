"""Snapshot the existing wire models' Rust schemas without Python build metadata."""

import hashlib
import importlib
import json
from pathlib import Path
from sys import argv
from typing import Any

import pydantic
import pydantic_core

root = Path(argv[1])
root.mkdir(exist_ok=False)
ns = [importlib.import_module(name) for name in ("fleetdoctor.schema", "fleetdoctor.fd")]


def portable(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: portable(item) for key, item in value.items() if key != "metadata"}
    if isinstance(value, list | tuple):
        return [portable(item) for item in value]
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    if callable(value):
        if getattr(value, "__name__", "") == "<lambda>":
            assert value.__code__.co_code == (lambda item: item is None).__code__.co_code
            return {"__wire_callback__": ["fleetdoctor.compact_models", "is_none"]}
        module, name = value.__module__, value.__qualname__
        assert module in ("builtins", "fleetdoctor.schema", "fleetdoctor.fd"), (module, name)
        return {"__wire_callback__": [module, name]}
    raise TypeError(repr(value))


definitions: dict[str, Any] = {}


def share_definitions(value: Any) -> Any:
    if isinstance(value, list):
        return [share_definitions(item) for item in value]
    if not isinstance(value, dict):
        return value
    if value.get("type") == "definitions":
        for definition in value["definitions"]:
            share_definitions(definition)
        return share_definitions(value["schema"])
    schema = {key: share_definitions(item) for key, item in value.items()}
    if "ref" not in schema:
        return schema
    ref = schema["ref"]
    if definitions.setdefault(ref, schema) != schema:
        raise ValueError(f"wire schemas disagree on definition {ref}")
    return {"type": "definition-ref", "schema_ref": ref}


models = {}
for module in ns:
    for name, model in vars(module).items():
        if (
            isinstance(model, type)
            and issubclass(model, pydantic.BaseModel)
            and model.__module__ == module.__name__
        ):
            if name == "WireModel":
                continue
            model.model_rebuild()
            models[f"{module.__name__}.{name}"] = share_definitions(
                portable(model.__pydantic_core_schema__)
            )
path = root / "models.json"
path.write_text(
    json.dumps({"models": models, "definitions": list(definitions.values())}, separators=(",", ":"))
    + "\n",
    encoding="utf-8",
)
(root / "manifest.json").write_text(
    json.dumps(
        {
            "pydantic_core": pydantic_core.__version__,
            "models_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        },
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)
