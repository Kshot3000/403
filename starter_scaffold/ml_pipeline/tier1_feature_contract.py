"""Load the shared 403 Tier 1 tensor contract for offline training."""

import json
from pathlib import Path
from types import MappingProxyType


SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "tier1_feature_vector.schema.json"
NUM_FEATURES = 20


def read_feature_index(path: Path = SCHEMA_PATH) -> dict[str, int]:
    """Fail on malformed or ambiguous column declarations, before training."""
    schema = json.loads(path.read_text(encoding="utf-8"))
    shape = schema["properties"]["features"]
    if (shape.get("type"), shape.get("minItems"), shape.get("maxItems"), shape.get("items", {}).get("type")) != (
        "array", NUM_FEATURES, NUM_FEATURES, "number"
    ):
        raise ValueError("Tier 1 features must be exactly 20 numeric columns")
    entries = schema["x-feature-index-map"]
    if not isinstance(entries, list) or len(entries) != NUM_FEATURES:
        raise ValueError("Tier 1 index map must declare all 20 columns")
    result = {}
    for index, entry in enumerate(entries):
        name = entry.get("name")
        if type(entry.get("index")) is not int or entry["index"] != index:
            raise ValueError("Tier 1 indices must be contiguous and ordered from zero")
        if not isinstance(name, str) or not name or name in result:
            raise ValueError("Tier 1 feature names must be non-empty and unique")
        result[name] = index
    return result


FEATURE_INDEX = MappingProxyType(read_feature_index())
