"""Writes a value loaded by Python in the typed-tree form saw's document probe writes."""
import datetime
import json
import struct


def sort_key(tree) -> str:
    """Write a typed tree in the Rust probe's form, for ordering set members. Returns the text."""
    return json.dumps(tree, ensure_ascii=False, separators=(",", ":"))


def typed(value, numbers: dict):
    """Write a loaded value in typed-tree form, a shared collection numbered when first written."""
    if isinstance(value, (list, dict, set)):
        if id(value) in numbers:
            return ["ref", numbers[id(value)]]
        number = numbers[id(value)] = len(numbers)
        if isinstance(value, list):
            return ["list", number, [typed(item, numbers) for item in value]]
        if isinstance(value, set):
            return ["set", number, sorted((typed(item, numbers) for item in value), key=sort_key)]
        return ["map", number, [[typed(key, numbers), typed(item, numbers)] for key, item in value.items()]]
    if value is None:
        return ["none"]
    if isinstance(value, bool):
        return ["bool", value]
    if isinstance(value, int):
        return ["int", str(value)]
    if isinstance(value, float):
        return ["float", "nan" if value != value else struct.pack(">d", value).hex()]
    if isinstance(value, str):
        if any(0xD800 <= ord(char) <= 0xDFFF for char in value):
            return ["surrogates", [ord(char) for char in value]]
        return ["str", value]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if isinstance(value, (datetime.date, datetime.datetime, datetime.time)):
        return ["time", repr(value)]
    if isinstance(value, tuple):
        return ["tuple", [typed(value[0], numbers), typed(value[1], numbers)]]
    raise TypeError(type(value))
