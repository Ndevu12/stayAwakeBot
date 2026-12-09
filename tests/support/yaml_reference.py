"""Loads YAML like main's loader, PyYAML 6.0.3's safe_load, and writes the value in typed-tree form."""
import json
import struct
import sys
import datetime

import yaml
from yaml.constructor import ConstructorError
from yaml.nodes import MappingNode, SequenceNode

REFERENCE_VERSION = "6.0.3"


class Reference603Loader(yaml.SafeLoader):
    """The safe loader with merge keys applied as PyYAML 6.0.3 applies them."""

    def flatten_mapping(self, node):
        merge = []
        index = 0
        while index < len(node.value):
            key_node, value_node = node.value[index]
            if key_node.tag == "tag:yaml.org,2002:merge":
                del node.value[index]
                if isinstance(value_node, MappingNode):
                    self.flatten_mapping(value_node)
                    merge.extend(value_node.value)
                elif isinstance(value_node, SequenceNode):
                    submerge = []
                    for subnode in value_node.value:
                        if not isinstance(subnode, MappingNode):
                            raise ConstructorError("while constructing a mapping", node.start_mark,
                                                   "expected a mapping for merging, but found %s" % subnode.id,
                                                   subnode.start_mark)
                        self.flatten_mapping(subnode)
                        submerge.append(subnode.value)
                    submerge.reverse()
                    for value in submerge:
                        merge.extend(value)
                else:
                    raise ConstructorError("while constructing a mapping", node.start_mark,
                                           "expected a mapping or list of mappings for merging, but found %s"
                                           % value_node.id, value_node.start_mark)
            elif key_node.tag == "tag:yaml.org,2002:value":
                key_node.tag = "tag:yaml.org,2002:str"
                index += 1
            else:
                index += 1
        if merge:
            node.value = merge + node.value


LOADER = yaml.SafeLoader if yaml.__version__ == REFERENCE_VERSION else Reference603Loader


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
    if isinstance(value, (datetime.date, datetime.datetime)):
        return ["time", repr(value)]
    if isinstance(value, tuple):
        return ["tuple", [typed(value[0], numbers), typed(value[1], numbers)]]
    raise TypeError(type(value))


def main_answer(text: str, every_document: bool = False) -> dict:
    """Load a text as main does. Takes it and whether to load every document. Returns the typed
    value, or the exception's name and text."""
    try:
        if every_document:
            loaded = list(yaml.load_all(text, Loader=LOADER))
        else:
            loaded = yaml.load(text, Loader=LOADER)
    except yaml.YAMLError as error:
        return {"error": ["YAMLError", str(error)]}
    except RecursionError:
        return {"error": ["RecursionError", "maximum recursion depth exceeded"]}
    except (ValueError, KeyError, IndexError, AttributeError, OverflowError, TypeError) as error:
        return {"error": [type(error).__name__, str(error)]}
    limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        numbers = {}
        if every_document:
            return {"value": [typed(document, numbers) for document in loaded]}
        return {"value": typed(loaded, numbers)}
    finally:
        sys.set_int_max_str_digits(limit)
