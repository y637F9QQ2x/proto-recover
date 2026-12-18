"""Keep the fake Binary Ninja API honest: compare it, and the plugin's calls, with the real Python API sources.

The real sources are only parsed (``ast``), never imported, so no Binary Ninja
core or license is needed.  The module is skipped when no installation is
found; set ``BN_PYTHON_API`` to the directory that contains ``binaryninja/``
to check a specific installation.
"""

from __future__ import annotations

import ast
import functools
import inspect
import os
from pathlib import Path

import binaryninja as fake
import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "proto_recover"
SOURCES = (PACKAGE / "bn_adapter.py", PACKAGE / "plugin.py")


def _candidates():
    if os.environ.get("BN_PYTHON_API"):
        yield Path(os.environ["BN_PYTHON_API"])
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield Path(local) / "Programs" / "Vector35" / "BinaryNinja" / "python"
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            yield Path(os.environ[env]) / "Vector35" / "BinaryNinja" / "python"
    yield Path("/Applications/Binary Ninja.app/Contents/Resources/python")
    yield Path.home() / "binaryninja" / "python"
    yield Path("/opt/binaryninja/python")


API = next((p / "binaryninja" for p in _candidates() if (p / "binaryninja" / "binaryview.py").is_file()), None)
pytestmark = pytest.mark.skipif(API is None, reason="no Binary Ninja Python API sources found")

MODULE_FUNCTIONS = {
    "log.py": ["log_debug", "log_info", "log_warn", "log_error"],
    "interaction.py": ["get_save_filename_input", "get_directory_name_input", "show_message_box",
                       "show_markdown_report"],
    "__init__.py": ["core_ui_enabled"],
}
CLASS_METHODS = {
    ("plugin.py", "PluginCommand"): ["register", "register_for_address"],
    ("settings.py", "Settings"): ["register_group", "register_setting", "contains", "get_bool", "set_bool"],
    ("plugin.py", "BackgroundTask"): ["__init__", "finish", "cancel"],
    ("plugin.py", "BackgroundTaskThread"): ["__init__", "run", "start", "join"],
    ("binaryview.py", "BinaryView"): ["read", "get_symbols", "get_data_refs", "get_symbol_at", "define_user_symbol",
                                      "get_comment_at", "set_comment_at", "get_data_var_at", "define_user_data_var",
                                      "parse_type_string", "parse_types_from_string", "define_user_type",
                                      "store_metadata", "query_metadata", "undoable_transaction",
                                      "begin_undo_actions", "commit_undo_actions", "revert_undo_actions",
                                      "show_markdown_report", "define_auto_symbol", "get_sections_at"],
    ("function.py", "Function"): ["get_comment_at", "set_comment_at"],
    ("types.py", "Symbol"): ["__init__"],
    ("types.py", "Type"): ["array", "char", "int"],
}
CLASS_ATTRIBUTES = {
    ("binaryview.py", "BinaryView"): ["start", "end", "arch", "file", "segments", "sections", "functions",
                                      "address_size", "endianness", "session_data", "address_comments"],
    ("binaryview.py", "Segment"): ["start", "end", "data_length", "readable", "writable", "executable"],
    ("binaryview.py", "Section"): ["name", "start", "end"],
    ("function.py", "Function"): ["comments"],
    ("filemetadata.py", "FileMetadata"): ["filename", "session_id", "display_name"],
    ("binaryview.py", "CoreDataVariable"): ["type", "address", "auto_discovered"],
    ("types.py", "CoreSymbol"): ["name", "raw_name", "address"],
    ("plugin.py", "BackgroundTask"): ["progress", "cancelled"],
}
ENUMS = ["Endianness", "MessageBoxButtonResult", "MessageBoxButtonSet", "MessageBoxIcon", "SegmentFlag",
         "SymbolType", "SettingsScope"]


@functools.lru_cache(maxsize=None)
def _tree(name):
    return ast.parse((API / name).read_text(encoding="utf-8"))


def _real_params(node):
    args = node.args
    names = [a.arg for a in args.posonlyargs + args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [a.arg for a in args.kwonlyargs]


def _fake_params(func):
    params = list(inspect.signature(func).parameters.values())
    return [p.name for p in params if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


def _class(tree, name):
    return next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name)


@pytest.mark.parametrize("module, name", [(m, n) for m, names in MODULE_FUNCTIONS.items() for n in names])
def test_module_functions(module, name):
    real = next(n for n in _tree(module).body if isinstance(n, ast.FunctionDef) and n.name == name)
    assert _fake_params(getattr(fake, name)) == _real_params(real)


@pytest.mark.parametrize("module, cls, name", [(m, c, n) for (m, c), names in CLASS_METHODS.items() for n in names])
def test_class_methods(module, cls, name):
    real = next(n for n in _class(_tree(module), cls).body if isinstance(n, ast.FunctionDef) and n.name == name)
    method = inspect.getattr_static(getattr(fake, cls), name)
    if isinstance(method, (classmethod, staticmethod)):
        method = method.__func__
    params = _fake_params(method)
    if params and params[0] in ("self", "cls"):
        params = params[1:]
    real_params = [p for p in _real_params(real) if p != "handle"]
    assert params[:len(real_params)] == real_params


@pytest.mark.parametrize("module, cls, name",
                         [(m, c, n) for (m, c), names in CLASS_ATTRIBUTES.items() for n in names])
def test_attributes_used_by_the_plugin_exist(module, cls, name):
    real = _class(_tree(module), cls)
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    annotated = {n.target.id for n in real.body if isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name)}
    assert name in defined | annotated, f"{cls}.{name} is not defined by the real API"


def test_type_parser_result_fields():
    real = _class(_tree("typeparser.py"), "BasicTypeParserResult")
    fields = [n.target.id for n in real.body if isinstance(n, ast.AnnAssign)]
    assert fields == ["types", "variables", "functions"]
    assert set(inspect.signature(fake.BasicTypeParserResult).parameters) == set(fields)


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values(name):
    real = _class(_tree("enums.py"), name)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in real.body
              if isinstance(t, ast.Assign) and isinstance(t.targets[0], ast.Name)}
    assert {m.name: int(m.value) for m in getattr(fake, name)}.items() <= values.items()


def _star_exports(module):
    tree = _tree(f"{module}.py")
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "__all__" for t in node.targets):
            return set(ast.literal_eval(node.value))
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and not n.name.startswith("_")}


def _exported_names():
    names = set()
    for node in _tree("__init__.py").body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 1 and (API / f"{node.module}.py").is_file():
            if any(alias.name == "*" for alias in node.names):
                names |= _star_exports(node.module)
            else:
                names.update(alias.asname or alias.name for alias in node.names)
    return names


def test_every_binaryninja_name_the_plugin_uses_is_exported():
    used = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
    assert used >= {"PluginCommand", "Settings", "BackgroundTaskThread", "Symbol", "SymbolType", "Type", "log_info"}
    assert used <= _exported_names(), used - _exported_names()
    assert used <= set(dir(fake))


def test_bv_methods_the_plugin_calls_exist_in_the_real_api():
    """Every ``bv.<method>(...)`` (also through ``getattr(bv, "...")``) is a real BinaryView member."""
    real = _class(_tree("binaryview.py"), "BinaryView")
    defined = {n.name for n in real.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    called = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "bv":
                called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and \
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "bv":
                called.add(node.func.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" and \
                    len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and \
                    ((isinstance(node.args[0], ast.Name) and node.args[0].id == "bv") or
                     (isinstance(node.args[0], ast.Attribute) and node.args[0].attr == "bv")):
                called.add(node.args[1].value)
    assert called and called <= defined, called - defined


def test_plugin_call_sites_fit_the_real_signatures():
    """Positional and keyword arguments of ``bn.<function>(...)`` calls fit the real parameter lists."""
    targets = {
        "log_debug": ("log.py", None, "log_debug"), "log_info": ("log.py", None, "log_info"),
        "log_warn": ("log.py", None, "log_warn"), "log_error": ("log.py", None, "log_error"),
        "show_message_box": ("interaction.py", None, "show_message_box"),
        "show_markdown_report": ("interaction.py", None, "show_markdown_report"),
        "get_directory_name_input": ("interaction.py", None, "get_directory_name_input"),
        "get_save_filename_input": ("interaction.py", None, "get_save_filename_input"),
        "Symbol": ("types.py", "Symbol", "__init__"),
        "Settings": ("settings.py", "Settings", "__init__"),
    }
    seen = set()
    for source in SOURCES:
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and
                    isinstance(node.func.value, ast.Name) and node.func.value.id == "bn"):
                continue
            name = node.func.attr
            if name not in targets:
                continue
            seen.add(name)
            module, cls, function = targets[name]
            body = _class(_tree(module), cls).body if cls else _tree(module).body
            real = next(n for n in body if isinstance(n, ast.FunctionDef) and n.name == function)
            params = [p for p in _real_params(real) if p != "handle"]
            assert len(node.args) <= len(params), (name, params)
            assert all(k.arg in params for k in node.keywords), (name, params)
    assert {"show_message_box", "get_directory_name_input", "Symbol"} <= seen


def test_type_constructors_the_adapter_calls():
    real = _class(_tree("types.py"), "Type")
    methods = {n.name: n for n in real.body if isinstance(n, ast.FunctionDef)}
    assert _real_params(methods["array"]) == ["type", "count"]
    assert _real_params(methods["char"]) == ["alternate_name"]
    assert _real_params(methods["int"])[:2] == ["width", "sign"]
    adapter = (PACKAGE / "bn_adapter.py").read_text(encoding="utf-8")
    assert "bn.Type.array(bn.Type.char(), " in adapter and "bn.Type.int(1, False)" in adapter


def test_get_data_refs_takes_length_and_max_items():
    real = _class(_tree("binaryview.py"), "BinaryView")
    method = next(n for n in real.body if isinstance(n, ast.FunctionDef) and n.name == "get_data_refs")
    assert _real_params(method) == ["addr", "length", "max_items"]
