"""Fail a build if production Python contains network imports or URL literals.

This is a static release gate, not an OS network sandbox. Run against src/wtx.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re
import sys


FORBIDDEN = frozenset(
    {"socket", "urllib", "http", "requests", "aiohttp", "ftplib", "smtplib", "webbrowser"}
)
URL = re.compile(r"(?:https?|ftp)://|\bwww\.", re.IGNORECASE)


def _is_documentation_name(name: str) -> bool:
    return name.startswith(("DOC_", "DOCUMENTATION_")) or name.endswith(("_DOC", "_DOCUMENTATION"))


def _is_docstring(node: ast.Constant, parents: dict[ast.AST, ast.AST]) -> bool:
    expr = parents.get(node)
    owner = parents.get(expr) if expr is not None else None
    return (
        isinstance(expr, ast.Expr)
        and isinstance(owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and bool(owner.body)
        and owner.body[0] is expr
    )


def _is_documentation_constant(node: ast.Constant, parents: dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    if isinstance(parent, ast.Assign):
        return all(isinstance(target, ast.Name) and _is_documentation_name(target.id)
                   for target in parent.targets)
    if isinstance(parent, ast.AnnAssign):
        return isinstance(parent.target, ast.Name) and _is_documentation_name(parent.target.id)
    return False


def _module_root(value: str) -> str:
    return value.split(".", 1)[0]


def _is_import_function(
    function: ast.AST,
    module_aliases: set[str],
    function_aliases: set[str],
    builtin_aliases: set[str],
) -> bool:
    if isinstance(function, ast.Name):
        return function.id in function_aliases
    if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
        return (
            function.attr == "import_module" and function.value.id in module_aliases
            or function.attr == "__import__" and function.value.id in builtin_aliases
        )
    if isinstance(function, ast.Call) and isinstance(function.func, ast.Name):
        if function.func.id != "getattr" or len(function.args) < 2:
            return False
        owner, attr = function.args[:2]
        return (
            isinstance(owner, ast.Name)
            and isinstance(attr, ast.Constant)
            and (
                attr.value == "import_module" and owner.id in module_aliases
                or attr.value == "__import__" and owner.id in builtin_aliases
            )
        )
    return False


def check_source(path: Path) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    except (OSError, UnicodeError, SyntaxError) as error:
        return [f"{path}: parse failed: {type(error).__name__}"]
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    module_aliases = {"importlib"}
    builtin_aliases = {"builtins"}
    function_aliases = {"__import__"}
    literal_names: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "importlib":
                    module_aliases.add(alias.asname or alias.name)
                elif alias.name == "builtins":
                    builtin_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if node.module == "importlib":
                function_aliases.update(
                    alias.asname or alias.name for alias in node.names
                    if alias.name == "import_module"
                )
            elif node.module == "builtins":
                function_aliases.update(
                    alias.asname or alias.name for alias in node.names
                    if alias.name == "__import__"
                )
        elif isinstance(node, ast.Assign):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        literal_names[target.id] = node.value.value
            elif _is_import_function(node.value, module_aliases, function_aliases, builtin_aliases):
                function_aliases.update(
                    target.id for target in node.targets if isinstance(target, ast.Name)
                )
    errors: list[str] = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] if node.level == 0 else []
        elif isinstance(node, ast.Call) and node.args and _is_import_function(
            node.func, module_aliases, function_aliases, builtin_aliases
        ):
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                names = [first.value]
            elif isinstance(first, ast.Name) and first.id in literal_names:
                names = [literal_names[first.id]]
        if any(_module_root(name) in FORBIDDEN for name in names):
            errors.append(f"{path}:{node.lineno}: forbidden network import")
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and URL.search(node.value):
            if not (_is_docstring(node, parents) or _is_documentation_constant(node, parents)):
                errors.append(f"{path}:{node.lineno}: runtime URL literal")
    return errors


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: check_no_network.py SOURCE_TREE", file=sys.stderr)
        return 2
    root = Path(argv[0])
    if root.is_file() and root.suffix == ".py":
        sources = [root]
    elif root.is_dir():
        sources = sorted(root.rglob("*.py"))
    else:
        print("source tree not found", file=sys.stderr)
        return 2
    if not sources:
        print("no Python sources found", file=sys.stderr)
        return 2
    errors = [error for source in sources for error in check_source(source)]
    for error in errors:
        print(error, file=sys.stderr)
    if errors:
        return 1
    print(f"OFFLINE_OK: {len(sources)} Python files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
