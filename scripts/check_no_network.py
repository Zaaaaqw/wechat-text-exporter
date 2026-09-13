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


def check_source(path: Path) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
    except (OSError, UnicodeError, SyntaxError) as error:
        return [f"{path}: parse failed: {type(error).__name__}"]
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    errors: list[str] = []
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""] if node.level == 0 else []
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            first = node.args[0].value
            if isinstance(first, str) and (
                isinstance(node.func, ast.Name) and node.func.id == "__import__"
                or isinstance(node.func, ast.Attribute) and node.func.attr == "import_module"
            ):
                names = [first]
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
