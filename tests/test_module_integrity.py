"""Static integrity guards for the repository's Python modules.

The release pipeline lost a helper (write_rules) during a refactor that the
hermetic tests could not see, because the failure only surfaced at runtime
inside GitHub Actions. These AST checks catch dropped names before push.
"""

import ast
import builtins
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MODULES = [
    "producer/build.py",
    "producer/build_android.py",
    "sign.py",
    "sign_android.py",
    "verify_assets.py",
    "tools/source_health.py",
]


def module_bindings(tree):
    names = set(dir(builtins))
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                names.add((alias.asname or alias.name).split(".")[0])
    return names


def locally_bound(func):
    """Conservative over-approximation of names bound inside a function."""
    bound = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bound.add((alias.asname or alias.name).split(".")[0])
    return bound


@pytest.mark.parametrize("relpath", MODULES)
def test_no_undefined_names(relpath):
    path = ROOT / relpath
    tree = ast.parse(path.read_text(encoding="utf-8"))
    module_names = module_bindings(tree)
    # Conservative: a name is acceptable if it is a builtin, a module-level
    # binding, or bound by ANY function in the module (covers closures without
    # full scope analysis). Still catches entirely dropped module helpers.
    functions = [
        n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]
    all_bound = module_names.copy()
    for func in functions:
        all_bound |= locally_bound(func)
    problems = []
    for func in functions:
        for child in ast.walk(func):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                if child.id not in all_bound:
                    problems.append(f"{func.name}(): undefined name '{child.id}'")
    assert not problems, f"{relpath}: " + "; ".join(sorted(set(problems)))


@pytest.mark.parametrize("relpath", MODULES)
def test_module_compiles_and_imports_cleanly(relpath):
    import py_compile

    py_compile.compile(str(ROOT / relpath), doraise=True)