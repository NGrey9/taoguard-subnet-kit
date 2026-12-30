#!/usr/bin/env python3
"""
Optional Python 3 standard-library-only AST validator hook for Bittensor subnets.
Zero external packages required (uses only ast, json, sys, pathlib).
"""

import ast
import json
import sys
from pathlib import Path


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _base_name(node: ast.AST) -> str:
    return _call_name(node)


def audit_python_ast(source: str, filename: str = "subnet.py") -> dict:
    findings = []
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return {
            "engine": "python3-stdlib-ast",
            "file": filename,
            "syntaxValid": False,
            "syntaxError": f"Line {exc.lineno}: {exc.msg}",
            "findings": [],
        }

    synapse_classes = []

    for node in ast.walk(tree):
        # Inspect Synapse subclasses via real AST
        if isinstance(node, ast.ClassDef):
            bases = [_base_name(b) for b in node.bases]
            if any("Synapse" in b for b in bases):
                synapse_classes.append(node.name)
                has_deserialize = any(
                    isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == "deserialize"
                    for item in node.body
                )
                if not has_deserialize:
                    findings.append({
                        "ruleId": "PY-AST-012",
                        "severity": "LOW",
                        "line": node.lineno,
                        "title": f'Synapse "{node.name}" lacks deserialize() method (AST)',
                    })

        # Inspect dangerous deserialization / execution calls via AST
        if isinstance(node, ast.Call):
            cname = _call_name(node.func)
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

            if cname in {"pickle.loads", "pickle.load", "marshal.loads", "eval", "exec"}:
                findings.append({
                    "ruleId": "PY-AST-002",
                    "severity": "CRITICAL",
                    "line": node.lineno,
                    "title": f"AST detected unsafe call: {cname}()",
                })

            if cname == "torch.load":
                wo = kw_map.get("weights_only")
                if not (isinstance(wo, ast.Constant) and wo.value is True):
                    findings.append({
                        "ruleId": "PY-AST-002",
                        "severity": "CRITICAL",
                        "line": node.lineno,
                        "title": "AST detected torch.load() without weights_only=True",
                    })

            if cname.endswith(".attach") and "axon" in cname.lower():
                bl = kw_map.get("blacklist_fn")
                pr = kw_map.get("priority_fn")
                if bl is None or (isinstance(bl, ast.Constant) and bl.value is None):
                    findings.append({
                        "ruleId": "PY-AST-003",
                        "severity": "HIGH",
                        "line": node.lineno,
                        "title": "AST detected axon.attach() missing blacklist_fn",
                    })
                if pr is None or (isinstance(pr, ast.Constant) and pr.value is None):
                    findings.append({
                        "ruleId": "PY-AST-004",
                        "severity": "HIGH",
                        "line": node.lineno,
                        "title": "AST detected axon.attach() missing priority_fn",
                    })

    return {
        "engine": "python3-stdlib-ast",
        "file": filename,
        "syntaxValid": True,
        "synapseClasses": synapse_classes,
        "findingCount": len(findings),
        "findings": findings,
    }


def main() -> int:
    if len(sys.argv) < 2:
        src = sys.stdin.read()
        result = audit_python_ast(src, "<stdin>")
    else:
        path = Path(sys.argv[1])
        src = path.read_text(encoding="utf-8")
        result = audit_python_ast(src, str(path.name))
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
