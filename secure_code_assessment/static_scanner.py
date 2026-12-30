"""Lightweight Python AST-based Static Code Analysis Tool for Task 3."""

import ast
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    file: str
    line: int
    cwe: str
    severity: str
    title: str
    detail: str


class SecurityASTVisitor(ast.NodeVisitor):
    def __init__(self, filename: str) -> None:
        self.filename = filename
        self.findings: list[Finding] = []
        self.escaped_vars: set[str] = set()

    def add(self, node: ast.AST, cwe: str, severity: str, title: str, detail: str) -> None:
        self.findings.append(
            Finding(
                file=self.filename,
                line=getattr(node, "lineno", 0),
                cwe=cwe,
                severity=severity,
                title=title,
                detail=detail,
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                name_upper = target.id.upper()
                if any(k in name_upper for k in ("SECRET", "PASSWORD", "API_KEY", "TOKEN")):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        self.add(
                            node,
                            "CWE-798",
                            "HIGH",
                            "Hardcoded Secret",
                            f"Variable '{target.id}' is assigned a hardcoded string literal.",
                        )
                if isinstance(node.value, ast.Call) and "escape" in self._get_call_name(node.value.func):
                    self.escaped_vars.add(target.id)
        if isinstance(node.value, ast.JoinedStr):
            raw = "".join(
                v.value for v in node.value.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ).upper()
            if any(kw in raw for kw in ("SELECT ", "INSERT ", "UPDATE ", "DELETE ")) and "WHERE" in raw:
                self.add(
                    node,
                    "CWE-89",
                    "CRITICAL",
                    "SQL Injection Risk",
                    "SQL query constructed using f-string interpolation instead of parameterized placeholders.",
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        func_name = self._get_call_name(node.func)

        # CWE-328: Weak Hash (MD5/SHA1)
        if func_name in ("hashlib.md5", "hashlib.sha1"):
            self.add(
                node,
                "CWE-328",
                "MEDIUM",
                "Weak Cryptographic Hash",
                f"Call to '{func_name}' is unsuitable for password hashing.",
            )

        # CWE-78: subprocess with shell=True
        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.add(
                        node,
                        "CWE-78",
                        "CRITICAL",
                        "OS Command Injection Risk",
                        f"'{func_name}' invoked with shell=True.",
                    )

        # CWE-502: Insecure Deserialization
        if func_name in ("pickle.loads", "pickle.load"):
            self.add(
                node,
                "CWE-502",
                "CRITICAL",
                "Insecure Deserialization",
                f"Call to '{func_name}' can execute arbitrary code on untrusted input.",
            )

        # CWE-89: SQL execution with dynamic f-string
        if func_name.endswith(".execute") and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr):
                self.add(
                    node,
                    "CWE-89",
                    "CRITICAL",
                    "SQL Injection Risk",
                    "SQL query constructed using f-string interpolation instead of parameterized placeholders.",
                )

        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        if isinstance(node.value, ast.JoinedStr):
            text = "".join(
                v.value for v in node.value.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
            if "<html" in text.lower() or "<body" in text.lower():
                has_escape = all(
                    "escape" in ast.dump(v.value)
                    or (isinstance(v.value, ast.Name) and v.value.id in self.escaped_vars)
                    for v in node.value.values
                    if isinstance(v, ast.FormattedValue)
                )
                if not has_escape:
                    self.add(
                        node,
                        "CWE-79",
                        "HIGH",
                        "Reflected XSS Risk",
                        "Unescaped formatted value interpolated directly into HTML response.",
                    )
        self.generic_visit(node)

    @staticmethod
    def _get_call_name(node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = SecurityASTVisitor._get_call_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""


def scan_file(path: Path) -> list[Finding]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    visitor = SecurityASTVisitor(path.name)
    visitor.visit(tree)
    return visitor.findings


def main(paths: list[str]) -> int:
    total = 0
    for p in paths:
        findings = scan_file(Path(p))
        print(f"=== Static Scan: {p} ({len(findings)} finding(s)) ===")
        for f in findings:
            print(f"  [{f.severity}] {f.cwe} Line {f.line}: {f.title} — {f.detail}")
        total += len(findings)
    return 1 if total > 0 else 0


if __name__ == "__main__":
    targets = sys.argv[1:] or ["vulnerable_app.py", "remediated_app.py"]
    sys.exit(main(targets))
