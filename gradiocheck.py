#!/usr/bin/env python3
"""gradiocheck - Gradio & Streamlit App Security Auditor.

Static analysis for security issues in Gradio and Streamlit applications.
Detects share=True exposure, auth bypasses, file access vulnerabilities,
command injection, and more.

Zero dependencies. Python 3.9+.

Usage:
    gradiocheck app.py
    gradiocheck *.py --check --min-score 80
    gradiocheck ./src/ --json
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple


__version__ = "0.1.0"

# ---------------------------------------------------------------------------
# Severity and scoring
# ---------------------------------------------------------------------------

SEVERITY_WEIGHT = {
    "critical": 20,
    "high": 12,
    "medium": 6,
    "low": 2,
    "info": 0,
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def letter_grade(score: int) -> str:
    if score >= 100:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    file: str = ""
    line: int = 0
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
        }
        if self.file:
            d["file"] = self.file
        if self.line:
            d["line"] = self.line
        if self.detail:
            d["detail"] = self.detail
        return d


@dataclass
class AuditResult:
    path: str
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    @property
    def score(self) -> int:
        penalty = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        return letter_grade(self.score)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "score": self.score,
            "grade": self.grade,
            "metadata": self.metadata,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                sev: sum(1 for f in self.findings if f.severity == sev)
                for sev in SEVERITY_WEIGHT
                if any(f.severity == sev for f in self.findings)
            },
        }


# ---------------------------------------------------------------------------
# AST Utilities
# ---------------------------------------------------------------------------

def get_call_name(node: ast.Call) -> str:
    """Get the full name of a function call (e.g., 'gr.Interface')."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    elif isinstance(func, ast.Attribute):
        parts = []
        current = func
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if isinstance(current, ast.Name):
            parts.append(current.id)
        return ".".join(reversed(parts))
    return ""


def get_keyword_value(call: ast.Call, keyword: str) -> Optional[ast.expr]:
    """Get the value of a keyword argument in a call."""
    for kw in call.keywords:
        if kw.arg == keyword:
            return kw.value
    return None


def is_true(node: Optional[ast.expr]) -> bool:
    """Check if a node is a True constant."""
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return node.value is True
    if isinstance(node, ast.NameConstant):  # Python 3.7 compat
        return node.value is True
    return False


def is_false(node: Optional[ast.expr]) -> bool:
    """Check if a node is a False constant."""
    if node is None:
        return False
    if isinstance(node, ast.Constant):
        return node.value is False
    if isinstance(node, ast.NameConstant):
        return node.value is False
    return False


def is_none(node: Optional[ast.expr]) -> bool:
    """Check if a node is None."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return node.value is None
    if isinstance(node, ast.NameConstant):
        return node.value is None
    return False


def get_string_value(node: Optional[ast.expr]) -> Optional[str]:
    """Get string value from a node if it's a string constant."""
    if node is None:
        return None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Str):  # Python 3.7 compat
        return node.s
    return None


# ---------------------------------------------------------------------------
# Gradio Checks
# ---------------------------------------------------------------------------

class GradioChecker(ast.NodeVisitor):
    """AST visitor for Gradio security checks."""

    def __init__(self, path: str, result: AuditResult):
        self.path = path
        self.result = result
        self.gradio_alias: Set[str] = {"gr", "gradio"}
        self.has_auth = False
        self.has_share = False
        self.launch_calls: List[Tuple[int, ast.Call]] = []
        self.interface_calls: List[Tuple[int, ast.Call]] = []
        self.file_components: List[Tuple[int, ast.Call]] = []
        self.fn_handlers: Dict[str, int] = {}  # function name -> line

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "gradio":
                if alias.asname:
                    self.gradio_alias.add(alias.asname)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "gradio":
            for alias in node.names:
                if alias.asname:
                    self.gradio_alias.add(alias.asname)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = get_call_name(node)
        parts = name.split(".")

        # Check if it's a Gradio call
        is_gradio = (
            len(parts) >= 2 and parts[0] in self.gradio_alias
        ) or (
            len(parts) == 1 and parts[0] in {"Interface", "Blocks", "ChatInterface"}
        )

        # Also check for method calls like demo.launch(), demo.queue()
        if len(parts) == 2 and parts[1] in ("launch", "queue"):
            is_gradio = True

        if is_gradio or name.startswith("gr.") or name.startswith("gradio."):
            self._check_gradio_call(node, name)

        self.generic_visit(node)

    def _check_gradio_call(self, node: ast.Call, name: str) -> None:
        """Check various Gradio API calls for security issues."""
        # Normalize name
        if "." in name:
            method = name.split(".")[-1]
        else:
            method = name

        # GC01: share=True exposure
        if method == "launch":
            self.launch_calls.append((node.lineno, node))
            share_val = get_keyword_value(node, "share")
            auth_val = get_keyword_value(node, "auth")

            if is_true(share_val):
                self.has_share = True
                if is_none(auth_val) or auth_val is None:
                    self.result.findings.append(Finding(
                        rule="GC01",
                        severity="critical",
                        message="share=True without authentication",
                        file=self.path,
                        line=node.lineno,
                        detail="Public share link exposes app to internet without auth. "
                               "Add auth=(username, password) or auth=callable",
                    ))
                else:
                    self.result.findings.append(Finding(
                        rule="GC01",
                        severity="medium",
                        message="share=True creates public tunnel",
                        file=self.path,
                        line=node.lineno,
                        detail="App accessible via public URL. Ensure auth is properly configured.",
                    ))

            # GC02: show_error exposes stack traces
            show_error = get_keyword_value(node, "show_error")
            if is_true(show_error):
                self.result.findings.append(Finding(
                    rule="GC02",
                    severity="medium",
                    message="show_error=True exposes stack traces",
                    file=self.path,
                    line=node.lineno,
                    detail="Stack traces may reveal sensitive paths, library versions, and internal logic",
                ))

            # GC03: allowed_paths too permissive
            allowed_paths = get_keyword_value(node, "allowed_paths")
            if allowed_paths and isinstance(allowed_paths, ast.List):
                for elt in allowed_paths.elts:
                    path_val = get_string_value(elt)
                    if path_val in ("/", ".", "/home", "/root", "/etc", "/var"):
                        self.result.findings.append(Finding(
                            rule="GC03",
                            severity="critical",
                            message=f"Overly permissive allowed_paths: '{path_val}'",
                            file=self.path,
                            line=node.lineno,
                            detail="Wide allowed_paths can expose sensitive files. "
                                   "Use specific directories only.",
                        ))

            # GC04: server binds to all interfaces
            server_name = get_keyword_value(node, "server_name")
            server_name_val = get_string_value(server_name)
            if server_name_val == "0.0.0.0":
                self.result.findings.append(Finding(
                    rule="GC04",
                    severity="high",
                    message="Server binds to all interfaces (0.0.0.0)",
                    file=self.path,
                    line=node.lineno,
                    detail="App accessible on all network interfaces. "
                           "Use '127.0.0.1' for local-only access.",
                ))

            # Check for auth presence
            if not is_none(auth_val) and auth_val is not None:
                self.has_auth = True

        # GC05: File component security
        if method in ("File", "UploadButton", "FileExplorer", "DownloadButton"):
            self.file_components.append((node.lineno, node))

            if method == "FileExplorer":
                # FileExplorer with wide glob
                glob_val = get_keyword_value(node, "glob")
                glob_str = get_string_value(glob_val)
                if glob_str in ("**/*", "*", "**", "/*"):
                    self.result.findings.append(Finding(
                        rule="GC05",
                        severity="high",
                        message=f"FileExplorer with wide glob: '{glob_str}'",
                        file=self.path,
                        line=node.lineno,
                        detail="May expose sensitive files. Use specific patterns.",
                    ))

                # Root directory too broad
                root = get_keyword_value(node, "root_dir")
                root_val = get_string_value(root)
                if root_val in ("/", "/home", "/root", "/etc", "~", "."):
                    self.result.findings.append(Finding(
                        rule="GC05",
                        severity="critical",
                        message=f"FileExplorer with sensitive root_dir: '{root_val}'",
                        file=self.path,
                        line=node.lineno,
                        detail="Exposing system directories is dangerous",
                    ))

        # GC06: Interface/Blocks with potentially dangerous fn
        if method in ("Interface", "ChatInterface"):
            self.interface_calls.append((node.lineno, node))
            fn_val = get_keyword_value(node, "fn")
            if fn_val and isinstance(fn_val, ast.Name):
                self.fn_handlers[fn_val.id] = node.lineno

            # live=True with unknown fn
            live = get_keyword_value(node, "live")
            if is_true(live):
                self.result.findings.append(Finding(
                    rule="GC06",
                    severity="medium",
                    message="live=True causes function execution on every input change",
                    file=self.path,
                    line=node.lineno,
                    detail="May cause unexpected behavior with expensive or stateful operations",
                ))

        # GC07: queue() without limits
        if method == "queue":
            max_size = get_keyword_value(node, "max_size")
            concurrency = get_keyword_value(node, "default_concurrency_limit")
            if max_size is None and concurrency is None:
                self.result.findings.append(Finding(
                    rule="GC07",
                    severity="low",
                    message="queue() without size or concurrency limits",
                    file=self.path,
                    line=node.lineno,
                    detail="Consider setting max_size or default_concurrency_limit",
                ))


# ---------------------------------------------------------------------------
# Streamlit Checks
# ---------------------------------------------------------------------------

class StreamlitChecker(ast.NodeVisitor):
    """AST visitor for Streamlit security checks."""

    def __init__(self, path: str, result: AuditResult):
        self.path = path
        self.result = result
        self.streamlit_alias: Set[str] = {"st", "streamlit"}

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.name == "streamlit":
                if alias.asname:
                    self.streamlit_alias.add(alias.asname)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module == "streamlit":
            for alias in node.names:
                if alias.asname:
                    self.streamlit_alias.add(alias.asname)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = get_call_name(node)
        parts = name.split(".")

        is_streamlit = (
            len(parts) >= 2 and parts[0] in self.streamlit_alias
        )

        if is_streamlit or name.startswith("st.") or name.startswith("streamlit."):
            self._check_streamlit_call(node, name)

        self.generic_visit(node)

    def _check_streamlit_call(self, node: ast.Call, name: str) -> None:
        """Check Streamlit API calls."""
        if "." in name:
            method = name.split(".")[-1]
        else:
            method = name

        # SC01: Secrets exposed in output
        if method == "secrets":
            self.result.findings.append(Finding(
                rule="SC01",
                severity="info",
                message="st.secrets accessed",
                file=self.path,
                line=node.lineno,
                detail="Ensure secrets are not logged or displayed in UI",
            ))

        # SC02: Deprecated experimental APIs
        if method.startswith("experimental_"):
            self.result.findings.append(Finding(
                rule="SC02",
                severity="low",
                message=f"Deprecated experimental API: {method}",
                file=self.path,
                line=node.lineno,
                detail="Use stable alternatives when available",
            ))

        # SC03: Cache with sensitive data warning
        if method in ("cache", "cache_data", "cache_resource"):
            self.result.findings.append(Finding(
                rule="SC03",
                severity="info",
                message=f"Caching used: {method}",
                file=self.path,
                line=node.lineno,
                detail="Ensure cached data doesn't contain user-specific secrets",
            ))

            # allow_output_mutation
            mutation = get_keyword_value(node, "allow_output_mutation")
            if is_true(mutation):
                self.result.findings.append(Finding(
                    rule="SC03",
                    severity="medium",
                    message="allow_output_mutation=True (shared state risk)",
                    file=self.path,
                    line=node.lineno,
                    detail="Mutable cached objects can leak data between sessions",
                ))

        # SC04: file_uploader without type restrictions
        if method == "file_uploader":
            type_val = get_keyword_value(node, "type")
            if type_val is None:
                self.result.findings.append(Finding(
                    rule="SC04",
                    severity="medium",
                    message="file_uploader without type restriction",
                    file=self.path,
                    line=node.lineno,
                    detail="Consider restricting to specific file types",
                ))

        # SC05: text_input used in dangerous context (tracked later)
        if method == "text_input":
            pass  # Will be checked in common patterns


# ---------------------------------------------------------------------------
# Common Security Patterns (both frameworks)
# ---------------------------------------------------------------------------

class CommonSecurityChecker(ast.NodeVisitor):
    """Check for common security issues in handler functions."""

    def __init__(self, path: str, result: AuditResult):
        self.path = path
        self.result = result
        self.dangerous_calls: Set[str] = {
            "eval", "exec", "compile", "__import__",
            "os.system", "os.popen", "subprocess.call",
            "subprocess.run", "subprocess.Popen", "subprocess.check_call",
            "subprocess.check_output",
            "pickle.load", "pickle.loads",
            "yaml.load", "yaml.unsafe_load",
            "marshal.load", "marshal.loads",
        }
        self.file_ops: Set[str] = {
            "open", "pathlib.Path.read_text", "pathlib.Path.read_bytes",
            "pathlib.Path.write_text", "pathlib.Path.write_bytes",
            "shutil.copy", "shutil.move", "shutil.rmtree",
            "os.remove", "os.unlink", "os.rename",
        }

    def visit_Call(self, node: ast.Call) -> None:
        name = get_call_name(node)

        # CC01: Dangerous function calls
        if name in self.dangerous_calls or any(name.endswith(f".{d.split('.')[-1]}") for d in self.dangerous_calls if "." in d):
            # Check if likely to have user input
            severity = "high"
            if name in ("eval", "exec"):
                severity = "critical"
            elif "pickle" in name or "marshal" in name:
                severity = "critical"
            elif "subprocess" in name:
                # Check for shell=True
                shell = get_keyword_value(node, "shell")
                if is_true(shell):
                    severity = "critical"

            self.result.findings.append(Finding(
                rule="CC01",
                severity=severity,
                message=f"Dangerous function: {name}",
                file=self.path,
                line=node.lineno,
                detail="Review for user input injection vulnerabilities",
            ))

        # CC02: Path operations (potential traversal)
        if name in ("os.path.join", "pathlib.Path", "Path") and node.args:
            # Check if any arg could be user input (heuristic)
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    # Variable passed - could be user input
                    self.result.findings.append(Finding(
                        rule="CC02",
                        severity="medium",
                        message="Path operation with variable",
                        file=self.path,
                        line=node.lineno,
                        detail=f"Validate '{arg.id}' to prevent path traversal",
                    ))
                    break

        self.generic_visit(node)


# ---------------------------------------------------------------------------
# Secret Detection
# ---------------------------------------------------------------------------

SECRET_PATTERNS = [
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub Personal Access Token"),
    (r"gho_[a-zA-Z0-9]{36}", "GitHub OAuth Token"),
    (r"sk-[a-zA-Z0-9]{40,}", "OpenAI API Key"),
    (r"sk-proj-[a-zA-Z0-9_-]{20,}", "OpenAI Project API Key"),
    (r"sk-ant-[a-zA-Z0-9_-]{20,}", "Anthropic API Key"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"xoxb-[0-9]+-[0-9]+-[a-zA-Z0-9]+", "Slack Bot Token"),
    (r"sk_live_[a-zA-Z0-9]{24,}", "Stripe Live Key"),
    (r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----", "Private Key"),
    (r"hf_[a-zA-Z0-9]{34}", "HuggingFace Token"),
]

COMPILED_SECRETS = [(re.compile(p), desc) for p, desc in SECRET_PATTERNS]


def check_secrets(content: str, path: str, result: AuditResult) -> None:
    """Check for hardcoded secrets in the source code."""
    for i, line in enumerate(content.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        for pattern, desc in COMPILED_SECRETS:
            if pattern.search(line):
                result.findings.append(Finding(
                    rule="CC03",
                    severity="critical",
                    message=f"Hardcoded secret: {desc}",
                    file=path,
                    line=i,
                    detail="Use environment variables or secrets manager",
                ))
                break


# ---------------------------------------------------------------------------
# Framework Detection
# ---------------------------------------------------------------------------

def detect_framework(content: str) -> Tuple[bool, bool]:
    """Detect if file uses Gradio and/or Streamlit."""
    is_gradio = bool(re.search(r"^\s*(import gradio|from gradio|import gr\b)", content, re.MULTILINE))
    is_streamlit = bool(re.search(r"^\s*(import streamlit|from streamlit|import st\b)", content, re.MULTILINE))

    # Also check for common patterns
    if not is_gradio:
        is_gradio = "gr.Interface" in content or "gr.Blocks" in content
    if not is_streamlit:
        is_streamlit = "st.title" in content or "st.write" in content

    return is_gradio, is_streamlit


# ---------------------------------------------------------------------------
# Main Audit
# ---------------------------------------------------------------------------

def audit_file(path: str, content: Optional[str] = None) -> AuditResult:
    """Audit a single Python file for Gradio/Streamlit security issues."""
    result = AuditResult(path=path)

    try:
        if content is None:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read()

        result.metadata["lines"] = content.count("\n") + 1
        result.metadata["size_bytes"] = len(content.encode("utf-8"))

        # Detect frameworks
        is_gradio, is_streamlit = detect_framework(content)
        result.metadata["is_gradio"] = is_gradio
        result.metadata["is_streamlit"] = is_streamlit

        if not is_gradio and not is_streamlit:
            result.metadata["skipped"] = True
            return result

        # Parse AST
        try:
            tree = ast.parse(content)
        except SyntaxError as e:
            result.error = f"Syntax error: {e}"
            return result

        # Run checkers
        if is_gradio:
            checker = GradioChecker(path, result)
            checker.visit(tree)

        if is_streamlit:
            checker = StreamlitChecker(path, result)
            checker.visit(tree)

        # Common security checks
        common = CommonSecurityChecker(path, result)
        common.visit(tree)

        # Secret detection
        check_secrets(content, path, result)

    except FileNotFoundError:
        result.error = f"File not found: {path}"
    except PermissionError:
        result.error = f"Permission denied: {path}"
    except Exception as e:
        result.error = f"Unexpected error: {e}"

    return result


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    "critical": "\033[91m",
    "high": "\033[93m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def format_text(
    results: List[AuditResult],
    verbose: bool = False,
    no_color: bool = False,
    min_severity: str = "info",
) -> str:
    lines: List[str] = []
    min_order = SEVERITY_ORDER.get(min_severity, 4)

    # Filter to only files that were scanned (not skipped)
    results = [r for r in results if not r.metadata.get("skipped")]

    if not results:
        return "No Gradio/Streamlit files found.\n"

    for result in results:
        if result.error and not result.findings:
            lines.append(f"Error: {result.path} — {result.error}")
            lines.append("")
            continue

        if result.metadata.get("skipped"):
            continue

        basename = os.path.basename(result.path)
        grade = result.grade
        score = result.score

        frameworks = []
        if result.metadata.get("is_gradio"):
            frameworks.append("Gradio")
        if result.metadata.get("is_streamlit"):
            frameworks.append("Streamlit")
        framework_str = ", ".join(frameworks) if frameworks else "Unknown"

        if no_color:
            lines.append(f"{'='*60}")
            lines.append(f"{basename} ({framework_str}) — {grade} ({score}/100)")
            lines.append(f"{'='*60}")
        else:
            grade_color = (
                "\033[92m" if score >= 90 else
                "\033[93m" if score >= 70 else
                "\033[91m"
            )
            lines.append(f"{BOLD}{'='*60}{RESET}")
            lines.append(
                f"{BOLD}{basename}{RESET} ({framework_str}) — "
                f"{grade_color}{BOLD}{grade} ({score}/100){RESET}"
            )
            lines.append(f"{BOLD}{'='*60}{RESET}")

        if verbose:
            line_count = result.metadata.get("lines", 0)
            lines.append(f"  Lines: {line_count}")

        filtered = [
            f for f in result.findings
            if SEVERITY_ORDER.get(f.severity, 4) <= min_order
        ]

        if not filtered:
            if no_color:
                lines.append("  No issues found!")
            else:
                lines.append(f"  {BOLD}\033[92mNo issues found!{RESET}")
        else:
            for sev in ["critical", "high", "medium", "low", "info"]:
                sev_findings = [f for f in filtered if f.severity == sev]
                if not sev_findings:
                    continue

                if no_color:
                    lines.append(f"\n  [{sev.upper()}]")
                else:
                    color = SEVERITY_COLORS.get(sev, "")
                    lines.append(f"\n  {color}{BOLD}[{sev.upper()}]{RESET}")

                for f in sev_findings:
                    prefix = f"  {f.rule}" if f.rule else "  "
                    loc = f" (line {f.line})" if f.line else ""
                    if no_color:
                        lines.append(f"    {prefix} {f.message}{loc}")
                    else:
                        color = SEVERITY_COLORS.get(sev, "")
                        lines.append(f"    {color}{prefix}{RESET} {f.message}{loc}")
                    if verbose and f.detail:
                        lines.append(f"           {f.detail}")

        summary = {}
        for f in result.findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1

        parts = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            if sev in summary:
                parts.append(f"{summary[sev]} {sev}")

        if parts:
            lines.append(f"\n  Summary: {', '.join(parts)}")
        lines.append("")

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# File Discovery
# ---------------------------------------------------------------------------

def find_python_files(paths: List[str], recursive: bool = True) -> List[str]:
    """Find Python files from paths."""
    files: List[str] = []
    skip_dirs = {".venv", "venv", ".git", "__pycache__", "node_modules", ".tox", "build", "dist"}

    for path in paths:
        if os.path.isfile(path):
            files.append(path)
        elif os.path.isdir(path):
            if recursive:
                for root, dirs, fnames in os.walk(path):
                    dirs[:] = [d for d in dirs if d not in skip_dirs]
                    for f in sorted(fnames):
                        if f.endswith(".py"):
                            files.append(os.path.join(root, f))
            else:
                for f in sorted(os.listdir(path)):
                    if f.endswith(".py"):
                        files.append(os.path.join(path, f))

    return files


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gradiocheck",
        description="Gradio & Streamlit App Security Auditor — static analysis for "
                    "ML web app security issues.",
        epilog="Examples:\n"
               "  gradiocheck app.py\n"
               "  gradiocheck *.py --check --min-score 80\n"
               "  gradiocheck ./src/ --json\n",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Python files or directories to scan",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read Python code from stdin",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Output results as JSON",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="CI mode: exit 1 if score below threshold",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=70,
        help="Minimum score for --check mode",
    )
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity to display",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        help="Rule IDs to ignore",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show detailed findings",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable colored output",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="Don't recurse into directories",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"gradiocheck {__version__}",
    )

    args = parser.parse_args(argv)

    if not args.paths and not args.stdin:
        parser.print_help()
        return 0

    no_color = args.no_color or not sys.stdout.isatty()

    results: List[AuditResult] = []

    if args.stdin:
        content = sys.stdin.read()
        result = audit_file("<stdin>", content=content)
        results.append(result)
    else:
        files = find_python_files(args.paths, recursive=not args.no_recursive)
        if not files:
            print("No Python files found.", file=sys.stderr)
            return 1
        for f in files:
            result = audit_file(f)
            if not result.metadata.get("skipped"):
                results.append(result)

    if not results:
        print("No Gradio or Streamlit files found.", file=sys.stderr)
        return 0

    # Apply ignore rules
    if args.ignore:
        ignore_set = set(r.upper() for r in args.ignore)
        for result in results:
            result.findings = [
                f for f in result.findings if f.rule.upper() not in ignore_set
            ]

    # Output
    if args.json_output:
        output = {
            "version": __version__,
            "results": [r.to_dict() for r in results],
        }
        print(json.dumps(output, indent=2))
    else:
        print(format_text(
            results,
            verbose=args.verbose,
            no_color=no_color,
            min_severity=args.severity,
        ))

    if args.check:
        for result in results:
            if result.score < args.min_score:
                return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
