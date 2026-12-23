"""Python code validation utilities."""

import ast
import logging

from modelaudit.utils.helpers.model_text import ParserUnavailable, parse_model_text, validate_model_text

logger: logging.Logger = logging.getLogger(__name__)


def syntax_error_message(error: SyntaxError) -> str:
    message = f"Syntax error at line {error.lineno}: {error.msg}"
    return f"{message} (column {error.offset})" if error.offset else message


def validate_python_syntax(code: str, filename: str = "<string>") -> tuple[bool, str | None]:
    """
    Validate Python code syntax entirely in memory without executing it.

    Args:
        code: Python code string to validate
        filename: Optional filename for error messages

    Returns:
        Tuple of (is_valid, error_message)
        - is_valid: True if syntax is valid, False otherwise
        - error_message: Error description if invalid, None if valid
    """
    if not code or not isinstance(code, str):
        return False, "Empty or invalid code string"

    try:
        validate_model_text(code, filename)
        return True, None

    except ParserUnavailable:
        return False, "isolated parser unavailable"
    except SyntaxError as e:
        return False, syntax_error_message(e)
    except Exception as e:
        return False, f"Validation error: {e!s}"


_IMPORTS = {"os", "sys", "subprocess", "socket", "urllib", "requests"}
_CALL_KINDS = {
    "eval": "eval_exec",
    "exec": "eval_exec",
    "compile": "eval_exec",
    "__import__": "eval_exec",
    "open": "file_operations",
    "file": "file_operations",
    "system": "subprocess_operations",
    "popen": "subprocess_operations",
    "os.system": "subprocess_operations",
    "os.popen": "subprocess_operations",
    "subprocess.run": "subprocess_operations",
    "subprocess.call": "subprocess_operations",
    "subprocess.Popen": "subprocess_operations",
    "socket.socket": "network_operations",
    "socket.connect": "network_operations",
}

# Keep risk summaries ordered by operation, regardless of source order.
_RISKS = (
    ("eval_exec", 10, "Dynamic code execution"),
    ("subprocess_operations", 8, "Subprocess operations"),
    ("file_operations", 5, "File operations"),
    ("network_operations", 5, "Network operations"),
    ("variadic_lambdas", 4, "Variadic lambdas (potential tuple unpacking exploit)"),
    ("imports", 2, "Dangerous imports"),
)


def extract_dangerous_constructs(code: str | ast.Module) -> dict[str, list[str]]:
    """Collect risky operations by inspecting syntax alone."""
    dangerous: dict[str, list[str]] = {
        "imports": [],
        "function_calls": [],
        "eval_exec": [],
        "file_operations": [],
        "network_operations": [],
        "subprocess_operations": [],
        "variadic_lambdas": [],
    }
    try:
        for node in ast.walk(code if isinstance(code, ast.Module) else parse_model_text(code)):
            if isinstance(node, ast.Import):
                dangerous["imports"].extend(alias.name for alias in node.names if alias.name in _IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module in _IMPORTS:
                dangerous["imports"].append(f"from {node.module}")
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    name = f"{node.func.value.id}.{node.func.attr}"
                else:
                    continue
                if kind := _CALL_KINDS.get(name):
                    dangerous[kind].append(name)
            elif isinstance(node, ast.Lambda):
                if node.args.vararg:
                    dangerous["variadic_lambdas"].append(f"*{node.args.vararg.arg}")
                if node.args.kwarg:
                    dangerous["variadic_lambdas"].append(f"**{node.args.kwarg.arg}")
    except ParserUnavailable:
        raise
    except Exception:
        logger.debug("Failed to parse code for dangerous construct analysis", exc_info=True)
    return dangerous


def is_code_potentially_dangerous(code: str | ast.Module, threshold: str = "medium") -> tuple[bool, str]:
    """Score each occurrence and report the contributing operations."""
    constructs = extract_dangerous_constructs(code)
    score = 0
    risks = []
    for kind, weight, label in _RISKS:
        if matches := constructs[kind]:
            score += weight * len(matches)
            risks.append(f"{label}: {', '.join(matches)}")

    limit = {"low": 5, "medium": 10, "high": 20}.get(threshold, 10)
    return score >= limit, "; ".join(risks) if risks else "No dangerous constructs detected"
