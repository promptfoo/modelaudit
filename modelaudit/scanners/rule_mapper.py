"""Resolve scanner-specific names and descriptions to registered rule codes."""

import logging
from collections.abc import Callable

from modelaudit.rules import RuleRegistry

logger = logging.getLogger(__name__)
_warned_unknown_codes: set[str] = set()


def _rule(code: str) -> str:
    """Return a rule code and warn once if it is missing from RuleRegistry."""
    if RuleRegistry.get_rule(code) is None and code not in _warned_unknown_codes:
        logger.warning("rule_mapper returned unknown rule code: %s", code)
        _warned_unknown_codes.add(code)
    return code


# Preserve the legacy comparison order for provider-defined strings.
_IMPORTS = {
    name: code
    for code, aliases in {
        "S101": ("os", "__os__"),
        "S102": ("sys", "__sys__"),
        "S103": ("subprocess", "__subprocess__"),
        "S301": ("socket", "__socket__"),
        "S107": ("importlib", "__importlib__"),
        "S108": ("runpy", "__runpy__"),
        "S109": ("webbrowser", "__webbrowser__"),
        "S110": ("ctypes", "__ctypes__"),
        "S111": ("pty", "tty", "__pty__", "__tty__"),
        "S112": ("code", "__code__"),
        "S113": ("types",),
        "S114": ("ast", "__ast__"),
        "S115": ("__builtin__", "__builtins__", "builtins"),
        "S302": ("requests", "urllib", "urllib2", "urllib3"),
        "S303": ("http.client", "httplib", "httplib2"),
        "S304": ("ftplib",),
        "S305": ("telnetlib",),
        "S306": ("smtplib",),
        "S403": ("shutil",),
        "S404": ("tempfile",),
        "S213": ("pickle", "cpickle", "_pickle", "dill", "cloudpickle"),
    }.items()
    for name in aliases
}
_BUILTINS = {
    "eval": "S104",
    "exec": "S104",
    "execfile": "S104",
    "compile": "S105",
    "__import__": "S106",
    "__lazy_import__": "S106",
}
_OPCODES = {
    "REDUCE": "S201",
    "INST": "S202",
    "OBJ": "S203",
    "NEWOBJ": "S204",
    "NEWOBJ_EX": "S204",
    "STACK_GLOBAL": "S205",
    "GLOBAL": "S206",
    "GLOBALS": "S206",
    "BUILD": "S207",
    "SETATTR": "S208",
    "SETITEM": "S209",
    "SETITEMS": "S210",
    "EXT1": "S211",
    "EXT2": "S211",
    "EXT4": "S211",
    "PERSID": "S212",
    "BINPERSID": "S212",
}


def _lookup(table: dict[str, str], name: str) -> str | None:
    # Provider labels can preserve an unhashable subclass through case conversion.
    if type(name) is str:
        return table.get(name)
    for label, code in table.items():
        if name == label:
            return code
    return None


def get_import_rule_code(module: str, function: str | None = None) -> str | None:
    code = _lookup(_IMPORTS, module.lower())
    if code == "S115" and function:
        code = _lookup(_BUILTINS, function.lower()) or code
    return _rule(code) if code else None


def get_pickle_opcode_rule_code(opcode_name: str) -> str | None:
    code = _lookup(_OPCODES, opcode_name.upper())
    return _rule(code) if code else None


def get_embedded_code_rule_code(code_type: str) -> str | None:
    """Get rule code for embedded code/executables."""
    code_lower = code_type.lower()

    if "dynamic module execution" in code_lower or "runpy" in code_lower:
        return _rule("S108")
    elif "web browser launch" in code_lower or "webbrowser" in code_lower:
        return _rule("S109")
    elif "native library loading" in code_lower or "ctypes" in code_lower:
        return _rule("S110")
    elif "onnx" in code_lower and (
        "custom_operator" in code_lower or "custom operator" in code_lower or "custom onnx operator" in code_lower
    ):
        return _rule("S1111")
    elif "torchscript" in code_lower or "jit" in code_lower:
        return _rule("S510")
    elif (
        "windows" in code_lower
        or "pe executable" in code_lower
        or "portable executable" in code_lower
        or "mz header" in code_lower
        or ".exe" in code_lower
        or " exe" in code_lower
    ):
        return _rule("S501")
    elif "elf" in code_lower or "linux" in code_lower:
        return _rule("S502")
    elif "mach-o" in code_lower or "macos" in code_lower:
        return _rule("S503")
    elif "shell" in code_lower or "bash" in code_lower or "#!/bin/sh" in code_lower or ".sh" in code_lower:
        return _rule("S504")
    elif "batch" in code_lower or ".bat" in code_lower or ".cmd" in code_lower:
        return _rule("S505")
    elif "powershell" in code_lower or "ps1" in code_lower:
        return _rule("S506")
    elif "python" in code_lower and "script" in code_lower:
        return _rule("S507")
    elif "javascript" in code_lower or ".js" in code_lower:
        return _rule("S508")
    elif "wasm" in code_lower or "webassembly" in code_lower:
        return _rule("S509")

    return None


# Descriptions can contain several indicators. The first matching code wins.
_ENCODINGS = {
    "S601": ("base64", "b64"),
    "S602": ("hex",),
    "S603": ("zlib", "compress"),
    "S604": ("encrypt", "obfuscat"),
    "S605": ("unicode",),
    "S606": ("rot13", "caesar"),
    "S607": ("xor",),
    "S609": ("url", "percent"),
    "S610": ("custom", "unknown"),
}
_NETWORK = {
    "S301": ("socket",),
    "S302": ("requests", "urllib", "urlopen", "urlretrieve"),
    "S303": ("http.client", "httplib", "httpconnection"),
    "S304": ("ftp",),
    "S305": ("telnet",),
    "S306": ("smtp",),
    "S307": ("dns", "gethostby", "resolve"),
    "S308": ("ipv4", "ipv6", "ip address"),
    "S310": (
        "network_function",
        "explicit_network_pattern",
        "blacklisted_domain",
        "suspicious_port",
        "c&c",
        "exfil",
        "backdoor",
        "beacon",
    ),
}


def get_encoding_rule_code(encoding_type: str) -> str | None:
    text = encoding_type.lower()
    for code, terms in _ENCODINGS.items():
        for term in terms:
            if term in text:
                return _rule(code)
    return None


def get_secret_rule_code(secret_type: str) -> str | None:
    """Get rule code for secrets/credentials."""
    secret_lower = secret_type.lower()

    if secret_lower == "openai project key" or ("api" in secret_lower and "key" in secret_lower):
        return _rule("S701")
    elif "password" in secret_lower or "passwd" in secret_lower or "basic auth" in secret_lower:
        return _rule("S702")
    elif "private" in secret_lower and "key" in secret_lower:
        return _rule("S703")
    elif "aws" in secret_lower or "akia" in secret_lower:
        return _rule("S704")
    elif "azure" in secret_lower or "gcp" in secret_lower:
        return _rule("S705")
    elif (
        "mongodb" in secret_lower or "postgresql" in secret_lower or "mysql" in secret_lower or "sqlite" in secret_lower
    ):
        return _rule("S706")
    elif "jwt" in secret_lower or "bearer" in secret_lower:
        return _rule("S707")
    elif secret_lower == "hugging face token" or "oauth" in secret_lower or "access_token" in secret_lower:
        return _rule("S708")
    elif "webhook" in secret_lower:
        return _rule("S709")
    elif "entropy" in secret_lower:
        return _rule("S710")

    return None


def get_network_rule_code(network_type: str) -> str | None:
    text = network_type.lower()
    code = next((code for code, terms in _NETWORK.items() for term in terms if term in text), None)
    if code:
        return _rule(code)
    # Only the leading indicator counts. A URL may contain cc_pattern in its path.
    if text == "cc_pattern" or text.startswith("cc_pattern "):
        return _rule("S310")
    if "url" in text or "domain" in text or "http://" in text or "https://" in text:
        return _rule("S309")
    return None


def get_file_issue_rule_code(issue_type: str) -> str | None:
    """Get rule code for file-related issues."""
    issue_lower = issue_type.lower()

    if "traversal" in issue_lower or "../" in issue_lower:
        return _rule("S405")
    elif "symlink" in issue_lower:
        return _rule("S406")
    elif "system" in issue_lower and "file" in issue_lower:
        return _rule("S408")
    elif "archive" in issue_lower and "bomb" in issue_lower:
        return _rule("S410")
    elif "mismatch" in issue_lower and ("type" in issue_lower or "extension" in issue_lower):
        return _rule("S901")
    elif "corrupt" in issue_lower:
        return _rule("S902")
    elif "magic" in issue_lower and "bytes" in issue_lower:
        return _rule("S903")
    elif "size" in issue_lower and ("large" in issue_lower or "excessive" in issue_lower):
        return _rule("S904")
    elif "suspicious" in issue_lower and ("pattern" in issue_lower or "config" in issue_lower):
        return _rule("S905")
    elif "polyglot" in issue_lower:
        return _rule("S908")

    return None


def get_model_rule_code(issue_type: str) -> str | None:
    """Get rule code for model-specific issues."""
    issue_lower = issue_type.lower()

    if "weight" in issue_lower and "distribution" in issue_lower:
        return _rule("S801")
    elif "outlier" in issue_lower and "neuron" in issue_lower:
        return _rule("S802")
    elif "dissimilar" in issue_lower and "vector" in issue_lower:
        return _rule("S803")
    elif "dimension" in issue_lower and "excessive" in issue_lower:
        return _rule("S804")
    elif "backdoor" in issue_lower or "trojan" in issue_lower:
        return _rule("S807")
    elif "blacklist" in issue_lower:
        return _rule("S1001")
    elif "malicious" in issue_lower and "hash" in issue_lower:
        return _rule("S1002")
    elif "typosquat" in issue_lower:
        return _rule("S1003")
    elif "torch.load" in issue_lower or ("unsafe" in issue_lower and "pytorch" in issue_lower):
        return _rule("S1101")
    elif "lambda" in issue_lower and "layer" in issue_lower:
        return _rule("S1103")

    return None


_GENERIC_RULE_MAPPERS: tuple[Callable[[str], str | None], ...] = (
    get_file_issue_rule_code,
    get_network_rule_code,
    get_encoding_rule_code,
    get_secret_rule_code,
    get_embedded_code_rule_code,
    get_model_rule_code,
)


def get_generic_rule_code(message: str) -> str | None:
    """Ignore operational messages, then try each category in priority order."""
    text = message.lower()
    if (
        ("protocol" in text and "version" in text)
        or ("stack" in text and "depth" in text)
        or "timeout" in text
        or "timed out" in text
        or "opcode count" in text
    ):
        return None
    if "unknown" in text and ("opcode" in text or "operation" in text):
        return _rule("S999")

    for mapper in _GENERIC_RULE_MAPPERS:
        if code := mapper(text):
            return code
    return None
