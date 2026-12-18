"""Scanner for PMML model definition files (.pmml)."""

import os
import re
from typing import TYPE_CHECKING, Any, ClassVar

from ..scanner_results import INCONCLUSIVE_SCAN_OUTCOME, mark_inconclusive_scan_result
from .base import BaseScanner, IssueSeverity, ScanResult

try:
    from defusedxml import ElementTree as DefusedET

    if not callable(getattr(DefusedET, "fromstring", None)):
        raise ImportError("defusedxml.ElementTree.fromstring is unavailable")
    HAS_DEFUSEDXML = True
except Exception:  # pragma: no cover - defusedxml may be unavailable or broken
    HAS_DEFUSEDXML = False
    if TYPE_CHECKING:
        from defusedxml import ElementTree as DefusedET  # type: ignore[no-redef]
    else:
        DefusedET = None  # type: ignore[assignment]


SUSPICIOUS_PATTERNS = [
    r"<script",
    r"exec\s*\(",
    r"eval\s*\(",
    r"import\s+os",
    r"\b(?:importlib\s*\.\s*)?import_module\s*\(\s*['\"]subprocess['\"]\s*\)",
    r"\b(?:from\s+subprocess\s+import|import\s+subprocess)\b",
    r"\bsubprocess\s*\.\s*(?:popen|run|call|check_call|check_output|getoutput|getstatusoutput)\s*\(",
    r"__import__",
    r"\bsystem\s*\(",
]
_COMPILED_SUSPICIOUS_PATTERNS = tuple((pattern, re.compile(pattern)) for pattern in SUSPICIOUS_PATTERNS)
URL_PATTERNS = ["http://", "https://", "file://", "ftp://"]
BENIGN_DOCUMENTATION_URL_PATTERNS = frozenset({"http://", "https://"})
DANGEROUS_ENTITIES = ["<!DOCTYPE", "<!ENTITY", "<!ELEMENT", "<!ATTLIST"]
XML_COMMENT_PATTERN = re.compile(r"<!--.*?-->", re.DOTALL)
XML_CDATA_PATTERN = re.compile(r"<!\[CDATA\[.*?\]\]>", re.DOTALL)
SUSPICIOUS_ELEMENT_NAMES = frozenset({"script", "javascript", "python", "exec", "eval"})
DOCUMENTATION_ELEMENT_NAMES = frozenset({"annotation", "copyright", "description", "documentation"})
DOCUMENTATION_ATTRIBUTE_NAMES = frozenset({"description", "documentation", "label"})
PMML_NAMESPACE_PATTERN = re.compile(r"^https?://(?:www\.)?dmg\.org/PMML-\d+(?:_\d+)*$")
EXTERNAL_RESOURCE_ATTRIBUTE_NAMES = frozenset(
    {
        "file",
        "filename",
        "href",
        "location",
        "nonamespaceschemalocation",
        "path",
        "schemalocation",
        "source",
        "src",
        "uri",
        "url",
    },
)


class PmmlScanner(BaseScanner):
    """Scanner for PMML model files.

    This scanner performs security checks on PMML (Predictive Model Markup Language) files
    to detect potential XML External Entity (XXE) attacks, malicious scripts, and suspicious
    external references.

    Security features:
    - Requires defusedxml for safe XML parsing and fails closed when it is unavailable
    - Detects DOCTYPE and ENTITY declarations that could enable XXE attacks
    - Scans for suspicious patterns in Extension elements
    - Identifies external resource references
    - Validates PMML structure and version
    """

    name = "pmml"
    description = "Scans PMML files for XML security issues and suspicious content"
    supported_extensions: ClassVar[list[str]] = [".pmml"]
    MAX_EXTENSION_TEXT_NODES: ClassVar[int] = 20000
    FILE_READ_INCOMPLETE_REASON: ClassVar[str] = "pmml_file_read_failed"
    EXTENSION_TRAVERSAL_INCOMPLETE_REASON: ClassVar[str] = "pmml_extension_traversal_limit_exceeded"
    XML_PARSE_INCOMPLETE_REASON: ClassVar[str] = "pmml_xml_parse_failed"
    XML_PARSER_UNAVAILABLE_INCOMPLETE_REASON: ClassVar[str] = "pmml_safe_xml_parser_unavailable"

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        pmml_config = dict(config or {})
        max_file_size = pmml_config.get("max_file_size")
        if (
            "max_file_read_size" not in pmml_config
            and isinstance(max_file_size, int)
            and not isinstance(max_file_size, bool)
            and max_file_size > 0
        ):
            pmml_config["max_file_read_size"] = min(max_file_size, self.default_max_file_read_size)
        super().__init__(config=pmml_config)

    @classmethod
    def can_handle(cls, path: str) -> bool:
        if not os.path.isfile(path):
            return False
        ext = os.path.splitext(path)[1].lower()
        if ext in cls.supported_extensions:
            return True
        try:
            with open(path, "rb") as f:
                head = f.read(512)  # Increased from 256 for better detection
            return b"<PMML" in head or b"<pmml" in head
        except Exception:
            return False

    def scan(self, path: str) -> ScanResult:
        result = self._run_preflight_checks(path)
        if not result.success or result.has_errors:
            return result

        file_size = self.get_file_size(path)
        result.metadata["file_size"] = file_size
        result.metadata["has_defusedxml"] = HAS_DEFUSEDXML

        # Add file integrity check for compliance
        self.add_file_integrity_check(path, result)

        try:
            with open(path, "rb") as f:
                data = f.read()
            result.bytes_scanned = len(data)
        except Exception as e:
            mark_inconclusive_scan_result(result, self.FILE_READ_INCOMPLETE_REASON)
            result.add_check(
                name="PMML File Read",
                passed=False,
                message=f"Error reading file: {e}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "exception": str(e),
                    "exception_type": type(e).__name__,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": self.FILE_READ_INCOMPLETE_REASON,
                },
            )
            result.finish(success=False)
            return result

        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text = data.decode("utf-8", errors="replace")
                result.add_check(
                    name="PMML UTF-8 Encoding Check",
                    passed=False,
                    message="Non UTF-8 characters in PMML file",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    why="PMML files should be valid UTF-8 encoded XML. Non-UTF-8 characters may indicate "
                    "corruption or malicious content.",
                    rule_code="S902",
                )
            except Exception as e:
                result.add_check(
                    name="PMML Text Decoding",
                    passed=False,
                    message=f"Failed to decode file as text: {e}",
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={"exception": str(e), "exception_type": type(e).__name__},
                )
                result.finish(success=False)
                return result

        # Check for dangerous XML constructs before parsing
        self._check_dangerous_xml_constructs(text, result, path)

        if not HAS_DEFUSEDXML or DefusedET is None:
            mark_inconclusive_scan_result(result, self.XML_PARSER_UNAVAILABLE_INCOMPLETE_REASON)
            result.add_check(
                name="XML Parser Security Check",
                passed=False,
                message="PMML XML parsing skipped because defusedxml is unavailable",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "required_package": "defusedxml",
                    "analysis_incomplete": True,
                    "scan_outcome_reason": self.XML_PARSER_UNAVAILABLE_INCOMPLETE_REASON,
                },
                why=(
                    "PMML parsing requires defusedxml. Falling back to the standard XML parser would parse "
                    "attacker-controlled XML without the hardened entity-expansion protections."
                ),
            )
            result.finish(success=False)
            return result

        # Parse XML using the safe parser
        try:
            root = DefusedET.fromstring(text)
        except Exception as e:
            mark_inconclusive_scan_result(result, self.XML_PARSE_INCOMPLETE_REASON)
            result.add_check(
                name="XML Parse Validation",
                passed=False,
                message=f"Malformed XML: {e}",
                severity=IssueSeverity.INFO,
                location=path,
                details={
                    "exception": str(e),
                    "exception_type": type(e).__name__,
                    "analysis_incomplete": True,
                    "scan_outcome_reason": self.XML_PARSE_INCOMPLETE_REASON,
                },
                why=(
                    "The file contains malformed XML that cannot be parsed. This may indicate corruption "
                    "or malicious content."
                ),
            )
            result.finish(success=False)
            return result

        # Validate PMML structure
        self._validate_pmml_structure(root, result, path)

        # Check for suspicious content in the parsed XML
        self._check_suspicious_content(root, result, path)

        result.finish(
            success=not result.has_errors and result.metadata.get("scan_outcome") != INCONCLUSIVE_SCAN_OUTCOME
        )
        return result

    def _check_dangerous_xml_constructs(
        self,
        text: str,
        result: ScanResult,
        path: str,
    ) -> None:
        """Check for dangerous XML constructs that could enable XXE attacks."""
        scrubbed_text = XML_COMMENT_PATTERN.sub("", text)
        scrubbed_text = XML_CDATA_PATTERN.sub("", scrubbed_text)
        text_upper = scrubbed_text.upper()

        for construct in DANGEROUS_ENTITIES:
            if construct in text_upper:
                result.add_check(
                    name="XXE Attack Vector Check",
                    passed=False,
                    message=f"PMML file contains {construct} declaration",
                    severity=IssueSeverity.CRITICAL,
                    location=path,
                    details={"construct": construct},
                    why=f"{construct} declarations can enable XML External Entity (XXE) attacks, "
                    "allowing attackers to read local files, perform SSRF attacks, or cause denial of service.",
                    rule_code="S902",
                )

    def _validate_pmml_structure(self, root: Any, result: ScanResult, path: str) -> None:
        """Validate basic PMML structure and extract metadata."""
        # Extract local tag name (without namespace)
        # Tags can be "{http://namespace}PMML" or just "PMML"
        tag_name = self._local_xml_name(root.tag)

        if tag_name != "pmml":
            result.add_check(
                name="PMML Root Element Validation",
                passed=False,
                message="Root element is not <PMML>",
                severity=IssueSeverity.WARNING,
                location=path,
                why="Valid PMML files should have <PMML> as the root element.",
                rule_code="S902",
            )
        else:
            version = root.attrib.get("version", "")
            result.metadata["pmml_version"] = version
            if not version:
                result.add_check(
                    name="PMML Version Check",
                    passed=False,
                    message="PMML missing version attribute",
                    severity=IssueSeverity.INFO,
                    location=path,
                    why="PMML files should specify a version for compatibility.",
                    rule_code="S902",
                )

    def _check_suspicious_content(self, root: Any, result: ScanResult, path: str) -> None:
        """Check for suspicious patterns and external references in PMML content."""
        root_namespace = self._xml_namespace(root.tag)
        root_is_pmml = self._local_xml_name(root.tag) == "pmml" and (
            root_namespace is None or PMML_NAMESPACE_PATTERN.fullmatch(root_namespace) is not None
        )
        # Only direct Application children of a PMML Header get the reference exemption.
        header_applications: set[Any] = set()
        for elem in root.iter():
            tag_name = self._local_xml_name(elem.tag)
            if tag_name == "extension":
                self._check_extension(elem, result, path)
                continue

            is_pmml = root_is_pmml and self._xml_namespace(elem.tag) == root_namespace
            if is_pmml and tag_name == "header":
                header_applications.update(child for child in elem if self._local_xml_name(child.tag) == "application")

            self._check_resource_url(
                result,
                path,
                elem.tag,
                elem.text or "",
                context="text",
                documentation=is_pmml and tag_name in DOCUMENTATION_ELEMENT_NAMES,
            )
            for name, value in elem.attrib.items():
                attr = self._local_xml_name(name)
                if attr in DOCUMENTATION_ATTRIBUTE_NAMES:
                    documentation = is_pmml
                elif attr == "reference":
                    documentation = is_pmml and (tag_name == "header" or elem in header_applications)
                elif attr in EXTERNAL_RESOURCE_ATTRIBUTE_NAMES or (
                    attr == "value" and tag_name == "value" and elem.get("property", "").lower() == "external"
                ):
                    documentation = False
                else:
                    continue

                self._check_resource_url(
                    result,
                    path,
                    elem.tag,
                    value,
                    context="attribute",
                    attribute=name,
                    documentation=documentation and self._xml_namespace(name) is None and ":" not in name,
                )

            if tag_name in SUSPICIOUS_ELEMENT_NAMES:
                result.add_check(
                    name="Suspicious XML Element Check",
                    passed=False,
                    message=f"Suspicious XML element found: <{elem.tag}>",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"tag": elem.tag},
                    why="Suspicious XML elements may contain executable code or scripts.",
                    rule_code="S902",
                )

    def _check_extension(self, elem: Any, result: ScanResult, path: str) -> None:
        """Bound nested text collection while continuing independent element checks."""
        parts: list[str] = []
        for index, node in enumerate(elem.iter()):
            if index >= self.MAX_EXTENSION_TEXT_NODES:
                mark_inconclusive_scan_result(result, self.EXTENSION_TRAVERSAL_INCOMPLETE_REASON)
                result.add_check(
                    name="Extension Element Completeness Check",
                    passed=False,
                    message=("PMML <Extension> content exceeds the safe inspection node limit; scan is incomplete"),
                    severity=IssueSeverity.INFO,
                    location=path,
                    details={
                        "tag": elem.tag,
                        "max_extension_text_nodes": self.MAX_EXTENSION_TEXT_NODES,
                        "analysis_incomplete": True,
                        "scan_outcome_reason": self.EXTENSION_TRAVERSAL_INCOMPLETE_REASON,
                    },
                    why=(
                        "Attackers can pad nested Extension trees to move malicious code beyond "
                        "a bounded traversal window. Reporting incomplete coverage prevents a "
                        "false sense of safety without claiming observed malicious content."
                    ),
                )
                break
            parts.extend((self._local_xml_name(node.tag), (node.text or "").strip(), (node.tail or "").strip()))

        attributes = " ".join(f"{k}={v}" for k, v in elem.attrib.items())
        nested = " ".join(filter(None, parts))
        combined = f"{elem.text or ''} {attributes} {nested}".lower()
        self._check_resource_url(result, path, elem.tag, combined, context="extension")
        for pattern, compiled_pattern in _COMPILED_SUSPICIOUS_PATTERNS:
            if compiled_pattern.search(combined):
                result.add_check(
                    name="Extension Element Security Check",
                    passed=False,
                    message="Suspicious content in <Extension> element",
                    severity=IssueSeverity.WARNING,
                    location=path,
                    details={"tag": elem.tag, "pattern": pattern},
                    why=(
                        "Extension elements can contain arbitrary content and may be used to embed "
                        "malicious code or scripts."
                    ),
                    rule_code="S902",
                )
                break

    @staticmethod
    def _check_resource_url(
        result: ScanResult,
        path: str,
        tag: str,
        text: str,
        *,
        context: str,
        attribute: str | None = None,
        documentation: bool = False,
    ) -> None:
        normalized = text.lower()
        for url_pattern in URL_PATTERNS:
            if documentation and url_pattern in BENIGN_DOCUMENTATION_URL_PATTERNS:
                continue
            if url_pattern in normalized:
                break
        else:
            return

        details = {"tag": tag, "url_pattern": url_pattern, "context": context}
        if attribute is not None:
            details["attribute"] = attribute

        result.add_check(
            name="External Resource Reference Check",
            passed=False,
            message=f"PMML references external resource: {url_pattern}",
            severity=IssueSeverity.WARNING,
            location=path,
            details=details,
            why=("External references in PMML files may be used to exfiltrate data or perform network requests."),
            rule_code="S902",
        )

    @staticmethod
    def _local_xml_name(name: Any) -> str:
        """Extract a lowercase local name from namespaced ElementTree names."""
        if not isinstance(name, str):
            return ""
        local_name = name.split("}")[-1] if "}" in name else name
        return local_name.rsplit(":", 1)[-1].strip().lower()

    @staticmethod
    def _xml_namespace(name: Any) -> str | None:
        """Extract an ElementTree expanded namespace URI from a tag or attribute name."""
        if not isinstance(name, str) or not name.startswith("{") or "}" not in name:
            return None
        return name[1:].split("}", 1)[0]
