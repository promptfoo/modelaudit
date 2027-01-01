#[derive(Default)]
pub(crate) struct NestedSurfaceOutcome {
    pub(crate) has_critical_finding: bool,
    pub(crate) has_unclassified_execution: bool,
    pub(crate) incomplete: bool,
    pub(crate) parsed_prefix_len: Option<usize>,
}

impl NestedSurfaceOutcome {
    pub(crate) fn promote_complete_payload(&self, nested_has_execution_opcode: bool) -> bool {
        self.should_stop_raw_probe_scan()
            || (self.has_unclassified_execution && nested_has_execution_opcode)
    }

    pub(crate) fn should_stop_raw_probe_scan(&self) -> bool {
        self.has_critical_finding || self.incomplete
    }
}

pub(crate) fn nested_rule_code_for_encoding(encoding: &'static str) -> &'static str {
    match encoding {
        "raw" => "S213",
        "base64" => "S601",
        _ => "S602",
    }
}

pub(crate) fn is_allowlisted_nested_constructor_ref(reference: &str) -> bool {
    matches!(
        reference,
        "builtins.range"
            | "builtins.slice"
            | "__builtin__.range"
            | "__builtin__.slice"
            | "__builtins__.range"
            | "__builtins__.slice"
            | "collections.Counter"
            | "collections.OrderedDict"
            | "collections.defaultdict"
            | "datetime.date"
            | "datetime.datetime"
            | "datetime.time"
            | "datetime.timedelta"
            | "decimal.Decimal"
            | "pathlib.PurePath"
            | "pathlib.PurePosixPath"
            | "pathlib.PureWindowsPath"
            | "pathlib.PosixPath"
            | "pathlib.WindowsPath"
            | "pathlib._local.PurePath"
            | "pathlib._local.PurePosixPath"
            | "pathlib._local.PureWindowsPath"
            | "pathlib._local.PosixPath"
            | "pathlib._local.WindowsPath"
            | "re._compile"
            | "uuid.UUID"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlisted_nested_constructor_refs_include_python313_pathlib_local_aliases() {
        for reference in [
            "pathlib.PurePath",
            "pathlib.PurePosixPath",
            "pathlib.PureWindowsPath",
            "pathlib.PosixPath",
            "pathlib.WindowsPath",
            "pathlib._local.PurePath",
            "pathlib._local.PurePosixPath",
            "pathlib._local.PureWindowsPath",
            "pathlib._local.PosixPath",
            "pathlib._local.WindowsPath",
        ] {
            assert!(
                is_allowlisted_nested_constructor_ref(reference),
                "{reference} should be treated as a benign pathlib constructor"
            );
        }
    }
}
