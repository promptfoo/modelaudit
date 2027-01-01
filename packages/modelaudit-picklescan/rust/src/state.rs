use pyo3::prelude::*;
use pyo3::types::{IntoPyDict, PyDict, PyList};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::expansion::{
    detect_expansion_findings_in_tail, expansion_finding_to_detail, expansion_trigger_label,
    flush_expansion_state, record_expansion_state_opcode, ExpansionHeuristicFinding,
    ExpansionHeuristicState,
};
use crate::nested::{
    bounded_truncated_pickle_prefix_requires_fail_closed, confirmed_base64_pickle_spans,
    decode_possible_encoded_pickle, detect_oversized_encoded_pickle_prefixes,
    encoded_literal_may_contain_pickle, encoded_nested_literal_probe_coverage_incomplete,
    encoded_nested_literal_probe_windows_with_limit, encoded_nested_window_char_limit,
    encoded_pickle_consumes_literal, has_binary_pickle_prefix, has_execution_opcode,
    has_pickle_prefix, is_strict_base64_literal, is_unicode_nested_probe,
    nested_pickle_probe_offsets, pickle_payload_extent_result,
    protocol0_global_or_inst_prefix_has_import_reference_lines, strict_base64_execution_probe,
    DecodedNestedPayload, MAX_NESTED_PAYLOAD_PROBES,
};
use crate::nested_surface::{
    is_allowlisted_nested_constructor_ref, nested_rule_code_for_encoding, NestedSurfaceOutcome,
};
use crate::opcode::{
    parse_opcode, ArgValue, ParseError, ParsedOpcode, STACK_GLOBAL_STRING_OPCODES,
};
use crate::options::{
    deadline_from_timeout, LiteralDeadline, ScanOptions, TIME_CHECK_INTERVAL_OPCODES,
};
use crate::policy::{callable_severity, global_import_is_allowlisted, global_severity};
use crate::post_budget::{post_budget_global_matches, MemoSlots};
use crate::report::{
    detail_string, detail_usize, notice_to_detail_value, scan_error_to_detail_value, text_field,
    Detail, DetailValue, Finding, FindingDedupeKey, Notice, NoticeDedupeKey, ScanError,
};
use crate::stack::{
    is_known_pytorch_storage_global, operand_preview, pytorch_storage_persistent_id,
    stack_value_from_integer_arg, stack_value_from_text_arg, stack_value_preview,
    stack_value_string, tuple_fits, DictKey, FutureCallbacks, GlobalRef, IteratorCallback,
    RegexScannerRule, StackValue, MAX_TRACKED_TUPLE_DEPTH, MAX_TRACKED_TUPLE_ITEMS,
};
use crate::strings::{
    is_repeated_single_byte, is_suspicious_magic_method, suspicious_string_matches,
    suspicious_string_matches_window, BASE64_ALIGNMENT_AMBIGUITY_SENTINEL,
    BASE64_SCAN_LIMIT_SENTINEL, BASE64_WORK_LIMIT_SENTINEL, MAX_BASE64_TOTAL_SCAN_CHARS,
    MAX_STRIPPED_URL_SPANS, URL_CONTEXT_INCOMPLETE_SENTINEL, URL_SCAN_LIMIT_SENTINEL,
};
use crate::strings_policy::MAX_BASE64_TEXT_CANDIDATES;

const MIN_SUSPICIOUS_LITERAL_SCAN_WINDOW_CHARS: usize = 8192;
const SUSPICIOUS_LITERAL_SCAN_OVERLAP_CHARS: usize = 4096;
const RAW_NESTED_LIMIT_MESSAGE: &str = "Nested pickle payload exceeds deep-scan byte limit";
const MAX_STR_FORMAT_FIELD_NESTING: usize = 4;
static RUNTIME_PYTHON_MINOR_VERSION: AtomicU8 = AtomicU8::new(13);
const STR_FORMAT_DECIMAL_ZERO_CODEPOINTS: &[u32] = &[
    0x0030, 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6,
    0x0D66, 0x0DE6, 0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0x1A80,
    0x1A90, 0x1B50, 0x1BB0, 0x1C40, 0x1C50, 0xA620, 0xA8D0, 0xA900, 0xA9D0, 0xA9F0, 0xAA50, 0xABF0,
    0xFF10, 0x104A0, 0x10D30, 0x11066, 0x110F0, 0x11136, 0x111D0, 0x112F0, 0x11450, 0x114D0,
    0x11650, 0x116C0, 0x11730, 0x118E0, 0x11950, 0x11C50, 0x11D50, 0x11DA0, 0x16A60, 0x16B50,
    0x1D7CE, 0x1D7D8, 0x1D7E2, 0x1D7EC, 0x1D7F6, 0x1E140, 0x1E2F0, 0x1E950, 0x1FBF0,
];
const PYTHON_3_12_PLUS_STR_FORMAT_DECIMAL_ZERO_CODEPOINTS: &[u32] = &[0x11F50, 0x16AC0, 0x1E4F0];

// Decimal digit ranges introduced by Unicode 16 (CPython 3.14).
const PYTHON_3_14_PLUS_STR_FORMAT_DECIMAL_ZERO_CODEPOINTS: &[u32] = &[
    0x10D40, 0x116D0, 0x116DA, 0x11BF0, 0x16130, 0x16D70, 0x1CCF0, 0x1E5F1,
];

#[derive(Default)]
struct FormatEffects {
    calls: Vec<CallableInvocation>,
    seen: HashSet<*const GlobalRef>,
    retained: usize,
}

#[derive(Clone, Copy)]
enum FormatFieldNumbering {
    Unset,
    Auto(usize),
    Manual,
}

#[derive(Clone, Copy)]
enum TrackedDictTarget {
    Stack,
    Memo(i64),
}

type TrackedDictSnapshot = (Vec<(DictKey<'static>, StackValue)>, Vec<StackValue>, bool);

const TIME_CHECK_INTERVAL_COMPARISONS: usize = 4096;
const MAX_IMPORT_REFERENCES: usize = 10_000;
// Ordinary positional records have a count ceiling. All four collections
// share a byte budget for large labels, paths, and nested detail arrays.
const MAX_REPORT_POSITIONS: usize = 1024;
const REPORT_RECORD_ALLOWANCE: usize = 1024;
const MAX_REPORT_OVERFLOW_BYTES: usize = 4 * 1024 * 1024;
// A large state dict can reference over 1,200 tensors. Aggregate tracked bytes
// and opcode limits still apply independently of the per-dictionary cap.
// Shared by all aliases. A mutable set needs occupancy, not a copy of its elements.
const EMPTY: u8 = 0;
const OCCUPIED: u8 = 1;
const UNKNOWN_OCCUPANCY: u8 = 2;
const MAX_TRACKED_DICT_ENTRIES: usize = 2048;
const MAX_TRACKED_DICT_UNKNOWN_KEY_VALUES: usize = 16;
const MAX_TRACKED_FUTURE_CALLBACKS: usize = 1024;
pub(crate) const MAX_TRACKED_MEMO_VALUES: usize = 65_536;
pub(crate) const MAX_TRACKED_STACK_VALUES: usize = 65_536;
// Bound cumulative work independently of current live memory. Units
// count input key bytes, potential key comparisons and snapshot slots.
const MAX_DICT_WORK: usize = 64 * 1024 * 1024;
const MAX_TRACKED_STATE_BYTES: usize = 4 * 1024 * 1024;
#[cfg(test)]
thread_local! {
    static TUPLE_COST_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Copy)]
struct TupleMemoCharge {
    cost: usize,
    marked: bool,
}

const MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES: usize = MAX_TRACKED_STATE_BYTES;
const MAX_CALLABLE_KEYWORD_ARGUMENTS: usize = 256;
const MAX_CALLABLE_KEYWORD_ARGUMENT_BYTES: usize = 64 * 1024;
const ARC_HEADER: usize = 2 * size_of::<usize>();
const MAX_TRACKED_VALUE_DEPTH: usize = 64;
const MAX_MAPPING_TRAVERSAL_NODES: usize = 2048;
const MAX_TRACKED_STR_JOIN_RESULT_BYTES: usize = 4096;

const REDUCE_OPCODES: &[&str] = &["REDUCE", "NEWOBJ", "NEWOBJ_EX", "OBJ", "INST", "BUILD"];

// Receiver-state proof is deliberately limited to passive construction prefixes.
// Container mutation/hashing, external state and arbitrary calls may change aliases.
const TEMPLATE_PASSIVE_PREFIX_OPCODES: &[&str] = &[
    "PROTO",
    "FRAME",
    "STOP",
    "MARK",
    "POP",
    "POP_MARK",
    "DUP",
    "NONE",
    "NEWTRUE",
    "NEWFALSE",
    "INT",
    "BININT",
    "BININT1",
    "BININT2",
    "LONG",
    "LONG1",
    "LONG4",
    "FLOAT",
    "BINFLOAT",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
    "UNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "SHORT_BINUNICODE",
    "BINBYTES",
    "BINBYTES8",
    "SHORT_BINBYTES",
    "BYTEARRAY8",
    "EMPTY_TUPLE",
    "TUPLE",
    "TUPLE1",
    "TUPLE2",
    "TUPLE3",
    "EMPTY_LIST",
    "LIST",
    "EMPTY_DICT",
    "EMPTY_SET",
    "PUT",
    "BINPUT",
    "LONG_BINPUT",
    "MEMOIZE",
    "GET",
    "BINGET",
    "LONG_BINGET",
    // These receive additional symbol/argument checks before preserving the proof.
    "GLOBAL",
    "STACK_GLOBAL",
    "REDUCE",
];

struct RegexPatternSpec<'b> {
    pattern: Cow<'b, str>,
    flags: Option<isize>,
}

const REGEX_FLAG_IGNORECASE: isize = 2;
const REGEX_FLAG_MULTILINE: isize = 8;
const REGEX_FLAG_DOTALL: isize = 16;

enum NestedProbe {
    Complete,
    Partial,
    RawExecutionPrefix(usize),
}

enum LimitError {
    DictWork,
    OpcodeBudgetExceeded,
    Timeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanStatus {
    Complete,
    Inconclusive,
    Error,
}

impl ScanStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Inconclusive => "inconclusive",
            Self::Error => "error",
        }
    }

    fn is_complete(self) -> bool {
        self == Self::Complete
    }

    fn mark_inconclusive_if_complete(&mut self) {
        if self.is_complete() {
            *self = Self::Inconclusive;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanVerdict {
    Clean,
    Suspicious,
    Malicious,
    Unknown,
}

impl ScanVerdict {
    fn as_str(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Suspicious => "suspicious",
            Self::Malicious => "malicious",
            Self::Unknown => "unknown",
        }
    }
}

fn ascii_scan_text(value: &[u8]) -> String {
    value
        .iter()
        .map(|&byte| {
            if byte.is_ascii() {
                char::from(byte)
            } else {
                '!'
            }
        })
        .collect()
}

fn global_ref_details(
    reference: &GlobalRef,
    symbol: String,
    op_name: &'static str,
    position_field: &'static str,
    extra: Option<Detail>,
) -> Vec<Detail> {
    let mut details = Vec::with_capacity(5 + usize::from(extra.is_some()));
    details.extend([
        ("opcode", DetailValue::String(op_name.to_string())),
        ("module", DetailValue::String(reference.module.clone())),
        ("name", DetailValue::String(reference.name.clone())),
        ("import_reference", DetailValue::String(symbol)),
        (position_field, DetailValue::UInt(reference.position)),
    ]);
    if let Some(detail) = extra {
        details.push(detail);
    }
    details
}

type ImportReferenceDedupeKey = (String, String, String);
// Keep the ordered evidence and the deduplication index on the same key.
// Recovered streams can then merge records without parsing report fields.
#[derive(PartialEq, Eq, Hash)]
struct InvocationKey {
    module: String,
    name: String,
    opcode: &'static str,
    getattr_positions: Option<(usize, usize)>,
    positional_arg_count: Option<usize>,
    build_uses_slot_state: Option<bool>,
    keyword_arg_names: Option<Vec<String>>,
    template_receiver_state_unmodified: Option<bool>,
    template_mapping_callbacks_complete: Option<bool>,
}
type RecordedInvocation = (Arc<InvocationKey>, Vec<Detail>);
type PendingGlobalImportFinding = (String, usize, Vec<Detail>);

fn detail_value_content_bytes(value: &DetailValue) -> usize {
    match value {
        DetailValue::String(value) => value.len(),
        DetailValue::List(values) => values.iter().fold(0, |total, value| {
            total.saturating_add(detail_value_content_bytes(value))
        }),
        DetailValue::Dict(values) => values.iter().fold(0, |total, (key, value)| {
            total
                .saturating_add(key.len())
                .saturating_add(detail_value_content_bytes(value))
        }),
        DetailValue::Int(_)
        | DetailValue::UInt(_)
        | DetailValue::Float(_)
        | DetailValue::Bool(_)
        | DetailValue::None => 0,
    }
}

fn pending_global_import_finding_content_bytes(finding: &PendingGlobalImportFinding) -> usize {
    finding
        .2
        .iter()
        .fold(finding.0.len(), |total, (key, value)| {
            total
                .saturating_add(key.len())
                .saturating_add(detail_value_content_bytes(value))
        })
}

fn is_builtin_getattr_reference(reference: &GlobalRef) -> bool {
    matches!(
        (reference.module.as_str(), reference.name.as_str()),
        ("builtins" | "__builtin__" | "__builtins__", "getattr")
    )
}

fn direct_literal_text(value: &StackValue, payload: &[u8], max_bytes: usize) -> Option<String> {
    if stack_value_memo_read(Some(value)) {
        return None;
    }
    literal_text(value, payload, max_bytes)
}

fn literal_text(value: &StackValue, payload: &[u8], max_bytes: usize) -> Option<String> {
    match value {
        StackValue::Text { value, .. } if value.len() <= max_bytes => Some(value.to_string()),
        StackValue::TextSpan { start, end, .. }
            if start <= end && *end <= payload.len() && end.saturating_sub(*start) <= max_bytes =>
        {
            Some(String::from_utf8_lossy(&payload[*start..*end]).to_string())
        }
        _ => None,
    }
}

fn stack_value_memo_read(value: Option<&StackValue>) -> bool {
    match value {
        Some(StackValue::Text { memo_read, .. } | StackValue::TextSpan { memo_read, .. }) => {
            *memo_read
        }
        Some(StackValue::Global(reference) | StackValue::Constructed { reference, .. }) => {
            reference.memo_read
        }
        _ => false,
    }
}

fn safe_static_getattr_attribute(attribute_name: &str) -> bool {
    let mut chars = attribute_name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn static_getattr_reconstruction_details(
    reconstruction: &StaticGetattrReconstruction,
) -> Vec<Detail> {
    let mut details = vec![
        ("getattr_reconstruction", DetailValue::Bool(true)),
        (
            "getattr_target_module",
            DetailValue::String(reconstruction.target.module.clone()),
        ),
        (
            "getattr_target_name",
            DetailValue::String(reconstruction.target.name.clone()),
        ),
        (
            "getattr_target_import_reference",
            DetailValue::String(reconstruction.target.symbol()),
        ),
        (
            "getattr_target_global_position",
            DetailValue::UInt(reconstruction.target.position),
        ),
        (
            "getattr_attribute_name",
            DetailValue::String(reconstruction.attribute_name.clone()),
        ),
        (
            "getattr_attribute_is_safe_identifier",
            DetailValue::Bool(reconstruction.attribute_is_safe_identifier),
        ),
        (
            "getattr_callable_is_direct",
            DetailValue::Bool(reconstruction.callable_is_direct),
        ),
        (
            "getattr_target_is_direct",
            DetailValue::Bool(reconstruction.target_is_direct),
        ),
    ];
    if let Some(resolved) = &reconstruction.resolved {
        details.extend([
            (
                "getattr_resolved_module",
                DetailValue::String(resolved.module.clone()),
            ),
            (
                "getattr_resolved_name",
                DetailValue::String(resolved.name.clone()),
            ),
            (
                "getattr_resolved_import_reference",
                DetailValue::String(resolved.symbol()),
            ),
        ]);
    }
    details
}

#[derive(Clone)]
struct CallableInvocation {
    reference: GlobalRef,
    op_name: &'static str,
    opcode_position: usize,
    positional_arg_count: Option<usize>,
    build_uses_slot_state: Option<bool>,
    keyword_arg_names: Option<Vec<String>>,
    args: Arc<[StackValue]>,
}

impl CallableInvocation {
    fn requested_latin1_encoding(&self, payload: &[u8]) -> Option<String> {
        if self.op_name != "REDUCE" || self.positional_arg_count != Some(2) {
            return None;
        }
        let [StackValue::TextSpan {
            memo_read: false, ..
        }, encoding @ StackValue::TextSpan {
            memo_read: false, ..
        }] = self.args.as_ref()
        else {
            return None;
        };
        direct_literal_text(encoding, payload, 7)
            .filter(|name| matches!(name.as_str(), "latin1" | "latin-1"))
    }
}

struct StaticGetattrReconstruction<'b> {
    target: &'b GlobalRef,
    attribute_name: String,
    attribute_is_safe_identifier: bool,
    callable_is_direct: bool,
    target_is_direct: bool,
    resolved: Option<GlobalRef>,
}

struct DynamicTypeCallableAttribute {
    attribute_name: Option<String>,
    callable: Option<GlobalRef>,
    unknown_key_values_overflowed: bool,
}

#[derive(Clone, Copy)]
struct ActiveFrame {
    position: usize,
    payload_start: usize,
    frame_len: usize,
    // The initial byte-limit warning may be superseded by a more precise
    // STOP/FRAME boundary. The two reports are append-only while a frame is active.
    warning_indices: Option<(usize, usize)>,
}

#[derive(Clone, Copy)]
enum MappingQuery<'a> {
    Key(&'a Option<DictKey<'a>>),
    Count(&'a Option<DictKey<'a>>),
    Path(&'a [Option<DictKey<'a>>]),
}

enum MappingLookup<'a> {
    Found(&'a GlobalRef),
    Value(&'a StackValue),
    Missing,
    BudgetExceeded,
}

type OpcodeCounts = HashMap<&'static str, usize>;

// Stable handles share updates across aliases without recursively copying cycles.
struct TrackedList {
    items: Vec<StackValue>,
    len: Option<usize>,
}

// The replacement is shared by aliases of one chain, not by other
// iterators over its old source. Retain no recursive iterator graph.
enum RestoredChain {
    Active(GlobalRef, Option<bool>),
    Exhausted,
    Unknown,
}

impl RestoredChain {
    fn retained_bytes(&self) -> usize {
        let names = match self {
            Self::Active(r, _) => r.module.capacity() + r.name.capacity(),
            _ => 0,
        };
        2 * (size_of::<usize>() + size_of::<Self>()) + names
    }
}

pub(crate) struct ScanState<'a> {
    source: String,
    payload: &'a [u8],
    options: &'a ScanOptions,
    bytes_total: Option<usize>,
    position_offset: usize,
    nested_depth: usize,
    deadline: Instant,
    stack: Vec<StackValue>,
    memo: HashMap<i64, StackValue>,
    findings: Vec<Finding>,
    notices: Vec<Notice>,
    errors: Vec<ScanError>,
    protocols: Vec<i64>,
    import_references: Vec<Vec<Detail>>,
    import_reference_keys: HashSet<ImportReferenceDedupeKey>,
    callable_invocations: Vec<RecordedInvocation>,
    callable_invocation_keys: HashSet<Arc<InvocationKey>>,
    template_receiver_may_have_mutated: bool,
    template_execution_may_be_unmodeled: bool,
    non_allowlisted_global_imports: Vec<PendingGlobalImportFinding>,
    last_effect: usize,
    opcode_count: usize,
    opcode_counts: OpcodeCounts,
    nested_opcode_counts: OpcodeCounts,
    follow_on_opcode_counts: OpcodeCounts,
    global_count: usize,
    bytes_scanned: usize,
    first_pickle_end_pos: Option<usize>,
    stream_start_offset: usize,
    active_frame: Option<ActiveFrame>,
    stream_proto_version: Option<i64>,
    expansion_state: ExpansionHeuristicState,
    expansion_findings: Vec<ExpansionHeuristicFinding>,
    next_buffer_count: usize,
    readonly_buffer_count: usize,
    readonly_buffer_empty_stack_count: usize,
    readonly_buffer_invalid_stack_count: usize,
    first_buffer_opcode_position: Option<usize>,
    persistent_id_count: usize,
    first_persistent_id_position: Option<usize>,
    lists: Vec<TrackedList>,
    instance_state: HashMap<usize, StackValue>,
    restored_chains: HashMap<usize, RestoredChain>,
    bound_receivers: HashMap<usize, StackValue>,
    partial_maps_used: std::cell::Cell<bool>,
    free_lists: Vec<usize>,
    list_allocations: usize,
    memo_slots: MemoSlots,
    next_internal_memo_index: i64,
    private_slots: usize,
    private_allocations: usize,
    status: ScanStatus,
    verdict: ScanVerdict,
    dict_work: usize,
    report_overflow_bytes: usize,
    report_truncated: bool,
    omitted_kinds: HashSet<(&'static str, Option<&'static str>)>,
    seen_finding_keys: HashSet<FindingDedupeKey>,
    seen_notice_keys: HashSet<NoticeDedupeKey>,
    import_references_truncated: bool,
    callable_invocations_truncated: bool,
    tracked_state_bytes: usize,
    tracked_stack_value_bytes: Vec<(usize, Option<i64>)>,
    memo_stack_positions: HashMap<i64, usize>,
    // Reuse the first live, provenance-marked tuple from a memo read.
    // The stack is LIFO, so that slot owns the charge until the last pop.
    tuple_reads: HashMap<i64, usize>,
    // Retain the immutable charge from the write, even if no GET fits.
    // Only marked entries can skip provenance conversion. No extra Arcs
    // are retained and the table is bounded by live public memo slots.
    tuple_read_costs: HashMap<i64, TupleMemoCharge>,
    tuple_sources: HashMap<usize, i64>,
    tracked_stack_bytes: usize,
    tracked_state_budget_exhausted: bool,
    non_allowlisted_global_import_bytes: usize,
    non_allowlisted_global_imports_truncated: bool,
}

impl<'a> ScanState<'a> {
    pub(crate) fn set_runtime_python_minor_version(minor: u8) {
        RUNTIME_PYTHON_MINOR_VERSION.store(minor, Ordering::Relaxed);
    }

    // Keep the large scan state off the worker stack, including during nested scans.
    #[inline(never)]
    pub(crate) fn new(
        source: String,
        payload: &'a [u8],
        options: &'a ScanOptions,
        bytes_total: Option<usize>,
        position_offset: usize,
        nested_depth: usize,
        deadline: Option<Instant>,
    ) -> Box<Self> {
        let deadline = deadline.unwrap_or_else(|| deadline_from_timeout(options.timeout_s));
        Box::new(Self {
            source,
            payload,
            options,
            bytes_total,
            position_offset,
            nested_depth,
            deadline,
            stack: Vec::new(),
            memo: HashMap::new(),
            findings: Vec::new(),
            notices: Vec::new(),
            errors: Vec::new(),
            protocols: Vec::new(),
            import_references: Vec::new(),
            import_reference_keys: HashSet::new(),
            callable_invocations: Vec::new(),
            callable_invocation_keys: HashSet::new(),
            template_receiver_may_have_mutated: false,
            template_execution_may_be_unmodeled: false,
            non_allowlisted_global_imports: Vec::new(),
            last_effect: 0,
            opcode_count: 0,
            opcode_counts: HashMap::new(),
            nested_opcode_counts: HashMap::new(),
            follow_on_opcode_counts: HashMap::new(),
            global_count: 0,
            bytes_scanned: 0,
            first_pickle_end_pos: None,
            stream_start_offset: position_offset,
            active_frame: None,
            stream_proto_version: None,
            expansion_state: ExpansionHeuristicState::new(0),
            expansion_findings: Vec::new(),
            next_buffer_count: 0,
            readonly_buffer_count: 0,
            readonly_buffer_empty_stack_count: 0,
            readonly_buffer_invalid_stack_count: 0,
            first_buffer_opcode_position: None,
            persistent_id_count: 0,
            first_persistent_id_position: None,
            lists: Vec::new(),
            instance_state: HashMap::new(),
            restored_chains: HashMap::new(),
            bound_receivers: HashMap::new(),
            partial_maps_used: std::cell::Cell::new(false),
            free_lists: Vec::new(),
            list_allocations: 0,
            memo_slots: MemoSlots::default(),
            next_internal_memo_index: -1,
            private_slots: 0,
            private_allocations: 0,
            status: ScanStatus::Complete,
            verdict: ScanVerdict::Clean,
            dict_work: 0,
            report_overflow_bytes: 0,
            report_truncated: false,
            omitted_kinds: HashSet::new(),
            seen_finding_keys: HashSet::new(),
            seen_notice_keys: HashSet::new(),
            import_references_truncated: false,
            callable_invocations_truncated: false,
            tracked_state_bytes: 0,
            tracked_stack_value_bytes: Vec::new(),
            memo_stack_positions: HashMap::new(),
            tuple_reads: HashMap::new(),
            tuple_read_costs: HashMap::new(),
            tuple_sources: HashMap::new(),
            tracked_stack_bytes: 0,
            tracked_state_budget_exhausted: false,
            non_allowlisted_global_import_bytes: 0,
            non_allowlisted_global_imports_truncated: false,
        })
    }

    pub(crate) fn run(&mut self) {
        let _scope = LiteralDeadline::enter(self.deadline);
        self.run_with_probe("raw", false);
    }

    // Return the end of the parsed prefix, excluding speculative post-budget scans.
    fn run_with_probe(&mut self, encoding: &str, parent_recovers: bool) -> usize {
        let scan_limit = self.scan_limit();
        if self.bytes_total == Some(0) || scan_limit == 0 {
            if self.bytes_total.is_some() && self.bytes_total != Some(0) {
                self.record_short_read();
            } else {
                self.record_empty_input_error();
            }
            self.finish_analysis();
            return 0;
        }

        let mut index = 0usize;
        // A reused Unpickler preserves its memo across STOP. A fresh one
        // does not. MEMOIZE followed by a read can resolve different objects.
        let mut inherited_memo = false;
        let mut offset_memo = false;
        let mut ambiguous_read = false;
        'streams: while index < scan_limit {
            self.stream_start_offset = self.position_offset + index;
            self.active_frame = None;
            self.stream_proto_version = None;

            loop {
                if index >= scan_limit {
                    self.handle_parse_error(
                        ParseError::new("pickle exhausted before seeing STOP").at(index),
                        index,
                    );
                    break 'streams;
                }
                let parsed = match parse_opcode(self.payload, index, scan_limit) {
                    Ok(opcode) => opcode,
                    Err(error) => {
                        self.handle_parse_error(error, index);
                        if !parent_recovers {
                            self.scan_follow_on_pickle_streams(index);
                        }
                        break 'streams;
                    }
                };

                if parsed.has_invalid_persistent_id() {
                    // A speculative decoded frame followed only by constants and an invalid ID
                    // does not establish a pickle boundary. Keep the parse failure and recovery.
                    if encoding != "raw"
                        && self.active_frame.is_some_and(|frame| frame.position == 0)
                        && self.opcode_counts.keys().all(|name| {
                            matches!(
                                *name,
                                "FRAME"
                                    | "NONE"
                                    | "NEWTRUE"
                                    | "NEWFALSE"
                                    | "INT"
                                    | "BININT"
                                    | "BININT1"
                                    | "BININT2"
                                    | "LONG"
                                    | "LONG1"
                                    | "LONG4"
                                    | "FLOAT"
                                    | "BINFLOAT"
                            )
                        })
                    {
                        self.remove_oversized_frame_warning();
                    }
                    self.handle_parse_error(
                        ParseError::new("protocol 0 persistent ID must be ASCII"),
                        index,
                    );
                    // Recovery excludes the starting byte. The newline ends the invalid operand.
                    if !parent_recovers {
                        self.scan_follow_on_pickle_streams(parsed.next - 1);
                    }
                    index = parsed.next;
                    break 'streams;
                }

                if let Err(limit_error) = self.check_limits() {
                    self.record_limit(limit_error);
                    self.scan_post_budget_tail(parsed.pos);
                    break 'streams;
                }

                let position = self.position_offset + parsed.pos;
                self.bytes_scanned = self.bytes_scanned.max(parsed.next);
                self.opcode_count += 1;
                *self.opcode_counts.entry(parsed.name).or_insert(0) += 1;
                index = parsed.next;
                self.record_structural_opcode(&parsed, position);
                self.record_expansion_opcode(&parsed, position);
                if inherited_memo {
                    match parsed.name {
                        "MEMOIZE" => offset_memo = true,
                        "GET" | "BINGET" | "LONG_BINGET" => {
                            ambiguous_read |= offset_memo
                                || !parsed
                                    .arg
                                    .as_i64()
                                    .is_some_and(|slot| self.memo.contains_key(&slot));
                        }
                        "STACK_GLOBAL" | "REDUCE" | "BUILD" | "NEWOBJ" | "NEWOBJ_EX" | "OBJ"
                        | "INST"
                            if ambiguous_read && self.status.is_complete() =>
                        {
                            self.incomplete_dispatch(
                                "Executable trailing pickle may depend on an inherited memo",
                            );
                        }
                        _ => {}
                    }
                }
                self.handle_opcode(&parsed, position);
                // A first-step proof survives only passive stack/memo operations.
                // Another use, including one via an alias, may advance the iterator.
                if !matches!(
                    parsed.name,
                    "MARK"
                        | "TUPLE"
                        | "TUPLE1"
                        | "TUPLE2"
                        | "NONE"
                        | "POP"
                        | "DUP"
                        | "GET"
                        | "BINGET"
                        | "LONG_BINGET"
                        | "PUT"
                        | "BINPUT"
                        | "LONG_BINPUT"
                        | "MEMOIZE"
                        | "FRAME"
                ) {
                    self.last_effect = self.opcode_count;
                }

                if parsed.name == "STOP" {
                    if self.first_pickle_end_pos.is_none() {
                        self.first_pickle_end_pos = Some(self.position_offset + index);
                    }
                    inherited_memo |= !self.memo.is_empty();
                    offset_memo = false;
                    ambiguous_read = false;
                    self.reset_simulated_pickle_state();
                    break;
                }
            }
        }

        if self.status.is_complete()
            && matches!(self.bytes_total, Some(bytes_total) if self.payload.len() < bytes_total)
        {
            self.record_short_read();
        }

        self.finish_analysis();
        index
    }

    fn scan_limit(&self) -> usize {
        match self.bytes_total {
            Some(total) => total.min(self.payload.len()),
            None => self.payload.len(),
        }
    }

    fn record_limit(&mut self, limit_error: LimitError) {
        self.status = ScanStatus::Inconclusive;
        let (message, code, limit_key, limit_value) = match limit_error {
            LimitError::OpcodeBudgetExceeded => (
                format!(
                    "Opcode analysis stopped after reaching max_opcodes={}",
                    self.options.max_opcodes
                ),
                "opcode_budget",
                "max_opcodes",
                DetailValue::UInt(self.options.max_opcodes),
            ),
            LimitError::DictWork => (
                "Pickle dictionary processing exceeded cumulative work limit".into(),
                "dictionary_work_limit",
                "max_dictionary_work",
                DetailValue::UInt(MAX_DICT_WORK),
            ),
            LimitError::Timeout => (
                format!(
                    "Opcode analysis timed out after {:.3} seconds",
                    self.options.timeout_s
                ),
                "timeout",
                "timeout_s",
                DetailValue::Float(self.options.timeout_s),
            ),
        };
        self.add_notice(Notice {
            message,
            severity: "info",
            location: Some(self.source.clone()),
            code: Some(code),
            details: vec![
                ("opcode_count", DetailValue::UInt(self.opcode_count)),
                (limit_key, limit_value),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn check_limits(&self) -> Result<(), LimitError> {
        if self.dict_work > MAX_DICT_WORK {
            return Err(LimitError::DictWork);
        }
        if self.opcode_count >= self.options.max_opcodes {
            return Err(LimitError::OpcodeBudgetExceeded);
        }
        if LiteralDeadline::timed_out()
            || (self.opcode_count % TIME_CHECK_INTERVAL_OPCODES == 0
                && Instant::now() >= self.deadline)
        {
            return Err(LimitError::Timeout);
        }
        Ok(())
    }

    fn push_stack_value(&mut self, value: StackValue) {
        let cost = Self::stack_value_state_cost(&value);
        self.push_stack_value_with_tracked_cost(value, cost, "stack");
    }

    fn push_stack_value_with_tracked_cost(
        &mut self,
        value: StackValue,
        cost: usize,
        reason: &'static str,
    ) {
        if self.stack.len() >= MAX_TRACKED_STACK_VALUES {
            self.record_tracked_state_budget_exhausted("stack_entries", self.stack.len() + 1);
            self.clear_stack_values();
            self.stack.push(StackValue::Other);
            self.tracked_stack_value_bytes.push((0, None));
            return;
        }
        if self.can_reserve_tracked_bytes(cost, reason) {
            self.stack.push(value);
            self.tracked_stack_value_bytes.push((cost, None));
            self.tracked_stack_bytes += cost;
        } else {
            self.stack.push(StackValue::Other);
            self.tracked_stack_value_bytes.push((0, None));
        }
    }

    fn pop_stack_value(&mut self) -> Option<StackValue> {
        let value = self.stack.pop()?;
        if let Some(index) = self.tuple_sources.remove(&self.stack.len()) {
            self.tuple_reads.remove(&index);
        }
        let (cost, owner) = self.tracked_stack_value_bytes.pop().unwrap_or_default();
        if let Some(index) = owner {
            self.memo_stack_positions.remove(&index);
        }
        self.tracked_stack_bytes = self.tracked_stack_bytes.saturating_sub(cost);
        Some(value)
    }

    fn replace_top_stack_value(&mut self, value: StackValue) {
        let cost = Self::stack_value_state_cost(&value);
        self.replace_top_stack_value_with_tracked_cost(value, cost, "stack");
    }

    fn replace_top_stack_value_with_tracked_cost(
        &mut self,
        value: StackValue,
        cost: usize,
        reason: &'static str,
    ) {
        if self.pop_stack_value().is_some() {
            self.push_stack_value_with_tracked_cost(value, cost, reason);
        }
    }

    fn clear_stack_values(&mut self) {
        self.stack.clear();
        self.tracked_stack_value_bytes.clear();
        self.memo_stack_positions.clear();
        self.tuple_reads.clear();
        self.tuple_sources.clear();
        self.tracked_stack_bytes = 0;
    }

    fn reset_simulated_pickle_state(&mut self) {
        self.clear_stack_values();
        self.memo.clear();
        self.tuple_read_costs.clear();
        self.private_slots = 0;
        self.private_allocations = 0;
        self.memo_slots = MemoSlots::default();
        self.lists.clear();
        self.instance_state.clear();
        self.restored_chains.clear();
        self.bound_receivers.clear();
        self.free_lists.clear();
        self.list_allocations = 0;
        self.tracked_state_bytes = 0;
    }

    fn within_tracked_state_budget(&mut self, total: usize, reason: &'static str) -> bool {
        if total > MAX_TRACKED_STATE_BYTES {
            self.record_tracked_state_budget_exhausted(reason, total);
            return false;
        }
        true
    }

    fn can_reserve_tracked_bytes(&mut self, cost: usize, reason: &'static str) -> bool {
        cost == 0
            || self.within_tracked_state_budget(
                self.tracked_state_bytes
                    .saturating_add(self.tracked_stack_bytes)
                    .saturating_add(cost),
                reason,
            )
    }

    fn projected_memo_state_bytes(
        &mut self,
        index: i64,
        cost: usize,
        retained_stack_bytes: usize,
        reason: &'static str,
    ) -> Option<usize> {
        if !self.can_insert_tracked_memo_value(index) {
            return None;
        }
        let old_cost = self
            .memo
            .get(&index)
            .map(Self::stack_value_state_cost)
            .unwrap_or_default();
        let projected_state_bytes = self
            .tracked_state_bytes
            .saturating_sub(old_cost)
            .saturating_add(cost);
        self.within_tracked_state_budget(
            projected_state_bytes.saturating_add(retained_stack_bytes),
            reason,
        )
        .then_some(projected_state_bytes)
    }

    fn store_top_stack_value_in_memo(&mut self, index: i64, reason: &'static str) -> bool {
        let Some(top) = self.stack.last() else {
            return false;
        };
        if Self::tracked_dict_memo_index(top) == Some(index)
            && self.memoized_tracked_dict(top).is_some()
        {
            return true;
        }
        let fresh = !self.memo.contains_key(&index);
        if !self.detach_shared_dictionary(index) {
            return false;
        }
        if !self.share_top_dictionaries(Some(index), reason) {
            return false;
        }
        let value = self.stack.last().unwrap();
        let cost = Self::stack_value_state_cost(value);
        let shared = matches!(
            value,
            StackValue::Text { .. }
                | StackValue::Primitive { .. }
                | StackValue::Tuple(_)
                | StackValue::RegexScanner { .. }
                | StackValue::RegexScannerLexicon { .. }
        );
        let stack_cost = if shared || matches!(value, StackValue::TrackedDict { .. }) {
            0
        } else {
            cost
        };
        // A shared stack value borrows the memo charge only until its slot is overwritten.
        let survivor = self
            .memo_stack_positions
            .get(&index)
            .copied()
            .filter(|pos| *pos + 1 < self.stack.len());
        let survivor_cost =
            survivor.map_or(0, |pos| Self::stack_value_state_cost(&self.stack[pos]));
        let top_cost = self
            .tracked_stack_value_bytes
            .last()
            .map_or(0, |entry| entry.0);
        let retained = self
            .tracked_stack_bytes
            .saturating_sub(top_cost)
            .saturating_add(survivor_cost)
            .saturating_add(stack_cost);
        let Some(projected) = self.projected_memo_state_bytes(index, cost, retained, reason) else {
            return false;
        };
        if let Some(pos) = self.tuple_reads.remove(&index) {
            self.tuple_sources.remove(&pos);
        }
        let top = self.pop_stack_value().expect("checked stack top");
        self.memo.remove(&index);
        self.tuple_read_costs.remove(&index);
        let value = Self::set_memo_index(top, index);
        if let Some(pos) = survivor {
            self.memo_stack_positions.remove(&index);
            self.tracked_stack_value_bytes[pos] = (survivor_cost, None);
            self.tracked_stack_bytes += survivor_cost;
        }
        // Cloning a dictionary alias can discard spare vector capacity.
        self.tracked_state_bytes = if matches!(value, StackValue::TrackedDict { .. }) {
            projected - cost + Self::stack_value_state_cost(&value)
        } else {
            projected
        };
        let stack_value = Self::memo_value_for_stack(index, &value, false);
        self.push_stack_value_with_tracked_cost(stack_value, stack_cost, reason);
        if shared {
            let pos = self.stack.len() - 1;
            self.tracked_stack_value_bytes[pos].1 = Some(index);
            self.memo_stack_positions.insert(index, pos);
        }
        if matches!(value, StackValue::Tuple(_)) {
            self.tuple_read_costs.insert(
                index,
                TupleMemoCharge {
                    cost,
                    marked: false,
                },
            );
        }
        self.memo.insert(index, value);
        self.memo_slots.record_write(index, fresh);
        true
    }

    fn stack_value_state_cost(value: &StackValue) -> usize {
        #[cfg(test)]
        if matches!(value, StackValue::Tuple(_)) {
            TUPLE_COST_WALKS.with(|n| n.set(n.get() + 1));
        }
        Self::stack_value_state_cost_at_depth(value, 0)
    }

    fn stack_value_state_cost_at_depth(value: &StackValue, depth: usize) -> usize {
        if depth >= MAX_TRACKED_VALUE_DEPTH {
            return MAX_TRACKED_STATE_BYTES.saturating_add(1);
        }
        let child = |item: &StackValue| Self::stack_value_state_cost_at_depth(item, depth + 1);
        let global =
            |reference: &GlobalRef| reference.module.capacity() + reference.name.capacity();
        // Top-level slots have separate entry limits. Charge all backing storage,
        // including inline child slots, even when a logical copy can share an Arc.
        match value {
            StackValue::ByteArray(_, cost) => {
                ARC_HEADER + size_of::<std::sync::Mutex<Option<Box<[u8]>>>>() + cost
            }
            StackValue::Set(_) => ARC_HEADER + size_of::<usize>(),
            StackValue::FrozenSet(_) => 0,
            StackValue::Text { value, .. } | StackValue::Primitive { repr: value, .. } => {
                ARC_HEADER + value.len()
            }
            StackValue::TupleGlobals(_, refs) => refs.iter().map(|(_, r)| global(r)).fold(
                ARC_HEADER + size_of_val(refs.as_ref()),
                usize::saturating_add,
            ),
            StackValue::Tuple(items) => items.iter().map(child).fold(
                ARC_HEADER + size_of_val(items.as_ref()),
                usize::saturating_add,
            ),
            StackValue::StringTemplate { template: text }
            | StackValue::RegexPattern { pattern: text, .. }
            | StackValue::DynamicType {
                type_name: Some(text),
                ..
            } => text.capacity(),
            StackValue::Global(reference)
            | StackValue::Constructed { reference, .. }
            | StackValue::DefaultDict {
                default_factory: reference,
            } => global(reference),
            StackValue::CallIterator { callable, .. }
            | StackValue::CallIteratorTuple { callable, .. } => match callable {
                IteratorCallback::Known(reference) => global(reference),
                IteratorCallback::Zip(steps) => {
                    ARC_HEADER
                        + size_of_val(steps.as_ref())
                        + steps.iter().map(global).sum::<usize>()
                }
                IteratorCallback::ListSource { .. } => {
                    ARC_HEADER + size_of::<std::sync::atomic::AtomicUsize>()
                }
                IteratorCallback::Unknown => 0,
            },
            StackValue::TrackedDict {
                entries,
                unknown_key_values,
                ..
            } => {
                let slots = entries.capacity() * size_of::<(DictKey, StackValue)>()
                    + unknown_key_values.capacity() * size_of::<StackValue>();
                // Memo reads can leave many entries sharing the exact same
                // Arc. Keep charging every slot, but retain that text once.
                let mut seen = HashSet::new();
                entries
                    .iter()
                    .map(|(key, item)| {
                        let repeated = Self::shared_dictionary_storage(item)
                            .is_some_and(|ptr| !seen.insert(ptr));
                        key.retained_bytes()
                            .saturating_add(if repeated { 0 } else { child(item) })
                    })
                    .chain(unknown_key_values.iter().map(child))
                    .fold(slots, usize::saturating_add)
            }
            StackValue::MappingWrapper {
                reference,
                mappings,
                ..
            } => mappings.iter().map(child).fold(
                global(reference) + mappings.capacity() * size_of::<StackValue>(),
                usize::saturating_add,
            ),
            StackValue::RegexScannerLexicon { rules } | StackValue::RegexScanner { rules, .. } => {
                ARC_HEADER
                    + size_of::<Vec<RegexScannerRule>>()
                    + rules.capacity() * size_of::<RegexScannerRule>()
                    + rules
                        .iter()
                        .map(|rule| rule.pattern.capacity() + global(&rule.action))
                        .sum::<usize>()
            }
            // Callback slots are charged separately, once per registration.
            StackValue::FutureCallbacks(_) => {
                ARC_HEADER + size_of::<std::sync::Mutex<FutureCallbacks>>()
            }
            StackValue::LegacyIndex(_, _) => 0,
            StackValue::LegacyNames(names) => {
                names.iter().map(|name| ARC_HEADER + name.len()).sum()
            }
            StackValue::TextSpan { .. }
            | StackValue::Bytes { .. }
            | StackValue::DynamicType {
                type_name: None, ..
            }
            | StackValue::Mark
            | StackValue::ExternalBuffer
            | StackValue::UntrackedTuple(_)
            | StackValue::List { .. }
            | StackValue::TemplateSource(..)
            | StackValue::Other => 0,
        }
    }

    fn shared_dictionary_storage(value: &StackValue) -> Option<*const u8> {
        // Small scalars remain charged per entry. Large repeated protocol-0
        // strings share their allocation just as protocol-4 payload spans do.
        match value {
            StackValue::Text { value, .. } if value.len() >= 4096 => Some(value.as_ptr()),
            StackValue::Tuple(items) => Some(items.as_ptr().cast()),
            _ => None,
        }
    }

    fn is_empty_list(&self, value: &StackValue) -> bool {
        matches!(value, StackValue::List { id, .. } if self.lists[*id].len == Some(0))
    }

    fn tracked_dict_value_is_security_relevant(value: &StackValue) -> bool {
        match value {
            StackValue::Global(_)
            | StackValue::TupleGlobals(..)
            | StackValue::Constructed { .. }
            | StackValue::CallIterator { .. }
            | StackValue::CallIteratorTuple { .. }
            | StackValue::DefaultDict { .. }
            | StackValue::DynamicType { .. }
            | StackValue::TrackedDict { .. }
            | StackValue::MappingWrapper { .. }
            | StackValue::StringTemplate { .. }
            | StackValue::RegexPattern { .. }
            | StackValue::RegexScannerLexicon { .. }
            | StackValue::RegexScanner { .. }
            | StackValue::List { .. }
            | StackValue::LegacyIndex(_, _)
            | StackValue::LegacyNames(_)
            | StackValue::Set(_)
            | StackValue::FrozenSet(_)
            | StackValue::ByteArray(..)
            | StackValue::FutureCallbacks(_) => true,
            StackValue::Tuple(values) => values
                .iter()
                .any(Self::tracked_dict_value_is_security_relevant),
            StackValue::Text { .. }
            | StackValue::TextSpan { .. }
            | StackValue::Bytes { .. }
            | StackValue::Primitive { .. }
            | StackValue::Mark
            | StackValue::ExternalBuffer
            | StackValue::UntrackedTuple(_)
            | StackValue::TemplateSource(..)
            | StackValue::Other => false,
        }
    }

    fn record_tracked_state_budget_exhausted(&mut self, reason: &'static str, observed: usize) {
        self.status.mark_inconclusive_if_complete();
        if self.tracked_state_budget_exhausted {
            return;
        }
        self.tracked_state_budget_exhausted = true;
        let (observed_field, limit_field, limit) = match reason {
            "tracked_dict_entries" => (
                "tracked_dict_entries",
                "max_tracked_dict_entries",
                MAX_TRACKED_DICT_ENTRIES,
            ),
            "tuple_items" => ("tuple_items", "max_tuple_items", MAX_TRACKED_TUPLE_ITEMS),
            "tuple_depth" => ("tuple_depth", "max_tuple_depth", MAX_TRACKED_TUPLE_DEPTH),
            "stack_entries" => (
                "stack_entries",
                "max_stack_entries",
                MAX_TRACKED_STACK_VALUES,
            ),
            "memo_entries" => ("memo_entries", "max_memo_entries", MAX_TRACKED_MEMO_VALUES),
            _ => (
                "tracked_state_bytes",
                "max_tracked_state_bytes",
                MAX_TRACKED_STATE_BYTES,
            ),
        };
        self.add_notice(Notice {
            message: "Pickle state simulation exceeded tracked-state resource bounds".to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("tracked_state_budget"),
            details: vec![
                ("reason", DetailValue::String(reason.to_string())),
                (observed_field, DetailValue::UInt(observed)),
                (limit_field, DetailValue::UInt(limit)),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn can_insert_tracked_memo_value(&mut self, index: i64) -> bool {
        if self.memo.contains_key(&index) || self.memo.len() < MAX_TRACKED_MEMO_VALUES {
            return true;
        }
        self.record_tracked_state_budget_exhausted("memo_entries", self.memo.len() + 1);
        false
    }

    fn handle_parse_error(&mut self, error: ParseError, index: usize) {
        let report_index = error.report_index.unwrap_or(index);
        if self.opcode_count == 0 && self.findings.is_empty() {
            self.status = ScanStatus::Error;
            self.errors.push(ScanError {
                message: format!("Could not parse pickle stream: {}", error.message),
                category: "parse_error",
                location: Some(format!(
                    "{} (pos {})",
                    self.source,
                    self.position_offset + report_index
                )),
                exception_type: Some(error.exception_type),
                details: vec![("opcode_count", DetailValue::UInt(self.opcode_count))],
            });
        } else {
            self.status = ScanStatus::Inconclusive;
            self.add_notice(Notice {
                message: format!(
                    "Pickle parsing stopped before the stream was fully consumed: {}",
                    error.exception_type
                ),
                severity: "info",
                location: Some(format!(
                    "{} (pos {})",
                    self.source,
                    self.position_offset + report_index
                )),
                code: Some("parse_incomplete"),
                details: vec![
                    ("opcode_count", DetailValue::UInt(self.opcode_count)),
                    ("exception", DetailValue::String(error.message)),
                    (
                        "exception_type",
                        DetailValue::String(error.exception_type.to_string()),
                    ),
                    ("analysis_incomplete", DetailValue::Bool(true)),
                ],
            });
        }
    }

    fn record_empty_input_error(&mut self) {
        self.status = ScanStatus::Error;
        self.verdict = ScanVerdict::Unknown;
        self.errors.push(ScanError {
            message: "Input is empty and does not contain a pickle stream".to_string(),
            category: "empty_input",
            location: Some(self.source.clone()),
            exception_type: None,
            details: Vec::new(),
        });
    }

    fn record_short_read(&mut self) {
        let Some(expected_size) = self.bytes_total else {
            return;
        };
        self.status = ScanStatus::Error;
        self.bytes_scanned = self.bytes_scanned.max(self.payload.len());
        self.errors.push(ScanError {
            message: format!(
                "Could not read requested pickle stream size: expected {} bytes, got {}",
                expected_size,
                self.payload.len()
            ),
            category: "short_read",
            location: Some(self.source.clone()),
            exception_type: None,
            details: vec![
                ("expected_size", DetailValue::UInt(expected_size)),
                ("bytes_read", DetailValue::UInt(self.payload.len())),
                ("position_offset", DetailValue::UInt(self.position_offset)),
            ],
        });
    }

    fn handle_opcode(&mut self, opcode: &ParsedOpcode, position: usize) {
        // Only collect between opcodes, when temporary operands cannot hold handles.
        let slots = self.memo.len() + self.lists.len();
        if self.list_allocations >= MAX_TRACKED_STATE_BYTES / 4
            || (self.private_slots > 0 && self.private_allocations >= (slots / 2).max(64))
        {
            self.collect_containers();
        }
        if !TEMPLATE_PASSIVE_PREFIX_OPCODES.contains(&opcode.name) {
            self.template_receiver_may_have_mutated = true;
            self.template_execution_may_be_unmodeled = true;
        }
        match opcode.name {
            "PROTO" => {
                if let ArgValue::Int(value) = opcode.arg {
                    self.protocols.push(value);
                }
            }
            name if STACK_GLOBAL_STRING_OPCODES.contains(&name) => {
                let value = opcode.arg.text(self.payload);
                let mut whole_encoded_nested_pickle = false;
                if !self.is_large_uninteresting_repeated_literal(&value) {
                    let suppress_hex_escape = contains_escaped_hex_marker(&value)
                        && self.is_data_only_encoded_nested_pickle_literal(&value);
                    self.scan_string_literal(&value, opcode.name, position, suppress_hex_escape);
                    whole_encoded_nested_pickle =
                        self.scan_encoded_nested_pickle_literal(&value, position);
                }
                match opcode.name {
                    _ if whole_encoded_nested_pickle => {}
                    "BINSTRING" | "SHORT_BINSTRING" => {
                        if let Some((start, end)) = opcode.arg.byte_span(self.payload.len()) {
                            let bytes = &self.payload[start..end];
                            self.scan_raw_nested_pickle_bytes(bytes, self.position_offset + start);
                        }
                    }
                    "BINUNICODE" | "BINUNICODE8" | "SHORT_BINUNICODE" => {
                        if let ArgValue::TextSpan { start, end } = opcode.arg {
                            if start <= end && end <= self.payload.len() {
                                let bytes = &self.payload[start..end];
                                self.scan_raw_nested_unicode_bytes(
                                    bytes,
                                    self.position_offset + start,
                                );
                            }
                        }
                    }
                    "STRING" => {
                        if let ArgValue::DecodedString { bytes, .. } = &opcode.arg {
                            self.scan_raw_nested_pickle_bytes(bytes, position);
                        }
                    }
                    "UNICODE" => {
                        if let ArgValue::Text(value) = &opcode.arg {
                            self.scan_raw_nested_unicode_text(value, position);
                        }
                    }
                    _ => {}
                }
                if let ArgValue::Text(text) | ArgValue::DecodedString { text, .. } = &opcode.arg {
                    if !self.can_reserve_tracked_bytes(ARC_HEADER + text.len(), "stack") {
                        self.push_stack_value(StackValue::Other);
                        return;
                    }
                }
                let lossy = match (&opcode.arg, opcode.name) {
                    (ArgValue::Text(_), "UNICODE") => crate::opcode::raw_unicode_has_surrogate(
                        &self.payload[opcode.pos + 1..opcode.next - 1],
                    ),
                    (
                        ArgValue::TextSpan { start, end },
                        "SHORT_BINUNICODE" | "BINUNICODE" | "BINUNICODE8",
                    ) => std::str::from_utf8(&self.payload[*start..*end]).is_err(),
                    _ => false,
                };
                if lossy {
                    // Retain literal evidence, never use the display spelling
                    // for Python key equality or callable selection.
                    self.status.mark_inconclusive_if_complete();
                    self.add_notice(Notice {
                        message: "Cannot track non-scalar Python Unicode identity".to_owned(),
                        severity: "info",
                        location: Some(format!("{} (pos {})", self.source, position)),
                        code: Some("unresolved_unicode"),
                        details: vec![("analysis_incomplete", DetailValue::Bool(true))],
                    });
                    let value = if opcode.name == "UNICODE" {
                        StackValue::TemplateSource(opcode.pos + 1, opcode.next - 1)
                    } else {
                        StackValue::Other
                    };
                    self.push_stack_value(value);
                    return;
                }
                self.push_stack_value(stack_value_from_text_arg(&opcode.arg, self.payload));
            }
            "NONE" => self.push_stack_value(StackValue::Primitive {
                type_name: "NoneType",
                repr: "None".into(),
            }),
            "NEWTRUE" => self.push_stack_value(StackValue::Primitive {
                type_name: "bool",
                repr: "True".into(),
            }),
            "NEWFALSE" => self.push_stack_value(StackValue::Primitive {
                type_name: "bool",
                repr: "False".into(),
            }),
            "INT" if matches!(&opcode.arg, ArgValue::Text(value) if Self::ambiguous_legacy_int(value)) =>
            {
                let ArgValue::Text(value) = &opcode.arg else {
                    unreachable!()
                };
                let text = value.trim();
                let index = match (text.parse::<isize>(), isize::from_str_radix(text, 8)) {
                    (Ok(d), Ok(o)) => StackValue::LegacyIndex(d, o),
                    _ => StackValue::Other,
                };
                if !self.convergent_index(&index, opcode.next) {
                    self.status.mark_inconclusive_if_complete();
                    self.add_notice(Notice {
                        message: "Legacy INT has different octal and decimal interpretations"
                            .to_string(),
                        severity: "info",
                        location: Some(self.source.clone()),
                        code: Some("ambiguous_legacy_int"),
                        details: vec![("analysis_incomplete", DetailValue::Bool(true))],
                    });
                }
                self.push_stack_value(index);
            }
            "BININT" | "BININT1" | "BININT2" | "LONG" | "LONG1" | "LONG4" | "INT" => {
                if let ArgValue::Text(text) | ArgValue::DecodedString { text, .. } = &opcode.arg {
                    if let Some(repr) = crate::stack::integer_text_repr(text) {
                        if !self.can_reserve_tracked_bytes(ARC_HEADER + repr.len(), "stack") {
                            self.push_stack_value(StackValue::Other);
                            return;
                        }
                    }
                }
                self.push_stack_value(stack_value_from_integer_arg(&opcode.arg, self.payload));
            }
            "FLOAT" | "BINFLOAT" => self.push_stack_value(StackValue::Other),
            "BINBYTES" | "BINBYTES8" | "SHORT_BINBYTES" | "BYTEARRAY8" => {
                if let Some((start, end)) = opcode.arg.byte_span(self.payload.len()) {
                    let bytes = &self.payload[start..end];
                    self.scan_nested_pickle_bytes_literal(
                        bytes,
                        position,
                        self.position_offset.saturating_add(start),
                    );
                    if opcode.name == "BYTEARRAY8" {
                        let len = end - start;
                        let tracked = len <= crate::stack::MAX_STACK_BYTES_PREVIEW
                            && self.can_reserve_tracked_bytes(len, "bytearray");
                        let data = tracked.then(|| Box::<[u8]>::from(&self.payload[start..end]));
                        self.push_stack_value(StackValue::ByteArray(
                            Arc::new(std::sync::Mutex::new(data)),
                            if tracked { len } else { 0 },
                        ));
                    } else {
                        self.push_stack_value(StackValue::Bytes { start, end });
                    }
                } else {
                    self.push_stack_value(StackValue::Bytes { start: 0, end: 0 });
                }
            }
            "NEXT_BUFFER" => {
                self.record_buffer_opcode(opcode.name, position, false, false);
                self.push_stack_value(StackValue::ExternalBuffer);
            }
            "READONLY_BUFFER" => {
                self.record_buffer_opcode(
                    opcode.name,
                    position,
                    self.stack.is_empty(),
                    Self::readonly_buffer_operand_is_definitely_invalid(self.stack.last()),
                );
            }
            "MARK" => self.push_stack_value(StackValue::Mark),
            "POP" => {
                self.pop_stack_value();
            }
            "DUP" => {
                self.duplicate_top_stack_value();
            }
            "POP_MARK" => self.discard_to_mark(),
            "EMPTY_TUPLE" => {
                self.push_stack_value(StackValue::Tuple(Default::default()));
            }
            "EMPTY_LIST" | "LIST" => {
                let values = if opcode.name == "LIST" {
                    self.pop_to_mark()
                } else {
                    Vec::new()
                };
                let list = self.new_list(values);
                self.push_stack_value(list);
            }
            "EMPTY_DICT" => {
                self.push_stack_value(StackValue::TrackedDict {
                    entries: Vec::new(),
                    unknown_key_values: Vec::new(),
                    unknown_key_values_overflowed: false,
                    memo_index: None,
                });
            }
            "EMPTY_SET" => {
                self.push_stack_value(StackValue::Set(Arc::new(AtomicU8::new(EMPTY))));
            }
            "TUPLE" => {
                let values = self.pop_to_mark();
                self.push_tuple(values);
            }
            "DICT" => {
                let before = self.tracked_stack_bytes;
                let values = self.pop_to_mark();
                let pairs = values.chunks_exact(2).map(|pair| (&pair[0], &pair[1]));
                let live = before - self.tracked_stack_bytes;
                self.tracked_state_bytes += live;
                let tracked_dict = self.tracked_dict_from_pairs(pairs);
                self.tracked_state_bytes -= live;
                self.push_stack_value(tracked_dict);
            }
            "SET" | "FROZENSET" => {
                let occupied = !self.pop_to_mark().is_empty();
                self.push_stack_value(if opcode.name == "FROZENSET" {
                    StackValue::FrozenSet(occupied)
                } else {
                    StackValue::Set(Arc::new(AtomicU8::new(occupied.into())))
                });
            }
            "TUPLE1" => self.collapse_top_n(1),
            "TUPLE2" => self.collapse_top_n(2),
            "TUPLE3" => self.collapse_top_n(3),
            "APPEND" => {
                self.check_live_write(1, opcode.name, position);
                if let Some(value) = self.pop_value_operand_preserving_mark() {
                    if let Some(StackValue::List { id, .. }) = self.stack.last() {
                        self.append_list(*id, value);
                    } else {
                        self.invoke_instance_method(opcode.name, position, &[value]);
                    }
                }
            }
            "SETITEM" => {
                self.check_live_write(2, opcode.name, position);
                self.apply_setitem(position);
            }
            "APPENDS" | "SETITEMS" | "ADDITEMS" => {
                let values = self.pop_to_mark();
                if !values.is_empty() {
                    if opcode.name == "ADDITEMS" {
                        if let Some(StackValue::Set(state)) = self.stack.last() {
                            state.store(OCCUPIED, Ordering::Relaxed);
                        }
                    }
                    self.check_live_write(0, opcode.name, position);
                }
                if opcode.name != "SETITEMS" {
                    self.invoke_instance_method(opcode.name, position, &values);
                }
                if opcode.name == "SETITEMS" {
                    self.apply_setitems(values, position);
                } else if opcode.name == "APPENDS" {
                    if let Some(&StackValue::List { id, .. }) = self.stack.last() {
                        for value in values {
                            self.append_list(id, value);
                        }
                    }
                }
            }
            "PUT" | "BINPUT" | "LONG_BINPUT" | "MEMOIZE" => {
                let index = if opcode.name == "MEMOIZE" {
                    if self.stack.is_empty() {
                        return;
                    }
                    self.memo_slots.next_index()
                } else {
                    opcode.arg.as_i64()
                };
                let Some(index) = index else {
                    self.record_unknown_memo_index();
                    // Retain occupied slots, including private DUP aliases,
                    // and release only the value costs for possible targets.
                    for index in self
                        .memo_slots
                        .invalidate(opcode, self.memo.keys().copied())
                    {
                        if !self.detach_shared_dictionary(index) {
                            continue;
                        }
                        if let Some(pos) = self.tuple_reads.remove(&index) {
                            self.tuple_sources.remove(&pos);
                        }
                        if let Some(pos) = self.memo_stack_positions.remove(&index) {
                            let cost = Self::stack_value_state_cost(&self.stack[pos]);
                            self.tracked_stack_value_bytes[pos] = (cost, None);
                            self.tracked_stack_bytes += cost;
                        }
                        self.tuple_read_costs.remove(&index);
                        if let Some(value) = self.memo.get_mut(&index) {
                            self.tracked_state_bytes = self
                                .tracked_state_bytes
                                .saturating_sub(Self::stack_value_state_cost(value));
                            *value = StackValue::Other;
                        }
                    }
                    return;
                };
                // A CPython C unpickler allocates a dense table up to a
                // written index even when the stream contains only one slot.
                if self.nested_depth == 0
                    && index >= (1 << 24)
                    && !self.stack.is_empty()
                    && self.memo.len() < (1 << 20)
                {
                    self.add_finding(Finding {
                        message: "Sparse pickle memo write can exhaust loader memory".to_string(),
                        severity: "critical",
                        location: Some(format!("{} (pos {})", self.source, position)),
                        rule_code: Some("PICKLE_EXPANSION"),
                        details: vec![("position",DetailValue::UInt(position)),
                            ("memo_slot",DetailValue::String(index.to_string()))],
                        why: Some("A dense memo can allocate at least 128 MiB on a 64-bit loader for a single reference."),
                    });
                }
                if index >= 0
                    && !self.stack.is_empty()
                    && !self.store_top_stack_value_in_memo(index, "memo_store")
                {
                    self.replace_top_stack_value(StackValue::Other);
                }
            }
            "GET" | "BINGET" | "LONG_BINGET" => {
                if let Some(index) = opcode.arg.as_i64() {
                    if let Some(&pos) = self.tuple_reads.get(&index) {
                        self.push_stack_value_with_tracked_cost(
                            self.stack[pos].clone(),
                            0,
                            "memo_tuple_alias",
                        );
                        return;
                    }
                    if let Some(value) = self.memo.get(&index).filter(|_| index >= 0) {
                        let cached = self.tuple_read_costs.get(&index).copied();
                        let cost = if matches!(value, StackValue::TrackedDict { .. }) {
                            0
                        } else {
                            cached.map_or_else(|| Self::stack_value_state_cost(value), |v| v.cost)
                        };
                        let ready = cached.is_some_and(|v| v.marked);
                        // POP releases the previous borrow. A cached read only
                        // clones the marked Arc, so it can borrow again. Register
                        // the new owner below for slot rebind or invalidation.
                        let mut borrow = ready && !self.memo_stack_positions.contains_key(&index);
                        let reserve = if borrow { 0 } else { cost };
                        if self.stack.len() < MAX_TRACKED_STACK_VALUES
                            && self.can_reserve_tracked_bytes(reserve, "memo_stack_value")
                        {
                            let value = if ready {
                                self.memo[&index].clone()
                            } else {
                                Self::memo_value_for_stack(index, &self.memo[&index], true)
                            };
                            if let StackValue::Tuple(read) = &value {
                                if let (false, StackValue::Tuple(stored)) =
                                    (ready, &self.memo[&index])
                                {
                                    if Arc::ptr_eq(read, stored) {
                                        self.tuple_read_costs
                                            .insert(index, TupleMemoCharge { cost, marked: true });
                                    } else {
                                        let marked = Self::stack_value_state_cost(&value);
                                        if marked <= cost {
                                            // A live direct operand keeps its original
                                            // provenance and takes over the original charge.
                                            // The first read then borrows the memo charge.
                                            if let Some(pos) =
                                                self.memo_stack_positions.remove(&index)
                                            {
                                                self.tracked_stack_value_bytes[pos] = (cost, None);
                                                self.tracked_stack_bytes += cost;
                                                borrow = true;
                                            }
                                            self.tracked_state_bytes -= cost - marked;
                                            self.memo.insert(index, value.clone());
                                            self.tuple_read_costs.insert(
                                                index,
                                                TupleMemoCharge {
                                                    cost: marked,
                                                    marked: true,
                                                },
                                            );
                                        }
                                    }
                                }
                                self.tuple_reads.insert(index, self.stack.len());
                                self.tuple_sources.insert(self.stack.len(), index);
                            }
                            self.push_stack_value_with_tracked_cost(
                                value,
                                if borrow { 0 } else { cost },
                                "memo_stack_value",
                            );
                            if borrow {
                                let pos = self.stack.len() - 1;
                                self.tracked_stack_value_bytes[pos].1 = Some(index);
                                self.memo_stack_positions.insert(index, pos);
                            }
                        } else {
                            self.push_stack_value(StackValue::Other);
                        }
                    } else {
                        self.push_stack_value(StackValue::Other);
                    }
                } else {
                    self.record_unknown_memo_index();
                    self.push_stack_value(StackValue::Other);
                }
            }
            "GLOBAL" => {
                let value = self
                    .literal_global(opcode, position)
                    .unwrap_or(StackValue::Other);
                self.push_stack_value(value);
            }
            "STACK_GLOBAL" => {
                if let Some(reference) = self.resolve_stack_global(position) {
                    let value = self.imported_value(reference, opcode.name);
                    self.push_stack_value(value);
                } else {
                    self.push_stack_value(StackValue::Other);
                }
            }
            "EXT1" | "EXT2" | "EXT4" => {
                let extension_code = opcode.arg.as_i64().unwrap_or_default();
                let reference = GlobalRef::extension(extension_code, position);
                self.push_stack_value(StackValue::Global(reference.clone()));
                self.add_finding(Finding {
                    message: format!(
                        "Encountered {} extension reference {}; extension resolution is opaque",
                        opcode.name, reference.name
                    ),
                    severity: "warning",
                    location: Some(format!("{} (pos {})", self.source, position)),
                    rule_code: Some("EXTENSION_REF"),
                    details: vec![
                        ("opcode", DetailValue::String(opcode.name.to_string())),
                        ("extension_code", DetailValue::Int(extension_code)),
                        ("symbol", DetailValue::String(reference.symbol())),
                    ],
                    why: Some(
                        "Pickle extension opcodes resolve through a process-global registry and can obscure call targets.",
                    ),
                });
            }
            name if REDUCE_OPCODES.contains(&name) => {
                let invocations = self.consume_callable_opcode(opcode, position);
                if invocations.is_empty() {
                    self.template_receiver_may_have_mutated = true;
                    self.template_execution_may_be_unmodeled = true;
                }
                for invocation in &invocations {
                    self.report_invocation(invocation, opcode.name, position);
                }
            }
            "PERSID" | "BINPERSID" => {
                self.record_persistent_id(opcode, position);
            }
            "FRAME" | "STOP" => {}
            _ => {}
        }
    }

    fn report_invocation(
        &mut self,
        invocation: &CallableInvocation,
        op: &'static str,
        position: usize,
    ) {
        self.mark_non_allowlisted_global_invoked(invocation);
        self.push_callable_invocation(invocation);
        if is_call_descriptor(&invocation.reference)
            || invocation.reference.dynamic_call
            || invocation.reference.name.split('.').any(|p| {
                matches!(
                    p,
                    "__class__"
                        | "__self__"
                        | "__base__"
                        | "__objclass__"
                        | "__func__"
                        | "__wrapped__"
                        | "builtins"
                        | "_builtins"
                        | "sys"
                        | "_sys"
                )
            })
            // An unresolved dotted module export can conceal mutations or
            // a private alias of a protected call. Do not infer its owner
            // from the spelling alone or trust stale receiver state.
            || invocation.reference.name.rsplit_once('.').is_some_and(|(prefix, _)| {
                prefix.split('.').any(|part| matches!(
                    part.trim_start_matches('_'),
                    "os" | "operator" | "heapq" | "bisect" | "copyreg"
                ))
            })
        {
            self.unresolved_dynamic_call(op, position);
        }
        self.record_invocation_finding(invocation, op, position);
    }

    fn unresolved_dynamic_call(&mut self, op: &str, position: usize) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: "Cannot establish the identity of a dynamic callable or mutation receiver"
                .into(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("unresolved_dynamic_callable"),
            details: vec![
                ("analysis_incomplete", DetailValue::Bool(true)),
                ("opcode", DetailValue::String(op.into())),
                ("opcode_position", DetailValue::UInt(position)),
            ],
        });
    }

    fn check_live_write(&mut self, depth: usize, op: &'static str, position: usize) {
        let target = self.stack.iter().rev().nth(depth);
        let target = if matches!(op, "SETITEM" | "SETITEMS") {
            target.and_then(|t| self.writable_mapping(t))
        } else {
            target
        };
        if target.is_some_and(is_unresolved_lookup) {
            self.unresolved_dynamic_call(op, position);
            return;
        }
        let Some(StackValue::Global(reference)) = target else {
            return;
        };
        let symbol = if op == "BUILD" && reference.module == "builtins" && reference.name.is_empty()
        {
            "builtins.__dict__".to_owned()
        } else {
            sensitive_global_target(&reference.module, &reference.name)
                .map_or_else(|| reference.symbol(), str::to_owned)
        };
        self.add_finding(Finding {
            message: format!("Found {op} opcode mutating live global: {symbol}"),
            severity: "critical",
            location: Some(format!("{} (pos {})", self.source, position)),
            rule_code: Some("DANGEROUS_CALL"),
            details: global_ref_details(
                reference,
                symbol.clone(),
                op,
                "global_position",
                Some(("mutation_target", DetailValue::String(symbol))),
            ),
            why: Some("Writes to imported objects can change later name resolution and dispatch."),
        });
    }

    fn record_invocation_finding(
        &mut self,
        invocation: &CallableInvocation,
        op_name: &'static str,
        position: usize,
    ) {
        let reference = &invocation.reference;
        // Shuffling is an indexed write even on a mapping. The resulting
        // order is unknown for lists too.
        if reference.module == "random"
            && matches!(
                reference.name.trim_end_matches(".__call__"),
                "shuffle" | "Random.shuffle" | "SystemRandom.shuffle" | "_inst.shuffle"
            )
        {
            self.incomplete_dispatch("Cannot track the receiver after random.shuffle");
        }
        if receiver_sensitive(reference) {
            match invocation.args.first() {
                Some(receiver) if is_unresolved_lookup(receiver) => {
                    self.unresolved_dynamic_call(op_name, position)
                }
                // Python sequence algorithms can write through subscription
                // on dictionaries, mapping wrappers and custom receivers. We
                // simulate these mutators only for tracked lists. Their return
                // value can be discarded while an alias still sees the write.
                Some(receiver)
                    if matches!(
                        reference.module.as_str(),
                        "heapq" | "_heapq" | "bisect" | "_bisect"
                    ) && !matches!(receiver, StackValue::List { .. }) =>
                {
                    self.incomplete_dispatch("Sequence mutation on an unsupported receiver");
                }
                None if invocation.positional_arg_count != Some(0) => {
                    self.unresolved_dynamic_call(op_name, position)
                }
                _ => {}
            }
        }
        if reference.module == "heapq"
            && matches!(reference.name.as_str(), "nlargest" | "nsmallest")
            && invocation.positional_arg_count.is_none()
        {
            self.unresolved_dynamic_call(op_name, position);
        }
        let (action, why, severity, detail) = if reference.module == "copyreg.extension" {
            (
                "invoking opaque copyreg extension",
                "Copyreg extension opcodes resolve through process-local state and become executable when consumed by REDUCE-like opcodes.",
                "critical",
                Some(("opaque_extension", DetailValue::Bool(true))),
            )
        } else if reference.module == "__main__" {
            (
                "invoking __main__ global",
                "__main__ references depend on arbitrary application code and become executable when consumed by REDUCE-like opcodes.",
                "critical",
                None,
            )
        } else if let Some(target) =
            sensitive_mutator_invocation_target(self, reference, &invocation.args)
        {
            (
                "mutating process-global state",
                "This pickle opcode mutates process-global registries or diagnostic policy during deserialization.",
                "critical",
                Some(("mutation_target", DetailValue::String(target.to_string()))),
            )
        } else if let Some(target) = operator_mutator_protocol_target(reference, &invocation.args) {
            (
                "invoking object mutation protocol",
                "Operator mutators dispatch to target object protocol methods, which can execute attacker-controlled methods during deserialization.",
                "critical",
                Some(("mutation_target", DetailValue::String(target.to_string()))),
            )
        } else if let Some(severity) = callable_severity(&reference.module, &reference.name) {
            (
                "invoking dangerous global",
                "This pickle opcode can invoke attacker-controlled callables during deserialization.",
                severity,
                Some(("opcode_position", DetailValue::UInt(position))),
            )
        } else {
            return;
        };
        let symbol = reference.symbol();
        let message = format!("Found {op_name} opcode {action}: {symbol}");
        let details = global_ref_details(reference, symbol, op_name, "global_position", detail);
        self.add_finding(Finding {
            message,
            severity,
            location: Some(format!("{} (pos {})", self.source, position)),
            rule_code: Some("DANGEROUS_CALL"),
            details,
            why: Some(why),
        });
    }

    fn readonly_buffer_operand_is_definitely_invalid(value: Option<&StackValue>) -> bool {
        !matches!(
            value,
            Some(StackValue::Bytes { .. } | StackValue::ByteArray(..) | StackValue::ExternalBuffer)
        )
    }

    fn record_buffer_opcode(
        &mut self,
        op_name: &'static str,
        position: usize,
        empty_stack: bool,
        invalid_stack: bool,
    ) {
        if self.first_buffer_opcode_position.is_none() {
            self.first_buffer_opcode_position = Some(position);
        }
        match op_name {
            "NEXT_BUFFER" => self.next_buffer_count += 1,
            "READONLY_BUFFER" => {
                self.readonly_buffer_count += 1;
                if empty_stack {
                    self.readonly_buffer_empty_stack_count += 1;
                }
                if invalid_stack {
                    self.readonly_buffer_invalid_stack_count += 1;
                }
            }
            _ => {}
        }
    }

    fn emit_buffer_opcode_notice(&mut self) {
        let buffer_opcode_count = self.next_buffer_count + self.readonly_buffer_count;
        if buffer_opcode_count == 0 {
            return;
        }
        let requires_external_buffer_context = self.next_buffer_count > 0;
        let analysis_incomplete =
            requires_external_buffer_context || self.readonly_buffer_invalid_stack_count > 0;
        if analysis_incomplete {
            self.status.mark_inconclusive_if_complete();
        }
        let position = self.first_buffer_opcode_position.unwrap_or(0);
        self.add_notice(Notice {
            message: if requires_external_buffer_context {
                format!(
                    "Encountered {buffer_opcode_count} protocol 5 buffer opcode(s); external buffer context is opaque"
                )
            } else if analysis_incomplete {
                format!(
                    "Encountered {buffer_opcode_count} malformed protocol 5 buffer opcode(s); stack context is opaque"
                )
            } else {
                format!("Encountered {buffer_opcode_count} in-band protocol 5 buffer opcode(s)")
            },
            severity: "info",
            location: Some(format!("{} (pos {})", self.source, position)),
            code: Some("buffer_opcode"),
            details: vec![
                (
                    "buffer_opcode_count",
                    DetailValue::UInt(buffer_opcode_count),
                ),
                (
                    "next_buffer_count",
                    DetailValue::UInt(self.next_buffer_count),
                ),
                (
                    "readonly_buffer_count",
                    DetailValue::UInt(self.readonly_buffer_count),
                ),
                (
                    "readonly_buffer_empty_stack_count",
                    DetailValue::UInt(self.readonly_buffer_empty_stack_count),
                ),
                (
                    "readonly_buffer_invalid_stack_count",
                    DetailValue::UInt(self.readonly_buffer_invalid_stack_count),
                ),
                (
                    "requires_external_buffer_context",
                    DetailValue::Bool(requires_external_buffer_context),
                ),
                (
                    "analysis_incomplete",
                    DetailValue::Bool(analysis_incomplete),
                ),
            ],
        });
    }

    fn pop_value_operand_preserving_mark(&mut self) -> Option<StackValue> {
        match self.stack.last() {
            Some(StackValue::Mark) => None,
            _ => self.pop_stack_value(),
        }
    }

    fn discard_to_mark(&mut self) {
        while let Some(value) = self.pop_stack_value() {
            if matches!(value, StackValue::Mark) {
                break;
            }
        }
    }

    fn pop_to_mark(&mut self) -> Vec<StackValue> {
        let count = self
            .stack
            .iter()
            .rev()
            .take_while(|v| !matches!(v, StackValue::Mark))
            .count();
        if !self.can_reserve_tracked_bytes(
            count.saturating_mul(size_of::<StackValue>()),
            "marked_operands",
        ) {
            self.discard_to_mark();
            return Vec::new();
        }
        let mut values = Vec::with_capacity(count);
        while let Some(item) = self.pop_stack_value() {
            if matches!(item, StackValue::Mark) {
                break;
            }
            values.push(item);
        }
        values.reverse();
        values
    }

    fn duplicate_top_stack_value(&mut self) {
        if self.stack.len() >= MAX_TRACKED_STACK_VALUES {
            self.push_stack_value(StackValue::Other);
            return;
        }
        if !self.share_top_dictionaries(None, "dup_tracked_dict") {
            self.push_stack_value(StackValue::Other);
            return;
        }
        let Some(value) = self.stack.last() else {
            return;
        };
        let cost = if matches!(value, StackValue::Tuple(_)) {
            0
        } else {
            Self::stack_value_state_cost(value)
        };
        if self.can_reserve_tracked_bytes(cost, "dup") {
            let copy = self.stack.last().unwrap().clone();
            self.push_stack_value_with_tracked_cost(copy, cost, "dup");
        } else {
            self.push_stack_value(StackValue::Other);
        }
    }

    // All aliases follow one cell. Move the contents only when a public
    // slot is rebound while the previous dictionary is still referenced.
    fn detach_shared_dictionary(&mut self, index: i64) -> bool {
        let Some(StackValue::TrackedDict {
            memo_index: Some(id),
            ..
        }) = self.memo.get(&index)
        else {
            return true;
        };
        if id.load(Ordering::Relaxed) != index || Arc::strong_count(id) == 1 {
            return true;
        }
        let id = id.clone();
        let private = self.allocate_internal_memo_index();
        if !self.can_insert_tracked_memo_value(private) {
            return false;
        }
        id.store(private, Ordering::Relaxed);
        let dict = self.memo.insert(index, StackValue::Other).unwrap();
        self.memo.insert(private, dict);
        self.private_slots += 1;
        true
    }

    // Lists and private dictionaries can refer to each other. Trace both
    // together from the stack and public memo to preserve aliases and reclaim cycles.
    fn collect_containers(&mut self) -> usize {
        let mut lists = vec![false; self.lists.len()];
        let mut pending: Vec<_> = self
            .stack
            .iter()
            .chain(self.memo.iter().filter_map(|(i, v)| (*i >= 0).then_some(v)))
            .chain(self.bound_receivers.values())
            .chain(self.instance_state.values())
            .collect();
        let mut live = HashSet::new();
        let mut seen_tuples = HashSet::new();
        let mut visited = 0;
        while let Some(value) = pending.pop() {
            if visited % 1024 == 0 && Instant::now() >= self.deadline {
                // Never reclaim from a partial trace.
                self.record_limit(LimitError::Timeout);
                return visited;
            }
            visited += 1;
            match value {
                StackValue::CallIterator {
                    callable: IteratorCallback::ListSource { id, .. },
                    ..
                }
                | StackValue::CallIteratorTuple {
                    callable: IteratorCallback::ListSource { id, .. },
                    ..
                }
                | StackValue::List { id, .. }
                    if !lists[*id] =>
                {
                    lists[*id] = true;
                    pending.extend(&self.lists[*id].items);
                }
                StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    memo_index,
                    ..
                } => {
                    if let Some(id) = memo_index {
                        let index = id.load(Ordering::Relaxed);
                        if index < 0 && live.insert(index) {
                            pending.extend(self.memo.get(&index));
                        }
                    }
                    pending.extend(entries.iter().map(|(_, v)| v));
                    pending.extend(unknown_key_values);
                }
                StackValue::Tuple(items) if seen_tuples.insert(items.as_ptr()) => {
                    pending.extend(items.iter())
                }
                StackValue::MappingWrapper {
                    mappings: items, ..
                } => pending.extend(items),
                _ => {}
            }
        }
        self.memo.retain(|i, v| {
            if *i >= 0 || live.contains(i) {
                return true;
            }
            self.tracked_state_bytes -= Self::stack_value_state_cost(v);
            self.private_slots -= 1;
            false
        });
        self.private_allocations = 0;
        self.free_lists.clear();
        for (id, reachable) in lists.into_iter().enumerate() {
            if !reachable {
                self.invalidate_list(id);
                self.free_lists.push(id);
            }
        }
        self.list_allocations = 0;
        visited
    }

    fn share_top_dictionaries(&mut self, public: Option<i64>, reason: &'static str) -> bool {
        let Some(value) = self.stack.last_mut() else {
            return true;
        };
        let mut value = std::mem::replace(value, StackValue::Other);
        let retained = self.tracked_stack_bytes - self.tracked_stack_value_bytes.last().unwrap().0;
        let before = self.next_internal_memo_index;
        let ok = self
            .share_dictionaries(&mut value, public, retained, reason)
            .is_some();
        if before != self.next_internal_memo_index {
            self.replace_top_stack_value(value);
        } else {
            *self.stack.last_mut().unwrap() = value;
        }
        ok
    }

    fn share_dictionaries(
        &mut self,
        value: &mut StackValue,
        public: Option<i64>,
        retained: usize,
        reason: &'static str,
    ) -> Option<()> {
        match value {
            StackValue::Tuple(items) => {
                if let Some(items) = Arc::get_mut(items) {
                    for item in items {
                        self.share_dictionaries(item, None, retained, reason)?;
                    }
                }
            }
            StackValue::MappingWrapper {
                mappings: items, ..
            } => {
                for item in items {
                    self.share_dictionaries(item, None, retained, reason)?;
                }
            }
            StackValue::TrackedDict {
                memo_index: None,
                entries,
                unknown_key_values,
                ..
            } => {
                for item in entries.iter_mut().map(|(_, v)| v).chain(unknown_key_values) {
                    self.share_dictionaries(item, None, retained, reason)?;
                }
                if public.is_none() {
                    let index = self.allocate_internal_memo_index();
                    let projected = self.projected_memo_state_bytes(
                        index,
                        Self::stack_value_state_cost(value),
                        retained,
                        reason,
                    )?;
                    let dict =
                        Self::set_memo_index(std::mem::replace(value, StackValue::Other), index);
                    *value = Self::memo_value_for_stack(index, &dict, false);
                    self.tracked_state_bytes = projected;
                    self.memo.insert(index, dict);
                    self.private_slots += 1;
                }
            }
            StackValue::TrackedDict {
                memo_index: Some(id),
                ..
            } if id.load(Ordering::Relaxed) < 0 && public.is_some() => {
                let dict = self.memo.remove(&id.load(Ordering::Relaxed))?;
                self.private_slots -= 1;
                self.tracked_state_bytes -= Self::stack_value_state_cost(&dict);
                id.store(public?, Ordering::Relaxed);
                *value = dict;
            }
            _ => {}
        }
        Some(())
    }

    fn allocate_internal_memo_index(&mut self) -> i64 {
        let index = self.next_internal_memo_index;
        self.next_internal_memo_index -= 1;
        self.private_allocations += 1;
        index
    }

    fn record_unknown_memo_index(&mut self) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: "Cannot determine or represent pickle memo index".to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("unknown_memo_index"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        });
    }

    // Borrow valid text for comparisons. Lossy decoding is itself an allocation.
    fn tracked_text<'b>(&mut self, value: &'b StackValue, retained: usize) -> Option<Cow<'b, str>>
    where
        'a: 'b,
    {
        if let StackValue::TextSpan { start, end, .. } = value {
            let bytes = self.payload.get(*start..*end)?;
            if let Ok(text) = std::str::from_utf8(bytes) {
                return Some(Cow::Borrowed(text));
            }
            let len =
                crate::stack::stack_value_string_len(value, self.payload, MAX_TRACKED_STATE_BYTES)?;
            if !self.can_reserve_tracked_bytes(retained.saturating_add(len), "decoded_text") {
                return None;
            }
            let mut text = String::with_capacity(len);
            for chunk in bytes.utf8_chunks() {
                text.push_str(chunk.valid());
                if !chunk.invalid().is_empty() {
                    text.push(char::REPLACEMENT_CHARACTER);
                }
            }
            return Some(Cow::Owned(text));
        }
        crate::stack::stack_value_text(value, self.payload)
    }

    fn tracked_string(&mut self, value: &StackValue) -> Option<String> {
        let text = self.tracked_text(value, 0)?;
        self.can_reserve_tracked_bytes(text.len(), "reducer_text")
            .then(|| text.into_owned())
    }

    fn incomplete_dispatch(&mut self, reason: &'static str) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: reason.into(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("incomplete_dispatch"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        });
    }

    // The constructor site distinguishes instances, while the global reference
    // retains its original byte offset for invocation attribution.
    fn instance_identity(value: &StackValue) -> Option<(usize, &GlobalRef)> {
        match value {
            StackValue::Constructed {
                reference,
                instance_id,
                ..
            }
            | StackValue::MappingWrapper {
                reference,
                instance_id,
                ..
            } => Some((*instance_id, reference)),
            _ => None,
        }
    }

    fn instance_namespace(&mut self, id: usize) -> Option<StackValue> {
        if !self.instance_state.contains_key(&id) {
            let mut dict = self.dict_constructor_result(&[])?;
            self.share_dictionaries(&mut dict, None, self.tracked_stack_bytes, "instance_state")?;
            let cost = 2 * size_of::<StackValue>();
            if !self.can_reserve_tracked_bytes(cost, "instance_state") {
                return None;
            }
            self.tracked_state_bytes += cost;
            self.instance_state.insert(id, dict);
        }
        self.instance_state.get(&id).cloned()
    }

    fn install_instance_methods(&mut self, instance: usize, state: &StackValue) {
        // Ordinary BUILD copies state. Assigning __dict__ in slot state
        // instead installs the dictionary itself. Keep its shared identity
        // so later lookups via object.__getstate__ cannot use stale methods.
        // partial.__setstate__ restores (func, args, keywords, namespace).
        // Only the last field is instance state, and it is installed by reference.
        if let StackValue::Tuple(items) = state {
            if items.len() == 4
                && self
                    .stack
                    .last()
                    .and_then(Self::instance_identity)
                    .is_some_and(|(_, r)| {
                        matches!(r.module.as_str(), "functools" | "_functools")
                            && r.name == "partial"
                    })
            {
                match &items[3] {
                    StackValue::Primitive {
                        type_name: "NoneType",
                        ..
                    } if !self.instance_state.contains_key(&instance) => return,
                    dict @ StackValue::TrackedDict { .. }
                        if Self::tracked_dict_memo_index(dict).is_some() =>
                    {
                        if self.instance_namespace(instance).is_some() {
                            self.instance_state.insert(instance, dict.clone());
                        }
                        return;
                    }
                    _ => {} // Preserve unresolved coverage for unfamiliar state.
                }
            }
        }
        // These tuples are custom __setstate__ arguments, not dictionary
        // updates. Retain ordinary hook analysis and mark the resulting
        // namespace unknown in case later operations depend on its methods.
        let custom_state = matches!(state, StackValue::Tuple(items)
        if self.stack.last().and_then(Self::instance_identity).is_some_and(|(_, r)| matches!(
            (r.module.as_str(), r.name.as_str(), items.len()),
            ("random", "Random", 3)
                | ("numpy", "dtype", 8)
                | ("numpy.core.multiarray" | "numpy._core.multiarray", "_reconstruct", 5)
        )));
        if custom_state || matches!(state, StackValue::Text { .. } | StackValue::TextSpan { .. }) {
            if let Some(index) = self
                .instance_namespace(instance)
                .as_ref()
                .and_then(Self::tracked_dict_memo_index)
            {
                self.mark_tracked_dict_unknown_key_values_overflowed(index);
            }
            return;
        }
        let parts = match state {
            StackValue::Tuple(items) if items.len() == 2 => &items[..],
            _ => std::slice::from_ref(state),
        };
        for (part_no, part) in parts.iter().enumerate() {
            if matches!(
                part,
                StackValue::Primitive {
                    type_name: "NoneType",
                    ..
                }
            ) {
                continue;
            }
            let Some(state) = self.instance_namespace(instance) else {
                return;
            };
            let Some(index) = Self::tracked_dict_memo_index(&state) else {
                return;
            };
            if part_no == 1 {
                if let Some((entries, unknown, overflow)) = self.tracked_dict_snapshot(part, false)
                {
                    if let Some(n) = entries
                        .iter()
                        .position(|(k, _)| matches!(k,DictKey::Text(t) if t.as_ref()=="__dict__"))
                    {
                        let mut dict = entries[n].1.clone();
                        if unknown.is_empty()
                            && !overflow
                            && matches!(dict, StackValue::TrackedDict { .. })
                            && self
                                .share_dictionaries(
                                    &mut dict,
                                    None,
                                    self.tracked_stack_bytes,
                                    "slot_state",
                                )
                                .is_some()
                        {
                            let Some(slot) = Self::tracked_dict_memo_index(&dict) else {
                                return;
                            };
                            self.instance_state.insert(instance, dict);
                            for (key, v) in entries.into_iter().skip(n + 1) {
                                self.write_tracked_dict_entry(
                                    TrackedDictTarget::Memo(slot),
                                    Some(key),
                                    Cow::Owned(v),
                                );
                            }
                        } else {
                            self.mark_tracked_dict_unknown_key_values_overflowed(index);
                        }
                        continue;
                    }
                }
            }
            self.record_tracked_dict_update_mutation(index, part);
        }
    }

    fn installed_method(&self, id: usize, method: &str) -> Option<Option<&GlobalRef>> {
        let state = self.instance_state.get(&id)?;
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } = self.resolve_tracked_dict_alias(state)
        else {
            return Some(None);
        };
        let found = entries
            .iter()
            .find(|(k, _)| matches!(k,DictKey::Text(k) if k.as_ref()==method));
        if *unknown_key_values_overflowed
            || unknown_key_values.iter().any(|value| {
                found.is_some()
                    || !matches!(
                        value,
                        StackValue::Primitive { .. }
                            | StackValue::Text { .. }
                            | StackValue::TextSpan { .. }
                            | StackValue::Bytes { .. }
                    )
            })
        {
            return Some(None);
        }
        let (_, v) = found?;
        Some(match v {
            StackValue::Global(r) if !r.dynamic_call => Some(r),
            _ => None,
        })
    }

    fn unresolved_instance_method(&mut self, op: &str, position: usize) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: format!("Could not resolve installed method invoked by {op}"),
            severity: "info",
            location: Some(format!("{} (pos {})", self.source, position)),
            code: Some("unresolved_instance_method"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        });
    }

    fn invoke_instance_method(
        &mut self,
        op: &'static str,
        position: usize,
        operands: &[StackValue],
    ) -> bool {
        let Some((id, class)) = self.stack.last().and_then(Self::instance_identity) else {
            return false;
        };
        let get = |method| self.installed_method(id, method);
        // C tries extend even for APPEND. Python uses append there and can
        // call extend([]) on empty APPENDS. Neither invokes append on an
        // empty batch. UserList's inherited extend bypasses instance append.
        let (batch, item) = match op {
            "APPEND" => (get("extend"), get("append")),
            "APPENDS" if get("extend").is_some() => (get("extend"), None),
            "APPENDS" if class.module == "collections" && class.name == "UserList" => return false,
            "APPENDS" => (None, get("append")),
            "ADDITEMS" => (None, get("add")),
            "BUILD" => (None, get("__setstate__")),
            _ => return false,
        };
        if item.is_none() && batch.is_none() {
            // These classes have no collection hook to account for a
            // successful dispatch after an opaque state assignment.
            if !operands.is_empty()
                && op != "BUILD"
                && matches!(
                    (class.module.as_str(), class.name.as_str()),
                    ("types", "SimpleNamespace") | ("collections", "ChainMap")
                )
            {
                self.unresolved_instance_method(op, position);
            }
            return false;
        }
        let (batch, item) = (batch.map(|r| r.cloned()), item.map(|r| r.cloned()));
        if let Some(target) = batch {
            // extend receives one new list, never the first item as receiver.
            let batch = StackValue::Primitive {
                type_name: "list",
                repr: "[...]".into(),
            };
            self.invoke_installed(target.as_ref(), op, position, &batch);
        }
        if let Some(target) = item {
            if target.is_none() && !operands.is_empty() {
                self.unresolved_instance_method(op, position);
                return true;
            }
            for (index, arg) in operands.iter().enumerate() {
                if index > 0 && Instant::now() > self.deadline {
                    self.unresolved_instance_method(op, position);
                    break;
                }
                self.invoke_installed(target.as_ref(), op, position, arg);
            }
        }
        true
    }

    fn invoke_installed(
        &mut self,
        reference: Option<&GlobalRef>,
        op: &'static str,
        position: usize,
        arg: &StackValue,
    ) {
        let Some(reference) = reference else {
            self.unresolved_instance_method(op, position);
            return;
        };
        let mut invocation = Self::callable_invocation(reference.clone(), op, position, Some(1));
        if !self.can_reserve_tracked_bytes(Self::stack_value_state_cost(arg), "instance_argument") {
            return;
        }
        invocation.args = Arc::from([arg.clone()]);
        self.report_invocation(&invocation, op, position);
        self.apply_discarded_list_call(reference, arg);
        for call in self.global_call_effects(reference, &invocation.args, op, position) {
            self.report_invocation(&call, op, position);
        }
    }

    // Implicit calls do not go through REDUCE's result simulation. Model
    // unary list writes even when their return value is discarded.
    fn apply_discarded_list_call(&mut self, reference: &GlobalRef, receiver: &StackValue) {
        if !matches!(receiver, StackValue::List { .. }) {
            return;
        }
        let name = match reference.module.as_str() {
            "builtins" | "__builtin__" | "heapq" | "_heapq" => reference.name.as_str(),
            "collections.abc" | "_collections_abc" | "collections" => {
                let Some(name) = Self::mutable_sequence_method(&reference.name) else {
                    return;
                };
                name
            }
            _ => return,
        };
        if matches!(
            name,
            "list.reverse"
                | "list.sort"
                | "list.clear"
                | "list.pop"
                | "list.__init__"
                | "heapify"
                | "_heapify_max"
                | "heapify_max"
        ) {
            self.list_call(name, receiver, &[]);
        }
    }

    fn mutable_sequence_method(name: &str) -> Option<&'static str> {
        match name.strip_prefix("MutableSequence.")? {
            "append" => Some("list.append"),
            "extend" => Some("list.extend"),
            "clear" => Some("list.clear"),
            "pop" => Some("list.pop"),
            "reverse" => Some("list.reverse"),
            "remove" => Some("list.remove"),
            "__iadd__" => Some("list.__iadd__"),
            _ => None,
        }
    }

    fn empty_build_state(&self, value: &StackValue) -> bool {
        let empty = |value: &StackValue| match self.resolve_tracked_dict_alias(value) {
            StackValue::Primitive {
                type_name: "NoneType",
                ..
            } => true,
            StackValue::TrackedDict {
                entries,
                unknown_key_values,
                unknown_key_values_overflowed,
                ..
            } => {
                entries.is_empty()
                    && unknown_key_values.is_empty()
                    && !unknown_key_values_overflowed
            }
            _ => false,
        };
        match value {
            StackValue::Tuple(items) if items.len() == 2 => items.iter().all(empty),
            _ => empty(value),
        }
    }

    fn new_list(&mut self, items: Vec<StackValue>) -> StackValue {
        let cost = std::mem::size_of::<TrackedList>();
        let id = if let Some(id) = self.free_lists.pop() {
            self.lists[id].len = Some(0);
            id
        } else {
            if !self.can_reserve_tracked_bytes(cost, "list") {
                return StackValue::Other;
            }
            self.tracked_state_bytes += cost;
            let id = self.lists.len();
            self.lists.push(TrackedList {
                items: Vec::new(),
                len: Some(0),
            });
            id
        };
        self.list_allocations += cost;
        for item in items {
            self.append_list(id, item);
        }
        StackValue::List {
            id,
            memo_read: false,
        }
    }

    fn list_item_cost(item: &StackValue) -> usize {
        std::mem::size_of::<StackValue>() + Self::stack_value_state_cost(item)
    }

    fn append_list(&mut self, id: usize, mut item: StackValue) {
        let list = &mut self.lists[id];
        let Some(len) = list.len else {
            return;
        };
        list.len = len.checked_add(1);
        // Retain a contiguous prefix. Large data lists only need their occupancy
        // until a call actually requests an element outside that prefix.
        if len != list.items.len() || len >= crate::stack::MAX_TRACKED_TUPLE_ITEMS {
            return;
        }
        let cost = Self::list_item_cost(&item);
        // Optional elements must leave room for later mandatory dispatch state.
        if self.tracked_state_bytes + self.tracked_stack_bytes + cost <= MAX_TRACKED_STATE_BYTES / 2
        {
            if self
                .share_dictionaries(&mut item, None, self.tracked_stack_bytes, "list_item")
                .is_none()
            {
                return;
            }
            let cost = Self::list_item_cost(&item);
            self.list_allocations += cost;
            self.lists[id].items.reserve_exact(1);
            self.tracked_state_bytes += cost;
            self.lists[id].items.push(item);
        }
    }

    fn invalidate_list(&mut self, id: usize) {
        let list = &mut self.lists[id];
        self.tracked_state_bytes -= list.items.iter().map(Self::list_item_cost).sum::<usize>();
        list.items = Vec::new();
        list.len = None;
    }

    fn set_list_item(&mut self, id: usize, key: &StackValue, value: &StackValue) {
        let list = &self.lists[id];
        let Some(index) = list.len.and_then(|len| {
            Self::sequence_index(key).and_then(|index| Self::tuple_index(index, len))
        }) else {
            self.invalidate_list(id);
            return;
        };
        if let Some(old) = list.items.get(index) {
            let old_cost = Self::list_item_cost(old);
            let cost = Self::list_item_cost(value);
            if cost <= old_cost
                || self.tracked_state_bytes + self.tracked_stack_bytes - old_cost + cost
                    <= MAX_TRACKED_STATE_BYTES / 2
            {
                // As on APPEND, later selections of a dictionary must
                // observe mutations made through earlier selections.
                let mut item = value.clone();
                if self
                    .share_dictionaries(&mut item, None, self.tracked_stack_bytes, "list_item")
                    .is_none()
                {
                    self.invalidate_list(id);
                    return;
                }
                let cost = Self::list_item_cost(&item);
                self.list_allocations += cost;
                self.tracked_state_bytes = self.tracked_state_bytes - old_cost + cost;
                self.lists[id].items[index] = item;
            } else {
                let len = list.len;
                self.invalidate_list(id);
                self.lists[id].len = len;
            }
        }
    }

    fn extend_list(&mut self, id: usize, input: &StackValue) {
        let (items, len) = match input {
            StackValue::List { id, memo_read } => {
                let list = &self.lists[*id];
                (
                    list.items
                        .iter()
                        .map(|v| Self::memo_read_stack_value(v, *memo_read))
                        .collect(),
                    list.len,
                )
            }
            StackValue::Tuple(items) => (items.to_vec(), Some(items.len())),
            StackValue::UntrackedTuple(len) => (Vec::new(), Some(*len)),
            StackValue::Text { value, .. } => (Vec::new(), Some(value.chars().count())),
            StackValue::Bytes { start, end } => (Vec::new(), Some(end - start)),
            StackValue::TextSpan { start, end, .. } if start == end => (Vec::new(), Some(0)),
            _ => (Vec::new(), None),
        };
        let total = self.lists[id]
            .len
            .zip(len)
            .and_then(|(a, b)| a.checked_add(b));
        for item in items {
            self.append_list(id, item);
        }
        self.lists[id].len = total;
    }

    fn list_call(
        &mut self,
        name: &str,
        receiver: &StackValue,
        args: &[StackValue],
    ) -> Option<StackValue> {
        let StackValue::List { id, memo_read } = *receiver else {
            return None;
        };
        match (name, args) {
            ("getitem" | "__getitem__" | "list.__getitem__" | "list.pop", [_])
            | ("list.pop", []) => {
                let list = &mut self.lists[id];
                let index = list.len.and_then(|len| match args.first() {
                    Some(key) => {
                        Self::sequence_index(key).and_then(|index| Self::tuple_index(index, len))
                    }
                    None => len.checked_sub(1),
                });
                if let Some(index) = index.filter(|index| *index < list.items.len()) {
                    let result = Self::memo_read_stack_value(&list.items[index], memo_read);
                    if name == "list.pop" {
                        self.tracked_state_bytes -= Self::list_item_cost(&list.items.remove(index));
                        list.items.shrink_to_fit();
                        list.len = list.len.map(|len| len - 1);
                    }
                    return Some(result);
                }
                if name == "list.pop" {
                    self.invalidate_list(id);
                }
                self.incomplete_dispatch("Cannot resolve pickle list selection");
                return Some(StackValue::Other);
            }
            ("list" | "list.copy" | "copy", []) | ("list.__add__" | "add" | "concat", [_]) => {
                let result = self.new_list(Vec::new());
                if let StackValue::List { id, .. } = result {
                    self.extend_list(id, receiver);
                    if let Some(other) = args.first() {
                        self.extend_list(id, other);
                    }
                }
                return Some(result);
            }
            ("tuple", []) => {
                let list = &self.lists[id];
                if list.len == Some(list.items.len()) {
                    let items = list
                        .items
                        .iter()
                        .map(|item| Self::memo_read_stack_value(item, memo_read))
                        .collect();
                    return Some(self.tracked_tuple(items));
                }
                if let Some(len) = list.len {
                    return Some(StackValue::UntrackedTuple(len));
                }
                self.incomplete_dispatch("Cannot resolve pickle sequence conversion");
            }
            ("list.append", [value]) => self.append_list(id, value.clone()),
            ("setitem" | "__setitem__" | "list.__setitem__", [key, value]) => {
                self.set_list_item(id, key, value)
            }
            ("list.clear" | "list.__init__", []) => {
                self.invalidate_list(id);
                self.lists[id].len = Some(0);
            }
            ("list.__init__", [input]) => {
                self.invalidate_list(id);
                self.lists[id].len = Some(0);
                self.extend_list(id, input);
            }
            ("iadd" | "iconcat" | "list.__iadd__" | "list.extend", [input]) => {
                self.extend_list(id, input);
                if name != "list.extend" {
                    return Some(receiver.clone());
                }
            }
            ("list.reverse", []) if self.lists[id].len == Some(self.lists[id].items.len()) => {
                self.lists[id].items.reverse()
            }
            ("_siftdown" | "_siftdown_max", [start, end]) => {
                // heapq walks parents, not the whole list. Model the ordinary
                // integer case exactly. Custom comparisons must not leave
                // stale indices visible through aliases.
                let sift = |items: &mut [StackValue]| -> Option<()> {
                    let start = usize::try_from(Self::stack_value_integer(start)?).ok()?;
                    let mut index = usize::try_from(Self::stack_value_integer(end)?).ok()?;
                    let value = Self::stack_value_integer(items.get(index)?)?;
                    while index > start {
                        let parent = (index - 1) / 2;
                        let other = Self::stack_value_integer(items.get(parent)?)?;
                        if (name == "_siftdown" && value >= other)
                            || (name == "_siftdown_max" && value <= other)
                        {
                            break;
                        }
                        items.swap(index, parent);
                        index = parent;
                    }
                    Some(())
                };
                let list = &mut self.lists[id];
                if list.len != Some(list.items.len()) || sift(&mut list.items).is_none() {
                    self.invalidate_list(id);
                }
            }
            ("heappush" | "heappush_max", [item]) if self.lists[id].len == Some(0) => {
                self.append_list(id, item.clone())
            }
            (
                "_siftdown" | "_siftup" | "_siftdown_max" | "_siftup_max" | "list.sort"
                | "list.reverse" | "heapify" | "heapify_max" | "_heapify_max" | "heappush"
                | "heappush_max" | "heappop" | "heappop_max" | "_heappop_max" | "heapreplace"
                | "heapreplace_max" | "_heapreplace_max" | "heappushpop" | "heappushpop_max",
                _,
            ) => {
                let len = self.lists[id].len;
                let pop = matches!(name, "heappop" | "heappop_max" | "_heappop_max");
                let replace =
                    matches!(name, "heapreplace" | "heapreplace_max" | "_heapreplace_max");
                let result = if pop || replace {
                    self.lists[id]
                        .items
                        .first()
                        .map(|v| Self::memo_read_stack_value(v, memo_read))
                } else {
                    None
                };
                self.invalidate_list(id);
                self.lists[id].len = match name {
                    "heappush" | "heappush_max" => len.and_then(|n| n.checked_add(1)),
                    _ if pop => len.and_then(|n| n.checked_sub(1)),
                    _ => len,
                };
                if replace && len == Some(1) && args.len() == 1 {
                    self.lists[id].len = Some(0);
                    self.append_list(id, args[0].clone());
                }
                if (pop || replace || name.starts_with("heappushpop")) && result.is_none() {
                    self.incomplete_dispatch("Cannot resolve pickle heap selection");
                }
                return result;
            }
            ("mul" | "list.__mul__" | "list.__rmul__", [count]) => {
                if self.lists[id].len == Some(0)
                    || Self::stack_value_integer(count).is_some_and(|n| n <= 0)
                {
                    return Some(self.new_list(Vec::new()));
                }
                if Self::stack_value_integer(count) == Some(1) {
                    return self.list_call("list.copy", receiver, &[]);
                }
                self.incomplete_dispatch("Cannot resolve pickle sequence repetition");
            }
            ("imul" | "list.__imul__", [count])
                if self.lists[id].len == Some(0) || Self::stack_value_integer(count) == Some(1) =>
            {
                return Some(receiver.clone())
            }
            ("imul" | "list.__imul__", [count]) => {
                self.invalidate_list(id);
                if Self::stack_value_integer(count).is_some_and(|n| n <= 0) {
                    self.lists[id].len = Some(0);
                }
                return Some(receiver.clone());
            }
            (
                "insort" | "insort_left" | "insort_right" | "list.insert" | "list.remove"
                | "list.__delitem__" | "delitem" | "__delitem__",
                _,
            ) => self.invalidate_list(id),
            _ => {}
        }
        None
    }

    fn apply_list_setitem(
        &mut self,
        id: usize,
        key: &StackValue,
        value: &StackValue,
        op: &'static str,
        position: usize,
    ) {
        if Self::is_constructed_builtin(key, "slice") {
            if let Some(cb) = Self::call_iterator_callable_ref(value) {
                for invocation in self.iterator_invocations(cb, "list", op, position) {
                    self.report_invocation(&invocation, op, position);
                }
            }
        }
        self.set_list_item(id, key, value);
    }

    fn write_bytearray(
        target: Option<&StackValue>,
        key: Option<&StackValue>,
        value: Option<&StackValue>,
    ) -> bool {
        let Some(StackValue::ByteArray(data, _)) = target else {
            return false;
        };
        let Ok(mut state) = data.lock() else {
            return true;
        };
        if let Some(bytes) = state.as_mut() {
            let index = key
                .and_then(Self::sequence_index)
                .and_then(|n| Self::tuple_index(n, bytes.len()));
            let value = value
                .and_then(Self::sequence_index)
                .and_then(|n| u8::try_from(n).ok());
            if let (Some(i), Some(v)) = (index, value) {
                bytes[i] = v;
            } else {
                *state = None;
            }
        }
        true
    }

    fn apply_setitem(&mut self, position: usize) {
        let value = self.pop_value_operand_preserving_mark();
        let key = self.pop_value_operand_preserving_mark();
        if Self::write_bytearray(self.stack.last(), key.as_ref(), value.as_ref()) {
            return;
        }
        if let (Some(&StackValue::List { id, .. }), Some(key), Some(value)) =
            (self.stack.last(), key.as_ref(), value.as_ref())
        {
            self.apply_list_setitem(id, key, value, "SETITEM", position);
        } else if let Some(value) = value {
            self.write_stack_dict_entry(key.as_ref(), value);
        }
    }

    fn apply_setitems(&mut self, values: Vec<StackValue>, position: usize) {
        // Repeated memo reads alias an immutable tuple. Keep its full charge
        // on the last operand that owns it. Inserts are charged separately.
        let mut seen = HashSet::new();
        let charges: Vec<_> = values
            .iter()
            .rev()
            .map(|v| {
                if let StackValue::Tuple(items) = v {
                    if !seen.insert(items.as_ptr()) {
                        return 0;
                    }
                }
                Self::stack_value_state_cost(v)
            })
            .collect();
        let mut remaining = charges.iter().sum::<usize>();
        let mut charges = charges.into_iter().rev();
        let mut values = values.into_iter();
        while let (Some(key), Some(value)) = (values.next(), values.next()) {
            if self.dict_work > MAX_DICT_WORK {
                break;
            }
            remaining -= charges.next().unwrap() + charges.next().unwrap();
            self.tracked_state_bytes += remaining;
            if let Some(&StackValue::List { id, .. }) = self.stack.last() {
                self.apply_list_setitem(id, &key, &value, "SETITEMS", position);
            } else if !Self::write_bytearray(self.stack.last(), Some(&key), Some(&value)) {
                self.write_stack_dict_entry(Some(&key), value);
            }
            self.tracked_state_bytes -= remaining;
        }
    }

    fn set_maps(&mut self, id: usize, mut values: Vec<StackValue>) -> Option<()> {
        let dict = self.instance_namespace(id)?;
        let index = Self::tracked_dict_memo_index(&dict)?;
        if values.is_empty() {
            values.push(self.dict_constructor_result(&[])?);
        }
        let list = self.new_list(values);
        self.write_tracked_dict_entry(
            TrackedDictTarget::Memo(index),
            Some(DictKey::Text("maps".into())),
            Cow::Owned(list),
        );
        Some(())
    }

    fn backing_maps(&self, id: usize, class: &str) -> Option<&StackValue> {
        let state = self.instance_state.get(&id)?;
        let StackValue::TrackedDict { entries, .. } = self.resolve_tracked_dict_alias(state) else {
            return None;
        };
        let attr = if class == "ChainMap" { "maps" } else { "data" };
        entries
            .iter()
            .find(|(k, _)| matches!(k,DictKey::Text(k) if k.as_ref()==attr))
            .map(|(_, v)| v)
    }

    fn store_bound_receiver(&mut self, id: usize, mut maps: StackValue) {
        if self
            .share_dictionaries(&mut maps, None, self.tracked_stack_bytes, "bound_receivers")
            .is_none()
        {
            return;
        }
        let cost =
            |maps: &StackValue| 2 * size_of::<StackValue>() + Self::stack_value_state_cost(maps);
        if self.can_reserve_tracked_bytes(cost(&maps), "bound_receivers") {
            self.tracked_state_bytes += cost(&maps);
            if let Some(old) = self.bound_receivers.insert(id, maps) {
                self.tracked_state_bytes -= cost(&old);
            }
        }
    }

    fn maps<'b>(&'b self, target: &'b StackValue) -> Option<&'b [StackValue]> {
        let (id, r) = Self::instance_identity(target)?;
        if r.module == "collections" && r.name == "defaultdict" {
            // Entries shadow the default factory. A reinitializer replaces
            // the factory for all aliases without clearing existing entries.
            if let Some(StackValue::Tuple(maps)) = self.bound_receivers.get(&id) {
                return Some(maps);
            }
            return match target {
                StackValue::MappingWrapper { mappings, .. } => Some(mappings),
                _ => None,
            };
        }
        if r.module != "collections" || !matches!(r.name.as_str(), "ChainMap" | "UserDict") {
            return None;
        }
        if let Some(maps) = self.backing_maps(id, &r.name) {
            return Some(match maps {
                StackValue::List { id, .. } => {
                    let list = &self.lists[*id];
                    // Keep evidence from the prefix, but an omitted mapping
                    // can supply a value or invoke a default factory.
                    if list.len != Some(list.items.len()) {
                        self.partial_maps_used.set(true);
                    }
                    &list.items
                }
                StackValue::Tuple(items) => items,
                v => std::slice::from_ref(v),
            });
        }
        match target {
            StackValue::MappingWrapper { mappings, .. } if r.name == "ChainMap" => Some(mappings),
            _ => None,
        }
    }

    fn writable_mapping<'b>(&'b self, mut target: &'b StackValue) -> Option<&'b StackValue> {
        for _ in 0..MAX_MAPPING_TRAVERSAL_NODES {
            if let Some(maps) = self.maps(target) {
                target = maps.first()?;
            } else {
                return (!matches!(target, StackValue::MappingWrapper { .. })).then_some(target);
            }
        }
        None
    }

    // These Python methods use receiver attributes without checking the
    // receiver's class. Dispatch by the invoked method, even for namespaces
    // and objects with both "maps" and "data".
    fn unbound_mapping_setter(reference: &GlobalRef) -> Option<&'static str> {
        if reference.module != "collections" {
            return None;
        }
        match reference.name.trim_end_matches(".__call__") {
            "ChainMap.__setitem__" | "ChainMap.__delitem__" => Some("ChainMap"),
            "UserDict.__setitem__" | "UserDict.__delitem__" => Some("UserDict"),
            _ => None,
        }
    }

    fn mapping_write_target<'b>(
        &'b self,
        reference: &GlobalRef,
        target: &'b StackValue,
    ) -> Option<&'b StackValue> {
        let Some(class) = Self::unbound_mapping_setter(reference) else {
            return self.writable_mapping(target);
        };
        let (id, receiver) = Self::instance_identity(target)?;
        let Some(backing) = self.backing_maps(id, class) else {
            return if receiver.module == "collections" && receiver.name == class {
                self.writable_mapping(target)
            } else {
                None
            };
        };
        let dest = match (class, backing) {
            ("ChainMap", StackValue::List { id, .. }) => self.lists[*id].items.first()?,
            ("ChainMap", StackValue::Tuple(items)) => items.first()?,
            ("UserDict", data) => data,
            _ => return None,
        };
        self.writable_mapping(dest)
            .filter(|v| !matches!(v, StackValue::Other | StackValue::Constructed { .. }))
    }

    // dict and ChainMap.popitem remove the last insertion of the first map.
    // MutableMapping.popitem instead selects next(iter(receiver)); ChainMap
    // iterates its component dictionaries in reverse order.
    fn popitem_index(&self, target: &StackValue, first: bool) -> Option<usize> {
        let StackValue::TrackedDict { entries, .. } =
            self.resolve_tracked_dict_alias(self.writable_mapping(target)?)
        else {
            return None;
        };
        if !first {
            return entries.len().checked_sub(1);
        }
        let mut pending = vec![target];
        let mut remaining = MAX_MAPPING_TRAVERSAL_NODES;
        while let Some(v) = pending.pop() {
            if let Some(maps) = self.maps(v) {
                remaining = remaining.checked_sub(maps.len())?;
                pending.extend(maps);
            } else if let StackValue::TrackedDict {
                entries: rows,
                unknown_key_values,
                unknown_key_values_overflowed,
                ..
            } = self.resolve_tracked_dict_alias(v)
            {
                if !unknown_key_values.is_empty() || *unknown_key_values_overflowed {
                    return None;
                }
                if let Some((key, _)) = rows.first() {
                    return entries.iter().position(|(k, _)| k == key);
                }
            } else {
                return None;
            }
        }
        None
    }

    fn charge_dict_work(&mut self, amount: usize) -> bool {
        self.dict_work = self.dict_work.saturating_add(amount);
        if self.dict_work > MAX_DICT_WORK {
            self.status.mark_inconclusive_if_complete();
            return false;
        }
        true
    }

    fn charge_key(&mut self, key: &StackValue) -> bool {
        // Borrowed spans have zero tracked allocation cost, but validating
        // them as keys can still require scanning the entire original span.
        fn size(k: &StackValue) -> usize {
            match k {
                StackValue::TextSpan { start, end, .. } => end.saturating_sub(*start),
                StackValue::Text { value, .. } => value.len(),
                StackValue::Tuple(items) => items.iter().map(size).fold(0, usize::saturating_add),
                _ => 1,
            }
        }
        self.charge_dict_work(size(key))
    }

    fn write_stack_dict_entry(&mut self, key: Option<&StackValue>, mut value: StackValue) {
        if let Some(
            v @ StackValue::Constructed {
                defaultdict_without_factory: true,
                ..
            },
        ) = self.stack.last()
        {
            if self.maps(v).is_none() {
                self.reinitialize_defaultdict(&v.clone(), &[]);
            }
        }
        let Some(top) = self.stack.last() else {
            return;
        };
        let target = match top {
            StackValue::TrackedDict { .. } => TrackedDictTarget::Stack,
            _ if self.maps(top).is_some() => {
                let receiver = self.writable_mapping(top);
                if matches!(receiver, Some(StackValue::Global(_))) {
                    // check_live_write already examined this receiver.
                    return;
                }
                let Some(index) = receiver.and_then(Self::tracked_dict_memo_index) else {
                    self.unresolved_mapping();
                    return;
                };
                TrackedDictTarget::Memo(index)
            }
            _ => return,
        };
        if (Self::tracked_dict_memo_index(top).is_some()
            || matches!(target, TrackedDictTarget::Memo(_)))
            && self
                .share_dictionaries(&mut value, None, self.tracked_stack_bytes, "dict_value")
                .is_none()
        {
            return;
        }
        if key.is_some_and(|k| !self.charge_key(k)) {
            return;
        }
        let key_cost = key.map_or(0, Self::stack_value_state_cost);
        self.tracked_state_bytes += key_cost;
        let key = key.and_then(|k| DictKey::from_value(k, self.payload));
        self.write_tracked_dict_entry(target, key, Cow::Owned(value));
        self.tracked_state_bytes -= key_cost;
    }

    fn tracked_dict_from_pairs<'b>(
        &mut self,
        pairs: impl Iterator<Item = (&'b StackValue, &'b StackValue)>,
    ) -> StackValue {
        let mut dict = StackValue::TrackedDict {
            entries: Vec::new(),
            unknown_key_values: Vec::new(),
            unknown_key_values_overflowed: false,
            memo_index: None,
        };
        let mut cost = 0;
        for (key, value) in pairs {
            if !self.charge_key(key) {
                break;
            }
            let key = DictKey::from_value(key, self.payload);
            self.insert_dict_value(&mut dict, &mut cost, key, Cow::Borrowed(value));
        }
        dict
    }

    // Move the destination out while editing it. Its backing storage is included
    // in the local cost until the updated dictionary returns to the same slot.
    fn write_tracked_dict_entry(
        &mut self,
        target: TrackedDictTarget,
        key: Option<DictKey<'_>>,
        value: Cow<'_, StackValue>,
    ) {
        let memo_index = match target {
            TrackedDictTarget::Stack => match self.stack.last() {
                Some(StackValue::TrackedDict { memo_index, .. }) => {
                    memo_index.as_ref().map(|id| id.load(Ordering::Relaxed))
                }
                _ => return,
            },
            TrackedDictTarget::Memo(index) => Some(index),
        };
        let (mut dict, mut cost) = if let Some(index) = memo_index {
            let Some(dict @ StackValue::TrackedDict { .. }) = self.memo.get(&index) else {
                return;
            };
            let cost = Self::stack_value_state_cost(dict);
            if !self.charge_dict_work(cost.div_ceil(8 * size_of::<StackValue>())) {
                return;
            }
            self.tracked_state_bytes -= cost;
            (self.memo.remove(&index).unwrap(), cost)
        } else {
            // Unaliased stack slots already maintain the exact charge. A
            // batch of writes need not repeatedly walk all nested values.
            let cost = self.tracked_stack_value_bytes.last().unwrap().0;
            (self.pop_stack_value().unwrap(), cost)
        };
        self.insert_dict_value(&mut dict, &mut cost, key, value);
        if let Some(index) = memo_index {
            self.tracked_state_bytes += cost;
            self.memo.insert(index, dict);
        } else {
            self.push_stack_value_with_tracked_cost(dict, cost, "tracked_dict_entry");
        }
    }

    fn insert_dict_value(
        &mut self,
        dict: &mut StackValue,
        cost: &mut usize,
        key: Option<DictKey<'_>>,
        value: Cow<'_, StackValue>,
    ) {
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed: overflow,
            ..
        } = dict
        else {
            return;
        };
        // Meter compact entry visits separately from key byte processing.
        // A flat 50k-entry state dictionary saturates retention early.
        if !self.charge_dict_work(entries.len().div_ceil(8)) {
            *overflow = true;
            return;
        }
        let Some(key) = key else {
            let growth = if unknown_key_values.len() == unknown_key_values.capacity() {
                size_of::<StackValue>()
            } else {
                0
            };
            let projected = cost
                .saturating_add(growth)
                .saturating_add(Self::stack_value_state_cost_at_depth(&value, 1));
            if unknown_key_values.len() >= MAX_TRACKED_DICT_UNKNOWN_KEY_VALUES
                || !self.can_reserve_tracked_bytes(projected, "tracked_dict_unknown_key")
            {
                *overflow = true;
                return;
            }
            unknown_key_values.reserve_exact(1);
            let value = value.into_owned();
            *cost += growth + Self::stack_value_state_cost(&value);
            unknown_key_values.push(value);
            return;
        };
        let relevant = Self::tracked_dict_value_is_security_relevant(&value);

        let existing = entries.iter().position(|(k, _)| k == &key);
        if existing.is_none() && entries.len() >= MAX_TRACKED_DICT_ENTRIES {
            *overflow = true;
            // A dropped empty list still marks the mapping incomplete for
            // later lookup, including after an alias mutates the list.
            let passive_list = matches!(value.as_ref(),StackValue::List{id,..} if self.lists[*id].len==Some(self.lists[*id].items.len()) && !self.lists[*id].items.iter().any(Self::tracked_dict_value_is_security_relevant));
            if relevant && !passive_list {
                self.record_tracked_state_budget_exhausted(
                    "tracked_dict_entries",
                    MAX_TRACKED_DICT_ENTRIES + 1,
                );
            }
            return;
        }
        let growth = if existing.is_none() && entries.len() == entries.capacity() {
            size_of::<(DictKey, StackValue)>()
        } else {
            0
        };
        let repeated = |v: &StackValue| {
            Self::shared_dictionary_storage(v).is_some_and(|p| {
                entries.iter().enumerate().any(|(i, (_, item))| {
                    Some(i) != existing && Self::shared_dictionary_storage(item) == Some(p)
                })
            })
        };
        let shared = repeated(&value);
        let retained = match existing {
            Some(i) if repeated(&entries[i].1) => *cost,
            Some(i) => *cost - Self::stack_value_state_cost(&entries[i].1),
            None => cost
                .saturating_add(growth)
                .saturating_add(key.retained_bytes()),
        };
        let projected = retained.saturating_add(if shared {
            0
        } else {
            Self::stack_value_state_cost_at_depth(&value, 1)
        });
        if !self.can_reserve_tracked_bytes(projected, "tracked_dict_entry") {
            *overflow = true;
            return;
        }
        if let Some(i) = existing {
            drop(key);
            entries[i].1 = StackValue::Other;
            entries[i].1 = value.into_owned();
            *cost = retained
                + if shared {
                    0
                } else {
                    Self::stack_value_state_cost(&entries[i].1)
                };
        } else {
            entries.reserve_exact(1);
            let value = value.into_owned();
            *cost = retained
                + if shared {
                    0
                } else {
                    Self::stack_value_state_cost(&value)
                };
            entries.push((key.into_owned(), value));
        }
    }

    fn insert_tracked_dict_entry(
        entries: &mut Vec<(DictKey<'static>, StackValue)>,
        key: DictKey<'static>,
        value: StackValue,
    ) -> bool {
        if let Some((_, existing_value)) = entries
            .iter_mut()
            .find(|(existing_key, _)| existing_key == &key)
        {
            *existing_value = value;
            true
        } else if entries.len() < MAX_TRACKED_DICT_ENTRIES {
            entries.reserve_exact(1);
            entries.push((key, value));
            true
        } else {
            false
        }
    }

    fn insert_tracked_dict_unknown_key_value(
        unknown_key_values: &mut Vec<StackValue>,
        unknown_key_values_overflowed: &mut bool,
        value: StackValue,
    ) {
        if unknown_key_values.len() < MAX_TRACKED_DICT_UNKNOWN_KEY_VALUES {
            unknown_key_values.reserve_exact(1);
            unknown_key_values.push(value);
        } else {
            *unknown_key_values_overflowed = true;
        }
    }

    fn collapse_top_n(&mut self, count: usize) {
        if self.stack.len() < count {
            self.push_stack_value(StackValue::Other);
            return;
        }
        let start = self.stack.len().saturating_sub(count);
        if self.stack[start..]
            .iter()
            .any(|value| matches!(value, StackValue::Mark))
        {
            self.push_stack_value(StackValue::Other);
            return;
        }
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(value) = self.pop_stack_value() {
                values.push(value);
            }
        }
        values.reverse();
        self.push_tuple(values);
    }

    fn push_tuple(&mut self, values: Vec<StackValue>) {
        // Only discard mutable aliases when this is the final return value.
        // Any later lookup, mutation or second pickle keeps the usual limit.
        let rest = &self.payload[self.bytes_scanned..];
        if matches!(rest, b"." | b"\x94.")
            && (values.len() > MAX_TRACKED_TUPLE_ITEMS
                || !tuple_fits(&values, MAX_TRACKED_TUPLE_DEPTH))
            && values.iter().all(|mut v| {
                while let StackValue::Tuple(items) = v {
                    if items.len() != 1 {
                        return false;
                    }
                    v = &items[0];
                }
                self.is_empty_list(v)
                    || matches!(v, StackValue::TrackedDict { .. }) && self.empty_build_state(v)
            })
        {
            self.push_stack_value(StackValue::UntrackedTuple(values.len()));
            return;
        }
        if values.len() > MAX_TRACKED_TUPLE_ITEMS {
            // A repeated reference to inert list data can also be the final
            // value of a literal dictionary. Do not drop mutable references
            // before arbitrary dispatch, mutation, or subsequent streams.
            let suffix = rest.strip_prefix(b"\x94").unwrap_or(rest);
            let terminal = suffix == b"."
                || (suffix == b"s."
                    && matches!(
                        self.stack.as_slice(),
                        [
                            ..,
                            StackValue::TrackedDict { .. },
                            StackValue::Text { .. } | StackValue::TextSpan { .. }
                        ]
                    ));
            if let Some(StackValue::List { id, .. }) = values.first() {
                let list = &self.lists[*id];
                if terminal
                    && list.len == Some(list.items.len())
                    && !list
                        .items
                        .iter()
                        .any(Self::tracked_dict_value_is_security_relevant)
                    && values
                        .iter()
                        .all(|v| matches!(v, StackValue::List {id: other, ..} if other == id))
                {
                    self.push_stack_value(StackValue::UntrackedTuple(values.len()));
                    return;
                }
            }
        }
        let tuple = self.tracked_tuple(values);
        self.push_stack_value(tuple);
    }

    fn tracked_tuple(&mut self, mut values: Vec<StackValue>) -> StackValue {
        // Large numeric tables need no element evidence unless a later
        // operation uses the tuple. Keep its length under memory pressure,
        // as for other tuples outside the tracking limits.
        if self.tracked_state_bytes + self.tracked_stack_bytes >= MAX_TRACKED_STATE_BYTES * 3 / 4
            && !values.is_empty()
            && values.iter().all(|v| {
                matches!(
                    v,
                    StackValue::Primitive {
                        type_name: "int",
                        ..
                    }
                )
            })
        {
            return StackValue::UntrackedTuple(values.len());
        }
        if values.len() > MAX_TRACKED_TUPLE_ITEMS {
            if !values
                .iter()
                .any(Self::tracked_dict_value_is_security_relevant)
            {
                return StackValue::UntrackedTuple(values.len());
            }
            self.record_tracked_state_budget_exhausted("tuple_items", values.len());
            return self.tuple_summary(&values);
        }
        fn inert_data(v: &StackValue) -> bool {
            match v {
                StackValue::Primitive { .. } | StackValue::UntrackedTuple(_) => true,
                StackValue::Tuple(items) => items.iter().all(inert_data),
                _ => false,
            }
        }
        // Summarize repeated inert branches before an argument wrapper
        // exceeds the depth limit. Keep all siblings in position. A later
        // selection *inside* the omitted data still reports unresolved_tuple.
        for value in &mut values {
            if let StackValue::Tuple(items) = value {
                if matches!(items.as_ref(), [StackValue::Tuple(a), StackValue::Tuple(b)] if Arc::ptr_eq(a,b))
                    && !tuple_fits(items, MAX_TRACKED_TUPLE_DEPTH - 1)
                    && items.iter().all(inert_data)
                {
                    *value = StackValue::UntrackedTuple(items.len());
                }
            }
        }
        let cost = values
            .iter()
            .map(|v| Self::stack_value_state_cost_at_depth(v, 1))
            .fold(
                ARC_HEADER + size_of_val(values.as_slice()),
                usize::saturating_add,
            );
        if !self.can_reserve_tracked_bytes(cost, "tuple") {
            return StackValue::Other;
        }
        if !tuple_fits(&values, MAX_TRACKED_TUPLE_DEPTH) {
            // Inert, deeply nested data needs no callable analysis unless
            // later used as a selector container or a call argument bundle.
            if !values
                .iter()
                .any(Self::tracked_dict_value_is_security_relevant)
            {
                return StackValue::UntrackedTuple(values.len());
            }
            self.record_tracked_state_budget_exhausted("tuple_depth", MAX_TRACKED_TUPLE_DEPTH + 1);
            let mut tuple = StackValue::Tuple(values.into());
            self.tracked_state_bytes += cost;
            self.trim_tuple_depth(&mut tuple, MAX_TRACKED_TUPLE_DEPTH);
            self.tracked_state_bytes -= cost;
            return tuple;
        }
        StackValue::Tuple(values.into())
    }

    fn tuple_summary(&mut self, values: &[StackValue]) -> StackValue {
        // Coverage is already incomplete. Preserve bounded direct targets
        // at their original indices so losing fillers cannot erase evidence.
        if values.len() > MAX_TRACKED_TUPLE_ITEMS {
            let globals = values
                .iter()
                .enumerate()
                .filter_map(|(i, v)| match v {
                    StackValue::Global(r) => Some((i, r)),
                    _ => None,
                })
                .take(MAX_TRACKED_TUPLE_ITEMS);
            let cost = globals.clone().fold(ARC_HEADER, |total, (_, r)| {
                total
                    .saturating_add(size_of::<(usize, GlobalRef)>())
                    .saturating_add(r.module.len())
                    .saturating_add(r.name.len())
            });
            if cost > ARC_HEADER && self.can_reserve_tracked_bytes(cost, "tuple") {
                return StackValue::TupleGlobals(
                    values.len(),
                    globals.map(|(i, r)| (i, r.clone())).collect(),
                );
            }
        }
        self.regex_scanner_lexicon_rules(values).map_or(
            StackValue::UntrackedTuple(values.len()),
            |rules| StackValue::RegexScannerLexicon {
                rules: rules.into(),
            },
        )
    }

    fn trim_tuple_depth(&mut self, value: &mut StackValue, remaining: usize) {
        let StackValue::Tuple(items) = value else {
            return;
        };
        // Preserve sibling positions and summarize lexicons before losing their rule pairs.
        if remaining <= 1 {
            let summary = self.tuple_summary(items);
            if remaining == 0 || matches!(summary, StackValue::RegexScannerLexicon { .. }) {
                *value = summary;
                return;
            }
        }
        if tuple_fits(items, remaining) {
            return;
        }
        if Arc::strong_count(items) > 1 {
            let cost = ARC_HEADER
                + size_of_val(items.as_ref())
                + items
                    .iter()
                    .map(Self::stack_value_state_cost)
                    .sum::<usize>();
            if !self.can_reserve_tracked_bytes(cost, "tuple_prune") {
                *value = StackValue::Other;
                return;
            }
        }
        for item in Arc::make_mut(items) {
            self.trim_tuple_depth(item, remaining - 1);
        }
    }

    fn regex_scanner_lexicon_rules(
        &mut self,
        values: &[StackValue],
    ) -> Option<Vec<RegexScannerRule>> {
        // Spans are cheap stack values but can expand into independent owned patterns.
        // Check the entire shape first so ordinary tuples never consume this budget.
        let mut cost = ARC_HEADER + size_of::<Vec<RegexScannerRule>>();
        let mut count = 0;
        for value in values {
            let StackValue::Tuple(items) = value else {
                return None;
            };
            let [pattern, action] = items.as_ref() else {
                return None;
            };
            let source = Self::callable_source(action);
            let len = crate::stack::stack_value_string_len(
                pattern,
                self.payload,
                if source.is_some() {
                    MAX_TRACKED_STATE_BYTES.saturating_sub(cost)
                } else {
                    0
                },
            )?;
            if let Some((reference, constructed)) = source {
                count += 1;
                cost = cost
                    .saturating_add(size_of::<RegexScannerRule>())
                    .saturating_add(len)
                    .saturating_add(reference.module.len() + reference.name.len())
                    .saturating_add(if constructed { ".__call__".len() } else { 0 });
            }
        }
        if count == 0 {
            return None;
        }
        // The popped pairs still own their patterns and actions until construction finishes.
        let live = values
            .iter()
            .map(Self::stack_value_state_cost)
            .sum::<usize>();
        if !self.can_reserve_tracked_bytes(cost.saturating_add(live), "regex_scanner_rules") {
            return None;
        }
        let mut rules = Vec::with_capacity(count);
        for value in values {
            let StackValue::Tuple(items) = value else {
                return None;
            };
            if let Some(action) = Self::callable_reference_from_value(Some(&items[1])) {
                let pattern = self.tracked_text(&items[0], 0)?.into_owned();
                rules.push(RegexScannerRule {
                    pattern,
                    action,
                    all_actions_tracked: count == values.len(),
                });
            }
        }
        Some(rules)
    }

    fn resolve_explicit_call(
        &mut self,
        target: &mut StackValue,
        args: &mut Arc<[StackValue]>,
        live: usize,
    ) {
        let mut current = &*target;
        let mut used = 0;
        while matches!(current, StackValue::Global(r) if !r.dynamic_call && is_call_descriptor(r))
            && used < args.len()
        {
            current = &args[used];
            used += 1;
        }
        if used > 0 {
            if !self.can_reserve_tracked_bytes(live.saturating_mul(2), "explicit_call_arguments") {
                return;
            }
            *target = args[used - 1].clone();
            *args = Arc::from(&args[used..]);
        }
        if let Some((id, r)) = Self::instance_identity(target) {
            if let Some(method) = r.name.strip_suffix(".__get__") {
                if let Some(receiver) = self.bound_receivers.get(&id) {
                    let cost =
                        2 * live + size_of::<StackValue>() + Self::stack_value_state_cost(receiver);
                    if self.can_reserve_tracked_bytes(cost, "bound_receiver") {
                        let receiver = self.bound_receivers[&id].clone();
                        *target = StackValue::Global(GlobalRef::new(
                            r.module.clone(),
                            method.into(),
                            r.position,
                        ));
                        *args = std::iter::once(receiver)
                            .chain(args.iter().cloned())
                            .collect();
                    }
                }
            }
        }
        // The sequence mixin uses subscription even on dictionary receivers.
        // Normalize the omitted index for both the return value and deletion.
        if matches!(target, StackValue::Global(r)
            if matches!(r.module.as_str(), "collections.abc" | "_collections_abc")
                && r.name.trim_end_matches(".__call__") == "MutableSequence.pop")
            && args.len() == 1
            && !matches!(args[0], StackValue::List { .. })
            && self.can_reserve_tracked_bytes(
                live.saturating_mul(2) + size_of::<StackValue>(),
                "explicit_call_arguments",
            )
        {
            *args = Arc::from([args[0].clone(), DictKey::Integer(-1).as_value()]);
        }
    }

    fn consume_marked_call(
        &mut self,
        opcode: &ParsedOpcode,
        position: usize,
    ) -> (Option<StackValue>, Option<Arc<[StackValue]>>) {
        let mark = self
            .stack
            .iter()
            .rposition(|v| matches!(v, StackValue::Mark));
        let count = self.stack.len() - mark.map_or(0, |i| i + 1);
        let obj = opcode.name == "OBJ";
        let argc = count.saturating_sub(usize::from(obj));
        let slots = argc * size_of::<StackValue>();
        let reference_bytes = match &opcode.arg {
            ArgValue::Global { module, name } => module.len() + name.len(),
            _ => 0,
        };
        // Converting the vector to an Arc briefly needs both arrays. All
        // operands are still charged here, including the OBJ callable.
        let keep = (!obj || count > 0)
            && self.can_reserve_tracked_bytes(
                ARC_HEADER + slots * 2 + reference_bytes,
                "marked_arguments",
            );
        let before = self.tracked_stack_bytes;
        let mut args = keep.then(|| Vec::with_capacity(argc));
        for _ in 0..argc {
            let value = self.pop_stack_value().expect("counted argument");
            if let Some(args) = &mut args {
                args.push(value);
            }
        }
        let mut args = args.map(|mut values| {
            values.reverse();
            Arc::<[StackValue]>::from(values)
        });
        let mut live = if keep {
            before - self.tracked_stack_bytes + ARC_HEADER + slots
        } else {
            0
        };
        // Even if the arguments cannot be modeled, retain direct invocation evidence.
        let mut callable = if obj {
            let before = self.tracked_stack_bytes;
            let callable = (count > 0).then(|| self.pop_stack_value()).flatten();
            live += before - self.tracked_stack_bytes;
            callable
        } else {
            let value = self.literal_global(opcode, position);
            if value.is_some() {
                live += reference_bytes;
            }
            value
        };
        if mark.is_some() {
            self.pop_stack_value();
        }
        if let (Some(target), Some(arguments)) = (&mut callable, &mut args) {
            self.resolve_explicit_call(target, arguments, live);
        }
        self.tracked_state_bytes += live;
        let result = match (&callable, &args) {
            (Some(StackValue::Global(reference)), Some(args)) => self
                .mapping_call_result(reference, args, opcode.name)
                .or_else(|| self.modeled_call_result(reference, args, opcode.name)),
            _ => None,
        };
        if let Some(result) = result {
            self.push_stack_value(result);
        } else {
            self.push_constructed_result(callable.as_ref(), args.as_deref().unwrap_or_default());
        }
        self.tracked_state_bytes -= live;
        (callable, args)
    }

    fn consume_callable_opcode(
        &mut self,
        opcode: &ParsedOpcode,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let (callable_value, argument_values, build_uses_slot_state, keyword_arg_names) =
            match opcode.name {
                "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" => {
                    let operand_count = if opcode.name == "NEWOBJ_EX" { 3 } else { 2 };
                    let Some(values) = self.consume_top_operand_values(operand_count, opcode.name)
                    else {
                        return Vec::new();
                    };
                    let mut operands = values.into_iter();
                    let callable = operands.next();
                    let arguments = match operands.next() {
                        Some(StackValue::Tuple(arguments)) => Some(arguments),
                        Some(
                            StackValue::Constructed { .. }
                            | StackValue::Other
                            | StackValue::UntrackedTuple(_)
                            | StackValue::CallIteratorTuple { .. },
                        ) => {
                            self.unresolved_tuple(
                                "Pickle call argument tuple could not be resolved",
                            );
                            None
                        }
                        _ => None,
                    };
                    let keyword_names = self.tracked_keyword_arg_names(operands.next().as_ref());
                    (callable, arguments, None, keyword_names)
                }
                "OBJ" | "INST" => {
                    let (callable, args) = self.consume_marked_call(opcode, position);
                    (callable, args, None, None)
                }
                "BUILD" => {
                    if self.stack.len() < 2 {
                        self.push_stack_value(StackValue::Other);
                        return Vec::new();
                    }
                    self.share_top_dictionaries(None, "build_state");
                    let Some(state) = self.pop_stack_value() else {
                        return Vec::new();
                    };
                    if !self.empty_build_state(&state) {
                        self.check_live_write(0, opcode.name, position);
                    }
                    if let Some((id, _)) = self.stack.last().and_then(Self::instance_identity) {
                        if !self.invoke_instance_method(
                            "BUILD",
                            position,
                            std::slice::from_ref(&state),
                        ) {
                            self.install_instance_methods(id, &state);
                        }
                    }
                    let iterator = self
                        .stack
                        .last()
                        .and_then(Self::direct_iterator_callable)
                        .filter(|cb| matches!(cb, IteratorCallback::ListSource { .. }))
                        .cloned();
                    if let Some(cb) = &iterator {
                        self.restore_iterator(cb, &state);
                    }
                    let restored_future = self.restore_future(&state);
                    let receiver = self.stack.last();
                    // BUILD updates in place. Keep ordinary instance hook analysis
                    // and never reinterpret the state as constructor arguments.
                    let callable_value = receiver
                        .filter(|v| {
                            matches!(v, StackValue::Constructed { .. } | StackValue::Global(_))
                        })
                        .cloned();
                    if !matches!(
                        receiver,
                        Some(
                            StackValue::Constructed {
                                defaultdict_without_factory: false,
                                ..
                            } | StackValue::MappingWrapper { .. }
                                | StackValue::Global(_)
                                | StackValue::Other
                        )
                    ) && iterator.is_none()
                        && !restored_future
                        && !self.empty_build_state(&state)
                    {
                        self.incomplete_dispatch("Unmodeled BUILD state on a tracked receiver");
                    }
                    let build_uses_slot_state = self.build_uses_slot_state(Some(&state));
                    (callable_value, None, build_uses_slot_state, None)
                }
                _ => (None, None, None, None),
            };

        match (&callable_value, opcode.name) {
            (_, "BUILD") | (Some(StackValue::Global(_) | StackValue::DynamicType { .. }), _) => {}
            // These instance calls carry the uncertainty on their invocation.
            (Some(StackValue::Constructed { .. }), "REDUCE" | "OBJ" | "INST") => {}
            _ => self.unresolved_dynamic_call(opcode.name, position),
        }

        // Model the call using borrowed operands, then move the arguments into
        // its evidence. Callbacks follow their primary invocation in reports.
        let mut invocations = match (callable_value.as_ref(), argument_values.as_deref()) {
            (Some(StackValue::Global(reference)), Some(args)) if !reference.malformed => {
                let live = reference.module.capacity()
                    + reference.name.capacity()
                    + ARC_HEADER
                    + size_of_val(args)
                    + args.iter().map(Self::stack_value_state_cost).sum::<usize>();
                self.tracked_state_bytes += live;
                let effects = self.global_call_effects(reference, args, opcode.name, position);
                self.tracked_state_bytes -= live;
                effects
            }
            (Some(StackValue::DynamicType { class_id, .. }), Some(args))
                if matches!(opcode.name, "REDUCE" | "OBJ" | "INST") =>
            {
                match self.bound_receivers.get(class_id) {
                    Some(StackValue::Global(callback)) => vec![Self::callable_invocation(
                        callback.clone(),
                        opcode.name,
                        position,
                        Some(args.len()),
                    )],
                    Some(_) => {
                        self.incomplete_dispatch("Cannot resolve dynamic class initializer");
                        Vec::new()
                    }
                    None => Vec::new(),
                }
            }
            _ => Vec::new(),
        };
        if let Some(reference) = Self::invoked_reference(callable_value.as_ref(), opcode.name) {
            invocations.insert(
                0,
                CallableInvocation {
                    reference,
                    op_name: opcode.name,
                    opcode_position: position,
                    positional_arg_count: argument_values.as_ref().map(|args| args.len()),
                    build_uses_slot_state,
                    keyword_arg_names,
                    args: argument_values.unwrap_or_default(),
                },
            );
        }
        invocations
    }

    fn global_call_effects(
        &mut self,
        reference: &GlobalRef,
        args: &[StackValue],
        op: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if reference.module == "itertools"
            && reference.name.trim_end_matches(".__call__") == "chain.__setstate__"
        {
            if let [StackValue::CallIterator { callable, .. }, state] = args {
                self.restore_iterator(callable, state);
            } else {
                self.incomplete_dispatch("Cannot resolve pickle chain receiver");
            }
        }
        // type() iterates __slots__ while building the class. Other
        // iterator-valued class attributes are not consumed at definition.
        let mut class_effects = Vec::new();
        if let Some((name, namespace)) = Self::dynamic_type_fields(reference, args) {
            if let StackValue::TrackedDict { entries, .. } =
                self.resolve_tracked_dict_alias(namespace)
            {
                let cb = entries
                    .iter()
                    .find_map(|(key, value)| match key {
                        DictKey::Text(k) if k.as_ref() == "__slots__" => {
                            Self::direct_iterator_callable(value)
                        }
                        _ => None,
                    })
                    .cloned();
                if let Some(cb) = cb {
                    class_effects = self.iterator_invocations(&cb, "tuple", op, position);
                }
            }
            // All class creation opcodes (including NEWOBJ) can run a
            // base's hook. With multiple inheritance, Python follows the
            // MRO, and later hooks require delegation by earlier ones.
            match &args[args.len() - 2] {
                StackValue::Tuple(bases) => match bases.as_ref() {
                    [StackValue::Global(base)] if base.module != "builtins" => {
                        class_effects.push(Self::callable_invocation(
                            Self::constructed_protocol_method_reference(base, "__init_subclass__"),
                            op,
                            position,
                            Some(0),
                        ));
                    }
                    bases
                        if bases.iter().all(
                            |v| matches!(v, StackValue::Global(c) if c.module == "builtins"),
                        ) => {}
                    _ => self.incomplete_dispatch("Cannot resolve subclass hook order"),
                },
                _ => self.incomplete_dispatch("Cannot resolve dynamic class bases"),
            }
            let attributes = self.dynamic_type_callable_attributes(namespace);
            if !attributes.is_empty() {
                let name = stack_value_string(name, self.payload);
                for attribute in attributes {
                    self.add_dynamic_type_callable_attribute_finding(
                        op,
                        position,
                        name.clone(),
                        attribute,
                    );
                }
            }
        }
        if let [StackValue::Set(state), rest @ ..] = args {
            let name = reference.name.trim_end_matches(".__call__");
            let occupancy = match (reference.module.as_str(), name, rest) {
                (
                    "builtins" | "__builtin__" | "__builtins__",
                    "len" | "bool" | "set.__len__" | "set.copy",
                    [],
                ) => state.load(Ordering::Relaxed),
                ("builtins" | "__builtin__", "set.add", [_]) => OCCUPIED,
                ("builtins" | "__builtin__", "set.clear", []) => EMPTY,
                ("builtins" | "__builtin__", "set.update" | "set.__ior__", [input])
                | ("operator" | "_operator", "ior" | "__ior__", [input]) => {
                    match self.iterable_nonempty(input) {
                        Some(true) => OCCUPIED,
                        Some(false) => state.load(Ordering::Relaxed),
                        None => UNKNOWN_OCCUPANCY,
                    }
                }
                _ => UNKNOWN_OCCUPANCY,
            };
            state.store(occupancy, Ordering::Relaxed);
        }
        if matches!(args.first(), Some(StackValue::ByteArray(..))) {
            match (reference.module.as_str(), reference.name.as_str()) {
                ("operator" | "_operator", "setitem") | ("builtins", "bytearray.__setitem__") => {
                    Self::write_bytearray(args.first(), args.get(1), args.get(2));
                }
                ("operator" | "_operator", "iadd" | "imul" | "delitem")
                | (
                    "builtins",
                    "bytearray.append"
                    | "bytearray.extend"
                    | "bytearray.clear"
                    | "bytearray.reverse"
                    | "bytearray.pop"
                    | "bytearray.remove"
                    | "bytearray.insert"
                    | "bytearray.__init__"
                    | "bytearray.__delitem__"
                    | "bytearray.__iadd__"
                    | "bytearray.__imul__",
                ) => {
                    Self::write_bytearray(args.first(), None, None);
                }
                _ => {}
            }
        }
        self.apply_callable_tracked_dict_mutation(reference, args);
        if !matches!(
            op,
            "REDUCE" | "OBJ" | "INST" | "APPEND" | "APPENDS" | "ADDITEMS" | "BUILD"
        ) {
            // tuple.__new__ consumes its iterable. list.__new__ merely
            // allocates the receiver, leaving consumption to __init__.
            if matches!(op, "NEWOBJ" | "NEWOBJ_EX")
                && matches!(
                    reference.module.as_str(),
                    "builtins" | "__builtin__" | "__builtins__"
                )
                && reference.name == "tuple"
            {
                if let Some(callable) = Self::consumed_iterator_callable("builtins", "tuple", args)
                {
                    return self.iterator_invocations(callable, "tuple", op, position);
                }
            }
            return class_effects;
        }
        if matches!(
            (reference.module.as_str(), reference.name.as_str()),
            (
                "builtins" | "__builtin__" | "__builtins__",
                "type.__setattr__"
            )
        ) {
            self.apply_dynamic_type_attribute_mutation(args, op, position);
        }

        let mut calls = self.protocol_dispatch_invocations(reference, args, op, position);
        calls.extend(class_effects);
        // Explicit object.__new__ bypasses __init__, but dropping the
        // result can run a finalizer on the supplied class.
        let allocator = reference.name.trim_end_matches(".__call__");
        let copyreg = reference.module == "copyreg"
            || (reference.module == "copy_reg" && self.stream_proto_version.unwrap_or(0) < 3);
        let reconstruct = copyreg && allocator == "_reconstructor";
        let object_base = matches!(args, [_, StackValue::Global(base), _]
            if matches!(base.module.as_str(), "builtins" | "__builtin__") && base.name == "object");
        if (reference.module == "builtins" && allocator == "object.__new__")
            || (reconstruct && object_base)
        {
            if let Some(StackValue::Global(class)) = args.first() {
                if class.module != "builtins" {
                    calls.push(Self::callable_invocation(
                        Self::constructed_protocol_method_reference(class, "__del__"),
                        op,
                        position,
                        Some(0),
                    ));
                }
            } else {
                self.incomplete_dispatch("Cannot resolve explicitly allocated class");
            }
        } else if reconstruct || (copyreg && matches!(allocator, "__newobj__" | "__newobj_ex__")) {
            // A custom __new__ may return a different type. Do not attribute
            // a finalizer without knowing what object is constructed.
            self.incomplete_dispatch("Cannot resolve copyreg reconstruction hooks");
        }
        if reference.module == "re" && reference.name == "Scanner.scan" {
            calls.extend(self.regex_scanner_invocations(args, op, position));
        }
        calls.extend(self.callback_dispatch_invocation(reference, args, op, position));
        calls.extend(self.future_callback_invocations(reference, args, op, position));
        if let Some(callable) =
            Self::consumed_iterator_callable(&reference.module, &reference.name, args)
        {
            let first_step = matches!(
                reference.module.as_str(),
                "builtins" | "__builtin__" | "__builtins__"
            ) && reference.name == "next"
                && matches!(args.first(), Some(StackValue::CallIterator { scalar_prefix_at: Some(i), .. }) if *i == self.last_effect);
            if !first_step {
                calls.extend(self.iterator_invocations(callable, &reference.name, op, position));
            }
        }
        if Self::is_defaultdict_factory_lookup(&reference.module, &reference.name) {
            // Explicit __missing__ bypasses the existing-key lookup.
            if reference.name == "defaultdict.__missing__" {
                if let Some([_, StackValue::DefaultDict { default_factory }]) =
                    args.first().and_then(|v| self.maps(v))
                {
                    calls.push(Self::zero_arg_invocation(default_factory, op, position));
                    return calls;
                }
            }
            let key = args
                .get(1)
                .and_then(|value| DictKey::from_value(value, self.payload));
            calls.extend(self.mapping_query_invocations(
                args.first(),
                MappingQuery::Key(&key),
                op,
                position,
            ));
        }
        calls
    }

    fn invoked_reference(
        callable_value: Option<&StackValue>,
        op_name: &'static str,
    ) -> Option<GlobalRef> {
        match callable_value? {
            StackValue::Global(reference) if !reference.malformed => {
                if Self::suppress_plain_constructor_invocation(reference, op_name) {
                    return None;
                }
                Some(reference.clone())
            }
            StackValue::Constructed { reference, .. } if !reference.malformed => {
                Some(match op_name {
                    "REDUCE" | "OBJ" | "INST" => Self::constructed_callable_reference(reference),
                    _ => reference.clone(),
                })
            }
            StackValue::Global(reference) | StackValue::Constructed { reference, .. }
                if reference.module == "copyreg.extension" =>
            {
                Some(reference.clone())
            }
            _ => None,
        }
    }

    fn suppress_plain_constructor_invocation(reference: &GlobalRef, op_name: &'static str) -> bool {
        matches!(op_name, "REDUCE" | "OBJ" | "INST")
            && reference.module == "re"
            && reference.name == "Scanner"
    }

    fn build_uses_slot_state(&self, state: Option<&StackValue>) -> Option<bool> {
        match state {
            Some(StackValue::TrackedDict { .. }) => Some(false),
            Some(StackValue::Tuple(items)) if items.len() == 2 => {
                match items.get(1).map(|v| self.resolve_tracked_dict_alias(v)) {
                    Some(StackValue::TrackedDict {
                        entries,
                        unknown_key_values,
                        unknown_key_values_overflowed,
                        ..
                    }) => Some(
                        !entries.is_empty()
                            || !unknown_key_values.is_empty()
                            || *unknown_key_values_overflowed,
                    ),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn tracked_keyword_arg_names(&self, value: Option<&StackValue>) -> Option<Vec<String>> {
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } = self.resolve_tracked_dict_alias(value?)
        else {
            return None;
        };
        if !unknown_key_values.is_empty() || *unknown_key_values_overflowed {
            return None;
        }

        let mut names = Vec::new();
        let mut total_bytes = 0usize;
        for (name, _) in entries {
            let DictKey::Text(name) = name else {
                return None;
            };
            total_bytes = total_bytes.checked_add(name.len())?;
            if names.len() >= MAX_CALLABLE_KEYWORD_ARGUMENTS
                || total_bytes > MAX_CALLABLE_KEYWORD_ARGUMENT_BYTES
            {
                return None;
            }
            names.push(name.to_string());
        }
        names.sort_unstable();
        Some(names)
    }

    fn add_dynamic_type_callable_attribute_finding(
        &mut self,
        op_name: &'static str,
        position: usize,
        type_name: Option<String>,
        attribute: DynamicTypeCallableAttribute,
    ) {
        let dynamic_attribute_name = attribute.attribute_name.is_none();
        let attribute_name = attribute
            .attribute_name
            .unwrap_or_else(|| "__dynamic__".to_string());
        let (callable_module, callable_name, callable_import_reference, global_position) =
            match attribute.callable {
                Some(reference) => {
                    let symbol = reference.symbol();
                    (
                        DetailValue::String(reference.module),
                        DetailValue::String(reference.name),
                        DetailValue::String(symbol),
                        DetailValue::UInt(reference.position),
                    )
                }
                None => (
                    DetailValue::None,
                    DetailValue::None,
                    DetailValue::None,
                    DetailValue::None,
                ),
            };
        self.add_finding(Finding {
            message: format!(
                "Found {op_name} opcode constructing a dynamic type with callable attribute: {attribute_name}"
            ),
            severity: "warning",
            location: Some(format!("{} (pos {})", self.source, position)),
            rule_code: Some("DYNAMIC_TYPE_CALLABLE_ATTRIBUTE"),
            details: vec![
                ("opcode", DetailValue::String(op_name.to_string())),
                (
                    "type_name",
                    type_name.map_or(DetailValue::None, DetailValue::String),
                ),
                (
                    "attribute_name",
                    DetailValue::String(attribute_name),
                ),
                (
                    "dynamic_attribute_name",
                    DetailValue::Bool(dynamic_attribute_name),
                ),
                ("callable_module", callable_module),
                ("callable_name", callable_name),
                (
                    "callable_import_reference",
                    callable_import_reference,
                ),
                ("global_position", global_position),
                (
                    "tracked_dynamic_key_value_overflow",
                    DetailValue::Bool(attribute.unknown_key_values_overflowed),
                ),
            ],
            why: Some(
                "Dynamically constructed classes can install attacker-controlled protocol hooks such as __del__ or __repr__; those hooks may execute during or after deserialization.",
            ),
        });
    }

    // Both type(name, bases, namespace) and its explicit metaclass variants
    // expose the name and namespace to the stack model and the finding reporter.
    fn dynamic_type_fields<'b>(
        reference: &GlobalRef,
        args: &'b [StackValue],
    ) -> Option<(&'b StackValue, &'b StackValue)> {
        match args {
            [name, _, namespace] if Self::is_builtin_type_reference(reference) => {
                Some((name, namespace))
            }
            [StackValue::Global(base), name, _, namespace]
                if matches!(
                    (reference.module.as_str(), reference.name.as_str()),
                    (
                        "builtins" | "__builtin__" | "__builtins__",
                        "type.__new__" | "type.__call__"
                    )
                ) && Self::is_builtin_type_reference(base) =>
            {
                Some((name, namespace))
            }
            _ => None,
        }
    }

    fn is_builtin_type_reference(reference: &GlobalRef) -> bool {
        !reference.malformed
            && matches!(
                (reference.module.as_str(), reference.name.as_str()),
                (
                    "builtins" | "__builtin__" | "__builtins__",
                    "type" | "type.__class__" | "object.__class__"
                )
            )
    }

    fn dynamic_type_callable_attributes(
        &self,
        namespace: &StackValue,
    ) -> Vec<DynamicTypeCallableAttribute> {
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } = self.resolve_tracked_dict_alias(namespace)
        else {
            return vec![DynamicTypeCallableAttribute {
                attribute_name: None,
                callable: None,
                unknown_key_values_overflowed: true,
            }];
        };

        let mut attributes = Vec::new();
        for (key, value) in entries {
            let DictKey::Text(key) = key else { continue };
            let key = key.to_ascii_lowercase();
            if !is_suspicious_magic_method(&key) {
                continue;
            }
            if let Some(callable) = Self::callable_reference_from_value(Some(value)) {
                attributes.push(DynamicTypeCallableAttribute {
                    attribute_name: Some(key),
                    callable: Some(callable),
                    unknown_key_values_overflowed: false,
                });
            }
        }
        for value in unknown_key_values {
            if let Some(callable) = Self::callable_reference_from_value(Some(value)) {
                attributes.push(DynamicTypeCallableAttribute {
                    attribute_name: None,
                    callable: Some(callable),
                    unknown_key_values_overflowed: false,
                });
            }
        }
        if *unknown_key_values_overflowed {
            attributes.push(DynamicTypeCallableAttribute {
                attribute_name: None,
                callable: None,
                unknown_key_values_overflowed: true,
            });
        }
        attributes
    }

    fn apply_callable_tracked_dict_mutation(&mut self, reference: &GlobalRef, args: &[StackValue]) {
        let [target, operands @ ..] = args else {
            return;
        };
        if let ("collections", method @ ("Counter.update" | "Counter.subtract"), [source]) = (
            reference.module.as_str(),
            reference.name.trim_end_matches(".__call__"),
            operands,
        ) {
            if let Some(index) = self
                .mapping_write_target(reference, target)
                .and_then(Self::tracked_dict_memo_index)
            {
                self.counter_update(target, index, source, method == "Counter.subtract");
            } else if !matches!(target, StackValue::TrackedDict { .. }) {
                self.unresolved_mapping();
            }
            return;
        }
        if Self::instance_identity(target)
            .is_some_and(|(_, r)| r.module == "collections" && r.name == "defaultdict")
            && matches!(
                (reference.module.as_str(), reference.name.as_str()),
                ("builtins", "setattr" | "object.__setattr__")
                    | ("collections", "defaultdict.__setattr__")
            )
        {
            if let [attr, value] = operands {
                if literal_text(attr, self.payload, 32).as_deref() == Some("default_factory") {
                    self.reinitialize_defaultdict(target, std::slice::from_ref(value));
                    return;
                }
            }
        }
        if reference.module == "collections"
            && reference.name.trim_end_matches(".__call__") == "defaultdict.__init__"
        {
            self.reinitialize_defaultdict(target, operands);
            return;
        }
        if reference.module == "collections" && reference.name == "ChainMap.__init__" {
            if let Some((id, _)) = Self::instance_identity(target) {
                self.set_maps(id, operands.to_vec());
            }
            return;
        }
        let Some(name) = mapping_method(reference) else {
            return;
        };
        let pop_index = if name == "popitem" {
            self.popitem_index(target, is_mixin_pop(reference))
        } else {
            None
        };
        if name == "setdefault" && self.maps(target).is_some() {
            let key = operands
                .first()
                .and_then(|k| DictKey::from_value(k, self.payload));
            if matches!(
                self.mapping_lookup(target, MappingQuery::Key(&key), &mut false),
                MappingLookup::Value(_)
            ) {
                return;
            }
        }
        let Some(target) = self.mapping_write_target(reference, target) else {
            if self.maps(target).is_some() || Self::unbound_mapping_setter(reference).is_some() {
                self.unresolved_mapping();
            }
            return;
        };
        // MutableMapping.update (also inherited by ChainMap and UserDict)
        // uses self[key] = value, even on an unbound list receiver.
        if name == "update"
            && matches!(reference.module.as_str(), "collections" | "collections.abc")
        {
            if let (StackValue::List { id, .. }, [source]) = (target, operands) {
                let id = *id;
                if let Some((entries, unknown, false)) = self.tracked_dict_snapshot(source, true) {
                    if unknown.is_empty() {
                        for (key, value) in entries {
                            self.set_list_item(id, &key.as_value(), &value);
                        }
                        return;
                    }
                }
                // MutableMapping.update also accepts an iterable of pairs.
                // An immutable, tracked tuple preserves order, including
                // repeated writes to the same (possibly negative) index.
                if let StackValue::Tuple(pairs) = source {
                    if pairs.len() <= MAX_TRACKED_TUPLE_ITEMS
                        && pairs.iter().all(
                            |pair| matches!(pair, StackValue::Tuple(items) if items.len() == 2),
                        )
                    {
                        for pair in pairs.iter() {
                            if let StackValue::Tuple(items) = pair {
                                self.set_list_item(id, &items[0], &items[1]);
                            }
                        }
                        return;
                    }
                }
                if let Some(IteratorCallback::ListSource {
                    id: src,
                    chain: None,
                    cursor,
                }) = Self::direct_iterator_callable(source)
                {
                    let start = cursor.load(Ordering::Relaxed);
                    if start == Self::DONE_CHAIN_POSITION {
                        return;
                    }
                    let input = &self.lists[*src];
                    if *src != id
                        && start != Self::UNKNOWN_CHAIN_POSITION
                        && input.len == Some(input.items.len())
                        && input
                            .items
                            .iter()
                            .skip(start)
                            .all(|v| matches!(v, StackValue::Tuple(pair) if pair.len()==2))
                    {
                        for i in start..input.items.len() {
                            if let StackValue::Tuple(pair) = &self.lists[*src].items[i] {
                                let pair = pair.clone();
                                self.set_list_item(id, &pair[0], &pair[1]);
                            }
                        }
                        cursor.store(Self::DONE_CHAIN_POSITION, Ordering::Relaxed);
                        return;
                    }
                    cursor.store(Self::UNKNOWN_CHAIN_POSITION, Ordering::Relaxed);
                }
                // An opaque iterable can replace any old element.
                self.invalidate_list(id);
                self.unresolved_mapping();
                return;
            }
        }
        let Some(index) = Self::tracked_dict_memo_index(target) else {
            return;
        };
        match (name, operands) {
            ("clear" | "popitem", [])
            | ("pop", [_] | [_, _])
            | ("__delitem__" | "delitem", [_]) => {
                let Some(mut dict) = self.memo.remove(&index) else {
                    return;
                };
                let old = Self::stack_value_state_cost(&dict);
                if let StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    ..
                } = &mut dict
                {
                    if name == "clear" {
                        entries.clear();
                        unknown_key_values.clear();
                        *unknown_key_values_overflowed = false;
                    } else if name == "popitem"
                        && unknown_key_values.is_empty()
                        && !*unknown_key_values_overflowed
                    {
                        if let Some(i) = pop_index {
                            entries.remove(i);
                        } else {
                            self.unresolved_mapping();
                        }
                    } else if let Some(key) = operands
                        .first()
                        .and_then(|key| DictKey::from_value(key, self.payload))
                    {
                        entries.retain(|(candidate, _)| candidate != &key);
                    } else {
                        self.unresolved_mapping();
                        // No known binding can rule out a subsequent default or fallback.
                        for (_, value) in entries.drain(..) {
                            Self::insert_tracked_dict_unknown_key_value(
                                unknown_key_values,
                                unknown_key_values_overflowed,
                                value,
                            );
                        }
                    }
                    self.tracked_state_bytes =
                        self.tracked_state_bytes - old + Self::stack_value_state_cost(&dict);
                    self.memo.insert(index, dict);
                }
            }
            ("ior" | "__ior__" | "update" | "__init__", [source]) => {
                self.record_tracked_dict_update_mutation(index, source);
            }
            ("setitem" | "__setitem__", [key, value]) => {
                self.write_tracked_dict_entry(
                    TrackedDictTarget::Memo(index),
                    DictKey::from_value(key, self.payload),
                    Cow::Borrowed(value),
                );
            }
            ("setdefault", [key, rest @ ..]) if rest.len() <= 1 => {
                let key = DictKey::from_value(key, self.payload);
                if let (Some(key), StackValue::TrackedDict { entries, .. }) =
                    (&key, self.resolve_tracked_dict_alias(target))
                {
                    if entries.iter().any(|(candidate, _)| candidate == key) {
                        return;
                    }
                }
                let default = rest
                    .first()
                    .map_or_else(|| Cow::Owned(DictKey::None.as_value()), Cow::Borrowed);
                self.write_tracked_dict_entry(TrackedDictTarget::Memo(index), key, default);
            }
            _ => {}
        }
    }

    fn apply_dynamic_type_attribute_mutation(
        &mut self,
        args: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) {
        let [target, key, value] = args else { return };
        let Some(type_name) = self.dynamic_type_name(target) else {
            return;
        };

        let callable = Self::callable_reference_from_value(Some(value));
        // No recognized magic method is this long. Avoid materializing a
        // large borrowed operand just to lowercase it.
        if matches!(key, StackValue::TextSpan {start,end,..} if end.saturating_sub(*start) > 512)
            || matches!(key, StackValue::Text {value,..} if value.len() > 512)
        {
            return;
        }
        if let StackValue::DynamicType { class_id, .. } = target {
            if literal_text(key, self.payload, 8).as_deref() == Some("__init__") {
                self.store_bound_receiver(
                    *class_id,
                    callable
                        .map(StackValue::Global)
                        .unwrap_or(StackValue::Other),
                );
                return;
            }
        }
        let attribute_name =
            stack_value_string(key, self.payload).map(|key| key.to_ascii_lowercase());
        if attribute_name
            .as_deref()
            .is_some_and(|key| !is_suspicious_magic_method(key))
        {
            return;
        }
        let attribute = DynamicTypeCallableAttribute {
            attribute_name,
            unknown_key_values_overflowed: callable.is_none(),
            callable,
        };
        self.add_dynamic_type_callable_attribute_finding(op_name, position, type_name, attribute);
    }

    fn dynamic_type_name(&self, value: &StackValue) -> Option<Option<String>> {
        let StackValue::DynamicType {
            type_name,
            memo_index,
            ..
        } = value
        else {
            return None;
        };
        if let Some(memo_index) = memo_index {
            if let Some(StackValue::DynamicType {
                type_name: memoized_type_name,
                ..
            }) = self.memo.get(memo_index)
            {
                return Some(memoized_type_name.clone().or_else(|| type_name.clone()));
            }
        }
        Some(type_name.clone())
    }

    // Counter descriptors perform arithmetic even when the receiver is a plain
    // dictionary. Compute a bounded batch before writing through its shared identity.
    fn counter_update(
        &mut self,
        target: &StackValue,
        index: i64,
        source: &StackValue,
        subtract: bool,
    ) {
        let integer = |value: &StackValue| match value {
            StackValue::Primitive {
                type_name: "int",
                repr,
            } => repr.parse::<i128>().ok(),
            _ => None,
        };
        let updates = (|| {
            let StackValue::TrackedDict {
                entries,
                unknown_key_values,
                unknown_key_values_overflowed: false,
                ..
            } = self.resolve_tracked_dict_alias(source)
            else {
                return None;
            };
            let StackValue::TrackedDict {
                entries: current,
                unknown_key_values: unknown,
                unknown_key_values_overflowed: false,
                ..
            } = self.memo.get(&index)?
            else {
                return None;
            };
            if !unknown_key_values.is_empty()
                || !unknown.is_empty()
                || entries.len().saturating_mul(current.len() + entries.len())
                    > MAX_TRACKED_DICT_ENTRIES
            {
                return None;
            }
            entries
                .iter()
                .map(|(key, value)| {
                    let amount = integer(value)?;
                    // Read across all backing maps; only the first receives the write.
                    let mut uncertain = false;
                    let old = match self.mapping_lookup(
                        target,
                        MappingQuery::Count(&Some(key.clone())),
                        &mut uncertain,
                    ) {
                        MappingLookup::Value(value) if !uncertain => integer(value)?,
                        MappingLookup::Missing if !uncertain => 0,
                        _ => return None,
                    };
                    let count = if subtract {
                        old.checked_sub(amount)?
                    } else {
                        old.checked_add(amount)?
                    };
                    Some((key.clone(), count))
                })
                .collect::<Option<Vec<_>>>()
        })();
        if let Some(updates) = updates {
            for (key, count) in updates {
                self.write_tracked_dict_entry(
                    TrackedDictTarget::Memo(index),
                    Some(key),
                    Cow::Owned(DictKey::Integer(count).as_value()),
                );
            }
        } else {
            self.unresolved_mapping();
            self.mark_tracked_dict_unknown_key_values_overflowed(index);
            if let Some(value) = self.memo.get_mut(&index) {
                let old = Self::stack_value_state_cost(value);
                if let StackValue::TrackedDict { entries, .. } = value {
                    for (_, v) in entries {
                        *v = StackValue::Other;
                    }
                }
                self.tracked_state_bytes =
                    self.tracked_state_bytes - old + Self::stack_value_state_cost(value);
            }
        }
    }

    fn record_tracked_dict_update_mutation(&mut self, memo_index: i64, source: &StackValue) {
        // An exact dictionary updated from itself cannot change. Wrapper
        // mappings and other iterables still take the ordinary snapshot path.
        if Self::tracked_dict_memo_index(source) == Some(memo_index) {
            return;
        }
        let Some((source_entries, source_unknown_key_values, source_overflowed)) =
            self.tracked_dict_snapshot(source, true).or_else(|| {
                let pairs = self.tracked_dict_from_pair_iterable(source)?;
                self.tracked_dict_snapshot(&pairs, true)
            })
        else {
            self.unresolved_mapping();
            self.mark_tracked_dict_unknown_key_values_overflowed(memo_index);
            return;
        };
        if let Some(StackValue::TrackedDict { entries, .. }) = self.memo.get(&memo_index) {
            let n = source_entries.len();
            let work = n.saturating_mul(
                entries
                    .len()
                    .saturating_add(n)
                    .min(MAX_TRACKED_DICT_ENTRIES),
            );
            if !self.charge_dict_work(work) {
                return;
            }
        }
        let Some(tracked_dict @ StackValue::TrackedDict { .. }) = self.memo.get_mut(&memo_index)
        else {
            return;
        };
        let old_cost = Self::stack_value_state_cost(tracked_dict);
        let mut entry_budget_exhausted = false;
        if let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } = tracked_dict
        {
            for (key, value) in source_entries {
                if !Self::insert_tracked_dict_entry(entries, key, value) {
                    *unknown_key_values_overflowed = true;
                    entry_budget_exhausted = true;
                }
            }
            for value in source_unknown_key_values {
                Self::insert_tracked_dict_unknown_key_value(
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    value,
                );
            }
            if source_overflowed {
                *unknown_key_values_overflowed = true;
            }
        }
        self.tracked_state_bytes =
            self.tracked_state_bytes - old_cost + Self::stack_value_state_cost(tracked_dict);
        if entry_budget_exhausted {
            self.record_tracked_state_budget_exhausted(
                "tracked_dict_entries",
                MAX_TRACKED_DICT_ENTRIES + 1,
            );
        }
    }

    fn tracked_dict_snapshot(
        &mut self,
        value: &StackValue,
        update: bool,
    ) -> Option<TrackedDictSnapshot> {
        let source = self.resolve_tracked_dict_alias(value);
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            ..
        } = source
        else {
            return None;
        };
        // During update the snapshot and destination may both need inline slots.
        let growth = if update {
            size_of_val(entries.as_slice()) + size_of_val(unknown_key_values.as_slice())
        } else {
            0
        };
        let cost = Self::stack_value_state_cost(source);
        if !self.charge_dict_work(cost.div_ceil(8 * size_of::<StackValue>())) {
            return None;
        }
        if !self.can_reserve_tracked_bytes(cost.saturating_add(growth), "tracked_dict_snapshot") {
            return None;
        }

        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } = self.resolve_tracked_dict_alias(value)
        else {
            return None;
        };
        Some((
            entries.to_vec(),
            unknown_key_values.to_vec(),
            *unknown_key_values_overflowed,
        ))
    }

    fn mark_tracked_dict_unknown_key_values_overflowed(&mut self, memo_index: i64) {
        if let Some(StackValue::TrackedDict {
            unknown_key_values_overflowed,
            ..
        }) = self.memo.get_mut(&memo_index)
        {
            *unknown_key_values_overflowed = true;
        }
    }

    fn store_property(&mut self, id: usize, args: &[StackValue]) {
        let slots = args
            .iter()
            .take(3)
            .map(|v| match v {
                StackValue::Primitive {
                    type_name: "NoneType",
                    ..
                } => v.clone(),
                _ => self
                    .tracked_callable(v)
                    .map(StackValue::Global)
                    .unwrap_or(StackValue::Other),
            })
            .collect();
        self.store_bound_receiver(id, StackValue::Tuple(slots));
    }

    fn protocol_dispatch_invocations(
        &mut self,
        callable_reference: &GlobalRef,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        match (
            callable_reference.module.as_str(),
            callable_reference.name.as_str(),
            arguments,
        ) {
            ("builtins", "property", _) => {
                self.store_property(self.opcode_count, arguments);
                Vec::new()
            }
            ("builtins", "property.__init__", [target, rest @ ..]) => {
                if let Some((id, _)) = Self::instance_identity(target) {
                    self.store_property(id, rest);
                }
                Vec::new()
            }
            ("builtins", "property.__set__", [target, _, _])
            | ("builtins", "property.__delete__", [target, _]) => {
                let slot = if arguments.len() == 3 { 1 } else { 2 };
                if let Some((id, r)) = Self::instance_identity(target) {
                    if r.module == "builtins" && r.name == "property" {
                        if let Some(StackValue::Tuple(slots)) = self.bound_receivers.get(&id) {
                            match slots.get(slot) {
                                Some(StackValue::Global(r)) => {
                                    return vec![Self::callable_invocation(
                                        r.clone(),
                                        op_name,
                                        position,
                                        Some(arguments.len() - 1),
                                    )]
                                }
                                None
                                | Some(StackValue::Primitive {
                                    type_name: "NoneType",
                                    ..
                                }) => return Vec::new(),
                                _ => (),
                            }
                        }
                    }
                }
                self.incomplete_dispatch("Cannot resolve pickle property accessor");
                Vec::new()
            }
            ("builtins", "format", _) => {
                Self::builtins_format_invocations(arguments, op_name, position)
            }
            ("builtins", "str.format", _) => {
                self.str_format_invocations(arguments, op_name, position)
            }
            (
                "string",
                "Formatter.vformat" | "Formatter._vformat",
                [_, format, StackValue::Tuple(args), mapping, ..],
            ) => {
                let Some(text) = self.brace_format_string(format) else {
                    return Vec::new();
                };
                self.collect_format_effects(text, args, Some(mapping), op_name, position)
            }
            ("builtins", "str.format_map", [format, mapping])
            | ("string", "Formatter.vformat", [_, format, _, mapping])
            | ("string", "Formatter._vformat", [_, format, _, mapping, _, _])
            | ("string", "Formatter._vformat", [_, format, _, mapping, _, _, _]) => {
                self.named_format_invocations(format, mapping, op_name, position)
            }
            ("operator", "mod" | "imod", _) => {
                self.operator_mod_invocations(arguments, op_name, position)
            }
            ("string", "Template.substitute" | "Template.safe_substitute", _) => {
                self.template_substitute_invocations(arguments, op_name, position)
            }
            _ => Vec::new(),
        }
    }

    fn callback_dispatch_invocation(
        &mut self,
        callable: &GlobalRef,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Option<CallableInvocation> {
        let module = callable.module.as_str();
        let name = callable.name.as_str();
        let (callback_index, callback_arity) = match (module, name, arguments.len()) {
            ("heapq", "nlargest" | "nsmallest", 3) => {
                if matches!(
                    arguments[2],
                    StackValue::Primitive {
                        type_name: "NoneType",
                        ..
                    }
                ) || matches!(
                    DictKey::from_value(&arguments[0], self.payload),
                    Some(DictKey::Bool(false))
                ) || matches!(DictKey::from_value(&arguments[0],self.payload),Some(DictKey::Integer(n)) if n<=0)
                {
                    return None;
                }
                match self.iterable_nonempty(&arguments[1]) {
                    Some(false) => return None,
                    None if matches!(
                        arguments[1],
                        StackValue::List { .. } | StackValue::Set(_)
                    ) =>
                    {
                        self.incomplete_dispatch("Cannot resolve pickle collection occupancy");
                        return None;
                    }
                    None => self.unresolved_dynamic_call(op_name, position),
                    Some(true) => {}
                }
                let Some(reference) = Self::callable_reference_from_value(arguments.get(2)) else {
                    self.unresolved_dynamic_call(op_name, position);
                    return None;
                };
                let mut call = Self::callable_invocation(reference, op_name, position, Some(1));
                if receiver_sensitive(&call.reference) {
                    let items = match &arguments[1] {
                        StackValue::Tuple(items) => Some(items.as_ref()),
                        StackValue::List { id, .. }
                            if self.lists[*id].len == Some(self.lists[*id].items.len()) =>
                        {
                            Some(self.lists[*id].items.as_slice())
                        }
                        _ => None,
                    };
                    if let Some(items) = items {
                        // One log entry represents all key applications. Check every
                        // receiver, retaining evidence for the first protected target.
                        let mut uncertain = false;
                        for item in items {
                            uncertain |= matches!(item, StackValue::List { .. });
                            uncertain |= is_unresolved_lookup(item);
                            if call.args.is_empty()
                                && sensitive_mutator_invocation_target(
                                    self,
                                    &call.reference,
                                    std::slice::from_ref(item),
                                )
                                .is_some()
                            {
                                call.args = Arc::from([item.clone()]);
                            }
                        }
                        if call.args.is_empty() {
                            call.args = Arc::from(&items[..items.len().min(1)]);
                        }
                        // The stored invocation records one representative
                        // receiver. Do not silently keep stale aliases for
                        // the other key applications.
                        if matches!(mapping_method(&call.reference), Some("clear" | "popitem"))
                            || matches!(
                                call.reference.name.as_str(),
                                "list.reverse" | "list.clear" | "list.pop"
                            )
                        {
                            uncertain |= items.len() != 1;
                            if let [receiver] = call.args.as_ref() {
                                self.apply_callable_tracked_dict_mutation(
                                    &call.reference,
                                    std::slice::from_ref(receiver),
                                );
                                self.apply_discarded_list_call(&call.reference, receiver);
                            }
                        }
                        if uncertain {
                            self.unresolved_dynamic_call(op_name, position);
                        }
                    }
                }
                return Some(call);
            }
            ("builtins" | "__builtin__", "__build_class__", 2..) => (0, 0),
            ("weakref", "ref" | "proxy" | "WeakMethod", 2) => (1, 1),
            ("tokenize", "tokenize", 1) => (0, 0),
            ("re", "sub" | "subn", 3..=5) | ("re", "Pattern.sub" | "Pattern.subn", 3..=4)
                if self.literal_regex_pattern_matches_argument(
                    arguments.first(),
                    arguments.get(2),
                    arguments.get(4),
                ) =>
            {
                (1, 1)
            }
            _ => return None,
        };
        let Some(reference) = Self::callable_reference_from_value(arguments.get(callback_index))
        else {
            if arguments
                .get(callback_index)
                .is_some_and(is_unresolved_lookup)
            {
                self.unresolved_dynamic_call(op_name, position);
            }
            return None;
        };
        Some(Self::callable_invocation(
            reference,
            op_name,
            position,
            Some(callback_arity),
        ))
    }

    fn future_done_state(&self, value: &StackValue) -> Option<bool> {
        match literal_text(value, self.payload, 32)?.as_ref() {
            "FINISHED" | "CANCELLED" | "CANCELLED_AND_NOTIFIED" => Some(true),
            "PENDING" | "RUNNING" => Some(false),
            _ => None,
        }
    }

    fn restore_future(&self, state: &StackValue) -> bool {
        let Some(StackValue::FutureCallbacks(receiver)) = self.stack.last() else {
            return false;
        };
        let StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed: false,
            ..
        } = self.resolve_tracked_dict_alias(state)
        else {
            return false;
        };
        let [(DictKey::Text(key), value)] = entries.as_slice() else {
            return false;
        };
        if key.as_ref() != "_state" || !unknown_key_values.is_empty() {
            return false;
        }
        let Some(done) = self.future_done_state(value) else {
            return false;
        };
        receiver.lock().unwrap().done = done;
        true
    }

    fn future_callback_invocations(
        &mut self,
        callable_reference: &GlobalRef,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if matches!(
            callable_reference.module.as_str(),
            "builtins" | "__builtin__" | "__builtins__"
        ) && matches!(
            callable_reference.name.as_str(),
            "setattr" | "object.__setattr__"
        ) {
            if let [StackValue::FutureCallbacks(receiver), key, value] = arguments {
                if literal_text(key, self.payload, 6).as_deref() == Some("_state") {
                    if let Some(done) = self.future_done_state(value) {
                        // Changing the flag does not run queued callbacks.
                        receiver.lock().unwrap().done = done;
                    } else {
                        self.incomplete_dispatch("Cannot resolve pickle Future state");
                    }
                }
            }
        }
        if Self::is_concurrent_future_symbol(callable_reference, "Future.add_done_callback")
            && arguments.len() == 2
        {
            return self.future_add_done_callback_invocations(arguments, op_name, position);
        }
        if Self::is_concurrent_future_completion_method(callable_reference, arguments.len()) {
            return self.future_completion_invocations(arguments, op_name, position);
        }
        Vec::new()
    }

    fn future_add_done_callback_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let Some(StackValue::FutureCallbacks(receiver)) = arguments.first() else {
            return Vec::new();
        };
        let done = receiver.lock().unwrap().done;
        let callback = if done {
            Self::callable_reference_from_value(arguments.get(1))
        } else {
            arguments
                .get(1)
                .and_then(|value| self.tracked_callable(value))
        };
        let Some(callback) = callback else {
            return Vec::new();
        };
        if done {
            return vec![Self::callable_invocation(
                callback,
                op_name,
                position,
                Some(1),
            )];
        }
        self.future_add_callback(&mut receiver.lock().unwrap(), callback);
        Vec::new()
    }

    fn future_completion_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let Some(StackValue::FutureCallbacks(receiver)) = arguments.first() else {
            return Vec::new();
        };
        let mut state = receiver.lock().unwrap();
        state.done = true;
        let callbacks = std::mem::take(&mut state.callbacks);
        self.tracked_state_bytes -= callbacks.iter().map(Self::callback_cost).sum::<usize>();
        callbacks
            .into_iter()
            .map(|callback| Self::callable_invocation(callback, op_name, position, Some(1)))
            .collect()
    }

    fn is_concurrent_future_symbol(reference: &GlobalRef, name: &str) -> bool {
        matches!(
            reference.module.as_str(),
            "concurrent.futures" | "concurrent.futures._base"
        ) && reference.name == name
    }

    fn is_concurrent_future_completion_method(reference: &GlobalRef, arity: usize) -> bool {
        matches!(
            (reference.module.as_str(), reference.name.as_str(), arity),
            (
                "concurrent.futures" | "concurrent.futures._base",
                "Future.set_result" | "Future.set_exception",
                2
            ) | (
                "concurrent.futures" | "concurrent.futures._base",
                "Future.cancel",
                1
            )
        )
    }

    fn regex_input<'b>(&'b self, value: &'b StackValue) -> Option<Cow<'b, str>> {
        // One character per byte preserves binary dot and literal semantics.
        // UTF-8 decoding could lose matches or merge several input bytes.
        match value {
            StackValue::Bytes { start, end } => {
                let bytes = self.payload.get(*start..*end)?;
                (bytes.len() <= crate::stack::MAX_STACK_BYTES_PREVIEW)
                    .then(|| Cow::Owned(bytes.iter().copied().map(char::from).collect()))
            }
            StackValue::ByteArray(data, _) => {
                let bytes = data.lock().ok()?;
                Some(Cow::Owned(
                    bytes.as_ref()?.iter().copied().map(char::from).collect(),
                ))
            }
            _ => crate::stack::stack_value_text(value, self.payload),
        }
    }

    fn literal_regex_pattern_matches_argument(
        &self,
        pattern_value: Option<&StackValue>,
        input_value: Option<&StackValue>,
        flags_value: Option<&StackValue>,
    ) -> bool {
        let Some(mut pattern) = self.regex_pattern_from_value(pattern_value) else {
            return false;
        };
        if flags_value.is_some() {
            pattern.flags = flags_value.and_then(Self::stack_value_integer);
        }
        let Some(input) = input_value.and_then(|value| self.regex_input(value)) else {
            // Unknown binary contents cannot establish a mismatch.
            return matches!(
                input_value,
                Some(StackValue::ByteArray(..) | StackValue::Bytes { .. })
            );
        };
        Self::regex_pattern_may_match_literal(&pattern.pattern, &input, pattern.flags)
    }

    fn regex_scanner_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let [StackValue::RegexScanner { rules, flags }, subject] = arguments else {
            return Vec::new();
        };
        let Some(input) = self.regex_input(subject) else {
            self.incomplete_dispatch("Cannot determine re.Scanner input");
            return Vec::new();
        };
        // Scanner matches at the current position, stops on failure, and
        // can invoke several different actions. Never run a model regex.
        let mut reached = Vec::new();
        let mut exhausted = false;
        if *flags == Some(0)
            && rules
                .iter()
                .all(|r| r.all_actions_tracked && Self::is_plain_regex_literal(&r.pattern))
        {
            let mut rest = input.as_ref();
            let mut seen = vec![false; rules.len()];
            let mut budget = MAX_TRACKED_STATE_BYTES;
            'scan: while !rest.is_empty() && reached.len() < rules.len() {
                for (i, rule) in rules.iter().enumerate() {
                    let Some(remaining) =
                        budget.checked_sub(1 + rule.pattern.len().min(rest.len()))
                    else {
                        exhausted = true;
                        break 'scan;
                    };
                    budget = remaining;
                    if rule.pattern.is_empty() {
                        break 'scan;
                    }
                    if let Some(next) = rest.strip_prefix(&rule.pattern) {
                        if !seen[i] {
                            reached.push(i);
                            seen[i] = true;
                        }
                        rest = next;
                        continue 'scan;
                    }
                }
                break;
            }
        } else {
            // Unsupported patterns or skipped non-callable rules can advance
            // the cursor. An earlier possible match never excludes a later one.
            for (i, rule) in rules.iter().enumerate() {
                if LiteralDeadline::expired() {
                    exhausted = true;
                    break;
                }
                if Self::regex_pattern_may_match_literal(&rule.pattern, &input, *flags) {
                    reached.push(i);
                }
            }
        }
        drop(input);
        if exhausted {
            self.incomplete_dispatch("Cannot resolve all re.Scanner actions");
        }
        let mut out = Vec::new();
        let mut cost = 0usize;
        for i in reached {
            let action = &rules[i].action;
            cost = cost.saturating_add(
                2 * size_of::<CallableInvocation>() + action.module.len() + action.name.len(),
            );
            if !self.can_reserve_tracked_bytes(cost, "scanner_callbacks") {
                break;
            }
            out.push(Self::callable_invocation(
                action.clone(),
                op_name,
                position,
                Some(2),
            ));
        }
        out
    }

    fn regex_pattern_from_value<'b>(
        &'b self,
        value: Option<&'b StackValue>,
    ) -> Option<RegexPatternSpec<'b>> {
        match value {
            Some(StackValue::RegexPattern { pattern, flags }) => Some(RegexPatternSpec {
                pattern: Cow::Borrowed(pattern),
                flags: *flags,
            }),
            Some(value) => self.regex_input(value).map(|pattern| RegexPatternSpec {
                pattern,
                flags: Some(0),
            }),
            None => None,
        }
    }

    fn is_regex_metacharacter(character: char) -> bool {
        matches!(
            character,
            '.' | '^' | '$' | '*' | '+' | '?' | '{' | '}' | '[' | ']' | '\\' | '|' | '(' | ')'
        )
    }

    fn is_plain_regex_literal(pattern: &str) -> bool {
        !pattern.chars().any(Self::is_regex_metacharacter)
    }

    // Only a definite mismatch rules out a callback. Unmodeled expressions
    // remain possible matches, without compiling or running untrusted regexes.
    fn regex_pattern_may_match_literal(pattern: &str, input: &str, flags: Option<isize>) -> bool {
        // Expiry marks the scan incomplete at finalization. It is not
        // evidence that this rule (or a later one) invokes its callback.
        if LiteralDeadline::expired() {
            return false;
        }
        if pattern.contains('|') {
            return pattern.contains(['\\', '(', ')'])
                || pattern
                    .split('|')
                    .any(|branch| Self::regex_pattern_may_match_literal(branch, input, flags));
        }

        let may_enable = |flag| flags.is_none_or(|bits| bits & flag != 0);
        let ignore_case = may_enable(REGEX_FLAG_IGNORECASE);
        if Self::is_plain_regex_literal(pattern) {
            return input.contains(pattern)
                || (ignore_case && input.to_lowercase().contains(&pattern.to_lowercase()));
        }

        let anchored_start = pattern.starts_with('^');
        let anchored_end = pattern.ends_with('$');
        if anchored_start || anchored_end {
            let inner = pattern.strip_prefix('^').unwrap_or(pattern);
            let inner = inner.strip_suffix('$').unwrap_or(inner);
            if !Self::is_plain_regex_literal(inner) {
                return true;
            }
            if ignore_case && (!input.is_ascii() || !inner.is_ascii()) {
                return true; // CPython Unicode folding has non-ASCII equivalents.
            }
            let matches = |line: &str| {
                let candidate = match (anchored_start, anchored_end) {
                    (true, true) => Some(line),
                    (true, false) => line.get(..inner.len()),
                    _ => line.get(line.len().saturating_sub(inner.len())..),
                };
                candidate.is_some_and(|part| {
                    part == inner || (ignore_case && part.eq_ignore_ascii_case(inner))
                })
            };
            return matches(input)
                || (anchored_end && input.strip_suffix('\n').is_some_and(matches))
                || (may_enable(REGEX_FLAG_MULTILINE) && input.split('\n').any(matches));
        }

        let same_char =
            |a: char, b: char| a == b || (ignore_case && a.to_lowercase().eq(b.to_lowercase()));
        if let Some(class) = pattern.strip_prefix('[').and_then(|p| p.strip_suffix(']')) {
            let negated = class.starts_with('^');
            let chars = class.strip_prefix('^').unwrap_or(class);
            if chars.is_empty() || chars.contains(['[', ']', '\\', '-']) {
                return true;
            }
            let mut comparisons = 0usize;
            for c in input.chars() {
                let mut contains = false;
                for candidate in chars.chars() {
                    comparisons += 1;
                    if comparisons % TIME_CHECK_INTERVAL_COMPARISONS == 0
                        && LiteralDeadline::expired()
                    {
                        return false;
                    }
                    if same_char(c, candidate) {
                        contains = true;
                        break;
                    }
                }
                if contains != negated {
                    return true;
                }
            }
            return false;
        }

        match pattern {
            "." | ".+" | ".+?" => input
                .chars()
                .any(|c| c != '\n' || may_enable(REGEX_FLAG_DOTALL)),
            _ => {
                // Of the simple one-character quantifiers, only '+' can fail.
                let mut chars = pattern.chars();
                match (chars.next(), chars.next(), chars.next()) {
                    (Some(atom), Some('+'), None) if !Self::is_regex_metacharacter(atom) => {
                        input.chars().any(|c| same_char(atom, c))
                    }
                    _ => true,
                }
            }
        }
    }

    fn builtins_format_invocations(
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if !(1..=2).contains(&arguments.len()) {
            return Vec::new();
        }
        let Some(StackValue::Constructed {
            reference: receiver_reference,
            ..
        }) = arguments.first()
        else {
            return Vec::new();
        };
        Self::format_invocation(receiver_reference, op_name, position)
            .into_iter()
            .collect()
    }

    fn str_format_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if arguments.len() < 2 {
            return Vec::new();
        }
        let Some(format_string) = self.brace_format_string(&arguments[0]) else {
            return Vec::new();
        };
        self.collect_format_effects(format_string, &arguments[1..], None, op_name, position)
    }

    fn named_format_invocations(
        &mut self,
        format: &StackValue,
        mapping: &StackValue,
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let Some(format_string) = self.brace_format_string(format) else {
            return Vec::new();
        };
        self.collect_format_effects(format_string, &[], Some(mapping), op_name, position)
    }

    fn collect_format_effects(
        &mut self,
        format_string: &str,
        arguments: &[StackValue],
        mapping: Option<&StackValue>,
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let mut numbering = FormatFieldNumbering::Unset;
        let mut effects = FormatEffects::default();
        let mut work = MAX_MAPPING_TRAVERSAL_NODES * MAX_TRACKED_TUPLE_ITEMS;
        let _ = Self::visit_format_fields(format_string, 0, &mut |root, suffix, convert| {
            let mut path = Vec::new();
            let receiver = if root.is_empty() {
                let index = match numbering {
                    FormatFieldNumbering::Unset => 0,
                    FormatFieldNumbering::Auto(next) => next,
                    FormatFieldNumbering::Manual => return None,
                };
                numbering = FormatFieldNumbering::Auto(index + 1);
                arguments.get(index)?
            } else if let Some(index) = Self::parse_str_format_decimal_index(root) {
                if matches!(numbering, FormatFieldNumbering::Auto(_)) {
                    return None;
                }
                numbering = FormatFieldNumbering::Manual;
                arguments.get(index)?
            } else {
                path.push(Some(DictKey::Text(root.into())));
                mapping?
            };
            let mut uncertain = false;
            let selected = self.format_lookup(receiver, path, suffix, &mut uncertain, &mut work);
            let (reference, format) = match selected {
                MappingLookup::Found(factory) => (Some(factory), false),
                MappingLookup::Value(StackValue::Constructed { reference, .. }) if !convert => {
                    (Some(reference), true)
                }
                MappingLookup::BudgetExceeded => {
                    self.record_tracked_state_budget_exhausted(
                        "mapping_traversal_nodes",
                        MAX_MAPPING_TRAVERSAL_NODES + 1,
                    );
                    return None;
                }
                _ => (None, false),
            };
            if let Some(r) = reference.filter(|r| effects.seen.insert(*r as *const _)) {
                let bytes = size_of::<CallableInvocation>() + Self::callback_cost(r) + 16;
                let total =
                    self.tracked_state_bytes + self.tracked_stack_bytes + effects.retained + bytes;
                if total > MAX_TRACKED_STATE_BYTES {
                    self.record_tracked_state_budget_exhausted("format_effects", total);
                    return None;
                }
                effects.retained += bytes;
                if format {
                    effects
                        .calls
                        .extend(Self::format_invocation(r, op_name, position));
                } else {
                    effects
                        .calls
                        .push(Self::zero_arg_invocation(r, op_name, position));
                }
            }
            if uncertain {
                self.unresolved_mapping();
            }
            Some(())
        });
        effects.calls
    }

    fn format_lookup<'b, 'c>(
        &'b self,
        mut receiver: &'b StackValue,
        mut path: Vec<Option<DictKey<'c>>>,
        mut suffix: &'c str,
        uncertain: &mut bool,
        work: &mut usize,
    ) -> MappingLookup<'b> {
        // Alternating subscripts and ChainMap.maps selections share the
        // same work budget, including nested specifications and fields.
        loop {
            let (items, remaining) = Self::format_item_path(suffix);
            path.extend(items);
            if !path.is_empty() {
                match self.mapping_lookup_bounded(
                    receiver,
                    MappingQuery::Path(&path),
                    uncertain,
                    work,
                ) {
                    MappingLookup::Value(v) => receiver = v,
                    effect => return effect,
                }
                path.clear();
            }
            if remaining.is_empty() {
                return MappingLookup::Value(receiver);
            }
            let Some((index, tail)) = remaining
                .strip_prefix(".maps[")
                .and_then(|s| s.split_once(']'))
            else {
                if remaining.starts_with('.') && remaining.contains('[') {
                    *uncertain = true;
                }
                return MappingLookup::Missing;
            };
            if *work == 0 {
                return MappingLookup::BudgetExceeded;
            }
            *work -= 1;
            let Some(index) = Self::parse_str_format_decimal_index(index) else {
                return MappingLookup::Missing;
            };
            if !Self::instance_identity(receiver)
                .is_some_and(|(_, r)| r.module == "collections" && r.name == "ChainMap")
            {
                *uncertain = true;
                return MappingLookup::Missing;
            }
            let Some(value) = self.maps(receiver).and_then(|maps| maps.get(index)) else {
                *uncertain = true;
                return MappingLookup::Missing;
            };
            receiver = value;
            suffix = tail;
        }
    }

    fn visit_format_fields(
        format_string: &str,
        depth: usize,
        visit: &mut impl FnMut(&str, &str, bool) -> Option<()>,
    ) -> Option<()> {
        if depth > MAX_STR_FORMAT_FIELD_NESTING {
            return Some(());
        }
        let bytes = format_string.as_bytes();
        let mut cursor = 0;
        while cursor < bytes.len() {
            match bytes[cursor] {
                brace @ (b'{' | b'}') if bytes.get(cursor + 1) == Some(&brace) => cursor += 2,
                b'{' => {
                    let (field, next_cursor) =
                        Self::extract_str_format_field(format_string, cursor + 1)?;
                    let (name, spec) = Self::str_format_field_name_and_spec(field);
                    let end = name.find(['[', '.']).unwrap_or(name.len());
                    visit(
                        &name[..end],
                        &name[end..],
                        field[name.len()..].starts_with('!'),
                    )?;
                    if let Some(spec) = spec {
                        Self::visit_format_fields(spec, depth + 1, visit)?;
                    }
                    cursor = next_cursor;
                }
                b'}' => return None,
                _ => cursor += 1,
            }
        }
        Some(())
    }

    fn extract_str_format_field(format_string: &str, start: usize) -> Option<(&str, usize)> {
        let bytes = format_string.as_bytes();
        let mut cursor = start;
        let mut nested_depth = 0usize;

        while cursor < bytes.len() {
            match bytes[cursor] {
                b'[' => {
                    // A literal brace inside a subscript is part of the key.
                    let end = bytes[cursor + 1..].iter().position(|c| *c == b']')?;
                    cursor += end + 2;
                }
                b'{' if bytes.get(cursor + 1) == Some(&b'{') => {
                    cursor += 2;
                }
                b'{' => {
                    nested_depth += 1;
                    cursor += 1;
                }
                b'}' if nested_depth == 0 => {
                    return Some((&format_string[start..cursor], cursor + 1));
                }
                b'}' => {
                    nested_depth -= 1;
                    cursor += 1;
                }
                _ => cursor += 1,
            }
        }
        None
    }

    fn str_format_field_name_and_spec(field: &str) -> (&str, Option<&str>) {
        let bytes = field.as_bytes();
        let mut delimiter_index = bytes.len();
        let mut format_spec = None;
        let mut item_depth = 0usize;
        for (index, byte) in bytes.iter().enumerate() {
            match byte {
                b'[' => item_depth += 1,
                b']' if item_depth > 0 => item_depth -= 1,
                b'!' | b':' if item_depth == 0 => {
                    if delimiter_index == bytes.len() {
                        delimiter_index = index;
                    }
                    if *byte == b':' {
                        format_spec = Some(&field[index + 1..]);
                        break;
                    }
                }
                _ => {}
            }
        }

        (&field[..delimiter_index], format_spec)
    }

    fn format_item_path(mut suffix: &str) -> (Vec<Option<DictKey<'_>>>, &str) {
        let mut path = Vec::new();
        while let Some(rest) = suffix.strip_prefix('[') {
            let Some((key, remaining)) = rest.split_once(']') else {
                break;
            };
            if key.is_empty() || (!remaining.is_empty() && !remaining.starts_with(['[', '.'])) {
                break;
            }
            let key = if Self::is_str_format_decimal_syntax(key) {
                let Some(index) = Self::parse_str_format_decimal_index(key) else {
                    break;
                };
                DictKey::Integer(index as i128)
            } else {
                DictKey::Text(key.into())
            };
            path.push(Some(key));
            if path.len() > MAX_MAPPING_TRAVERSAL_NODES {
                break;
            }
            suffix = remaining;
        }
        (path, suffix)
    }

    fn parse_str_format_decimal_index(value: &str) -> Option<usize> {
        let mut chars = value.chars();
        let first = chars.next()?;
        let mut index = usize::try_from(Self::str_format_decimal_digit_value(first)?).ok()?;
        for ch in chars {
            let digit = usize::try_from(Self::str_format_decimal_digit_value(ch)?).ok()?;
            index = index.checked_mul(10)?.checked_add(digit)?;
        }
        (index <= isize::MAX as usize).then_some(index)
    }

    fn is_str_format_decimal_syntax(value: &str) -> bool {
        !value.is_empty()
            && value
                .chars()
                .all(|ch| Self::str_format_decimal_digit_value(ch).is_some())
    }

    fn str_format_decimal_digit_value(ch: char) -> Option<u32> {
        let codepoint = ch as u32;
        Self::str_format_decimal_digit_value_in_ranges(
            codepoint,
            STR_FORMAT_DECIMAL_ZERO_CODEPOINTS,
        )
        .or_else(|| {
            (RUNTIME_PYTHON_MINOR_VERSION.load(Ordering::Relaxed) >= 12)
                .then(|| {
                    Self::str_format_decimal_digit_value_in_ranges(
                        codepoint,
                        PYTHON_3_12_PLUS_STR_FORMAT_DECIMAL_ZERO_CODEPOINTS,
                    )
                })
                .flatten()
        })
        .or_else(|| {
            (RUNTIME_PYTHON_MINOR_VERSION.load(Ordering::Relaxed) >= 14)
                .then(|| {
                    Self::str_format_decimal_digit_value_in_ranges(
                        codepoint,
                        PYTHON_3_14_PLUS_STR_FORMAT_DECIMAL_ZERO_CODEPOINTS,
                    )
                })
                .flatten()
        })
    }

    fn str_format_decimal_digit_value_in_ranges(
        codepoint: u32,
        zero_codepoints: &[u32],
    ) -> Option<u32> {
        zero_codepoints.iter().find_map(|zero| {
            let upper_bound = zero.checked_add(10)?;
            if codepoint >= *zero && codepoint < upper_bound {
                Some(codepoint - *zero)
            } else {
                None
            }
        })
    }

    fn operator_mod_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if arguments.len() != 2
            || !self.percent_format_string_may_use_mapping_key(arguments.first())
        {
            return Vec::new();
        }
        self.mapping_query_invocations(
            arguments.get(1),
            MappingQuery::Key(&None),
            op_name,
            position,
        )
    }

    fn mapping_query_invocations(
        &mut self,
        mapping: Option<&StackValue>,
        query: MappingQuery<'_>,
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        let Some(mapping) = mapping else {
            return Vec::new();
        };
        let mut uncertain = false;
        let calls = match self.mapping_lookup(mapping, query, &mut uncertain) {
            MappingLookup::Found(default_factory) => {
                vec![Self::zero_arg_invocation(
                    default_factory,
                    op_name,
                    position,
                )]
            }
            MappingLookup::BudgetExceeded => {
                self.record_tracked_state_budget_exhausted(
                    "mapping_traversal_nodes",
                    MAX_MAPPING_TRAVERSAL_NODES + 1,
                );
                Vec::new()
            }
            MappingLookup::Missing | MappingLookup::Value(_) => Vec::new(),
        };
        if uncertain {
            self.unresolved_mapping();
        }
        calls
    }

    fn mapping_lookup<'b>(
        &'b self,
        mapping: &'b StackValue,
        query: MappingQuery<'_>,
        uncertain: &mut bool,
    ) -> MappingLookup<'b> {
        let mut work = MAX_MAPPING_TRAVERSAL_NODES;
        self.mapping_lookup_bounded(mapping, query, uncertain, &mut work)
    }

    fn mapping_lookup_bounded<'b>(
        &'b self,
        mapping: &'b StackValue,
        query: MappingQuery<'_>,
        uncertain: &mut bool,
        work: &mut usize,
    ) -> MappingLookup<'b> {
        // A single-key lookup skips repeated aliases across the entire ChainMap.
        // A format path may revisit a memo slot since each descent consumes a key.
        let (mut path, mut seen) = match &query {
            MappingQuery::Key(key) | MappingQuery::Count(key) => {
                (std::slice::from_ref(*key), Some(HashSet::new()))
            }
            MappingQuery::Path(path) => (*path, None),
        };
        let mut remaining = MAX_MAPPING_TRAVERSAL_NODES;
        let mut pending = vec![std::slice::from_ref(mapping).iter()];
        while let Some(layer) = pending.last_mut() {
            let Some(mapping) = layer.next() else {
                pending.pop();
                continue;
            };
            if remaining == 0 || *work == 0 {
                return MappingLookup::BudgetExceeded;
            }
            remaining -= 1;
            *work -= 1;
            if matches!(query, MappingQuery::Path(_)) {
                if let [Some(DictKey::Integer(index)), tail @ ..] = path {
                    let index = *index as usize;
                    let item = match mapping {
                        StackValue::Tuple(items) => items.get(index),
                        StackValue::List { id, .. } => {
                            let list = &self.lists[*id];
                            *uncertain |=
                                index >= list.items.len() && list.len.is_none_or(|n| index < n);
                            list.items.get(index)
                        }
                        StackValue::UntrackedTuple(n) if index < *n => {
                            *uncertain = true;
                            None
                        }
                        _ => None,
                    };
                    if let Some(item) = item {
                        if tail.is_empty() {
                            return MappingLookup::Value(item);
                        }
                        pending.clear();
                        pending.push(std::slice::from_ref(item).iter());
                        path = tail;
                        continue;
                    }
                }
            }
            if let Some(maps) = self.maps(mapping) {
                pending.push(maps.iter());
                continue;
            }
            match self.resolve_tracked_dict_alias(mapping) {
                StackValue::DefaultDict { default_factory } => {
                    return MappingLookup::Found(default_factory);
                }
                StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    ..
                } => {
                    if let (Some(seen), Some(index)) =
                        (&mut seen, Self::tracked_dict_memo_index(mapping))
                    {
                        if !seen.insert(index) {
                            continue;
                        }
                    }
                    let Some((key, tail)) = path.split_first() else {
                        return MappingLookup::BudgetExceeded;
                    };
                    // Even a passive value at an opaque key can change a count.
                    if matches!(query, MappingQuery::Count(_))
                        && (*unknown_key_values_overflowed || !unknown_key_values.is_empty())
                    {
                        *uncertain = true;
                    }
                    *uncertain |= unknown_key_values
                        .iter()
                        .any(Self::tracked_dict_value_is_security_relevant);
                    let Some(key) = key else {
                        if *unknown_key_values_overflowed || !unknown_key_values.is_empty() {
                            return MappingLookup::BudgetExceeded;
                        }
                        continue;
                    };
                    let Some((_, value)) = entries.iter().find(|(candidate, _)| candidate == key)
                    else {
                        if *unknown_key_values_overflowed {
                            return MappingLookup::BudgetExceeded;
                        }
                        continue;
                    };
                    if tail.is_empty() {
                        return MappingLookup::Value(value);
                    }
                    // A matching prefix shadows all outer ChainMap alternatives,
                    // even when the rest of the path has no default factory.
                    pending.clear();
                    pending.push(std::slice::from_ref(value).iter());
                    path = tail;
                }
                StackValue::MappingWrapper {
                    reference,
                    mappings,
                    ..
                } if reference.module == "collections" && reference.name == "ChainMap" => {
                    pending.push(mappings.iter());
                }
                StackValue::MappingWrapper {
                    reference,
                    mappings,
                    ..
                } if reference.module == "types" && reference.name == "MappingProxyType" => {
                    if let Some(inner) = mappings.first() {
                        pending.push(std::slice::from_ref(inner).iter());
                    }
                }
                _ if matches!(query, MappingQuery::Count(_)) => *uncertain = true,
                _ => {}
            }
        }
        MappingLookup::Missing
    }

    fn tracked_dict_memo_index(value: &StackValue) -> Option<i64> {
        match value {
            StackValue::TrackedDict { memo_index, .. } => {
                memo_index.as_ref().map(|id| id.load(Ordering::Relaxed))
            }
            _ => None,
        }
    }

    fn memoized_tracked_dict(&self, value: &StackValue) -> Option<&StackValue> {
        self.memo
            .get(&Self::tracked_dict_memo_index(value)?)
            .filter(|stored| matches!(stored, StackValue::TrackedDict { .. }))
    }

    // Traversals use the original alias's memo index as their visit key.
    fn resolve_tracked_dict_alias<'b>(&'b self, value: &'b StackValue) -> &'b StackValue {
        self.memoized_tracked_dict(value).unwrap_or(value)
    }

    fn template_substitute_invocations(
        &mut self,
        arguments: &[StackValue],
        op_name: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if arguments.len() != 2 || !Self::string_template_may_lookup(arguments.first()) {
            return Vec::new();
        }
        self.mapping_query_invocations(
            arguments.get(1),
            MappingQuery::Key(&None),
            op_name,
            position,
        )
    }

    fn template_mapping_callbacks_complete(&self, invocation: &CallableInvocation) -> bool {
        if invocation.positional_arg_count != Some(invocation.args.len())
            || !matches!(invocation.args.len(), 1 | 2)
            || invocation.op_name != "REDUCE"
            || invocation
                .keyword_arg_names
                .as_ref()
                .is_some_and(|names| !names.is_empty())
            || self.template_receiver_may_have_mutated
        {
            return false;
        }
        let Some(StackValue::StringTemplate { template }) = invocation.args.first() else {
            return false;
        };
        if !Self::template_has_reachable_lookup(
            template,
            invocation.reference.name == "Template.safe_substitute",
        ) {
            return true;
        }
        // The omitted mapping is the authenticated, empty canonical default.
        let Some(mapping) = invocation.args.get(1) else {
            return true;
        };
        let mut mapping = mapping;
        if Self::instance_identity(mapping)
            .is_some_and(|(_, r)| r.module == "collections" && r.name == "defaultdict")
        {
            if let Some([entries, fallback]) = self.maps(mapping) {
                if self.iterable_nonempty(entries) != Some(false) {
                    return false;
                }
                mapping = fallback;
            }
        }
        match self.resolve_tracked_dict_alias(mapping) {
            StackValue::Constructed { reference, defaultdict_without_factory: true, .. } => {
                !reference.malformed && reference.module == "collections" && reference.name == "defaultdict"
            }
            StackValue::DefaultDict { default_factory } => {
                // Its factory call is emitted separately. Only this reviewed factory
                // also proves that converting the returned value cannot call user code.
                !default_factory.malformed
                    && default_factory.module == "collections"
                    && default_factory.name == "defaultdict"
            }
            StackValue::TrackedDict {
                entries,
                unknown_key_values,
                unknown_key_values_overflowed,
                ..
            } => {
                !*unknown_key_values_overflowed
                    && unknown_key_values.is_empty()
                    && entries.iter().all(|(_, value)| {
                            matches!(
                                value,
                                StackValue::Text { .. }
                                    | StackValue::TextSpan { .. }
                                    | StackValue::Bytes { .. }
                                    | StackValue::List { .. }
            | StackValue::Primitive { .. }
                            ) || matches!(
                                value,
                                StackValue::Constructed { reference, defaultdict_without_factory: true, .. }
                                    if !reference.malformed && reference.module == "collections" && reference.name == "defaultdict"
                            )
                        })
            }
            _ => false,
        }
    }

    fn template_has_reachable_lookup(template: &str, safe_substitute: bool) -> bool {
        // Canonical Template identifiers use ASCII (?a:[_a-z][_a-z0-9]*).
        // This linear scan allocates nothing and never evaluates mapping protocols.
        let bytes = template.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'$' {
                index += 1;
                continue;
            }
            index += 1;
            if bytes.get(index) == Some(&b'$') {
                index += 1;
                continue;
            }
            let braced = bytes.get(index) == Some(&b'{');
            let start = index + usize::from(braced);
            let mut end = start;
            if bytes
                .get(end)
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
            {
                end += 1;
                while bytes
                    .get(end)
                    .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                {
                    end += 1;
                }
                if !braced || bytes.get(end) == Some(&b'}') {
                    return true;
                }
            }
            if !safe_substitute {
                // substitute raises on the first invalid match before any later lookup.
                return false;
            }
        }
        false
    }

    fn string_template_may_lookup(value: Option<&StackValue>) -> bool {
        let Some(StackValue::StringTemplate { template }) = value else {
            return false;
        };
        Self::template_literal_contains_placeholder(template)
    }

    fn template_literal_contains_placeholder(template: &str) -> bool {
        let mut chars = template.chars().peekable();
        while let Some(character) = chars.next() {
            if character != '$' {
                continue;
            }
            match chars.peek() {
                Some('$') => {
                    chars.next();
                }
                Some(_) => return true,
                None => {}
            }
        }
        false
    }

    fn brace_format_string<'b>(&self, value: &'b StackValue) -> Option<&'b str>
    where
        'a: 'b,
    {
        let text = match value {
            StackValue::Text { value, .. } => value.as_ref(),
            StackValue::TextSpan { start, end, .. } => {
                std::str::from_utf8(self.payload.get(*start..*end)?).ok()?
            }
            _ => return None,
        };
        Self::brace_format_literal_contains_field(text).then_some(text)
    }

    fn brace_format_literal_contains_field(format_string: &str) -> bool {
        let mut chars = format_string.chars().peekable();
        while let Some(character) = chars.next() {
            if character != '{' {
                continue;
            }
            if chars.peek() == Some(&'{') {
                chars.next();
                continue;
            }
            return true;
        }
        false
    }

    fn percent_format_string_may_use_mapping_key(&self, value: Option<&StackValue>) -> bool {
        let Some(format_string) =
            value.and_then(|value| crate::stack::stack_value_text(value, self.payload))
        else {
            return false;
        };
        Self::percent_format_literal_contains_mapping_key(&format_string)
    }

    fn percent_format_literal_contains_mapping_key(format_string: &str) -> bool {
        let mut chars = format_string.chars().peekable();
        while let Some(character) = chars.next() {
            if character != '%' {
                continue;
            }
            match chars.peek() {
                Some('%') => {
                    chars.next();
                }
                Some('(') => return true,
                _ => {}
            }
        }
        false
    }

    fn iterable_nonempty(&self, value: &StackValue) -> Option<bool> {
        match value {
            StackValue::FrozenSet(occupied) => Some(*occupied),
            StackValue::Set(state) => match state.load(Ordering::Relaxed) {
                EMPTY => Some(false),
                OCCUPIED => Some(true),
                _ => None,
            },
            StackValue::TrackedDict { .. } => Some(!self.empty_build_state(value)),
            StackValue::UntrackedTuple(len) => Some(*len > 0),
            StackValue::List { id, .. } => self.lists[*id].len.map(|n| n > 0),
            StackValue::Tuple(items) => Some(!items.is_empty()),
            StackValue::Text { value, .. } => Some(!value.is_empty()),
            StackValue::TextSpan { start, end, .. } | StackValue::Bytes { start, end } => {
                Some(start < end)
            }
            _ => None,
        }
    }

    fn format_invocation(
        receiver_reference: &GlobalRef,
        op_name: &'static str,
        position: usize,
    ) -> Option<CallableInvocation> {
        if receiver_reference.malformed {
            return None;
        }
        Some(CallableInvocation {
            reference: Self::constructed_protocol_method_reference(
                receiver_reference,
                "__format__",
            ),
            op_name,
            opcode_position: position,
            positional_arg_count: Some(1),
            build_uses_slot_state: None,
            keyword_arg_names: None,
            args: Default::default(),
        })
    }

    fn sequence_call<'n, 'v>(
        module: &str,
        name: &'n str,
        args: &'v [StackValue],
    ) -> (&'n str, &'v [StackValue]) {
        match (module, name, args) {
            ("builtins", "list.__call__", _) => ("list", args),
            ("builtins", "tuple.__call__", _) => ("tuple", args),
            (
                "builtins",
                "tuple.__new__" | "list.__new__" | "type.__call__",
                [StackValue::Global(cls), rest @ ..],
            ) if !cls.malformed
                && matches!(
                    cls.module.as_str(),
                    "builtins" | "__builtin__" | "__builtins__"
                ) =>
            {
                match (name, cls.name.as_str()) {
                    ("tuple.__new__" | "type.__call__", "tuple") => ("tuple", rest),
                    ("list.__new__", "list") => ("list", &[]),
                    ("type.__call__", "list") => ("list", rest),
                    _ => (name, args),
                }
            }
            (
                "operator" | "_operator",
                "__add__" | "__concat__" | "__mul__" | "__iadd__" | "__iconcat__" | "__imul__"
                | "__setitem__",
                _,
            ) => (name.trim_matches('_'), args),
            _ => (name, args),
        }
    }

    // Match the callable and its positional shape together. Some consumers require
    // an iterator itself, while others also propagate callbacks from itertools.tee.
    fn consumed_iterator_callable<'b>(
        module: &str,
        name: &str,
        arguments: &'b [StackValue],
    ) -> Option<&'b IteratorCallback> {
        let module = match module {
            "__builtin__" | "__builtins__" => "builtins",
            "_operator" => "operator",
            other => other,
        };
        let (name, arguments) = Self::sequence_call(module, name, arguments);
        let (module, name) = match (module, name) {
            ("builtins", "list.__iadd__") => ("operator", "iadd"),
            ("builtins", "list.__setitem__") => ("operator", "setitem"),
            _ => (module, name),
        };
        let input = match (module, name, arguments) {
            (
                "builtins",
                "all" | "any" | "bytearray" | "bytes" | "dict" | "frozenset" | "list" | "max"
                | "min" | "set" | "sorted" | "tuple",
                [value],
            )
            | ("builtins", "sum" | "next", [value] | [value, _])
            | ("collections", "deque", [value] | [value, _]) => {
                return Self::direct_iterator_callable(value)
            }
            (
                "builtins",
                "str.join",
                [StackValue::Text { .. } | StackValue::TextSpan { .. }, value],
            ) => {
                return Self::direct_iterator_callable(value);
            }
            ("builtins", "bytes.join", [separator, value])
                if matches!(separator, StackValue::Bytes { .. })
                    || Self::is_constructed_builtin(separator, "bytes") =>
            {
                return Self::direct_iterator_callable(value);
            }
            ("builtins", "bytearray.join", [separator, value])
                if Self::is_constructed_builtin(separator, "bytearray") =>
            {
                return Self::direct_iterator_callable(value);
            }

            // Check eligible inputs in order, recording only the first callback.
            ("itertools", "product", _)
            | ("statistics", "fmean" | "harmonic_mean", [_] | [_, _]) => {
                return arguments.iter().find_map(Self::call_iterator_callable_ref);
            }
            (
                "builtins",
                "frozenset.difference"
                | "frozenset.intersection"
                | "frozenset.isdisjoint"
                | "frozenset.symmetric_difference"
                | "frozenset.union"
                | "set.difference"
                | "set.difference_update"
                | "set.intersection"
                | "set.intersection_update"
                | "set.isdisjoint"
                | "set.symmetric_difference"
                | "set.symmetric_difference_update"
                | "set.union"
                | "set.update",
                [_, inputs @ ..],
            ) => {
                return inputs.iter().find_map(Self::call_iterator_callable_ref);
            }

            ("operator", "contains" | "countOf" | "indexOf", [value, _])
            | ("itertools", "permutations", [value] | [value, _])
            | ("itertools", "combinations" | "combinations_with_replacement", [value, _])
            | ("collections", "Counter" | "OrderedDict" | "UserDict" | "UserList", [value])
            | ("math", "fsum" | "prod", [value])
            | (
                "statistics",
                "geometric_mean" | "mean" | "median" | "median_high" | "median_low" | "mode"
                | "multimode" | "quantiles",
                [value],
            )
            | (
                "statistics",
                "median_grouped" | "pstdev" | "pvariance" | "stdev" | "variance",
                [value] | [value, _],
            )
            | ("weakref", "WeakKeyDictionary" | "WeakSet" | "WeakValueDictionary", [value])
            | ("builtins", "dict.fromkeys", [value] | [value, _]) => value,

            ("array", "array" | "array.extend", [_, value])
            | ("heapq", "nlargest" | "nsmallest", [_, value] | [_, value, _])
            | (
                "builtins",
                "bytearray.__init__" | "bytearray.extend" | "dict.__init__" | "dict.update"
                | "list.__init__" | "list.extend" | "set.__init__",
                [_, value],
            )
            | (
                "collections",
                "ChainMap.update"
                | "Counter.__init__"
                | "Counter.subtract"
                | "Counter.update"
                | "defaultdict.update"
                | "deque.__init__"
                | "deque.extend"
                | "deque.extendleft"
                | "OrderedDict.__init__"
                | "OrderedDict.update"
                | "UserDict.__init__"
                | "UserDict.update"
                | "UserList.__init__"
                | "UserList.extend",
                [_, value],
            )
            | (
                "weakref",
                "WeakKeyDictionary.update" | "WeakSet.update" | "WeakValueDictionary.update",
                [_, value],
            )
            | ("collections", "defaultdict", [_, value])
            | ("collections", "defaultdict.__init__", [_, _, value]) => value,

            ("operator", "iadd" | "iconcat" | "ior", [receiver, value])
                if Self::operator_consumes_iterator(name, receiver) =>
            {
                value
            }
            ("operator", "setitem", [receiver, index, value])
                if Self::operator_consumes_iterator(name, receiver)
                    && Self::is_constructed_builtin(index, "slice") =>
            {
                value
            }
            _ => return None,
        };
        Self::call_iterator_callable_ref(input)
    }

    fn direct_iterator_callable(value: &StackValue) -> Option<&IteratorCallback> {
        match value {
            StackValue::CallIterator { callable, .. } => Some(callable),
            _ => None,
        }
    }

    fn is_constructed_builtin(value: &StackValue, name: &str) -> bool {
        if name == "bytearray" && matches!(value, StackValue::ByteArray(..)) {
            return true;
        }
        matches!(value, StackValue::Constructed { reference, .. }
            if !reference.malformed && reference.name == name &&
            matches!(reference.module.as_str(), "builtins" | "__builtin__" | "__builtins__"))
    }

    fn operator_consumes_iterator(name: &str, receiver: &StackValue) -> bool {
        // The same operator dispatches differently for sequences and mappings.
        let collection = match receiver {
            StackValue::Constructed { reference, .. }
            | StackValue::MappingWrapper { reference, .. }
                if !reference.malformed && reference.module == "collections" =>
            {
                Some(reference.name.as_str())
            }
            _ => None,
        };
        match name {
            "iadd" | "iconcat" | "setitem" => {
                matches!(
                    receiver,
                    StackValue::List { .. }
                        | StackValue::Primitive {
                            type_name: "list",
                            ..
                        }
                ) || Self::is_constructed_builtin(receiver, "list")
                    || (name != "setitem" && collection == Some("deque"))
                    || (name != "iconcat" && collection == Some("UserList"))
                    || (name == "setitem" && Self::is_constructed_builtin(receiver, "bytearray"))
            }
            "ior" => {
                matches!(
                    receiver,
                    StackValue::Primitive {
                        type_name: "dict",
                        ..
                    } | StackValue::TrackedDict { .. }
                ) || Self::is_constructed_builtin(receiver, "dict")
                    || matches!(
                        collection,
                        Some("ChainMap" | "defaultdict" | "OrderedDict" | "UserDict")
                    )
            }
            _ => false,
        }
    }

    fn is_defaultdict_factory_lookup(module: &str, name: &str) -> bool {
        matches!(
            (module, name),
            ("operator" | "_operator", "getitem" | "__getitem__")
                | (
                    "collections",
                    "defaultdict.__getitem__" | "defaultdict.__missing__"
                )
                | (
                    "builtins" | "__builtin__" | "__builtins__",
                    "dict.__getitem__"
                )
        )
    }

    fn zero_arg_invocation(
        reference: &GlobalRef,
        op_name: &'static str,
        position: usize,
    ) -> CallableInvocation {
        Self::callable_invocation(reference.clone(), op_name, position, Some(0))
    }

    fn callable_invocation(
        reference: GlobalRef,
        op_name: &'static str,
        position: usize,
        positional_arg_count: Option<usize>,
    ) -> CallableInvocation {
        CallableInvocation {
            reference,
            op_name,
            opcode_position: position,
            positional_arg_count,
            build_uses_slot_state: None,
            keyword_arg_names: None,
            args: Default::default(),
        }
    }

    fn constructed_callable_reference(reference: &GlobalRef) -> GlobalRef {
        let mut method = Self::constructed_protocol_method_reference(reference, "__call__");
        // Keep analyzing the possible instance method, without treating a
        // factory's name as proof of the identity of its return value.
        method.dynamic_call = callable_severity(&method.module, &method.name) != Some("critical");
        method
    }

    fn constructed_protocol_method_reference(
        reference: &GlobalRef,
        method_name: &str,
    ) -> GlobalRef {
        GlobalRef {
            module: reference.module.clone(),
            name: [reference.name.as_str(), ".", method_name].concat(),
            position: reference.position,
            malformed: reference.malformed,
            memo_read: reference.memo_read,
            dynamic_call: reference.dynamic_call,
        }
    }

    fn set_memo_index(mut value: StackValue, index: i64) -> StackValue {
        let memo_index = match &mut value {
            StackValue::TrackedDict { memo_index, .. } => {
                memo_index.get_or_insert_with(|| Arc::new(AtomicI64::new(index)));
                return value;
            }
            StackValue::DynamicType { memo_index, .. } => memo_index,
            _ => return value,
        };
        *memo_index = Some(index);
        value
    }

    fn memo_value_for_stack(index: i64, value: &StackValue, memo_read: bool) -> StackValue {
        if let StackValue::TrackedDict {
            unknown_key_values_overflowed,
            memo_index,
            ..
        } = value
        {
            return StackValue::TrackedDict {
                entries: Vec::new(),
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: *unknown_key_values_overflowed,
                memo_index: memo_index.clone(),
            };
        }
        Self::set_memo_index(Self::memo_read_stack_value(value, memo_read), index)
    }

    fn needs_memo_read(value: &StackValue) -> bool {
        match value {
            StackValue::Tuple(items) => items.iter().any(Self::needs_memo_read),
            StackValue::Global(reference) | StackValue::Constructed { reference, .. } => {
                !reference.memo_read
            }
            StackValue::List { memo_read, .. }
            | StackValue::Text { memo_read, .. }
            | StackValue::TextSpan { memo_read, .. } => !memo_read,
            _ => false,
        }
    }

    fn memo_read_stack_value(value: &StackValue, memo_read: bool) -> StackValue {
        if !memo_read || !Self::needs_memo_read(value) {
            return value.clone();
        }
        if let StackValue::Tuple(values) = value {
            return StackValue::Tuple(
                values
                    .iter()
                    .map(|item| Self::memo_read_stack_value(item, true))
                    .collect(),
            );
        }
        let mut value = value.clone();
        match &mut value {
            StackValue::Global(reference) | StackValue::Constructed { reference, .. } => {
                reference.memo_read = true
            }
            StackValue::List { memo_read, .. }
            | StackValue::Text { memo_read, .. }
            | StackValue::TextSpan { memo_read, .. } => *memo_read = true,
            _ => {}
        }
        value
    }

    fn callback_cost(callback: &GlobalRef) -> usize {
        size_of::<GlobalRef>() + callback.module.capacity() + callback.name.capacity()
    }

    fn future_add_callback(&mut self, state: &mut FutureCallbacks, callback: GlobalRef) {
        if state.callbacks.len() >= MAX_TRACKED_FUTURE_CALLBACKS {
            self.record_tracked_state_budget_exhausted(
                "future_callbacks",
                state.callbacks.len() + 1,
            );
            return;
        }
        let cost = Self::callback_cost(&callback);
        if self.can_reserve_tracked_bytes(cost, "future_callback") {
            self.tracked_state_bytes += cost;
            state.callbacks.reserve_exact(1);
            state.callbacks.push(callback);
        }
    }

    fn consume_top_operand_values(
        &mut self,
        operand_count: usize,
        op_name: &'static str,
    ) -> Option<Vec<StackValue>> {
        if self.stack.len() < operand_count {
            self.push_stack_value(StackValue::Other);
            return None;
        }
        let before = self.tracked_stack_bytes;
        let mut values = Vec::with_capacity(operand_count);
        for _ in 0..operand_count {
            if let Some(value) = self.pop_stack_value() {
                values.push(value);
            }
        }
        values.reverse();
        let mut live = before - self.tracked_stack_bytes;
        if op_name == "REDUCE" {
            if let [target, StackValue::Tuple(args)] = values.as_mut_slice() {
                self.resolve_explicit_call(target, args, live);
            }
        }

        // These calls may return or retain an alias to an argument. Promote
        // inline dictionaries before any argument cells are cloned.
        if let [StackValue::Global(reference), args @ StackValue::Tuple(_), ..] =
            values.as_mut_slice()
        {
            if matches!(
                reference.name.as_str(),
                "ChainMap"
                    | "dict.setdefault"
                    | "dict.__ior__"
                    | "ior"
                    | "__ior__"
                    | "dict.__init__"
                    | "dict.update"
                    | "dict.__setitem__"
                    | "setitem"
                    | "__setitem__"
                    | "ChainMap.__setitem__"
                    | "UserDict.__setitem__"
            ) {
                let before = Self::stack_value_state_cost(args);
                self.share_dictionaries(args, None, self.tracked_stack_bytes, "mapping_arguments");
                live =
                    live.saturating_sub(before.saturating_sub(Self::stack_value_state_cost(args)));
            }
        }
        self.tracked_state_bytes += live;
        let result = if let [StackValue::Global(reference), StackValue::Tuple(args), ..] =
            values.as_slice()
        {
            self.mapping_call_result(reference, args, op_name)
        } else {
            None
        }
        .or_else(|| self.modeled_reducer_result(&values, op_name));
        if result.is_none() {
            self.push_constructed_result(values.first(), &values[1..]);
        }
        self.tracked_state_bytes -= live;
        if let Some(result) = result {
            self.push_stack_value(result);
        }
        Some(values)
    }

    fn reverse_integer_mapping(&mut self, index: i64) {
        let Some(StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed: false,
            ..
        }) = self.memo.get_mut(&index)
        else {
            self.unresolved_mapping();
            return;
        };
        if !unknown_key_values.is_empty()
            || !entries
                .iter()
                .enumerate()
                .all(|(i, (k, _))| k == &DictKey::Integer(i as i128))
        {
            self.unresolved_mapping();
            return;
        }
        // Preserve key order, identity, and total retained cost.
        let len = entries.len();
        for i in 0..len / 2 {
            let (left, right) = entries.split_at_mut(len - i - 1);
            std::mem::swap(&mut left[i].1, &mut right[0].1);
        }
        self.charge_dict_work(len);
    }

    fn unresolved_mapping(&mut self) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: "Could not determine dictionary bindings during pickle simulation".into(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("unresolved_mapping"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        });
    }

    // Read the result before global_call_effects changes the mapping.
    fn mapping_call_result(
        &mut self,
        reference: &GlobalRef,
        args: &[StackValue],
        op: &str,
    ) -> Option<StackValue> {
        if reference.malformed || !matches!(op, "REDUCE" | "OBJ" | "INST") {
            return None;
        }
        let module = match reference.module.as_str() {
            "__builtin__" | "__builtins__" => "builtins",
            "_operator" => "operator",
            m => m,
        };
        let name = reference.name.as_str();
        let remaining = MAX_TRACKED_STATE_BYTES.saturating_sub(
            self.tracked_state_bytes
                .saturating_add(self.tracked_stack_bytes),
        );
        // In-place operations return the same set, even if we cannot infer
        // occupancy. Writes through the result must update the original handle.
        if let [target @ StackValue::Set(_), _] = args {
            if matches!(
                (module, name.trim_end_matches(".__call__")),
                (
                    "operator",
                    "ior"
                        | "iand"
                        | "ixor"
                        | "isub"
                        | "__ior__"
                        | "__iand__"
                        | "__ixor__"
                        | "__isub__"
                ) | (
                    "builtins",
                    "set.__ior__" | "set.__iand__" | "set.__ixor__" | "set.__isub__"
                )
            ) {
                return Some(target.clone());
            }
        }
        // ABCs dispatch via subscription. Dispatch cross-family calls
        // by the actual receiver, before a nominal dict/list branch can
        // silently continue with stale aliases.
        if matches!(
            module,
            "collections.abc" | "_collections_abc" | "collections"
        ) {
            if let [receiver, rest @ ..] = args {
                let method = name.trim_end_matches(".__call__");
                if let StackValue::List { id, .. } = receiver {
                    match method {
                        "MutableMapping.pop" | "MutableSequence.pop" => {
                            let args = if method == "MutableMapping.pop" {
                                &rest[..rest.len().min(1)]
                            } else {
                                rest
                            };
                            return self.list_call("list.pop", receiver, args);
                        }
                        "MutableMapping.clear" | "MutableMapping.popitem" => {
                            self.invalidate_list(*id);
                            self.unresolved_mapping();
                        }
                        _ => {}
                    }
                } else if let Some(index) = Self::tracked_dict_memo_index(receiver) {
                    match method {
                        "MutableSequence.reverse" => {
                            self.reverse_integer_mapping(index);
                            return Some(StackValue::Other);
                        }
                        "MutableSequence.clear" | "MutableSequence.remove" => {
                            self.unresolved_mapping()
                        }
                        _ => {}
                    }
                }
            }
        }
        let method = mapping_method(reference);
        let (module, name) = match method {
            Some("popitem") => ("builtins", "dict.popitem"),
            Some("pop") => ("builtins", "dict.pop"),
            Some("get") => ("builtins", "dict.get"),
            Some("setdefault") => ("builtins", "dict.setdefault"),
            Some("__getitem__") => ("operator", "getitem"),
            Some("ior" | "__ior__") if matches!(args, [target, _] if self.maps(target).is_some() || matches!(target,StackValue::Global(_)) || Self::instance_identity(target).is_some_and(|(_,r)|r.module=="collections" && r.name=="ChainMap")) =>
            {
                return self
                    .can_reserve_tracked_bytes(Self::stack_value_state_cost(&args[0]), "dict_union")
                    .then(|| args[0].clone());
            }
            _ => (module, name),
        };
        if method.is_some_and(|m| m.ends_with(".__get__")) {
            if let Some(owner) = args.first() {
                self.store_bound_receiver(self.opcode_count, owner.clone());
            }
            return None;
        }
        match (module, name, args) {
            ("builtins", "tuple.__getitem__", [target, key]) => {
                self.tuple_getitem_result(target, key)
            }
            ("builtins", "dict" | "dict.copy", args) => self.dict_constructor_result(args),
            ("builtins", "dict.__new__", [StackValue::Global(class), ..])
                if class.name == "dict"
                    && matches!(
                        class.module.as_str(),
                        "builtins" | "__builtin__" | "__builtins__"
                    ) =>
            {
                self.dict_constructor_result(&[])
            }
            ("builtins", "dict.__ior__", [target @ StackValue::TrackedDict { .. }, _])
            | ("operator", "ior" | "__ior__", [target @ StackValue::TrackedDict { .. }, _]) => self
                .can_reserve_tracked_bytes(Self::stack_value_state_cost(target), "dict_union")
                .then(|| target.clone()),
            ("builtins", "dict.popitem", [target]) => {
                let index = self.popitem_index(target, is_mixin_pop(reference));
                let target = self.writable_mapping(target)?;
                let StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    ..
                } = self.resolve_tracked_dict_alias(target)
                else {
                    return None;
                };
                if !unknown_key_values.is_empty() || *unknown_key_values_overflowed {
                    self.unresolved_mapping();
                    return None;
                }
                let (key, value) = entries.get(index?)?;
                let bytes = Self::stack_value_state_cost(value)
                    + 2 * ARC_HEADER
                    + key.retained_bytes().max(40)
                    + 4 * size_of::<StackValue>();
                if bytes > remaining {
                    self.can_reserve_tracked_bytes(bytes, "dict_popitem");
                    return None;
                }
                Some(StackValue::Tuple(
                    vec![key.as_value(), value.clone()].into(),
                ))
            }
            ("operator", "getitem" | "__getitem__", [target, key, rest @ ..])
            | (
                "builtins",
                "dict.__getitem__" | "dict.get" | "dict.pop" | "dict.setdefault",
                [target, key, rest @ ..],
            ) if rest.len() <= 1 => {
                let target = if name == "dict.pop" {
                    self.writable_mapping(target)?
                } else {
                    target
                };
                let StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    ..
                } = self.resolve_tracked_dict_alias(target)
                else {
                    return if matches!(target, StackValue::MappingWrapper { .. })
                        || self.maps(target).is_some()
                    {
                        let key = DictKey::from_value(key, self.payload);
                        let mut uncertain = key.is_none();
                        let result = match self.mapping_lookup(
                            target,
                            MappingQuery::Key(&key),
                            &mut uncertain,
                        ) {
                            MappingLookup::Value(v)
                                if Self::stack_value_state_cost(v) > remaining =>
                            {
                                let cost = Self::stack_value_state_cost(v);
                                self.can_reserve_tracked_bytes(cost, "mapping_getitem");
                                None
                            }
                            MappingLookup::Value(v) => Some(v.clone()),
                            MappingLookup::Missing => rest.first().cloned(),
                            MappingLookup::BudgetExceeded => {
                                uncertain = true;
                                None
                            }
                            _ => None,
                        };
                        if uncertain {
                            self.unresolved_mapping();
                        }
                        result
                    } else if module == "operator" {
                        self.tuple_getitem_result(&args[0], key)
                    } else {
                        None
                    };
                };
                let key = DictKey::from_value(key, self.payload);
                let result = entries.iter().find(|(k, _)| Some(k) == key.as_ref());
                if let Some((_, value)) = result {
                    let cost = Self::stack_value_state_cost(value);
                    if cost > remaining {
                        self.can_reserve_tracked_bytes(cost, "dict_getitem");
                        return None;
                    }
                }
                let result = result.map(|(_, v)| v.clone());
                // Even an opaque key cannot shadow the default in an empty dictionary.
                if (key.is_none()
                    && !entries.is_empty()
                    && !matches!(&args[1], StackValue::Tuple(items)
                        if !entries.iter().any(|(k,_)| matches!(k, DictKey::Tuple(x) if x.len()==items.len()))))
                    || !unknown_key_values.is_empty()
                    || *unknown_key_values_overflowed
                {
                    self.unresolved_mapping();
                }
                if result.is_some() {
                    return result;
                }
                if let Some(default) = rest.first() {
                    self.can_reserve_tracked_bytes(
                        Self::stack_value_state_cost(default),
                        "dict_default",
                    )
                    .then(|| default.clone())
                } else if matches!(name, "dict.get" | "dict.setdefault") {
                    Some(DictKey::None.as_value())
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn modeled_reducer_result(
        &mut self,
        values: &[StackValue],
        op_name: &'static str,
    ) -> Option<StackValue> {
        let [StackValue::Global(reference), StackValue::Tuple(arguments), ..] = values else {
            return None;
        };
        if op_name == "NEWOBJ_EX"
            && !reference.malformed
            && matches!(
                reference.module.as_str(),
                "builtins" | "__builtin__" | "__builtins__"
            )
            && reference.name == "int"
        {
            // int.__new__ honors base= even when the operand also parses
            // in decimal. Never fall back to decimal for unknown keywords.
            let StackValue::TrackedDict {
                entries,
                unknown_key_values,
                unknown_key_values_overflowed: false,
                ..
            } = self.resolve_tracked_dict_alias(values.get(2)?)
            else {
                return None;
            };
            if !unknown_key_values.is_empty() {
                return None;
            }
            if !entries.is_empty() {
                let [(DictKey::Text(key), base)] = entries.as_slice() else {
                    return None;
                };
                let [digits] = arguments.as_ref() else {
                    return None;
                };
                let radix = Self::sequence_index(base)?;
                if key.as_ref() != "base" || !(2..=36).contains(&radix) {
                    return None;
                }
                let text = literal_text(digits, self.payload, 64)?;
                let index = isize::from_str_radix(text.trim(), radix as u32).ok()?;
                return Some(StackValue::Primitive {
                    type_name: "int",
                    repr: index.to_string().into(),
                });
            }
        }
        self.modeled_call_result(reference, arguments, op_name)
    }

    fn modeled_call_result(
        &mut self,
        reference: &GlobalRef,
        arguments: &[StackValue],
        op_name: &'static str,
    ) -> Option<StackValue> {
        if reference.malformed {
            return None;
        }
        let module = match reference.module.as_str() {
            "__builtin__" | "__builtins__" => "builtins",
            other => other,
        };
        let name = reference.name.as_str();
        // These scalar constructors preserve an exact, statically known index.
        if (module == "builtins" && matches!(name, "int" | "bool"))
            || (matches!(module, "operator" | "_operator") && name == "index")
        {
            let index = match arguments {
                [] if name != "index" => Some(0),
                [StackValue::Text { value, .. }] if name == "int" && value.len() <= 64 => {
                    value.parse::<isize>().ok()
                }
                [value] => Self::sequence_index(value),
                _ => None,
            };
            if let Some(index) = index {
                return Some(if name == "bool" {
                    StackValue::Primitive {
                        type_name: "bool",
                        repr: if index == 0 { "False" } else { "True" }.into(),
                    }
                } else {
                    StackValue::Primitive {
                        type_name: "int",
                        repr: index.to_string().into(),
                    }
                });
            }
        }
        if module == "builtins" && name == "list" && matches!(op_name, "NEWOBJ" | "NEWOBJ_EX") {
            return Some(self.new_list(Vec::new()));
        }
        if let Some(result) = self.sequence_result(reference, arguments) {
            return Some(result);
        }
        match (module, name, arguments) {
            ("collections", "defaultdict", _) => {
                self.defaultdict_result(reference, arguments, op_name)
            }
            ("collections", "ChainMap.new_child", [parent, child]) => {
                let mut wrapper = reference.clone();
                wrapper.name = "ChainMap".into();
                let mut maps = vec![child.clone()];
                if let Some(existing) = self.maps(parent) {
                    if existing.len() >= MAX_MAPPING_TRAVERSAL_NODES {
                        self.unresolved_mapping();
                        return None;
                    }
                    maps.extend_from_slice(existing);
                }
                self.mapping_wrapper_result(&wrapper, &maps)
            }
            ("collections", "ChainMap", [_, ..]) | ("types", "MappingProxyType", [_]) => {
                self.mapping_wrapper_result(reference, arguments)
            }
            ("builtins", "dict", _) if matches!(op_name, "NEWOBJ" | "NEWOBJ_EX") => {
                self.dict_constructor_result(&[])
            }
            ("typing", "cast", [_, value]) => Some(value.clone()),
            ("builtins", "dict", _) => self.dict_constructor_result(arguments),
            ("string", "Template", [template]) => Some(StackValue::StringTemplate {
                template: if let StackValue::TemplateSource(start, end) = template {
                    if !self.can_reserve_tracked_bytes(
                        (end - start).saturating_mul(2),
                        "template_source",
                    ) {
                        return None;
                    }
                    crate::opcode::decode_raw_unicode_escape(&self.payload[*start..*end])
                } else {
                    self.tracked_string(template)?
                },
            }),
            (_, "__getstate__", []) => Some(StackValue::Global(GlobalRef::new(
                module.into(),
                "__dict__".into(),
                reference.position,
            ))),
            (_, name, []) if name.ends_with(".__getstate__") => {
                Some(StackValue::Global(GlobalRef::new(
                    module.into(),
                    format!("{}.__dict__", name.strip_suffix(".__getstate__")?),
                    reference.position,
                )))
            }
            ("builtins", "object.__getstate__", [obj])
                if Self::instance_identity(obj).is_some() =>
            {
                let (id, class) = Self::instance_identity(obj)?;
                if class.module == "collections"
                    && class.name == "ChainMap"
                    && self.backing_maps(id, &class.name).is_none()
                {
                    let values = self.maps(obj).unwrap_or_default().to_vec();
                    self.set_maps(id, values)?;
                }
                self.instance_namespace(id)
            }
            (
                "builtins",
                "str",
                [text @ (StackValue::Text { .. } | StackValue::TextSpan { .. })],
            ) => Some(text.clone()),
            ("builtins", name @ ("str.lower" | "str.strip"), [text]) => {
                let value = literal_text(text, self.payload, MAX_TRACKED_STR_JOIN_RESULT_BYTES)?;
                if !value.is_ascii() {
                    return None;
                }
                let value = if name == "str.lower" {
                    value.to_ascii_lowercase()
                } else {
                    value
                        .trim_matches(|c: char| {
                            c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
                        })
                        .to_owned()
                };
                Some(StackValue::Text {
                    value: value.into(),
                    memo_read: false,
                })
            }
            ("builtins", "object.__getstate__", [StackValue::Global(owner)]) => {
                Some(StackValue::Global(
                    Self::constructed_protocol_method_reference(owner, "__dict__"),
                ))
            }
            ("builtins", "dict.get" | "dict.__getitem__", [StackValue::Global(owner), key, ..])
            | (
                "operator" | "_operator",
                "getitem" | "__getitem__",
                [StackValue::Global(owner), key],
            ) => {
                let prefix = owner.name.strip_suffix("__dict__")?;
                let key = literal_text(
                    key,
                    self.payload,
                    self.options.max_string_literal_scan_chars,
                )?;
                if key.contains('.') || key.is_empty() {
                    return None;
                }
                if arguments.len() > 2
                    && matches!(
                        owner.module.as_str(),
                        "builtins" | "__builtin__" | "__builtins__"
                    )
                    && prefix.trim_matches('.').is_empty()
                    && key.starts_with("__")
                    && key.ends_with("__")
                    && !builtin_present(&key)
                    && !matches!(
                        key.as_str(),
                        "__debug__"
                            | "__name__"
                            | "__doc__"
                            | "__spec__"
                            | "__loader__"
                            | "__package__"
                            | "__build_class__"
                    )
                    && matches!(&arguments[2],StackValue::Global(r) if r.module=="builtins" && builtin_present(&r.name))
                {
                    return Some(arguments[2].clone());
                }
                let mut member = GlobalRef::new(
                    owner.module.clone(),
                    format!("{}{key}", prefix.trim_start_matches('.')),
                    reference.position,
                )
                .canonical();
                // A missing member can select an arbitrary default instead.
                member.dynamic_call = owner.dynamic_call
                    || (arguments.len() > 2 && !builtin_present(&key))
                    || !matches!(
                        owner.module.as_str(),
                        "builtins" | "__builtin__" | "__builtins__"
                    )
                    || !prefix.trim_matches('.').is_empty();
                Some(StackValue::Global(member))
            }
            ("builtins", "type", [StackValue::Global(owner)]) => Some(StackValue::Global(
                Self::constructed_protocol_method_reference(owner, "__class__").canonical(),
            )),
            ("builtins", "str.join", [separator, iterable]) => {
                self.str_join_result(separator, iterable)
            }
            ("re", "compile", [pattern] | [pattern, _]) => Some(StackValue::RegexPattern {
                pattern: if matches!(pattern, StackValue::Bytes { .. }) {
                    self.regex_input(pattern)?.into_owned()
                } else {
                    self.tracked_string(pattern)?
                },
                flags: arguments.get(1).map_or(Some(0), Self::stack_value_integer),
            }),
            ("re", "Scanner", [lexicon] | [lexicon, _]) => {
                let rules = match lexicon {
                    StackValue::RegexScannerLexicon { rules } => rules.clone(),
                    StackValue::Tuple(items) => self.regex_scanner_lexicon_rules(items)?.into(),
                    _ => return None,
                };
                Some(StackValue::RegexScanner {
                    rules,
                    flags: arguments.get(1).map_or(Some(0), Self::stack_value_integer),
                })
            }
            (_, _, []) if Self::is_concurrent_future_symbol(reference, "Future") => {
                Some(StackValue::FutureCallbacks(Arc::default()))
            }
            _ if is_builtin_getattr_reference(reference) => self
                .static_getattr_reconstruction(reference, "REDUCE", arguments, true)?
                .resolved
                .map(|r| StackValue::Global(r.canonical())),
            _ => {
                let (name, namespace) = Self::dynamic_type_fields(reference, arguments)?;
                if let StackValue::TrackedDict { entries, .. } =
                    self.resolve_tracked_dict_alias(namespace)
                {
                    let init = entries
                        .iter()
                        .find(|(k, _)| matches!(k,DictKey::Text(k) if k.as_ref()=="__init__"));
                    if let Some((_, value)) = init {
                        let init = Self::callable_reference_from_value(Some(value))
                            .map(StackValue::Global)
                            .unwrap_or(StackValue::Other);
                        self.store_bound_receiver(self.opcode_count, init);
                    }
                }
                Some(StackValue::DynamicType {
                    class_id: self.opcode_count,
                    type_name: self.tracked_string(name),
                    memo_index: None,
                })
            }
        }
    }

    fn static_getattr_reconstruction<'b>(
        &mut self,
        callable: &GlobalRef,
        op_name: &'static str,
        arguments: &'b [StackValue],
        tracked: bool,
    ) -> Option<StaticGetattrReconstruction<'b>> {
        if op_name != "REDUCE" || callable.malformed || !is_builtin_getattr_reference(callable) {
            return None;
        }
        let [target_value, attribute_value] = arguments else {
            return None;
        };
        let StackValue::Global(target) = target_value else {
            return None;
        };
        if target.malformed {
            return None;
        }
        let attribute_name = direct_literal_text(
            attribute_value,
            self.payload,
            self.options.max_string_literal_scan_chars,
        )?;
        let attribute_is_safe_identifier = safe_static_getattr_attribute(&attribute_name);
        let callable_is_direct = !callable.memo_read;
        let target_is_direct = !target.memo_read;
        let resolved = (attribute_is_safe_identifier
            && callable_is_direct
            && target_is_direct
            && (!tracked
                || self.can_reserve_tracked_bytes(
                    target.module.len() + target.name.len() + 1 + attribute_name.len(),
                    "getattr",
                )))
        .then(|| {
            GlobalRef::new(
                target.module.clone(),
                [target.name.as_str(), ".", &attribute_name].concat(),
                target.position,
            )
        });
        Some(StaticGetattrReconstruction {
            target,
            attribute_name,
            attribute_is_safe_identifier,
            callable_is_direct,
            target_is_direct,
            resolved,
        })
    }

    fn tracked_callable(&mut self, value: &StackValue) -> Option<GlobalRef> {
        let (reference, constructed) = Self::callable_source(value)?;
        let cost = reference.module.len()
            + reference.name.len()
            + if constructed { ".__call__".len() } else { 0 };
        if !self.can_reserve_tracked_bytes(cost, "reducer_callable") {
            return None;
        }
        Self::callable_reference_from_value(Some(value))
    }

    fn call_iterator_callable(&mut self, value: &StackValue) -> Option<IteratorCallback> {
        let callable = Self::call_iterator_callable_ref(value)?;
        self.can_reserve_tracked_bytes(Self::stack_value_state_cost(value), "reducer_callable")
            .then(|| callable.clone())
    }

    fn call_iterator_callable_ref(value: &StackValue) -> Option<&IteratorCallback> {
        match value {
            StackValue::CallIterator { callable, .. }
            | StackValue::CallIteratorTuple { callable, .. } => Some(callable),
            _ => None,
        }
    }

    const UNKNOWN_CHAIN_POSITION: usize = usize::MAX;
    const DONE_CHAIN_POSITION: usize = usize::MAX - 1;

    // A chain can be restarted even after exhaustion. Key replacement by
    // chain identity, independently of its possibly shared outer cursor.
    fn restore_iterator(&mut self, receiver: &IteratorCallback, state: &StackValue) {
        let IteratorCallback::ListSource { cursor, chain, .. } = receiver else {
            self.incomplete_dispatch("Cannot resolve pickle chain receiver");
            return;
        };
        let Some(id) = chain else {
            cursor.store(Self::UNKNOWN_CHAIN_POSITION, Ordering::Relaxed);
            return;
        };
        let slots = match state {
            StackValue::Tuple(items) => &items[..],
            _ => &[],
        };
        // A depleted outer iterator cannot contribute further callbacks.
        // Otherwise do not guess which inner iterator will run.
        let active = match slots {
            [StackValue::CallIterator {
                callable:
                    IteratorCallback::ListSource {
                        chain: None,
                        cursor,
                        ..
                    },
                ..
            }, rest @ ..]
                if cursor.load(Ordering::Relaxed) == Self::DONE_CHAIN_POSITION =>
            {
                match rest {
                    [] => RestoredChain::Exhausted,
                    [inner @ StackValue::CallIterator {
                        callable: IteratorCallback::Known(_),
                        scalar_prefix_at: None,
                        sentinel_matches,
                    }] => match self.call_iterator_callable(inner) {
                        Some(IteratorCallback::Known(callback)) => {
                            RestoredChain::Active(callback, *sentinel_matches)
                        }
                        _ => RestoredChain::Unknown,
                    },
                    _ => RestoredChain::Unknown,
                }
            }
            _ => RestoredChain::Unknown,
        };
        if !self.can_reserve_tracked_bytes(active.retained_bytes(), "iterator_restore") {
            return;
        }
        self.tracked_state_bytes += active.retained_bytes();
        if let Some(old) = self.restored_chains.insert(*id, active) {
            self.tracked_state_bytes -= old.retained_bytes();
        }
    }

    fn iterator_invocations(
        &mut self,
        callback: &IteratorCallback,
        consumer: &str,
        op: &'static str,
        position: usize,
    ) -> Vec<CallableInvocation> {
        if let IteratorCallback::Zip(steps) = callback {
            return steps
                .iter()
                .map(|r| Self::zero_arg_invocation(r, op, position))
                .collect();
        }
        self.iterator_invocation(callback, consumer, op, position)
            .into_iter()
            .collect()
    }

    fn iterator_invocation(
        &mut self,
        callback: &IteratorCallback,
        consumer: &str,
        op: &'static str,
        position: usize,
    ) -> Option<CallableInvocation> {
        let (id, cursor, flatten) = match callback {
            IteratorCallback::Known(reference) => {
                return Some(Self::zero_arg_invocation(reference, op, position))
            }
            IteratorCallback::ListSource { id, cursor, chain } => {
                if let Some(state) = chain.and_then(|k| self.restored_chains.get_mut(&k)) {
                    return match state {
                        RestoredChain::Active(callback, stops) => {
                            let call = Self::zero_arg_invocation(callback, op, position);
                            if *stops != Some(false) {
                                self.tracked_state_bytes -=
                                    callback.module.capacity() + callback.name.capacity();
                                *state = if *stops == Some(true) {
                                    RestoredChain::Exhausted
                                } else {
                                    RestoredChain::Unknown
                                };
                            }
                            Some(call)
                        }
                        RestoredChain::Exhausted => None,
                        RestoredChain::Unknown => {
                            self.incomplete_dispatch("Cannot resolve restored pickle chain");
                            None
                        }
                    };
                }
                (*id, cursor, chain.is_some())
            }
            IteratorCallback::Unknown | IteratorCallback::Zip(_) => {
                self.incomplete_dispatch("Cannot resolve wrapped pickle iterator");
                return None;
            }
        };
        // A started chain can retain its active inner iterator even if
        // the outer list is subsequently cleared or reordered.
        let unknown = Self::UNKNOWN_CHAIN_POSITION;
        let done = Self::DONE_CHAIN_POSITION;
        let start = cursor.load(Ordering::Relaxed);
        if start == done {
            return None;
        }
        let source = &self.lists[id];
        cursor.store(unknown, Ordering::Relaxed);
        if !flatten {
            // Iterating the outer list returns its elements without consuming
            // them. An aliased chain still shares this outer cursor.
            if start != unknown {
                let progress = match (consumer, source.len) {
                    ("next", Some(len)) if start < len => start + 1,
                    ("next", Some(_)) | ("list" | "tuple", _) => done,
                    _ => unknown,
                };
                cursor.store(progress, Ordering::Relaxed);
            }
            return None;
        }
        if start == unknown || source.len != Some(source.items.len()) {
            self.incomplete_dispatch("Cannot resolve pickle chain position or list contents");
            return None;
        }
        for (offset, item) in source.items.iter().enumerate().skip(start) {
            match item {
                StackValue::Tuple(items) if items.is_empty() => continue,
                StackValue::List { id, .. } if self.lists[*id].len == Some(0) => continue,
                StackValue::CallIterator {
                    sentinel_matches: Some(true),
                    ..
                } => continue,
                StackValue::CallIterator {
                    callable: IteratorCallback::Known(reference),
                    scalar_prefix_at: None,
                    sentinel_matches,
                } => {
                    let invocation = Self::zero_arg_invocation(reference, op, position);
                    if *sentinel_matches != Some(false) && offset + 1 < source.items.len() {
                        self.incomplete_dispatch("Additional pickle chain callbacks may run");
                    }
                    return Some(invocation);
                }
                StackValue::List { id, .. }
                    if self.lists[*id].len == Some(self.lists[*id].items.len())
                        && self.lists[*id]
                            .items
                            .iter()
                            .all(|v| matches!(v, StackValue::Primitive { .. })) =>
                {
                    match consumer {
                        // A mutable inner list may grow after this step.
                        "next" => return None,
                        "list" | "tuple" => continue,
                        _ => {}
                    }
                }
                StackValue::Tuple(items)
                    if items
                        .iter()
                        .all(|v| matches!(v, StackValue::Primitive { .. })) =>
                {
                    match consumer {
                        "next" => {
                            // Once the sole immutable item is returned, the
                            // next step resumes at the next outer list index.
                            if items.len() == 1 {
                                cursor.store(offset + 1, Ordering::Relaxed);
                            }
                            return None;
                        }
                        "list" | "tuple" => continue,
                        _ => {}
                    }
                }
                _ => {}
            }
            self.incomplete_dispatch("Cannot resolve an inner pickle chain iterator");
            return None;
        }
        cursor.store(done, Ordering::Relaxed);
        None
    }

    // Keep the first callback; if another distinct one may run, propagate
    // uncertainty through lazy wrappers until consumption, not construction.
    // zip requests one item from each input, left to right. A reviewed
    // constant factory can prove whether the next callback is reached.
    fn zip_callbacks(&mut self, inputs: &[StackValue]) -> Option<IteratorCallback> {
        if inputs.len() > MAX_TRACKED_TUPLE_ITEMS {
            return Some(IteratorCallback::Unknown);
        }
        let mut steps = Vec::new();
        for (index, input) in inputs.iter().enumerate() {
            if matches!(input, StackValue::Tuple(items) if items.is_empty()) {
                break;
            }
            let StackValue::CallIterator {
                callable: IteratorCallback::Known(_),
                sentinel_matches,
                ..
            } = input
            else {
                return self.merged_iterator_callable(inputs, false);
            };
            let IteratorCallback::Known(r) = self.call_iterator_callable(input)? else {
                return Some(IteratorCallback::Unknown);
            };
            steps.push(r);
            match sentinel_matches {
                Some(true) => break,
                Some(false) => (),
                None if inputs[index + 1..].iter().all(|v| {
                    matches!(
                        v,
                        StackValue::CallIterator {
                            sentinel_matches: Some(_),
                            ..
                        }
                    )
                }) =>
                {
                    break
                }
                None => return self.merged_iterator_callable(inputs, false),
            }
        }
        Some(IteratorCallback::Zip(steps.into()))
    }

    fn merged_iterator_callable(
        &mut self,
        inputs: &[StackValue],
        chain: bool,
    ) -> Option<IteratorCallback> {
        let mut first: Option<IteratorCallback> = None;
        for input in inputs {
            let Some(next) = Self::call_iterator_callable_ref(input) else {
                continue;
            };
            if chain
                && matches!(
                    input,
                    StackValue::CallIterator {
                        sentinel_matches: Some(true),
                        ..
                    }
                )
            {
                continue; // The constant factory reaches its sentinel before yielding an item.
            }
            let IteratorCallback::Known(next) = next else {
                return Some(IteratorCallback::Unknown);
            };
            if let Some(IteratorCallback::Known(reference)) = &mut first {
                reference.dynamic_call |= next.dynamic_call
                    || next.module != reference.module
                    || next.name != reference.name;
            } else {
                first = self.call_iterator_callable(input);
            }
            if chain
                && matches!(
                    input,
                    StackValue::CallIterator {
                        sentinel_matches: Some(false),
                        ..
                    }
                )
            {
                break; // This iterator cannot reach its sentinel.
            }
        }
        first
    }

    fn sequence_result(
        &mut self,
        reference: &GlobalRef,
        arguments: &[StackValue],
    ) -> Option<StackValue> {
        let module = match reference.module.as_str() {
            "__builtin__" | "__builtins__" => "builtins",
            other => other,
        };
        let (name, arguments) = Self::sequence_call(module, &reference.name, arguments);
        let iterator_callable = match (module, name, arguments) {
            ("builtins", "iter", [callback, _]) | ("tokenize", "generate_tokens", [callback]) => {
                self.tracked_callable(callback).map(IteratorCallback::Known)
            }
            ("builtins", "iter", [tuple @ StackValue::Tuple(items)])
                if items.is_empty()
                    || items
                        .iter()
                        .all(|item| matches!(item, StackValue::Tuple(_))) =>
            {
                if items.len() > MAX_TRACKED_TUPLE_ITEMS
                    || !self.can_reserve_tracked_bytes(
                        Self::stack_value_state_cost(tuple),
                        "iter_tuple",
                    )
                {
                    return None;
                }
                // Reuse the bounded sequence arena for immutable pairs. Only
                // the iterator is exposed, never its private backing list.
                let StackValue::List { id, .. } = self.new_list(items.to_vec()) else {
                    return None;
                };
                let start = if items.is_empty() {
                    Self::DONE_CHAIN_POSITION
                } else {
                    0
                };
                Some(IteratorCallback::ListSource {
                    id,
                    chain: None,
                    cursor: Arc::new(start.into()),
                })
            }
            ("builtins", "iter", [StackValue::List { id, .. }])
            | ("itertools", "chain.from_iterable", [StackValue::List { id, .. }]) => {
                Some(IteratorCallback::ListSource {
                    id: *id,
                    cursor: Arc::default(),
                    chain: (module == "itertools").then_some(self.opcode_count),
                })
            }
            ("builtins", "iter", [input])
            | ("builtins", "enumerate", [input] | [input, _])
            | ("itertools", "cycle" | "pairwise", [input])
            | ("itertools", "batched", [input, _] | [input, _, _])
            | ("itertools", "islice", [input, _] | [input, _, _] | [input, _, _, _]) => {
                self.call_iterator_callable(input)
            }
            ("builtins", "zip", _) => self.zip_callbacks(arguments),
            ("itertools", "chain" | "zip_longest", _)
            | ("itertools", "compress", [_, _])
            | ("heapq", "merge", _) => self.merged_iterator_callable(arguments, name == "chain"),
            (
                "itertools",
                "chain.from_iterable",
                [StackValue::CallIterator {
                    callable:
                        IteratorCallback::ListSource {
                            id,
                            cursor,
                            chain: None,
                        },
                    ..
                }],
            ) => Some(IteratorCallback::ListSource {
                id: *id,
                cursor: cursor.clone(),
                chain: Some(self.opcode_count),
            }),
            ("itertools", "chain.from_iterable", [StackValue::Tuple(items)]) => {
                self.merged_iterator_callable(items, true)
            }
            ("itertools", "chain.from_iterable", [input]) => self.call_iterator_callable(input),
            _ => None,
        };
        if let Some(callable) = iterator_callable {
            let callable = if matches!(callable, IteratorCallback::ListSource { .. })
                && !matches!(
                    (module, name, arguments),
                    (
                        "itertools",
                        "chain.from_iterable",
                        [StackValue::List { .. }
                            | StackValue::CallIterator {
                                callable: IteratorCallback::ListSource { chain: None, .. },
                                ..
                            }]
                    ) | ("builtins", "iter", [_])
                ) {
                IteratorCallback::Unknown
            } else {
                callable
            };
            let sentinel_matches = match (module, name, arguments) {
                ("builtins", "iter", [StackValue::Global(r), sentinel])
                    if r.module == "builtins"
                        && r.name == "int"
                        && !r.dynamic_call
                        && !r.malformed =>
                {
                    Self::sequence_index(sentinel).map(|n| n == 0)
                }
                ("builtins", "iter", [StackValue::Global(r), sentinel])
                    if r.module == "builtins"
                        && r.name == "str"
                        && !r.dynamic_call
                        && !r.malformed =>
                {
                    match sentinel {
                        StackValue::Text { value, .. } => Some(value.is_empty()),
                        StackValue::TextSpan { start, end, .. } => Some(start == end),
                        StackValue::Primitive {
                            type_name: "NoneType",
                            ..
                        } => Some(false),
                        _ => None,
                    }
                }
                _ => None,
            };
            return Some(StackValue::CallIterator {
                callable,
                scalar_prefix_at: (module == "itertools" && name == "chain" &&
                    matches!(arguments.first(), Some(StackValue::Tuple(items)) if matches!(items.first(), Some(StackValue::Primitive {type_name:"int"|"bool"|"NoneType", ..})))).then_some(self.opcode_count),
                sentinel_matches,
            });
        }
        match (module, name, arguments) {
            (
                "builtins",
                "next",
                [StackValue::CallIterator {
                    callable:
                        IteratorCallback::ListSource {
                            id,
                            cursor,
                            chain: None,
                        },
                    ..
                }, rest @ ..],
            ) if rest.len() <= 1 => {
                // Resolve the returned element now. global_call_effects then
                // advances the shared position without activating this element.
                let index = cursor.load(Ordering::Relaxed);
                let source = &self.lists[*id];
                if index == Self::DONE_CHAIN_POSITION
                    || (index != Self::UNKNOWN_CHAIN_POSITION
                        && source.len.is_some_and(|len| index >= len))
                {
                    return rest.first().and_then(|v| self.tracked_sequence_copy(v));
                }
                if let Some(item) = source.items.get(index) {
                    let cost = Self::stack_value_state_cost(item);
                    return self
                        .can_reserve_tracked_bytes(cost, "list_iterator_next")
                        .then(|| self.lists[*id].items[index].clone());
                }
                self.incomplete_dispatch("Cannot resolve pickle list iterator selection");
                Some(StackValue::Other)
            }
            ("builtins", "list", []) => Some(self.new_list(Vec::new())),
            ("builtins", "list", [input]) => {
                let list = self.new_list(Vec::new());
                if let StackValue::List { id, .. } = list {
                    self.extend_list(id, input);
                }
                Some(list)
            }
            ("operator" | "_operator", "mul" | "imul", [count, list @ StackValue::List { .. }]) => {
                self.list_call("mul", list, std::slice::from_ref(count))
            }
            (
                "builtins" | "operator" | "_operator" | "heapq" | "_heapq" | "bisect" | "_bisect"
                | "copy",
                _,
                [list @ StackValue::List { .. }, rest @ ..],
            ) => self.list_call(name, list, rest),
            (
                "collections.abc" | "_collections_abc" | "collections",
                method,
                [list @ StackValue::List { .. }, rest @ ..],
            ) if Self::mutable_sequence_method(method).is_some() => {
                self.list_call(Self::mutable_sequence_method(method)?, list, rest)
            }
            ("random", "choice", [list @ StackValue::List { id, .. }])
                if self.lists[*id].len == Some(1) =>
            {
                self.list_call("getitem", list, &[DictKey::Integer(0).as_value()])
            }
            ("random", "choice", [StackValue::Tuple(items)]) if items.len() == 1 => {
                self.tracked_sequence_copy(&items[0])
            }
            ("copy", "copy", [tuple]) if Self::is_tuple(tuple) => self.tracked_sequence_copy(tuple),
            (
                "builtins" | "operator" | "_operator",
                "tuple.__mul__" | "tuple.__rmul__" | "mul" | "imul",
                [tuple, count],
            )
            | ("operator" | "_operator", "mul" | "imul", [count, tuple])
                if Self::is_tuple(tuple) && Self::sequence_index(count) == Some(1) =>
            {
                self.tracked_sequence_copy(tuple)
            }
            ("builtins", "tuple", []) => Some(StackValue::Tuple(Vec::new().into())),
            ("builtins", "tuple", [input]) | ("builtins", "tuple.__new__", [_, input])
                if Self::is_tuple(input) =>
            {
                self.tracked_sequence_copy(input)
            }
            (
                "operator" | "_operator",
                "add" | "__add__" | "concat" | "__concat__" | "iadd" | "iconcat" | "__iadd__"
                | "__iconcat__",
                [left, right],
            )
            | ("builtins", "tuple.__add__", [left, right])
                if Self::is_tuple(left) && Self::is_tuple(right) =>
            {
                match (left, right) {
                    (StackValue::Tuple(items), _) if items.is_empty() => {
                        self.tracked_sequence_copy(right)
                    }
                    (_, StackValue::Tuple(items)) if items.is_empty() => {
                        self.tracked_sequence_copy(left)
                    }
                    (StackValue::Tuple(a), StackValue::Tuple(b)) => {
                        let slots = (a.len() + b.len()) * size_of::<StackValue>();
                        let cost = Self::stack_value_state_cost(left)
                            + Self::stack_value_state_cost(right)
                            + slots;
                        if !self.can_reserve_tracked_bytes(cost, "tuple_concat") {
                            return None;
                        }
                        Some(self.tracked_tuple(a.iter().chain(b.iter()).cloned().collect()))
                    }
                    _ => {
                        self.unresolved_tuple("Pickle tuple concatenation could not be resolved");
                        None
                    }
                }
            }
            ("builtins", "tuple", [_])
            | ("builtins", "tuple.__add__" | "tuple.__mul__" | "tuple.__rmul__", [_, _]) => {
                Some(StackValue::Constructed {
                    instance_id: self.opcode_count,
                    reference: GlobalRef::new(
                        "builtins".into(),
                        "tuple".into(),
                        reference.position,
                    ),
                    defaultdict_without_factory: false,
                })
            }
            ("itertools", "tee", [iterable] | [iterable, _]) => {
                if matches!(iterable,StackValue::Tuple(items) if items.is_empty()) {
                    // Every branch is an exhausted iterator without a callback.
                    let count = Self::tee_item_count(arguments)?;
                    if count <= MAX_TRACKED_TUPLE_ITEMS
                        && self.can_reserve_tracked_bytes(
                            ARC_HEADER + 2 * count * size_of::<StackValue>(),
                            "empty_tee",
                        )
                    {
                        return Some(self.tracked_tuple(vec![StackValue::Other; count]));
                    }
                }
                Some(StackValue::CallIteratorTuple {
                    // tee branches can replay cached items independently.
                    callable: match self.call_iterator_callable(iterable)? {
                        IteratorCallback::ListSource { .. } => IteratorCallback::Unknown,
                        callback => callback,
                    },
                    item_count: Self::tee_item_count(arguments),
                })
            }
            ("operator" | "_operator", "getitem" | "__getitem__", [container, index])
            | ("builtins", "tuple.__getitem__", [container, index]) => {
                self.tuple_getitem_result(container, index)
            }
            _ => None,
        }
    }

    fn tracked_sequence_copy(&mut self, value: &StackValue) -> Option<StackValue> {
        self.can_reserve_tracked_bytes(Self::stack_value_state_cost(value), "tuple_getitem")
            .then(|| value.clone())
    }

    fn is_tuple(value: &StackValue) -> bool {
        matches!(
            value,
            StackValue::Tuple(_)
                | StackValue::UntrackedTuple(_)
                | StackValue::TupleGlobals(..)
                | StackValue::CallIteratorTuple { .. }
                | StackValue::RegexScannerLexicon { .. }
        )
    }

    fn unresolved_tuple(&mut self, message: &'static str) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: message.to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("unresolved_tuple"),
            details: vec![("analysis_incomplete", DetailValue::Bool(true))],
        });
    }

    fn tee_item_count(arguments: &[StackValue]) -> Option<usize> {
        let Some(count_value) = arguments.get(1) else {
            return Some(2);
        };
        usize::try_from(Self::sequence_index(count_value)?).ok()
    }

    fn ambiguous_legacy_int(value: &str) -> bool {
        let value = value.trim();
        let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
        // Older C readers use base zero. Leading zeros only change the
        // numeric value when at least two significant octal digits remain.
        digits.starts_with('0')
            && digits.trim_start_matches('0').len() > 1
            && digits.bytes().all(|b| matches!(b, b'0'..=b'7'))
    }

    // The index has no observable alias in this immediate, consuming
    // selector. Leave less constrained uses inconclusive.
    fn convergent_index(&self, index: &StackValue, next: usize) -> bool {
        let StackValue::LegacyIndex(d, o) = index else {
            return false;
        };
        let [.., StackValue::Global(selector), StackValue::Tuple(items)] = self.stack.as_slice()
        else {
            return false;
        };
        if !matches!(selector.module.as_str(), "operator" | "_operator")
            || selector.name != "getitem"
            || !self
                .payload
                .get(next..)
                .is_some_and(|tail| tail.starts_with(&[0x86, b'R']))
        {
            return false;
        }
        let item = |i| items.get(Self::tuple_index(i, items.len())?);
        match (item(*d), item(*o)) {
            (Some(d), Some(o)) => self.equivalent_selection(d, o, &mut 64),
            _ => false,
        }
    }

    fn equivalent_selection(&self, d: &StackValue, o: &StackValue, left: &mut usize) -> bool {
        if *left == 0 {
            return false;
        }
        *left -= 1;
        match (d, o) {
            (StackValue::Tuple(a), StackValue::Tuple(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(a, b)| self.equivalent_selection(a, b, left))
            }
            _ => literal_text(d, self.payload, 512)
                .is_some_and(|value| Some(value) == literal_text(o, self.payload, 512)),
        }
    }

    fn tuple_getitem_result(
        &mut self,
        container: &StackValue,
        index_value: &StackValue,
    ) -> Option<StackValue> {
        if let StackValue::TupleGlobals(len, refs) = container {
            self.unresolved_tuple("Pickle selection used a partially tracked tuple");
            let i = Self::tuple_index(Self::sequence_index(index_value)?, *len)?;
            let (_, r) = refs.iter().find(|(index, _)| *index == i)?;
            return self
                .can_reserve_tracked_bytes(r.module.len() + r.name.len(), "tuple_getitem")
                .then(|| StackValue::Global(r.clone()));
        }
        if !matches!(
            container,
            StackValue::Tuple(_) | StackValue::CallIteratorTuple { .. }
        ) {
            if matches!(
                container,
                StackValue::Constructed { .. }
                    | StackValue::Other
                    | StackValue::UntrackedTuple(_)
                    | StackValue::RegexScannerLexicon { .. }
            ) {
                self.unresolved_tuple("Pickle selection container could not be resolved");
            }
            return None;
        }
        if let (StackValue::Tuple(items), StackValue::LegacyIndex(decimal, octal)) =
            (container, index_value)
        {
            let item = |i| items.get(Self::tuple_index(i, items.len())?);
            let (d, o) = match (item(*decimal), item(*octal)) {
                (Some(d), Some(o)) => (d, o),
                (Some(value), None) | (None, Some(value)) => {
                    return self.tracked_sequence_copy(value)
                }
                (None, None) => return None,
            };
            let memo_read = stack_value_memo_read(Some(d)) || stack_value_memo_read(Some(o));
            if let (Some(d), Some(o)) = (
                literal_text(d, self.payload, 512),
                literal_text(o, self.payload, 512),
            ) {
                if d == o {
                    return Some(StackValue::Text {
                        value: d.into(),
                        memo_read,
                    });
                }
                return Some(StackValue::LegacyNames([d.into(), o.into()]));
            }
            if literal_text(d, self.payload, 512).is_some()
                || self.equivalent_selection(d, o, &mut 64)
            {
                return self.tracked_sequence_copy(d);
            }
            if literal_text(o, self.payload, 512).is_some() {
                return self.tracked_sequence_copy(o);
            }
        }
        let Some(index) = Self::sequence_index(index_value) else {
            self.unresolved_tuple("Pickle tuple index could not be resolved");
            return None;
        };
        match container {
            StackValue::Tuple(items) => {
                self.tracked_sequence_copy(items.get(Self::tuple_index(index, items.len())?)?)
            }
            StackValue::CallIteratorTuple {
                callable,
                item_count,
            } => {
                // All branches share the callback, even if the count is dynamic.
                if let Some(count) = item_count {
                    Self::tuple_index(index, *count)?;
                }
                self.can_reserve_tracked_bytes(
                    Self::stack_value_state_cost(container),
                    "tuple_getitem",
                )
                .then(|| StackValue::CallIterator {
                    scalar_prefix_at: None,
                    sentinel_matches: None,
                    callable: callable.clone(),
                })
            }
            _ => None,
        }
    }

    fn str_join_result(
        &mut self,
        separator: &StackValue,
        iterable: &StackValue,
    ) -> Option<StackValue> {
        let StackValue::Tuple(items) = iterable else {
            return None;
        };
        let len = |v: &StackValue| {
            crate::stack::stack_value_string_len(v, self.payload, MAX_TRACKED_STR_JOIN_RESULT_BYTES)
        };
        let mut total = len(separator)?.saturating_mul(items.len().saturating_sub(1));
        for item in items.iter() {
            total = total.saturating_add(len(item)?);
        }
        if total > MAX_TRACKED_STR_JOIN_RESULT_BYTES
            || !self.can_reserve_tracked_bytes(ARC_HEADER + total, "str_join")
        {
            return None;
        }
        let separator = if items.len() > 1 {
            self.tracked_text(separator, 0)?
        } else {
            Cow::Borrowed("")
        };
        let mut result = String::with_capacity(total);
        for (index, item) in items.iter().enumerate() {
            if index > 0 {
                result.push_str(&separator);
            }
            result.push_str(&self.tracked_text(item, 0)?);
        }
        Some(StackValue::Text {
            value: result.into(),
            memo_read: false,
        })
    }

    fn tuple_index(index: isize, len: usize) -> Option<usize> {
        let len = isize::try_from(len).ok()?;
        let adjusted = if index < 0 { len + index } else { index };
        if (0..len).contains(&adjusted) {
            usize::try_from(adjusted).ok()
        } else {
            None
        }
    }

    fn sequence_index(value: &StackValue) -> Option<isize> {
        match value {
            StackValue::Global(r)
                if !r.malformed && matches!(r.module.as_str(), "builtins" | "__builtin__") =>
            {
                match r.name.as_str() {
                    "False" => Some(0),
                    "True" => Some(1),
                    _ => None,
                }
            }
            StackValue::Primitive {
                type_name: "bool",
                repr,
            } => match repr.as_ref() {
                "False" => Some(0),
                "True" => Some(1),
                _ => None,
            },
            _ => Self::stack_value_integer(value),
        }
    }

    fn stack_value_integer(value: &StackValue) -> Option<isize> {
        match value {
            StackValue::Primitive {
                type_name: "int",
                repr,
            } => repr.parse().ok(),
            _ => None,
        }
    }

    fn defaultdict_result(
        &mut self,
        callable_reference: &GlobalRef,
        arguments: &[StackValue],
        op_name: &'static str,
    ) -> Option<StackValue> {
        let arguments = match arguments {
            [factory, source] if self.iterable_nonempty(source) == Some(false) => {
                std::slice::from_ref(factory)
            }
            _ => arguments,
        };
        if matches!(op_name, "REDUCE" | "OBJ" | "INST")
            && matches!(
                arguments,
                [] | [StackValue::Primitive {
                    type_name: "NoneType",
                    ..
                }]
            )
        {
            if !self.can_reserve_tracked_bytes(
                callable_reference.module.len() + callable_reference.name.len(),
                "defaultdict",
            ) {
                return None;
            }
            return Some(StackValue::Constructed {
                instance_id: self.opcode_count,
                reference: callable_reference.clone(),
                defaultdict_without_factory: true,
            });
        }
        let [factory, sources @ ..] = arguments else {
            return None;
        };
        let entries = self.dict_constructor_result(sources)?;
        let fallback = self.default_factory_value(factory)?;
        self.mapping_wrapper_result(callable_reference, &[entries, fallback])
    }

    fn default_factory_value(&mut self, factory: &StackValue) -> Option<StackValue> {
        if matches!(
            factory,
            StackValue::Primitive {
                type_name: "NoneType",
                ..
            }
        ) {
            return Some(StackValue::Other);
        }
        let default_factory = self.tracked_callable(factory)?;
        Some(StackValue::DefaultDict { default_factory })
    }

    fn reinitialize_defaultdict(&mut self, target: &StackValue, args: &[StackValue]) {
        let Some((id, class)) = Self::instance_identity(target) else {
            self.unresolved_mapping();
            return;
        };
        if class.module != "collections" || class.name != "defaultdict" {
            return;
        }
        let (fallback, init) = match args {
            [] => (StackValue::Other, None),
            [factory, tail @ ..] if tail.len() <= 1 => {
                // A concrete callable iterator is not itself callable.
                // defaultdict rejects it before mutating state or pulling.
                if Self::call_iterator_callable_ref(factory).is_some() {
                    return;
                }
                let Some(fallback) = self.default_factory_value(factory) else {
                    self.unresolved_mapping();
                    return;
                };
                (fallback, tail.first())
            }
            _ => {
                self.unresolved_mapping();
                return;
            }
        };
        let entries = if let Some(entries) = self.maps(target).and_then(|m| m.first()) {
            entries.clone()
        } else if let Some(empty) = self.dict_constructor_result(&[]) {
            empty
        } else {
            return;
        };
        self.store_bound_receiver(id, StackValue::Tuple(vec![entries, fallback].into()));
        if let Some(source) = init {
            if let Some(index) = self
                .writable_mapping(target)
                .and_then(Self::tracked_dict_memo_index)
            {
                self.record_tracked_dict_update_mutation(index, source);
            }
        }
    }

    fn dict_constructor_result(&mut self, arguments: &[StackValue]) -> Option<StackValue> {
        match arguments {
            [] => Some(StackValue::TrackedDict {
                entries: Vec::new(),
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: false,
                memo_index: None,
            }),
            [tracked @ StackValue::TrackedDict { .. }] => {
                let (entries, unknown_key_values, unknown_key_values_overflowed) =
                    self.tracked_dict_snapshot(tracked, false)?;
                Some(StackValue::TrackedDict {
                    entries,
                    unknown_key_values,
                    unknown_key_values_overflowed,
                    memo_index: None,
                })
            }
            [iterable] => self.tracked_dict_from_pair_iterable(iterable),
            _ => None,
        }
    }

    fn tracked_dict_from_pair_iterable(&mut self, mut iterable: &StackValue) -> Option<StackValue> {
        fn tuple_pair(item: &StackValue) -> Option<(&StackValue, &StackValue)> {
            let StackValue::Tuple(items) = item else {
                return None;
            };
            let [key, value] = items.as_ref() else {
                return None;
            };
            Some((key, value))
        }

        loop {
            let StackValue::Tuple(items) = iterable else {
                return None;
            };
            if items.iter().all(|item| tuple_pair(item).is_some()) {
                return Some(self.tracked_dict_from_pairs(items.iter().filter_map(tuple_pair)));
            }
            let [wrapped] = items.as_ref() else {
                return None;
            };
            iterable = wrapped;
        }
    }

    fn mapping_wrapper_result(
        &mut self,
        reference: &GlobalRef,
        mappings: &[StackValue],
    ) -> Option<StackValue> {
        if !mappings.iter().any(|mapping| {
            is_unresolved_lookup(mapping)
                || (reference.module == "collections"
                    && reference.name == "ChainMap"
                    && matches!(mapping, StackValue::List { .. }))
                || matches!(
                    mapping,
                    StackValue::Global(_)
                        | StackValue::TrackedDict { .. }
                        | StackValue::MappingWrapper { .. }
                        | StackValue::DefaultDict { .. }
                )
        }) {
            return None;
        }
        let cost = reference.module.len()
            + reference.name.len()
            + size_of_val(mappings)
            + mappings
                .iter()
                .map(|v| Self::stack_value_state_cost_at_depth(v, 1))
                .sum::<usize>();
        if !self.can_reserve_tracked_bytes(cost, "mapping_wrapper") {
            return None;
        }
        let mut wrapper = StackValue::MappingWrapper {
            instance_id: self.opcode_count,
            reference: reference.clone(),
            mappings: mappings.to_vec(),
        };
        self.share_dictionaries(
            &mut wrapper,
            None,
            self.tracked_stack_bytes,
            "mapping_receiver",
        )?;
        Some(wrapper)
    }

    fn callable_source(value: &StackValue) -> Option<(&GlobalRef, bool)> {
        match value {
            StackValue::Global(reference) if !reference.malformed => Some((reference, false)),
            StackValue::Constructed { reference, .. } if !reference.malformed => {
                Some((reference, true))
            }
            StackValue::Global(reference) | StackValue::Constructed { reference, .. }
                if reference.module == "copyreg.extension" =>
            {
                Some((reference, false))
            }
            _ => None,
        }
    }

    fn callable_reference_from_value(value: Option<&StackValue>) -> Option<GlobalRef> {
        let (reference, constructed) = Self::callable_source(value?)?;
        Some(if constructed {
            Self::constructed_callable_reference(reference)
        } else {
            reference.clone()
        })
    }

    // An opaque reducer can return a namespace passed through an immutable
    // argument tuple. Keep that uncertainty for later calls and writes.
    fn may_forward_namespace(value: &StackValue) -> bool {
        match value {
            StackValue::Global(r) => {
                r.dynamic_call
                    || r.name == "__dict__"
                    || r.name.ends_with(".__dict__")
                    || sensitive_global_target(&r.module, &r.name).is_some()
            }
            StackValue::Constructed { reference, .. } => reference.dynamic_call,
            StackValue::Tuple(items) => items.iter().any(Self::may_forward_namespace),
            StackValue::MappingWrapper { mappings, .. } => {
                mappings.iter().any(Self::may_forward_namespace)
            }
            _ => false,
        }
    }

    fn push_constructed_result(
        &mut self,
        callable_value: Option<&StackValue>,
        args: &[StackValue],
    ) {
        match callable_value {
            Some(StackValue::Global(reference) | StackValue::Constructed { reference, .. })
                if !reference.malformed
                    && self.can_reserve_tracked_bytes(
                        reference.module.len() + reference.name.len(),
                        "constructed",
                    ) =>
            {
                let mut reference = reference.clone();
                // A dict constructor creates a private copy. Its unknown
                // contents can still yield an unresolved lookup later.
                if !(matches!(
                    reference.module.as_str(),
                    "builtins" | "__builtin__" | "__builtins__"
                ) && reference.name == "dict")
                {
                    reference.dynamic_call |= args.iter().any(Self::may_forward_namespace);
                }
                self.push_stack_value(StackValue::Constructed {
                    instance_id: self.opcode_count,
                    reference,
                    defaultdict_without_factory: false,
                });
            }
            Some(StackValue::DynamicType { type_name, .. })
                if self.can_reserve_tracked_bytes(
                    "__dynamic_type__".len() + type_name.as_deref().unwrap_or("__dynamic__").len(),
                    "constructed",
                ) =>
            {
                self.push_stack_value(StackValue::Constructed {
                    instance_id: self.opcode_count,
                    reference: GlobalRef::new(
                        "__dynamic_type__".into(),
                        type_name.clone().unwrap_or_else(|| "__dynamic__".into()),
                        0,
                    ),
                    defaultdict_without_factory: false,
                });
            }
            _ => self.push_stack_value(StackValue::Other),
        }
    }

    fn literal_global(&mut self, opcode: &ParsedOpcode, position: usize) -> Option<StackValue> {
        let ArgValue::Global { module, name } = &opcode.arg else {
            return None;
        };
        if !self.can_reserve_tracked_bytes(module.len() + name.len(), "literal_global") {
            if self.literal_dotted_import(module, name) {
                return None;
            }
            if let Some(severity) =
                callable_severity(module, name).or_else(|| global_severity(module, name))
            {
                self.add_finding(Finding {
                    message: "Dangerous literal global exceeds the remaining state budget".into(),
                    severity,
                    location: Some(format!("{} (pos {})", self.source, position)),
                    rule_code: Some("DANGEROUS_GLOBAL"),
                    details: vec![("position", DetailValue::UInt(position))],
                    why: None,
                });
            }
            return None;
        }
        let module = if self.stream_proto_version.unwrap_or(0) < 3 {
            match module.as_str() {
                "xmlrpclib" => "xmlrpc.client",
                _ => module,
            }
        } else {
            module
        };
        let reference = GlobalRef::new(module.to_owned(), name.clone(), position);
        Some(self.imported_value(reference, opcode.name))
    }

    // find_class uses one literal attribute name until protocol 4.
    // Explicit getattr calls are independent of this protocol rule.
    fn literal_dotted_import(&self, module: &str, name: &str) -> bool {
        !crate::policy::ImportLookup::for_protocol(self.stream_proto_version)
            .permits(name.contains('.'))
            && (matches!(
                module,
                "builtins" | "__builtin__" | "operator" | "_operator" | "copy" | "fractions"
            ) || crate::policy::module_reexport(module, name).is_some())
    }

    fn imported_value(&mut self, reference: GlobalRef, op: &'static str) -> StackValue {
        self.record_global_ref(&reference, op);
        if self.literal_dotted_import(&reference.module, &reference.name) {
            self.incomplete_dispatch("Dotted import is a literal name before protocol 4");
            StackValue::Other
        } else {
            StackValue::Global(reference.canonical())
        }
    }

    fn resolve_stack_global(&mut self, position: usize) -> Option<GlobalRef> {
        let before = self.tracked_stack_bytes;
        let name_value = self.pop_stack_value();
        let module_value = self.pop_stack_value();
        if matches!(name_value, Some(StackValue::LegacyNames(_)))
            || matches!(module_value, Some(StackValue::LegacyNames(_)))
        {
            let choices = |operand: Option<&StackValue>| match operand? {
                StackValue::LegacyNames(values) => Some(values.clone()),
                v => {
                    let text: Arc<str> = literal_text(v, self.payload, 512)?.into();
                    Some([text.clone(), text])
                }
            };
            if let (Some(modules), Some(names)) =
                (choices(module_value.as_ref()), choices(name_value.as_ref()))
            {
                // Coverage remains inconclusive. Prefer direct danger evidence
                // from either interpretation over a spurious malformed symbol.
                let mut best = (modules[0].as_ref(), names[0].as_ref());
                let mut highest = 0;
                for (m, n) in modules.iter().zip(&names) {
                    let severity = callable_severity(m, n).or_else(|| global_severity(m, n));
                    let risk = match severity {
                        Some("critical") => 2,
                        Some(_) => 1,
                        None => 0,
                    };
                    if risk > highest {
                        best = (m, n);
                        highest = risk;
                    }
                }
                return Some(GlobalRef::new(best.0.into(), best.1.into(), position));
            }
        }
        let module = module_value.as_ref();
        let name = name_value.as_ref();
        let memo_read = stack_value_memo_read(module) || stack_value_memo_read(name);
        let len = |operand: Option<&StackValue>| match operand? {
            v @ (StackValue::Text { .. } | StackValue::TextSpan { .. }) => {
                crate::stack::stack_value_string_len(v, self.payload, MAX_TRACKED_STATE_BYTES)
            }
            _ => None,
        };
        let module_len = len(module);
        let name_len = len(name);
        let malformed = module_len.is_none() || name_len.is_none();
        if malformed {
            let preview = |operand: Option<&StackValue>| match operand {
                Some(StackValue::List { id, .. }) if self.lists[*id].len == Some(0) => {
                    "list:[]".to_string()
                }
                Some(StackValue::Set(state)) if state.load(Ordering::Relaxed) == EMPTY => {
                    "set:set()".to_string()
                }
                _ => operand_preview(operand),
            };
            self.add_finding(Finding {
                message: "Malformed STACK_GLOBAL operands prevent reliable callable resolution"
                    .to_string(),
                severity: "critical",
                location: Some(format!("{} (pos {})", self.source, position)),
                rule_code: Some("MALFORMED_STACK_GLOBAL"),
                details: vec![
                    (
                        "module_operand",
                        DetailValue::String(preview(module)),
                    ),
                    (
                        "name_operand",
                        DetailValue::String(preview(name)),
                    ),
                ],
                why: Some(
                    "Malformed STACK_GLOBAL operands can be used to bypass scanners that assume string-only operands.",
                ),
            });
        }
        const UNKNOWN: &str = "__unknown__";
        let bytes = module_len
            .unwrap_or(UNKNOWN.len())
            .saturating_add(name_len.unwrap_or(UNKNOWN.len()));
        // Popped text is still live while resolving both reference fields.
        let live = before - self.tracked_stack_bytes;
        if !self.can_reserve_tracked_bytes(live.saturating_add(bytes), "stack_global") {
            // Keep dangerous-global evidence from borrowed operands without
            // making a simulation copy or formatting an unbounded symbol.
            fn borrow<'b>(operand: Option<&'b StackValue>, payload: &'b [u8]) -> Option<&'b str> {
                match operand {
                    Some(StackValue::Text { value, .. }) => Some(value.as_ref()),
                    Some(StackValue::TextSpan { start, end, .. }) => {
                        std::str::from_utf8(payload.get(*start..*end)?).ok()
                    }
                    _ => None,
                }
            }
            if let (Some(module), Some(name)) =
                (borrow(module, self.payload), borrow(name, self.payload))
            {
                if self.literal_dotted_import(module, name) {
                    return None;
                }
                if let Some(severity) = global_severity(module, name) {
                    self.add_finding(Finding {
                        message:
                            "Dangerous STACK_GLOBAL reference exceeds the remaining state budget"
                                .into(),
                        severity,
                        location: Some(format!("{} (pos {})", self.source, position)),
                        rule_code: Some("DANGEROUS_GLOBAL"),
                        details: vec![("position", DetailValue::UInt(position))],
                        why: None,
                    });
                }
            }
            return None;
        }
        let mut resolve = |value: Option<&StackValue>, len: Option<usize>| {
            if len.is_some() {
                Some(self.tracked_text(value?, 0)?.into_owned())
            } else {
                Some(UNKNOWN.to_owned())
            }
        };
        Some(GlobalRef {
            dynamic_call: false,
            module: resolve(module, module_len)?,
            name: resolve(name, name_len)?,
            position,
            malformed,
            memo_read,
        })
    }

    fn scan_string_literal(
        &mut self,
        value: &str,
        op_name: &'static str,
        position: usize,
        suppress_hex_escape: bool,
    ) {
        let max_chars = self.options.max_string_literal_scan_chars;
        let Some(length) = (value.len() > max_chars)
            .then(|| value.chars().count())
            .filter(|&len| len > max_chars)
        else {
            if max_chars > 0 {
                self.record_string_literal_matches(
                    suspicious_string_matches(value),
                    op_name,
                    position,
                    suppress_hex_escape,
                );
            }
            return;
        };
        self.record_literal_scan_truncated("string", length, op_name, position);
        if max_chars == 0 {
            return;
        }

        // Budgets count characters, but continuation positions are UTF-8 byte offsets.
        // Use the known character count instead of rechecking ASCII for every window.
        let advance = |start: usize, count| {
            if length == value.len() {
                return start.saturating_add(count).min(value.len());
            }
            value[start..]
                .char_indices()
                .nth(count)
                .map_or(value.len(), |(offset, _)| start + offset)
        };
        let overlap = SUSPICIOUS_LITERAL_SCAN_OVERLAP_CHARS;
        let width = max_chars.max(MIN_SUSPICIOUS_LITERAL_SCAN_WINDOW_CHARS);
        let step = width.saturating_sub(overlap).max(1);
        let mut window_start = 0usize;
        let mut url_continuation = None;
        loop {
            if LiteralDeadline::expired() {
                break;
            }
            let next_window_start = advance(window_start, step);
            let window_end = advance(next_window_start, width - step);
            let (matches, next_url_continuation) = suspicious_string_matches_window(
                &value[window_start..window_end],
                url_continuation,
                next_window_start - window_start,
            );
            self.record_string_literal_matches(matches, op_name, position, suppress_hex_escape);
            if window_end == value.len() {
                break;
            }
            window_start = next_window_start;
            url_continuation = next_url_continuation;
        }
    }

    fn record_string_literal_matches(
        &mut self,
        matches: Vec<String>,
        op_name: &'static str,
        position: usize,
        suppress_hex_escape: bool,
    ) {
        for matched_pattern in matches {
            let scan_limit = match matched_pattern.as_str() {
                URL_SCAN_LIMIT_SENTINEL => Some((
                    "URL stripping scan exceeded its bounded span limit",
                    "url_scan_limit_exceeded",
                    "max_url_spans",
                    MAX_STRIPPED_URL_SPANS,
                )),
                URL_CONTEXT_INCOMPLETE_SENTINEL => Some((
                    "URL stripping could not prove bounded lexical context",
                    "url_context_proof_incomplete",
                    "bounded_context_proof",
                    1,
                )),
                BASE64_SCAN_LIMIT_SENTINEL => Some((
                    "Base64 text scan exceeded its bounded candidate limit",
                    "base64_text_scan_limit_exceeded",
                    "max_base64_candidates",
                    MAX_BASE64_TEXT_CANDIDATES,
                )),
                BASE64_WORK_LIMIT_SENTINEL => Some((
                    "Base64 text scan exhausted its bounded total work budget",
                    "base64_text_work_limit_exceeded",
                    "max_base64_scan_chars",
                    MAX_BASE64_TOTAL_SCAN_CHARS,
                )),
                BASE64_ALIGNMENT_AMBIGUITY_SENTINEL => Some((
                    "Base64 text has an ambiguous whitespace-delimited alignment",
                    "base64_text_alignment_ambiguous",
                    "ambiguous_alignment",
                    1,
                )),
                _ => None,
            };
            if let Some((message, code, limit_name, limit)) = scan_limit {
                self.record_string_subscan_truncated(
                    op_name, position, message, code, limit_name, limit,
                );
                continue;
            }
            if suppress_hex_escape && matched_pattern == "hex escape" {
                continue;
            }
            self.add_finding(Finding {
                message: format!(
                    "Suspicious string literal contains code execution pattern: {}",
                    matched_pattern
                ),
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, position)),
                rule_code: Some("SUSPICIOUS_STRING"),
                details: vec![
                    ("opcode", DetailValue::String(op_name.to_string())),
                    ("pattern", DetailValue::String(matched_pattern)),
                ],
                why: Some(
                    "Suspicious code-like strings embedded in pickle payloads can be used by downstream loaders or helper code during deserialization workflows.",
                ),
            });
        }
    }

    fn scan_raw_nested_pickle_bytes(&mut self, value: &[u8], position: usize) {
        self.scan_raw_nested_pickle_bytes_with_policy(value, position, true);
    }

    fn scan_raw_nested_unicode_pickle_bytes(&mut self, value: &[u8], position: usize) {
        // MARK-only Unicode spans cannot contain STOP or execute a
        // callback. Reject all of their candidate starts in one pass.
        if value.first() == Some(&b'(')
            && value
                .chunks(TIME_CHECK_INTERVAL_OPCODES)
                .all(|chunk| !LiteralDeadline::expired() && chunk.iter().all(|b| *b == b'('))
        {
            return;
        }
        self.scan_raw_nested_pickle_bytes_with_policy(value, position, false);
    }

    fn scan_raw_nested_pickle_bytes_with_policy(
        &mut self,
        value: &[u8],
        position: usize,
        allow_ambiguous_malformed_prefix: bool,
    ) {
        let mut skip_offsets_before = 0usize;
        let mut parsed = 0..0;
        let mut recovery_start = None;
        let max_bytes = self.options.max_nested_pickle_bytes;
        let offsets = nested_pickle_probe_offsets(value).filter(|&offset| {
            allow_ambiguous_malformed_prefix || is_unicode_nested_probe(&value[offset..], max_bytes)
        });
        for (index, offset) in offsets.enumerate() {
            // Starts inside a consumed span still count toward the probe budget.
            if index == MAX_NESTED_PAYLOAD_PROBES {
                self.record_nested_probe_limit_exceeded("raw", value.len(), position);
                return;
            }
            if offset < skip_offsets_before {
                continue;
            }
            let remaining = &value[offset..];
            let probe = &remaining[..remaining.len().min(max_bytes)];
            let pos = position + offset;
            // Advance once through opcodes the child already read. Starts *inside*
            // operands (notably PERSID) still need independent analysis.
            while parsed.start < offset && offset < parsed.end {
                let Ok(op) = parse_opcode(value, parsed.start, parsed.end) else {
                    break;
                };
                if LiteralDeadline::expired()
                    || !LiteralDeadline::charge_nested(op.next - parsed.start)
                {
                    return;
                }
                parsed.start = op.next;
            }
            let already_parsed = |len| parsed.start == offset && offset + len <= parsed.end;
            let mut scan =
                |len, kind| self.surface_nested_pickle_findings(&probe[..len], "raw", pos, kind);
            match pickle_payload_extent_result(probe, max_bytes) {
                // A byte limit just before STOP still covers all executable opcodes.
                Ok(Some(len)) if already_parsed(len - 1) => continue,
                Ok(Some(len)) => {
                    let outcome = scan(len, NestedProbe::Complete);
                    if recovery_start.is_none() && outcome.should_stop_raw_probe_scan() {
                        return;
                    }
                    skip_offsets_before = offset + len;
                    continue;
                }
                Err(error) if recovery_start.is_some_and(|start| offset >= start) => {
                    // A malformed ID can follow executable opcodes. Count that prefix
                    // once, but keep checking for complete streams inside the ID.
                    if let Some(end) = error.invalid_id_end.filter(|&end| !already_parsed(end)) {
                        recovery_start = Some(offset + end);
                        scan(end, NestedProbe::Partial);
                    }
                    continue;
                }
                _ if recovery_start.is_some() => continue,
                Err(error) if error.scan_incomplete_prefix => {
                    scan(probe.len(), NestedProbe::Partial);
                    return;
                }
                Ok(None) | Err(_) => {}
            }
            if has_pickle_prefix(probe)
                && has_execution_opcode(probe)
                && (allow_ambiguous_malformed_prefix
                    || has_binary_pickle_prefix(probe)
                    || protocol0_global_or_inst_prefix_has_import_reference_lines(probe))
            {
                let kind = NestedProbe::RawExecutionPrefix(remaining.len());
                let outcome = scan(probe.len(), kind);
                // Keep recovery under the same probe budget as the original prefix.
                let Some(len) = outcome.parsed_prefix_len else {
                    return;
                };
                parsed = offset..offset + len;
                recovery_start = Some(offset);
            } else if remaining.len() > max_bytes
                && bounded_truncated_pickle_prefix_requires_fail_closed(remaining, max_bytes)
            {
                self.record_oversized_nested_payload("raw", remaining.len(), pos);
                return;
            }
        }
    }

    fn scan_raw_nested_unicode_bytes(&mut self, value: &[u8], position: usize) {
        let Ok(text) = std::str::from_utf8(value) else {
            self.scan_raw_nested_pickle_bytes(value, position);
            return;
        };
        self.scan_raw_nested_unicode_text(text, position);
    }

    fn scan_raw_nested_unicode_text(&mut self, value: &str, position: usize) {
        if value.is_ascii() {
            self.scan_raw_nested_unicode_pickle_bytes(value.as_bytes(), position);
            return;
        }

        let overlap_bytes = self.options.max_nested_pickle_bytes;
        if overlap_bytes == 0 {
            return;
        }
        // Advance by at least the overlap size so a small literal-scan limit
        // cannot turn a large Unicode value into repeated multi-megabyte scans.
        let chunk_advance_bytes = self
            .options
            .max_string_literal_scan_chars
            .max(overlap_bytes);
        let chunk_limit = overlap_bytes.saturating_add(chunk_advance_bytes);
        let mut segment = Vec::with_capacity(value.len().min(chunk_limit));
        let mut segment_position = position;
        for (i, (offset, character)) in value.char_indices().enumerate() {
            if i % TIME_CHECK_INTERVAL_OPCODES == 0 && LiteralDeadline::expired() {
                return;
            }
            let Ok(byte) = u8::try_from(u32::from(character)) else {
                if !segment.is_empty() {
                    self.scan_raw_nested_unicode_pickle_bytes(&segment, segment_position);
                    if LiteralDeadline::timed_out() {
                        return;
                    }
                    segment.clear();
                }
                continue;
            };
            if segment.is_empty() {
                segment_position = position.saturating_add(offset);
            }
            segment.push(byte);
            if segment.len() >= chunk_limit {
                self.scan_raw_nested_unicode_pickle_bytes(&segment, segment_position);
                if LiteralDeadline::timed_out() {
                    return;
                }
                let discard_bytes = segment.len().saturating_sub(overlap_bytes);
                segment = segment.split_off(discard_bytes);
                segment_position = segment_position.saturating_add(discard_bytes);
            }
        }
        if !segment.is_empty() {
            self.scan_raw_nested_unicode_pickle_bytes(&segment, segment_position);
        }
    }

    fn is_data_only_encoded_nested_pickle_literal(&self, value: &str) -> bool {
        decode_possible_encoded_pickle(value, self.options.max_nested_pickle_bytes)
            .into_iter()
            .any(|candidate| {
                !candidate.analysis_incomplete && !has_execution_opcode(&candidate.payload)
            })
    }

    fn is_large_uninteresting_repeated_literal(&self, value: &str) -> bool {
        value.len() >= 1024
            && value.len() <= self.options.max_string_literal_scan_chars
            && is_repeated_single_byte(value.as_bytes())
    }

    fn scan_nested_pickle_bytes_literal(
        &mut self,
        value: &[u8],
        position: usize,
        raw_position: usize,
    ) {
        let limit = self.options.max_string_literal_scan_chars;
        if value.len() > limit {
            // Encoded windows can overlap. Raw bytes are scanned only once.
            if limit > 0 {
                self.scan_encoded_nested_pickle_bytes_slice(&value[..limit], position);
                self.scan_encoded_nested_pickle_bytes_slice(
                    &value[value.len() - limit..],
                    position,
                );
            }
            self.record_literal_scan_truncated(
                "bytes",
                value.len(),
                "encoded_nested_pickle",
                position,
            );
            if limit > 0 {
                self.scan_raw_nested_pickle_bytes(&value[..limit], raw_position);
                let suffix = (value.len() - limit).max(limit);
                self.scan_raw_nested_pickle_bytes(
                    &value[suffix..],
                    raw_position.saturating_add(suffix),
                );
            }
            return;
        }

        let (found_encoded, whole_encoded) =
            self.scan_encoded_nested_pickle_bytes_slice(value, position);
        if is_strict_base64_literal(value) {
            // A strict literal with a raw execution probe never has excluded Base64 spans.
            let Some(offset) = strict_base64_execution_probe(value, found_encoded) else {
                return;
            };
            let before = self.findings.len();
            self.scan_raw_nested_pickle_bytes(value, raw_position);
            if self.findings[before..]
                .iter()
                .any(|f| f.rule_code == Some("PERSISTENT_ID"))
            {
                return;
            }
            self.surface_nested_pickle_findings(
                &value[offset..],
                "raw",
                raw_position.saturating_add(offset),
                NestedProbe::RawExecutionPrefix(value.len() - offset),
            );
            return;
        }
        if whole_encoded {
            return;
        }

        let mut cursor = 0;
        if found_encoded {
            // Span positions are byte offsets, even for valid multi-byte UTF-8.
            let sanitized = ascii_scan_text(value);
            for (start, end) in confirmed_base64_pickle_spans(
                sanitized.as_bytes(),
                self.options.max_nested_pickle_bytes,
            ) {
                if cursor < start {
                    self.scan_raw_nested_pickle_bytes(
                        &value[cursor..start],
                        raw_position.saturating_add(cursor),
                    );
                }
                cursor = cursor.max(end);
            }
        }
        if cursor < value.len() {
            self.scan_raw_nested_pickle_bytes(
                &value[cursor..],
                raw_position.saturating_add(cursor),
            );
        }
    }

    fn scan_encoded_nested_pickle_bytes_slice(
        &mut self,
        value: &[u8],
        position: usize,
    ) -> (bool, bool) {
        let text = std::str::from_utf8(value)
            .map(std::borrow::Cow::Borrowed)
            .unwrap_or_else(|_| std::borrow::Cow::Owned(ascii_scan_text(value)));
        if self.is_large_uninteresting_repeated_literal(&text) {
            (false, false)
        } else {
            self.scan_encoded_nested_pickle_literal_outcome(&text, position)
        }
    }

    fn scan_encoded_nested_pickle_literal(&mut self, value: &str, position: usize) -> bool {
        self.scan_encoded_nested_pickle_literal_outcome(value, position)
            .1
    }

    fn scan_encoded_nested_pickle_literal_outcome(
        &mut self,
        value: &str,
        position: usize,
    ) -> (bool, bool) {
        if !encoded_literal_may_contain_pickle(value) {
            return (false, false);
        }

        let max_chars = self.options.max_string_literal_scan_chars;
        let max_bytes = self.options.max_nested_pickle_bytes;
        let window_limit = encoded_nested_window_char_limit(value, max_bytes);
        let char_count = value.chars().count();
        if char_count > max_chars {
            self.record_literal_scan_truncated(
                "string",
                char_count,
                "encoded_nested_pickle",
                position,
            );
        }
        // Either budget can admit a whole-literal probe. Never decode it twice.
        let probe_whole = char_count <= max_chars.max(window_limit);
        let mut found =
            probe_whole && self.scan_encoded_nested_pickle_candidate(value, position, 0);
        let windows = encoded_nested_literal_probe_windows_with_limit(value, window_limit);
        for candidate in windows.windows {
            if LiteralDeadline::expired() {
                return (found, false);
            }
            if probe_whole && candidate.synthetic_prefix_bytes == 0 && candidate.value == value {
                continue;
            }
            found |= self.scan_encoded_nested_pickle_candidate(
                &candidate.value,
                position,
                candidate.synthetic_prefix_bytes,
            );
        }

        let incomplete =
            encoded_nested_literal_probe_coverage_incomplete(value, window_limit, max_bytes);
        if incomplete && char_count <= max_chars {
            self.record_literal_scan_truncated(
                "string",
                char_count,
                "encoded_nested_pickle",
                position,
            );
        }
        if let Some(encoding) = windows.limit_exceeded_encoding {
            self.record_nested_probe_limit_exceeded(encoding, char_count, position);
        }
        // An inconclusive decode must not suppress the independent raw probe.
        let can_classify = found || (!incomplete && windows.limit_exceeded_encoding.is_none());
        (
            found,
            can_classify && encoded_pickle_consumes_literal(value),
        )
    }

    fn scan_encoded_nested_pickle_candidate(
        &mut self,
        value: &str,
        position: usize,
        synthetic_prefix_bytes: usize,
    ) -> bool {
        let mut found = false;
        let scan_limit = self
            .options
            .max_nested_pickle_bytes
            .saturating_add(synthetic_prefix_bytes);
        for DecodedNestedPayload {
            encoding,
            payload,
            analysis_incomplete,
        } in decode_possible_encoded_pickle(value, scan_limit)
        {
            if let Some(decoded) = payload.get(synthetic_prefix_bytes..) {
                found = true;
                self.surface_nested_pickle_findings(
                    decoded,
                    encoding,
                    position,
                    if analysis_incomplete {
                        NestedProbe::Partial
                    } else {
                        NestedProbe::Complete
                    },
                );
            }
        }
        for (encoding, encoded_size) in detect_oversized_encoded_pickle_prefixes(value, scan_limit)
        {
            found = true;
            let size = encoded_size.saturating_sub(synthetic_prefix_bytes);
            self.record_oversized_nested_payload(encoding, size, position);
        }
        found
    }

    fn record_nested_probe_limit_exceeded(
        &mut self,
        encoding: &'static str,
        payload_size: usize,
        position: usize,
    ) {
        self.status.mark_inconclusive_if_complete();
        let details = vec![
            ("encoding", DetailValue::String(encoding.to_string())),
            ("payload_size", DetailValue::UInt(payload_size)),
            (
                "max_nested_payload_probes",
                DetailValue::UInt(MAX_NESTED_PAYLOAD_PROBES),
            ),
            ("analysis_incomplete", DetailValue::Bool(true)),
        ];
        let location = Some(format!("{} (pos {})", self.source, position));
        self.add_finding(Finding {
            message: "Nested pickle probe candidate limit exceeded".to_string(),
            severity: "critical",
            location: location.clone(),
            rule_code: Some(nested_rule_code_for_encoding(encoding)),
            details: details.clone(),
            why: Some(
                "Too many plausible nested pickle starts were found to analyze exhaustively; the payload is treated as unsafe because later nested gadgets may be hidden past the probe budget.",
            ),
        });
        self.add_notice(Notice {
            message: "Nested pickle probe candidate limit exceeded".to_string(),
            severity: "info",
            location,
            code: Some("nested_probe_limit"),
            details,
        });
    }

    fn nested_payload_details(&self, encoding: &str, size: usize, incomplete: bool) -> Vec<Detail> {
        let mut details = vec![
            ("encoding", DetailValue::String(encoding.to_string())),
            ("payload_size", DetailValue::UInt(size)),
        ];
        if incomplete || encoding == "raw" {
            details.push((
                "max_nested_pickle_bytes",
                DetailValue::UInt(self.options.max_nested_pickle_bytes),
            ));
            details.push(("analysis_incomplete", DetailValue::Bool(incomplete)));
        }
        details
    }

    fn record_complete_nested_payload(
        &mut self,
        encoding: &'static str,
        size: usize,
        position: usize,
        has_execution: bool,
        outcome: &NestedSurfaceOutcome,
    ) {
        let mut details = self.nested_payload_details(encoding, size, false);
        details.push((
            "nested_has_execution_opcode",
            DetailValue::Bool(has_execution),
        ));
        let (message, code) = if encoding == "raw" {
            ("Nested pickle payload detected", "nested_payload_detected")
        } else {
            (
                "Encoded pickle payload detected",
                "encoded_nested_payload_detected",
            )
        };
        if outcome.promote_complete_payload(has_execution) {
            self.add_finding(self.nested_payload_finding(encoding, position, message, details));
        } else {
            self.add_notice(Notice {
                message: message.to_string(),
                severity: "info",
                location: Some(format!("{} (pos {})", self.source, position)),
                code: Some(code),
                details,
            });
        }
    }

    fn record_raw_execution_prefix(
        &mut self,
        probe: &[u8],
        position: usize,
        remaining_len: usize,
        status: ScanStatus,
    ) {
        let message = if probe.len() < remaining_len {
            RAW_NESTED_LIMIT_MESSAGE
        } else if matches!(
            probe.get(..4),
            Some(b"PK\x03\x04" | b"PK\x01\x02" | b"PK\x05\x06")
        ) {
            "ZIP signature also starts a persistent ID in an incomplete nested pickle"
        } else {
            "Incomplete nested pickle contains an execution opcode"
        };
        let mut details = self.nested_payload_details("raw", remaining_len, true);
        details.push(("nested_has_execution_opcode", DetailValue::Bool(true)));
        details.push(text_field("nested_encoding", Some("raw")));
        details.push(text_field("nested_status", Some(status.as_str())));
        let mut finding = self.nested_payload_finding("raw", position, message, details);
        finding.why = Some(if probe.starts_with(b"P") {
            "If unpickled, these bytes can invoke a loader's persistent_load callback before parsing fails."
        } else {
            "A pickle loader can execute opcodes even if it cannot finish loading the stream."
        });
        self.add_finding(finding);
    }

    fn record_oversized_nested_payload(
        &mut self,
        encoding: &'static str,
        size: usize,
        position: usize,
    ) {
        let (message, notice, code) = if encoding == "raw" {
            (
                RAW_NESTED_LIMIT_MESSAGE,
                "Nested pickle payload exceeds configured deep-scan byte limit",
                "nested_payload_truncated",
            )
        } else {
            (
                "Encoded pickle payload exceeds deep-scan byte limit",
                "Encoded pickle payload exceeds configured deep-scan byte limit",
                "encoded_nested_payload_truncated",
            )
        };
        let details = self.nested_payload_details(encoding, size, true);
        let mut finding_details = details.clone();
        finding_details.push(("nested_has_execution_opcode", DetailValue::Bool(false)));
        self.add_finding(self.nested_payload_finding(encoding, position, message, finding_details));
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: notice.to_string(),
            severity: "info",
            location: Some(format!("{} (pos {})", self.source, position)),
            code: Some(code),
            details,
        });
    }

    fn nested_payload_finding(
        &self,
        encoding: &'static str,
        position: usize,
        message: &'static str,
        details: Vec<Detail>,
    ) -> Finding {
        Finding {
            message: message.to_string(),
            severity: "critical",
            location: Some(format!("{} (pos {})", self.source, position)),
            rule_code: Some(nested_rule_code_for_encoding(encoding)),
            details,
            why: Some(if encoding == "raw" {
                "This pickle contains another serialized pickle payload inside a byte field. Nested payloads can hide code execution paths from shallow scanners."
            } else {
                "Encoded nested pickle payloads can hide deserialization gadgets inside apparently inert metadata strings."
            }),
        }
    }

    fn record_global_ref(&mut self, reference: &GlobalRef, op_name: &'static str) {
        if reference.malformed
            || !matches!(
                (reference.module.as_str(), reference.name.as_str()),
                (
                    "string",
                    "Template"
                        | "Template.substitute"
                        | "Template.safe_substitute"
                        | "Template.is_valid"
                        | "Template.get_identifiers"
                ) | ("collections", "defaultdict")
                    | ("builtins" | "__builtin__", "help")
            )
        {
            self.template_receiver_may_have_mutated = true;
            self.template_execution_may_be_unmodeled = true;
        }
        if reference.malformed {
            return;
        }

        // Only protocols below 3 apply CPython's fix_imports compatibility
        // aliases. A later stream resolves these names as actual modules.
        if self
            .stream_proto_version
            .is_some_and(|protocol| protocol >= 3)
            && matches!(
                reference.module.as_str(),
                "exceptions" | "copy_reg" | "__builtin__"
            )
            && global_import_is_allowlisted(&reference.module, &reference.name)
        {
            self.add_finding(Finding {
                message: format!(
                    "Legacy module {} resolves literally in this protocol",
                    reference.module
                ),
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, reference.position)),
                rule_code: Some("UNVERIFIED_LEGACY_GLOBAL"),
                details: vec![("position", DetailValue::UInt(reference.position))],
                why: Some("The Python 2 compatibility exemption requires a protocol below 3."),
            });
        }
        self.global_count += 1;
        let symbol = reference.symbol();
        let literal = self.literal_dotted_import(&reference.module, &reference.name);
        let severity = if literal {
            None
        } else {
            global_severity(&reference.module, &reference.name)
        };
        let is_dangerous = severity.is_some();
        let details = global_ref_details(reference, symbol.clone(), op_name, "position", None);
        let mut import_reference_details = details.clone();
        import_reference_details.push(("is_dangerous", DetailValue::Bool(is_dangerous)));
        if literal {
            import_reference_details.push(("literal_dotted_import", DetailValue::Bool(true)));
        }
        let allowlisted =
            !is_dangerous && global_import_is_allowlisted(&reference.module, &reference.name);
        if allowlisted {
            import_reference_details
                .push(("requires_origin_verification", DetailValue::Bool(true)));
        }
        self.push_import_reference(import_reference_details);

        if let Some(global_severity) = severity {
            // Keep the written import for source checks. Attribute the
            // native policy hit to the target, so it cannot suppress an
            // independent call-graph finding on the original alias.
            let (symbol, details) =
                if crate::policy::module_reexport(&reference.module, &reference.name).is_some() {
                    let target = reference.clone().canonical();
                    let resolved = target.symbol();
                    let fields = global_ref_details(
                        &target,
                        resolved.clone(),
                        op_name,
                        "position",
                        Some(("import_alias", DetailValue::String(symbol))),
                    );
                    (resolved, fields)
                } else {
                    (symbol, details)
                };
            self.add_finding(Finding {
                message: format!("Found dangerous global reference: {}", symbol),
                severity: global_severity,
                location: Some(format!("{} (pos {})", self.source, reference.position)),
                rule_code: Some("DANGEROUS_GLOBAL"),
                details,
                why: Some(
                    "Dangerous globals can execute code or access sensitive system resources when unpickled.",
                ),
            });
            return;
        }

        if reference.module == "__main__" {
            self.add_finding(Finding {
                message: format!(
                    "Found non-allowlisted __main__ global reference: {}",
                    symbol
                ),
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, reference.position)),
                rule_code: Some("S203"),
                details,
                why: Some(
                    "Pickles that instantiate classes from __main__ depend on arbitrary application code and deserve manual review before loading.",
                ),
            });
            return;
        }

        if !allowlisted {
            self.push_non_allowlisted_global_import((symbol, reference.position, details));
        }
    }

    fn record_persistent_id(&mut self, opcode: &ParsedOpcode, position: usize) {
        self.persistent_id_count += 1;
        if self.first_persistent_id_position.is_none() {
            self.first_persistent_id_position = Some(position);
        }
        let persistent_id = if opcode.name == "BINPERSID" {
            self.pop_stack_value()
        } else {
            Some(stack_value_from_text_arg(&opcode.arg, self.payload))
        };
        self.push_stack_value(StackValue::Other);
        let storage_id = persistent_id
            .as_ref()
            .and_then(|value| pytorch_storage_persistent_id(value, self.payload));
        if let Some(descriptor) = storage_id.as_ref().and_then(|id| id.descriptor) {
            self.mark_pytorch_storage_persistent_id_import_reference(descriptor);
        }
        if self.persistent_id_count > 1 {
            return;
        }

        let mut details = vec![("opcode", DetailValue::String(opcode.name.to_string()))];
        if let Some(value) = persistent_id.as_ref() {
            details.push((
                "persistent_id_preview",
                DetailValue::String(stack_value_preview(value, 0)),
            ));
            if let Some(storage_id) = storage_id {
                details.push(("pytorch_storage_persistent_id", DetailValue::Bool(true)));
                details.push((
                    "pytorch_storage_key",
                    DetailValue::String(storage_id.key.into_owned()),
                ));
            }
        }

        self.add_finding(Finding {
            message: format!("Found pickle persistent ID opcode: {}", opcode.name),
            severity: "warning",
            location: Some(format!("{} (pos {})", self.source, position)),
            rule_code: Some("PERSISTENT_ID"),
            details,
            why: Some(
                "Persistent pickle IDs delegate object resolution to loader-defined callbacks, which can hide external object construction or storage lookups.",
            ),
        });
    }

    fn mark_pytorch_storage_persistent_id_import_reference(&mut self, descriptor: &GlobalRef) {
        for details in &mut self.import_references {
            if detail_usize(details, "position") != Some(descriptor.position) {
                continue;
            }
            if detail_string(details, "module").as_deref() != Some(descriptor.module.as_str())
                || detail_string(details, "name").as_deref() != Some(descriptor.name.as_str())
            {
                continue;
            }
            if !details
                .iter()
                .any(|(key, _)| *key == "pytorch_storage_persistent_id")
            {
                details.push(("pytorch_storage_persistent_id", DetailValue::Bool(true)));
            }
            break;
        }
    }

    fn emit_persistent_id_notice(&mut self) {
        if self.persistent_id_count <= 1 {
            return;
        }
        self.add_notice(Notice {
            message: "Additional pickle persistent ID opcodes were summarized".to_string(),
            severity: "info",
            location: self
                .first_persistent_id_position
                .map(|position| format!("{} (pos {})", self.source, position)),
            code: Some("persistent_id_summary"),
            details: vec![
                (
                    "persistent_id_count",
                    DetailValue::UInt(self.persistent_id_count),
                ),
                (
                    "first_persistent_id_position",
                    DetailValue::UInt(self.first_persistent_id_position.unwrap_or_default()),
                ),
            ],
        });
    }

    fn report_detail_bytes(details: &[Detail]) -> usize {
        fn heap_bytes(value: &DetailValue) -> usize {
            match value {
                DetailValue::String(text) => text.capacity(),
                DetailValue::Dict(items) => ScanState::report_detail_bytes(items),
                DetailValue::List(items) => items
                    .iter()
                    .map(heap_bytes)
                    .fold(size_of_val(items.as_slice()), usize::saturating_add),
                _ => 0,
            }
        }
        details
            .iter()
            .map(|(_, v)| heap_bytes(v))
            .fold(size_of_val(details), usize::saturating_add)
    }

    fn reserve_report(&mut self, fits_count: bool, size: usize) -> bool {
        let charge = size.saturating_sub(REPORT_RECORD_ALLOWANCE);
        if fits_count && charge <= MAX_REPORT_OVERFLOW_BYTES - self.report_overflow_bytes {
            self.report_overflow_bytes += charge;
            return true;
        }
        self.status.mark_inconclusive_if_complete();
        if !self.report_truncated {
            self.report_truncated = true;
            // Outside the ordinary budget to avoid recursive truncation.
            self.notices.push(Notice {
                message: "Pickle report exceeded positional evidence limits".into(),
                code: Some("report_evidence_limit"),
                severity: "info",
                location: None,
                details: vec![("analysis_incomplete", DetailValue::Bool(true))],
            });
        }
        false
    }

    fn add_finding(&mut self, mut finding: Finding) {
        let key = finding.dedupe_key();
        if self.seen_finding_keys.contains(&key) {
            return;
        }
        let size = Self::report_detail_bytes(&finding.details)
            .saturating_add(finding.message.len())
            .saturating_add(finding.location.as_ref().map_or(0, String::len));
        if !self.reserve_report(self.findings.len() < MAX_REPORT_POSITIONS, size) {
            // Preserve a representative per rule and severity beyond the
            // limit. Earlier warnings must never suppress a later critical.
            if !self
                .omitted_kinds
                .insert((finding.severity, finding.rule_code))
            {
                return;
            }
            if size > REPORT_RECORD_ALLOWANCE {
                let pos = detail_usize(&finding.details, "position");
                finding.message = format!(
                    "{} (details omitted)",
                    finding.rule_code.unwrap_or("Pickle finding")
                );
                finding.location = pos.map(|n| format!("pos {n}"));
                finding.details = vec![("analysis_incomplete", DetailValue::Bool(true))];
                if let Some(n) = pos {
                    finding.details.push(("position", DetailValue::UInt(n)));
                }
                self.findings.push(finding);
                return;
            }
        }
        self.seen_finding_keys.insert(key);
        self.findings.push(finding);
    }

    fn add_notice(&mut self, notice: Notice) {
        let key = notice.dedupe_key();
        if self.seen_notice_keys.contains(&key) {
            return;
        }
        let size = Self::report_detail_bytes(&notice.details)
            .saturating_add(notice.message.len())
            .saturating_add(notice.location.as_ref().map_or(0, String::len));
        if self.reserve_report(self.notices.len() < MAX_REPORT_POSITIONS, size) {
            self.seen_notice_keys.insert(key);
            self.notices.push(notice);
        }
    }

    fn push_import_reference(&mut self, details: Vec<Detail>) {
        if self.import_references.len() < MAX_IMPORT_REFERENCES
            && !self.reserve_report(true, Self::report_detail_bytes(&details))
        {
            self.import_references_truncated = true;
            return;
        }
        let dedupe_key = Self::import_reference_detail_key(&details);
        if self.import_references.len() < MAX_IMPORT_REFERENCES {
            if let Some(key) = dedupe_key.as_ref() {
                self.import_reference_keys.insert(key.clone());
            }
            self.import_references.push(details);
            return;
        }
        if dedupe_key
            .as_ref()
            .is_some_and(|key| self.import_reference_keys.contains(key))
        {
            return;
        }
        self.record_import_references_truncated_notice();
    }

    fn import_reference_detail_key(details: &[Detail]) -> Option<ImportReferenceDedupeKey> {
        let module = detail_string(details, "module")?;
        let name = detail_string(details, "name")?;
        if is_known_pytorch_storage_global(&module, &name) {
            return None;
        }
        Some((module, name, detail_string(details, "opcode")?))
    }

    fn record_import_references_truncated_notice(&mut self) {
        if self.import_references_truncated {
            return;
        }
        self.status.mark_inconclusive_if_complete();
        self.import_references_truncated = true;
        self.add_notice(Notice {
            message: "Import reference metadata exceeded the scanner reporting limit".to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("import_references_truncated"),
            details: vec![
                (
                    "max_import_references",
                    DetailValue::UInt(MAX_IMPORT_REFERENCES),
                ),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn push_non_allowlisted_global_import(&mut self, finding: PendingGlobalImportFinding) {
        let finding_bytes = pending_global_import_finding_content_bytes(&finding);
        let observed_bytes = self
            .non_allowlisted_global_import_bytes
            .saturating_add(finding_bytes);
        if self.non_allowlisted_global_imports.len() < MAX_IMPORT_REFERENCES
            && observed_bytes <= MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES
        {
            self.non_allowlisted_global_import_bytes = observed_bytes;
            self.non_allowlisted_global_imports.push(finding);
            return;
        }
        if self.non_allowlisted_global_imports_truncated {
            return;
        }
        self.status.mark_inconclusive_if_complete();
        self.non_allowlisted_global_imports_truncated = true;
        self.add_notice(Notice {
            message: "Non-allowlisted global findings exceeded the scanner reporting limit"
                .to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("non_allowlisted_global_imports_truncated"),
            details: vec![
                (
                    "max_non_allowlisted_global_imports",
                    DetailValue::UInt(MAX_IMPORT_REFERENCES),
                ),
                (
                    "max_non_allowlisted_global_import_bytes",
                    DetailValue::UInt(MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES),
                ),
                (
                    "observed_non_allowlisted_global_import_bytes",
                    DetailValue::UInt(observed_bytes),
                ),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn template_prefix_constructor_is_inert(invocation: &CallableInvocation) -> bool {
        if invocation.op_name != "REDUCE"
            || invocation.reference.malformed
            || invocation.positional_arg_count != Some(invocation.args.len())
        {
            return false;
        }
        match (
            invocation.reference.module.as_str(),
            invocation.reference.name.as_str(),
        ) {
            ("string", "Template") => matches!(
                invocation.args.as_ref(),
                [StackValue::Text { .. } | StackValue::TextSpan { .. }]
            ),
            ("collections", "defaultdict") => invocation.args.len() <= 1,
            _ => false,
        }
    }

    fn push_callable_invocation(&mut self, invocation: &CallableInvocation) {
        if invocation.reference.malformed {
            self.template_receiver_may_have_mutated = true;
            self.template_execution_may_be_unmodeled = true;
            return;
        }

        let template_receiver_state_unmodified = (invocation.reference.module == "string"
            && matches!(
                invocation.reference.name.as_str(),
                "Template.substitute"
                    | "Template.safe_substitute"
                    | "Template.is_valid"
                    | "Template.get_identifiers"
            ))
        .then(|| {
            matches!(
                invocation.args.first(),
                Some(StackValue::StringTemplate { .. })
            ) && !self.template_receiver_may_have_mutated
        });
        let template_mapping_callbacks_complete = (invocation.reference.module == "string"
            && matches!(
                invocation.reference.name.as_str(),
                "Template.substitute" | "Template.safe_substitute"
            ))
        .then(|| self.template_mapping_callbacks_complete(invocation));
        let modeled_template_call = template_receiver_state_unmodified == Some(true)
            && invocation.op_name == "REDUCE"
            && invocation.positional_arg_count == Some(invocation.args.len())
            && invocation
                .keyword_arg_names
                .as_ref()
                .is_none_or(|names| names.is_empty())
            && match invocation.reference.name.as_str() {
                "Template.substitute" | "Template.safe_substitute" => {
                    template_mapping_callbacks_complete == Some(true)
                }
                "Template.is_valid" | "Template.get_identifiers" => invocation.args.len() == 1,
                _ => false,
            };
        // Final use coverage is separate from receiver history. Later opaque work
        // can reuse a callable through a memo or wrapper without another import.
        // Update both proofs before callbacks, duplicate elision and metadata caps.
        if !Self::template_prefix_constructor_is_inert(invocation) {
            if !modeled_template_call {
                self.template_execution_may_be_unmodeled = true;
            }
            self.template_receiver_may_have_mutated = true;
        }
        let key = InvocationKey {
            module: invocation.reference.module.clone(),
            name: invocation.reference.name.clone(),
            opcode: invocation.op_name,
            getattr_positions: is_builtin_getattr_reference(&invocation.reference)
                .then_some((invocation.reference.position, invocation.opcode_position)),
            positional_arg_count: invocation.positional_arg_count,
            build_uses_slot_state: invocation.build_uses_slot_state,
            keyword_arg_names: invocation.keyword_arg_names.clone(),
            template_receiver_state_unmodified,
            template_mapping_callbacks_complete,
        };
        if !self.accepts_invocation(&key) {
            return;
        }

        let mut details = global_ref_details(
            &invocation.reference,
            invocation.reference.symbol(),
            invocation.op_name,
            "global_position",
            Some((
                "opcode_position",
                DetailValue::UInt(invocation.opcode_position),
            )),
        );
        if let Some(proven) = template_receiver_state_unmodified {
            details.push((
                "template_receiver_state_unmodified",
                DetailValue::Bool(proven),
            ));
        }
        if let Some(proven) = template_mapping_callbacks_complete {
            details.push((
                "template_mapping_callbacks_complete",
                DetailValue::Bool(proven),
            ));
        }
        if let Some(positional_arg_count) = invocation.positional_arg_count {
            details.push((
                "positional_arg_count",
                DetailValue::UInt(positional_arg_count),
            ));
        }
        if let Some(build_uses_slot_state) = invocation.build_uses_slot_state {
            details.push((
                "build_uses_slot_state",
                DetailValue::Bool(build_uses_slot_state),
            ));
        }
        if invocation.op_name == "NEWOBJ_EX" {
            details.push((
                "keyword_args_complete",
                DetailValue::Bool(invocation.keyword_arg_names.is_some()),
            ));
            if let Some(keyword_arg_names) = &invocation.keyword_arg_names {
                details.push((
                    "keyword_arg_names",
                    DetailValue::List(
                        keyword_arg_names
                            .iter()
                            .cloned()
                            .map(DetailValue::String)
                            .collect(),
                    ),
                ));
            }
        }
        if let Some(reconstruction) = self.static_getattr_reconstruction(
            &invocation.reference,
            invocation.op_name,
            &invocation.args,
            false,
        ) {
            details.extend(static_getattr_reconstruction_details(&reconstruction));
        }
        self.store_invocation(Arc::new(key), details);
    }

    fn accepts_invocation(&mut self, key: &InvocationKey) -> bool {
        if self.callable_invocation_keys.contains(key) {
            return false;
        }
        if self.callable_invocations.len() >= MAX_IMPORT_REFERENCES {
            self.record_callable_invocations_truncated_notice();
            return false;
        }
        true
    }

    fn store_invocation(&mut self, key: Arc<InvocationKey>, details: Vec<Detail>) {
        if !self.reserve_report(true, Self::report_detail_bytes(&details)) {
            self.callable_invocations_truncated = true;
            return;
        }
        self.callable_invocation_keys.insert(Arc::clone(&key));
        self.callable_invocations.push((key, details));
    }

    fn mark_non_allowlisted_global_invoked(&mut self, invocation: &CallableInvocation) {
        let symbol = invocation.reference.symbol();
        for (pending_symbol, position, details) in &mut self.non_allowlisted_global_imports {
            if pending_symbol != &symbol || *position != invocation.reference.position {
                continue;
            }
            if !details.iter().any(|(key, _)| *key == "invoked") {
                details.push(("invoked", DetailValue::Bool(true)));
            }
            if symbol == "_codecs.encode"
                && detail_usize(details, "latin1_reduce_position").is_none()
            {
                if let Some(name) = invocation.requested_latin1_encoding(self.payload) {
                    let extra_bytes =
                        "requested_encoding".len() + name.len() + "latin1_reduce_position".len();
                    if self.non_allowlisted_global_import_bytes + extra_bytes
                        > MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES
                    {
                        break;
                    }
                    self.non_allowlisted_global_import_bytes += extra_bytes;
                    details.push(("requested_encoding", DetailValue::String(name)));
                    details.push((
                        "latin1_reduce_position",
                        DetailValue::UInt(invocation.opcode_position),
                    ));
                }
            }
            break;
        }
    }

    fn record_callable_invocations_truncated_notice(&mut self) {
        if self.callable_invocations_truncated {
            return;
        }
        self.status.mark_inconclusive_if_complete();
        self.callable_invocations_truncated = true;
        self.add_notice(Notice {
            message: "Callable invocation metadata exceeded the scanner reporting limit"
                .to_string(),
            severity: "info",
            location: Some(self.source.clone()),
            code: Some("callable_invocations_truncated"),
            details: vec![
                (
                    "max_callable_invocations",
                    DetailValue::UInt(MAX_IMPORT_REFERENCES),
                ),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn record_structural_opcode(&mut self, opcode: &ParsedOpcode, position: usize) {
        self.record_frame_boundary_opcode(opcode, position);
        if opcode.name != "PROTO" {
            return;
        }

        let protocol = opcode.arg.as_i64();
        if position != self.stream_start_offset {
            let mut details = vec![
                (
                    "tamper_type",
                    DetailValue::String("misplaced_proto".to_string()),
                ),
                ("position", DetailValue::UInt(position)),
                ("stream_offset", DetailValue::UInt(self.stream_start_offset)),
            ];
            if let Some(protocol) = protocol {
                details.push(("protocol", DetailValue::Int(protocol)));
            }
            self.add_finding(Finding {
                message: format!("Misplaced PROTO opcode in pickle stream at byte position {position}"),
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, position)),
                rule_code: Some("STRUCTURAL_TAMPER"),
                details,
                why: Some(
                    "Binary protocol declarations are expected at the beginning of a stream. A later PROTO opcode indicates structural tampering or malformed serialization.",
                ),
            });
        }

        if let Some(previous_protocol) = self.stream_proto_version {
            let mut details = vec![
                (
                    "tamper_type",
                    DetailValue::String("duplicate_proto".to_string()),
                ),
                ("position", DetailValue::UInt(position)),
                ("stream_offset", DetailValue::UInt(self.stream_start_offset)),
                ("previous_protocol", DetailValue::Int(previous_protocol)),
            ];
            if let Some(protocol) = protocol {
                details.push(("protocol", DetailValue::Int(protocol)));
            }
            self.add_finding(Finding {
                message: format!(
                    "Duplicate PROTO opcode in pickle stream at byte position {position} (previous={}, current={})",
                    previous_protocol,
                    protocol
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ),
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, position)),
                rule_code: Some("STRUCTURAL_TAMPER"),
                details,
                why: Some(
                    "Multiple protocol declarations inside one pickle stream are structurally unusual and can be used to probe parser differences between tools.",
                ),
            });
        }

        if let Some(protocol) = protocol {
            self.stream_proto_version = Some(protocol);
        }
    }

    fn record_frame_boundary_opcode(&mut self, opcode: &ParsedOpcode, position: usize) {
        if let Some(frame) = self.active_frame {
            if opcode.pos >= frame.payload_start.saturating_add(frame.frame_len) {
                self.active_frame = None;
            } else if matches!(opcode.name, "STOP" | "FRAME") {
                let (end, boundary) = if opcode.name == "STOP" {
                    (opcode.next, "stop")
                } else {
                    (opcode.pos, "next_frame")
                };
                let remaining = end.saturating_sub(frame.payload_start);
                if frame.frame_len > remaining {
                    self.remove_oversized_frame_warning();
                    self.record_frame_overrun(frame, remaining, Some(boundary));
                }
                self.active_frame = None;
            }
        }

        if let ("FRAME", ArgValue::UInt(frame_len)) = (opcode.name, &opcode.arg) {
            let mut frame = ActiveFrame {
                position,
                payload_start: opcode.next,
                frame_len: *frame_len,
                warning_indices: None,
            };
            let remaining = self.payload.len().saturating_sub(opcode.next);
            if frame.frame_len > remaining {
                let indices = (self.findings.len(), self.notices.len());
                self.record_frame_overrun(frame, remaining, None);
                // Either record may have been dropped at the evidence limit.
                if !self.report_truncated
                    && self.findings.len() > indices.0
                    && self.notices.len() > indices.1
                {
                    frame.warning_indices = Some(indices);
                }
            }
            self.active_frame = Some(frame);
        }
    }

    fn remove_oversized_frame_warning(&mut self) {
        // FRAME positions are unique. Only this frame's two reports and dedupe
        // keys change, even if the stream contains many earlier malformed frames.
        if let Some((finding, notice)) = self
            .active_frame
            .as_mut()
            .and_then(|f| f.warning_indices.take())
        {
            self.seen_finding_keys
                .remove(&self.findings.remove(finding).dedupe_key());
            self.seen_notice_keys
                .remove(&self.notices.remove(notice).dedupe_key());
        }
    }

    fn record_frame_overrun(
        &mut self,
        frame: ActiveFrame,
        remaining_bytes: usize,
        boundary: Option<&'static str>,
    ) {
        let location = format!("{} (pos {})", self.source, frame.position);
        let mut details = vec![
            ("position", DetailValue::UInt(frame.position)),
            ("stream_offset", DetailValue::UInt(self.stream_start_offset)),
            ("frame_length", DetailValue::UInt(frame.frame_len)),
            ("remaining_bytes", DetailValue::UInt(remaining_bytes)),
        ];
        let (message, notice, why) = if let Some(boundary) = boundary {
            let label = if boundary == "stop" {
                "STOP opcode"
            } else {
                "next FRAME opcode"
            };
            details.push(text_field("overrun_boundary", Some(boundary)));
            (
                format!("Pickle FRAME length crosses the {label}"),
                format!("Pickle FRAME declares more bytes than remain before the {label}"),
                "A FRAME that extends across a logical pickle boundary can make runtimes prefetch bytes from a follow-on stream and indicates malformed or tampered serialization.",
            )
        } else {
            (
                "Pickle FRAME length exceeds remaining stream bytes".to_string(),
                "Pickle FRAME declares more bytes than remain in the stream".to_string(),
                "A FRAME length that extends past the available pickle bytes indicates malformed or tampered serialization and can expose parser-differential behavior.",
            )
        };
        let mut finding_details = vec![text_field("tamper_type", Some("oversized_frame"))];
        finding_details.extend(details.clone());
        self.add_finding(Finding {
            message,
            severity: "warning",
            location: Some(location.clone()),
            rule_code: Some("STRUCTURAL_TAMPER"),
            details: finding_details,
            why: Some(why),
        });
        self.add_notice(Notice {
            message: notice,
            severity: "info",
            location: Some(location),
            code: Some("oversized_frame"),
            details,
        });
    }

    fn record_expansion_opcode(&mut self, opcode: &ParsedOpcode, position: usize) {
        let was_incomplete = self.expansion_state.incomplete();
        let should_finish_stream = record_expansion_state_opcode(
            &mut self.expansion_state,
            opcode,
            self.payload,
            position,
        );
        if !was_incomplete && self.expansion_state.incomplete() {
            self.status.mark_inconclusive_if_complete();
            self.add_notice(Notice {
                message: "Pickle expansion tracking exceeded its graph or memo index limits"
                    .to_owned(),
                severity: "info",
                location: Some(self.source.clone()),
                code: Some("expansion_incomplete"),
                details: vec![("analysis_incomplete", DetailValue::Bool(true))],
            });
        }
        if should_finish_stream {
            flush_expansion_state(&mut self.expansion_state, &mut self.expansion_findings);
        }
    }

    fn finish_analysis(&mut self) {
        if self.partial_maps_used.get() {
            self.unresolved_mapping();
        }
        if LiteralDeadline::nested_limit_reached() {
            self.status.mark_inconclusive_if_complete();
            self.add_notice(Notice {
                code: Some("nested_analysis_work_limit"),
                severity: "info",
                location: Some(self.source.to_string()),
                message:
                    "Nested pickle analysis exceeds its cumulative parse or retained payload limit"
                        .to_string(),
                details: Vec::new(),
            });
        }
        flush_expansion_state(&mut self.expansion_state, &mut self.expansion_findings);
        self.emit_collected_expansion_finding();
        self.emit_buffer_opcode_notice();
        self.emit_persistent_id_notice();
        self.finalize_global_findings();
        self.finalize_verdict();
        if self.status.is_complete() && Instant::now() >= self.deadline {
            self.record_limit(LimitError::Timeout);
            self.finalize_verdict();
        }
    }

    fn finalize_global_findings(&mut self) {
        let mut called_global_keys = HashSet::new();
        for finding in &self.findings {
            if finding.rule_code != Some("DANGEROUS_CALL") {
                continue;
            }
            let import_reference = detail_string(&finding.details, "import_reference");
            let global_position = detail_usize(&finding.details, "global_position");
            if let (Some(import_reference), Some(global_position)) =
                (import_reference, global_position)
            {
                called_global_keys.insert((import_reference, global_position));
            }
        }

        for (symbol, position, details) in std::mem::take(&mut self.non_allowlisted_global_imports)
        {
            if let Some(call_position) = detail_usize(&details, "latin1_reduce_position") {
                if !called_global_keys.contains(&(symbol.clone(), position)) {
                    self.add_finding(Finding {
                        message: format!("Non-allowlisted pickle invocation of {symbol}. One REDUCE at byte {call_position} requests Latin-1 encoding"),
                        severity: "warning",
                        location: Some(format!("{} (pos {})", self.source, position)),
                        rule_code: Some("NON_ALLOWLISTED_GLOBAL"),
                        details,
                        why: Some("Older checkpoints use this call to reconstruct bytes. The consumer's Python codec registry determines which encoder runs and can invoke application-defined code. Review other uses of this global separately."),
                    });
                }
                continue;
            }
            if called_global_keys.contains(&(symbol.clone(), position)) {
                continue;
            }
            let invoked = details
                .iter()
                .any(|(key, value)| *key == "invoked" && matches!(value, DetailValue::Bool(true)));
            let (message, why) = if invoked {
                (
                    format!("Found non-allowlisted global used by a pickle invocation: {symbol}"),
                    "Resolving the global can run module initialization code. Using it during object reconstruction can run additional code.",
                )
            } else {
                (
                    format!("Found non-allowlisted import-only global reference: {symbol}"),
                    "Unpickling import-only GLOBAL opcodes imports the referenced module, so non-allowlisted custom modules can execute import-time initialization code.",
                )
            };
            self.add_finding(Finding {
                message,
                severity: "warning",
                location: Some(format!("{} (pos {})", self.source, position)),
                rule_code: Some("NON_ALLOWLISTED_GLOBAL"),
                details,
                why: Some(why),
            });
        }
        if called_global_keys.is_empty() {
            return;
        }

        self.findings.retain(|finding| {
            if finding.rule_code != Some("DANGEROUS_GLOBAL") {
                return true;
            }
            let import_reference = detail_string(&finding.details, "import_reference");
            let location_position = detail_usize(&finding.details, "position");
            match (import_reference, location_position) {
                (Some(import_reference), Some(position)) => {
                    !called_global_keys.contains(&(import_reference, position))
                }
                _ => true,
            }
        });
    }

    fn emit_collected_expansion_finding(&mut self) {
        if self.expansion_findings.is_empty() {
            return;
        }
        let findings = std::mem::take(&mut self.expansion_findings);
        self.add_expansion_finding(&findings, false);
    }

    fn add_expansion_finding(
        &mut self,
        expansion_findings: &[ExpansionHeuristicFinding],
        post_budget: bool,
    ) {
        let Some(primary_finding) = expansion_findings.first() else {
            return;
        };

        let trigger_labels = primary_finding
            .triggers
            .iter()
            .map(|trigger| expansion_trigger_label(trigger).to_string())
            .collect::<Vec<_>>()
            .join(", ");
        // Records are ordered by stream. A combined and a suffix finding
        // can describe different evidence from the same stream.
        let streams = expansion_findings
            .chunk_by(|a, b| a.stream_id == b.stream_id)
            .count();
        let additional_streams = streams.saturating_sub(1);
        let additional_note = if additional_streams > 0 {
            format!(
                " (+{} more stream{})",
                additional_streams,
                if additional_streams == 1 { "" } else { "s" }
            )
        } else {
            String::new()
        };
        let message = if post_budget {
            format!(
                "Suspicious pickle expansion/resource-exhaustion pattern found beyond opcode budget: {}{}",
                trigger_labels, additional_note
            )
        } else {
            format!(
                "Suspicious pickle expansion/resource-exhaustion pattern detected: {}{}",
                trigger_labels, additional_note
            )
        };
        let mut details = vec![
            (
                "findings",
                DetailValue::List(
                    expansion_findings
                        .iter()
                        .map(expansion_finding_to_detail)
                        .collect(),
                ),
            ),
            ("suspicious_streams", DetailValue::UInt(streams)),
        ];
        if post_budget {
            details.push(("post_budget", DetailValue::Bool(true)));
        }

        self.add_finding(Finding {
            message,
            severity: "warning",
            location: Some(format!("{} (pos {})", self.source, primary_finding.position)),
            rule_code: Some("PICKLE_EXPANSION"),
            details,
            why: Some(
                "Memo and DUP-heavy pickle streams can cause resource exhaustion when deserialized. Bounded expansion heuristics preserve this signal without materializing expanded objects.",
            ),
        });
    }

    fn record_literal_scan_truncated(
        &mut self,
        literal_type: &'static str,
        literal_length: usize,
        op_name: &'static str,
        position: usize,
    ) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: format!(
                "{} literal scan truncated at configured limit",
                capitalize(literal_type)
            ),
            severity: "info",
            location: Some(format!("{} (pos {})", self.source, position)),
            code: Some("literal_scan_truncated"),
            details: vec![
                ("opcode", DetailValue::String(op_name.to_string())),
                (
                    "literal_type",
                    DetailValue::String(literal_type.to_string()),
                ),
                ("literal_length", DetailValue::UInt(literal_length)),
                (
                    "max_string_literal_scan_chars",
                    DetailValue::UInt(self.options.max_string_literal_scan_chars),
                ),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn record_string_subscan_truncated(
        &mut self,
        op_name: &'static str,
        position: usize,
        message: &'static str,
        code: &'static str,
        limit_name: &'static str,
        limit: usize,
    ) {
        self.status.mark_inconclusive_if_complete();
        self.add_notice(Notice {
            message: message.to_string(),
            severity: "info",
            location: Some(format!("{} (pos {})", self.source, position)),
            code: Some(code),
            details: vec![
                ("opcode", DetailValue::String(op_name.to_string())),
                (limit_name, DetailValue::UInt(limit)),
                ("analysis_incomplete", DetailValue::Bool(true)),
            ],
        });
    }

    fn surface_nested_pickle_findings(
        &mut self,
        payload: &[u8],
        encoding: &'static str,
        position: usize,
        probe: NestedProbe,
    ) -> NestedSurfaceOutcome {
        let complete_payload = matches!(probe, NestedProbe::Complete);
        let nested_source = format!(
            "{} (nested {} pickle at pos {})",
            self.source, encoding, position
        );
        if self.nested_depth >= self.options.max_nested_depth {
            self.record_incomplete_nested_scan(encoding, nested_source, None, probe);
            return NestedSurfaceOutcome {
                incomplete: true,
                ..NestedSurfaceOutcome::default()
            };
        }

        let has_execution = complete_payload && has_execution_opcode(payload);
        let mut nested_scan = ScanState::new(
            nested_source.clone(),
            payload,
            self.options,
            Some(payload.len()),
            0,
            self.nested_depth + 1,
            Some(self.deadline),
        );
        let raw_prefix = matches!(probe, NestedProbe::RawExecutionPrefix(_));
        let parent_recovers = raw_prefix && payload.starts_with(b"P");
        let parsed = nested_scan.run_with_probe(encoding, parent_recovers);
        if raw_prefix {
            nested_scan.status.mark_inconclusive_if_complete();
        }
        // Nested imports join the parent even when nested invocation rows do not.
        // Preserve their complete execution proof before moving any child fields.
        self.template_execution_may_be_unmodeled |= !nested_scan.template_execution_is_complete();

        let incomplete = !nested_scan.status.is_complete();
        let mut outcome = NestedSurfaceOutcome {
            incomplete,
            parsed_prefix_len: parent_recovers.then_some(parsed),
            has_unclassified_execution: !incomplete
                && nested_scan.findings.is_empty()
                && !nested_scan_has_only_allowlisted_constructor_refs(&nested_scan),
            ..NestedSurfaceOutcome::default()
        };
        Self::merge_opcode_counts(
            &mut self.nested_opcode_counts,
            nested_scan.take_opcode_counts(),
        );
        self.merge_follow_on_import_references(
            std::mem::take(&mut nested_scan.import_references),
            nested_scan.import_references_truncated,
        );

        for nested_finding in std::mem::take(&mut nested_scan.findings) {
            if nested_finding.severity == "critical" {
                outcome.has_critical_finding = true;
            }
            let import_details = ["import_reference", "module", "name", "opcode"].map(|key| {
                detail_string(&nested_finding.details, key)
                    .map(|value| (key, DetailValue::String(value)))
            });
            let mut details = vec![
                text_field("nested_encoding", Some(encoding)),
                text_field("nested_source", Some(nested_source.as_str())),
                text_field("nested_rule_code", nested_finding.rule_code),
                ("nested_details", DetailValue::Dict(nested_finding.details)),
            ];
            details.extend(import_details.into_iter().flatten());
            self.add_finding(Finding {
                message: format!("Nested pickle finding: {}", nested_finding.message),
                severity: nested_finding.severity,
                location: nested_finding.location,
                rule_code: nested_finding.rule_code,
                details,
                why: nested_finding.why,
            });
        }

        if incomplete {
            if let NestedProbe::RawExecutionPrefix(size) = probe {
                self.record_raw_execution_prefix(payload, position, size, nested_scan.status);
            }
            self.record_incomplete_nested_scan(encoding, nested_source, Some(nested_scan), probe);
        }
        if complete_payload {
            self.record_complete_nested_payload(
                encoding,
                payload.len(),
                position,
                has_execution,
                &outcome,
            );
        }
        outcome
    }

    fn record_incomplete_nested_scan(
        &mut self,
        encoding: &'static str,
        source: String,
        child: Option<Box<ScanState<'_>>>,
        probe: NestedProbe,
    ) {
        self.status.mark_inconclusive_if_complete();
        let depth_limited = child.is_none();
        let (status, errors, notices) = match child {
            Some(scan) => (scan.status, scan.errors, scan.notices),
            None => (ScanStatus::Inconclusive, Vec::new(), Vec::new()),
        };
        let mut details = vec![
            text_field("nested_encoding", Some(encoding)),
            text_field("nested_status", Some(status.as_str())),
        ];
        if depth_limited {
            details.extend([
                ("nested_depth", DetailValue::UInt(self.nested_depth)),
                (
                    "max_nested_depth",
                    DetailValue::UInt(self.options.max_nested_depth),
                ),
                text_field("incomplete_reason", Some("max_nested_depth")),
            ]);
        }
        details.push(("analysis_incomplete", DetailValue::Bool(true)));
        let message = "Nested pickle analysis did not complete";
        if depth_limited || !matches!(probe, NestedProbe::RawExecutionPrefix(_)) {
            let why = if depth_limited {
                "Incomplete nested pickle analysis is treated as unsafe because depth-limited nested payloads can hide deserialization gadgets."
            } else {
                "Incomplete nested pickle analysis is treated as unsafe because truncated or budget-limited nested payloads can hide deserialization gadgets."
            };
            self.add_finding(Finding {
                message: message.to_owned(),
                severity: "critical",
                location: Some(source.clone()),
                rule_code: Some(nested_rule_code_for_encoding(encoding)),
                details: details.clone(),
                why: Some(why),
            });
        }

        let diagnostics = [
            (
                "nested_errors",
                DetailValue::List(errors.into_iter().map(scan_error_to_detail_value).collect()),
            ),
            (
                "nested_notices",
                DetailValue::List(notices.into_iter().map(notice_to_detail_value).collect()),
            ),
        ];
        // Depth-limit notices historically append diagnostics after analysis_incomplete.
        let index = if depth_limited {
            details.len()
        } else {
            details.len() - 1
        };
        details.splice(index..index, diagnostics);
        self.add_notice(Notice {
            message: message.to_owned(),
            severity: "info",
            location: Some(source),
            code: Some("nested_pickle_incomplete"),
            details,
        });
    }

    fn scan_post_budget_tail(&mut self, read_offset: usize) {
        if self.options.post_budget_scan_bytes == 0 {
            return;
        }
        let tail_start = read_offset.min(self.payload.len());
        let tail_end = tail_start
            .saturating_add(self.options.post_budget_scan_bytes)
            .min(self.payload.len());
        self.scan_post_budget_structural_opcodes(tail_start, tail_end);
        let tail = &self.payload[tail_start..tail_end];
        self.bytes_scanned = self.bytes_scanned.max(tail_end);

        let (matches, incomplete) = post_budget_global_matches(
            &self.payload[..tail_end],
            tail_start,
            self.position_offset,
            &self.stack,
            &self.memo,
            self.memo_slots.unresolved_writes,
        );
        if incomplete {
            self.add_notice(Notice {
                message: "Post-budget global scan reached its work or evidence limit. Additional references may be missing.".to_owned(),
                severity: "info",
                location: Some(self.source.clone()),
                code: Some("post_budget_global_limit"),
                details: vec![("analysis_incomplete", DetailValue::Bool(true))],
            });
        }
        for global_match in matches {
            let severity = if global_match.reduce_proximate {
                "critical"
            } else {
                global_match.severity
            };
            self.add_finding(Finding {
                message: "Dangerous global-like byte pattern found after analysis limit"
                    .to_string(),
                severity,
                location: Some(format!(
                    "{} (pos {})",
                    self.source,
                    global_match.position
                )),
                rule_code: Some("POST_BUDGET_GLOBAL"),
                details: vec![
                    (
                        "pattern",
                        DetailValue::String(global_match.pattern()),
                    ),
                    (
                        "module",
                        DetailValue::String(global_match.module),
                    ),
                    ("name", DetailValue::String(global_match.name)),
                    (
                        "position",
                        DetailValue::UInt(global_match.position),
                    ),
                    (
                        "reduce_proximate",
                        DetailValue::Bool(global_match.reduce_proximate),
                    ),
                ],
                why: Some(
                    "Opcode analysis stopped early, but a byte-level tail scan still found dangerous pickle global references.",
                ),
            });
        }

        let expansion_findings = detect_expansion_findings_in_tail(
            std::mem::take(&mut self.expansion_state),
            &mut self.expansion_findings,
            tail,
            read_offset,
            self.position_offset,
        );
        if !expansion_findings.is_empty() {
            self.add_expansion_finding(&expansion_findings, true);
        }
    }

    fn scan_post_budget_structural_opcodes(&mut self, read_offset: usize, scan_end: usize) {
        let mut index = read_offset.min(scan_end);
        while index < scan_end {
            let Ok(opcode) = parse_opcode(self.payload, index, scan_end) else {
                break;
            };
            let position = self.position_offset + opcode.pos;
            self.record_frame_boundary_opcode(&opcode, position);
            index = opcode.next;
            if opcode.name == "STOP" {
                break;
            }
        }
    }

    fn scan_follow_on_pickle_streams(&mut self, start_index: usize) {
        if self.options.post_budget_scan_bytes == 0 || start_index >= self.payload.len() {
            return;
        }
        let scan_end = self
            .payload
            .len()
            .min(start_index.saturating_add(self.options.post_budget_scan_bytes));
        let tail = &self.payload[start_index..scan_end];
        let mut skip_offsets_before = start_index;
        for relative_offset in nested_pickle_probe_offsets(tail).take(MAX_NESTED_PAYLOAD_PROBES) {
            let absolute_offset = start_index.saturating_add(relative_offset);
            if absolute_offset <= start_index || absolute_offset < skip_offsets_before {
                continue;
            }
            let candidate = &self.payload[absolute_offset..scan_end];
            if self.options.max_nested_pickle_bytes == 0 {
                return;
            }
            let candidate_probe_len = candidate.len().min(self.options.max_nested_pickle_bytes);
            let candidate_len = match pickle_payload_extent_result(
                &candidate[..candidate_probe_len],
                self.options.max_nested_pickle_bytes,
            ) {
                Ok(extent) => extent,
                Err(error) => error.invalid_id_end,
            };
            let Some(candidate_len) = candidate_len else {
                continue;
            };
            let candidate = &candidate[..candidate_len];
            let nested_source = format!(
                "{} (follow-on pickle stream at pos {})",
                self.source,
                self.position_offset + absolute_offset
            );
            let mut follow_on_scan = ScanState::new(
                nested_source,
                candidate,
                self.options,
                Some(candidate.len()),
                self.position_offset + absolute_offset,
                self.nested_depth,
                Some(self.deadline),
            );
            // Skipped padding and earlier streams may have changed process state.
            follow_on_scan.template_receiver_may_have_mutated = true;
            follow_on_scan.template_execution_may_be_unmodeled = true;
            follow_on_scan.run();
            self.template_receiver_may_have_mutated = true;
            self.template_execution_may_be_unmodeled |=
                follow_on_scan.template_execution_may_be_unmodeled;
            skip_offsets_before =
                skip_offsets_before.max(absolute_offset.saturating_add(candidate_len));
            let had_findings = !follow_on_scan.findings.is_empty();
            let child_opcode_counts = follow_on_scan.take_opcode_counts();
            for finding in follow_on_scan.findings {
                self.add_finding(finding);
            }
            self.merge_follow_on_import_references(
                follow_on_scan.import_references,
                follow_on_scan.import_references_truncated,
            );
            self.merge_follow_on_callable_invocations(
                follow_on_scan.callable_invocations,
                follow_on_scan.callable_invocations_truncated,
            );
            Self::merge_opcode_counts(&mut self.follow_on_opcode_counts, child_opcode_counts);
            if had_findings {
                self.add_notice(Notice {
                    message: "Follow-on pickle stream detected after malformed padding".to_string(),
                    severity: "info",
                    location: Some(format!(
                        "{} (pos {})",
                        self.source,
                        self.position_offset + absolute_offset
                    )),
                    code: Some("follow_on_stream_detected"),
                    details: vec![
                        (
                            "position",
                            DetailValue::UInt(self.position_offset + absolute_offset),
                        ),
                        ("analysis_incomplete", DetailValue::Bool(true)),
                    ],
                });
                return;
            }
        }
    }

    fn take_opcode_counts(&mut self) -> [OpcodeCounts; 3] {
        [
            std::mem::take(&mut self.opcode_counts),
            std::mem::take(&mut self.nested_opcode_counts),
            std::mem::take(&mut self.follow_on_opcode_counts),
        ]
    }

    fn merge_opcode_counts(target: &mut OpcodeCounts, counts: [OpcodeCounts; 3]) {
        for (opcode, count) in counts.into_iter().flatten() {
            *target.entry(opcode).or_insert(0) += count;
        }
    }

    fn merge_follow_on_import_references(
        &mut self,
        follow_on_references: Vec<Vec<Detail>>,
        follow_on_references_truncated: bool,
    ) {
        if follow_on_references_truncated {
            self.record_import_references_truncated_notice();
        }
        for reference in follow_on_references {
            self.push_import_reference(reference);
        }
    }

    fn merge_follow_on_callable_invocations(
        &mut self,
        follow_on_invocations: Vec<RecordedInvocation>,
        follow_on_invocations_truncated: bool,
    ) {
        if follow_on_invocations_truncated {
            self.record_callable_invocations_truncated_notice();
        }
        for (key, details) in follow_on_invocations {
            if !key.module.is_empty() && !key.name.is_empty() && self.accepts_invocation(&key) {
                self.store_invocation(key, details);
            }
        }
    }

    fn finalize_verdict(&mut self) {
        if self
            .findings
            .iter()
            .any(|finding| finding.severity == "critical")
        {
            self.verdict = ScanVerdict::Malicious;
        } else if self
            .findings
            .iter()
            .any(|finding| finding.severity == "warning")
        {
            self.verdict = ScanVerdict::Suspicious;
        } else if self.status.is_complete() {
            self.verdict = ScanVerdict::Clean;
        } else {
            self.verdict = ScanVerdict::Unknown;
        }
    }

    fn template_execution_is_complete(&self) -> bool {
        !self.template_execution_may_be_unmodeled
            && self.status.is_complete()
            && self
                .bytes_total
                .map(|total| self.bytes_scanned >= total)
                .unwrap_or(true)
            && !self.import_references_truncated
            && !self.callable_invocations_truncated
            && !self.non_allowlisted_global_imports_truncated
    }

    pub(crate) fn build_py_report(&self, py: Python<'_>, duration_s: f64) -> PyResult<Py<PyDict>> {
        let report = PyDict::new(py);
        report.set_item("source", &self.source)?;
        report.set_item("status", self.status.as_str())?;
        report.set_item("verdict", self.verdict.as_str())?;

        report.set_item("findings", &self.findings)?;
        report.set_item("notices", &self.notices)?;
        report.set_item("errors", &self.errors)?;

        let raw_scan_complete = self.status.is_complete()
            && self
                .bytes_total
                .is_none_or(|bytes_total| self.bytes_scanned >= bytes_total);
        let coverage = PyDict::new(py);
        coverage.set_item("bytes_scanned", self.bytes_scanned)?;
        coverage.set_item("bytes_total", self.bytes_total)?;
        coverage.set_item("opcode_count", self.opcode_count)?;
        coverage.set_item("raw_scan_complete", raw_scan_complete)?;
        coverage.set_item("opcode_scan_complete", self.status.is_complete())?;
        report.set_item("coverage", coverage)?;

        let metadata = PyDict::new(py);
        metadata.set_item("opcode_count", self.opcode_count)?;
        metadata.set_item("opcode_counts", &self.opcode_counts)?;
        metadata.set_item("nested_opcode_counts", &self.nested_opcode_counts)?;
        metadata.set_item("follow_on_opcode_counts", &self.follow_on_opcode_counts)?;
        metadata.set_item("globals_count", self.global_count)?;
        let import_references = PyList::empty(py);
        for reference in &self.import_references {
            import_references.append(reference.into_py_dict(py)?)?;
        }
        metadata.set_item("import_references", import_references)?;
        metadata.set_item(
            "import_references_truncated",
            self.import_references_truncated,
        )?;
        let callable_invocations = PyList::empty(py);
        // Serialize only the final report-wide proof, never an earlier true
        // snapshot that a later opaque or recovered segment invalidated.
        let template_execution_complete = self.template_execution_is_complete();
        for (_, invocation) in &self.callable_invocations {
            let details = invocation.into_py_dict(py)?;
            details.set_item("template_execution_complete", template_execution_complete)?;
            callable_invocations.append(details)?;
        }
        metadata.set_item("callable_invocations", callable_invocations)?;
        metadata.set_item(
            "callable_invocations_truncated",
            self.callable_invocations_truncated,
        )?;
        metadata.set_item(
            "non_allowlisted_global_imports_truncated",
            self.non_allowlisted_global_imports_truncated,
        )?;
        if self.import_references_truncated
            || self.callable_invocations_truncated
            || self.non_allowlisted_global_imports_truncated
        {
            metadata.set_item("analysis_incomplete", true)?;
        }
        if !self.protocols.is_empty() {
            metadata.set_item("protocols", &self.protocols)?;
        }
        if let Some(first_pickle_end_pos) = self.first_pickle_end_pos {
            metadata.set_item("first_pickle_end_pos", first_pickle_end_pos)?;
        }
        report.set_item("metadata", metadata)?;
        report.set_item("private_metadata", PyDict::new(py))?;
        report.set_item("duration_s", duration_s)?;
        Ok(report.unbind())
    }
}

fn is_unresolved_lookup(value: &StackValue) -> bool {
    match value {
        StackValue::Other => true,
        StackValue::Global(reference) => reference.dynamic_call,
        // Mutable container snapshots can be stale after writes through aliases.
        // An unmodeled extraction does not establish ownership of its result.
        StackValue::Constructed { reference, .. } => {
            reference.dynamic_call
                || (reference.module == "random" && reference.name == "choice")
                || (matches!(reference.module.as_str(), "heapq" | "_heapq")
                    && is_container_mutator_callable(reference))
                || matches!(
                    reference
                        .name
                        .trim_end_matches(".__call__")
                        .rsplit('.')
                        .next(),
                    Some(
                        "get"
                            | "getitem"
                            | "__getitem__"
                            | "pop"
                            | "popitem"
                            | "setdefault"
                            | "popleft"
                            | "next"
                            | "__next__"
                            | "getattr"
                            | "__getstate__"
                            | "__get__"
                            | "min"
                            | "max"
                    )
                )
        }
        _ => false,
    }
}

fn receiver_sensitive(reference: &GlobalRef) -> bool {
    is_container_mutator_callable(reference)
        || reference.name.ends_with(".__setattr__")
        || reference.name.ends_with(".__delattr__")
}

fn is_call_descriptor(r: &GlobalRef) -> bool {
    matches!(
        (r.module.as_str(), r.name.as_str()),
        ("builtins" | "__builtin__" | "__builtins__", "type.__call__")
            | (
                "types",
                "BuiltinFunctionType.__call__"
                    | "BuiltinMethodType.__call__"
                    | "FunctionType.__call__"
                    | "LambdaType.__call__"
                    | "MethodType.__call__"
                    | "MethodDescriptorType.__call__"
                    | "WrapperDescriptorType.__call__"
                    | "MethodWrapperType.__call__"
            )
    ) || (matches!(
        r.module.as_str(),
        "builtins" | "__builtin__" | "__builtins__"
    ) && r.name.ends_with(".__class__.__call__"))
}

fn builtin_present(key: &str) -> bool {
    const PRESENT: &str =
                "abs aiter all anext any ascii bin bool breakpoint bytearray bytes callable \
                chr classmethod compile complex delattr dict dir divmod enumerate eval \
                exec filter float format frozenset getattr globals hasattr hash hex id \
                input int isinstance issubclass iter len list locals map max memoryview \
                min next object oct open ord pow print property range repr reversed round \
                set setattr slice sorted staticmethod str sum super tuple type vars zip \
                __import__ True False None NotImplemented Ellipsis \
                ArithmeticError AssertionError AttributeError BaseException BlockingIOError \
                BrokenPipeError BufferError BytesWarning ChildProcessError ConnectionAbortedError \
                ConnectionError ConnectionRefusedError ConnectionResetError DeprecationWarning \
                EOFError EnvironmentError Exception FileExistsError FileNotFoundError \
                FloatingPointError FutureWarning GeneratorExit IOError ImportError ImportWarning \
                IndentationError IndexError InterruptedError IsADirectoryError KeyError \
                KeyboardInterrupt LookupError MemoryError ModuleNotFoundError NameError \
                NotADirectoryError NotImplementedError OSError OverflowError PendingDeprecationWarning \
                PermissionError ProcessLookupError RecursionError ReferenceError ResourceWarning \
                RuntimeError RuntimeWarning StopAsyncIteration StopIteration SyntaxError SyntaxWarning \
                SystemError SystemExit TabError TimeoutError TypeError UnboundLocalError \
                UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError \
                UnicodeWarning UserWarning ValueError Warning ZeroDivisionError";
    PRESENT.split_ascii_whitespace().any(|s| s == key)
}

fn is_mixin_pop(r: &GlobalRef) -> bool {
    r.name == "MutableMapping.popitem" || r.name == "UserDict.popitem"
}

fn mapping_method(r: &GlobalRef) -> Option<&str> {
    let name = r.name.trim_end_matches(".__call__");
    match r.module.as_str() {
        "operator" | "_operator"
            if matches!(
                name,
                "setitem"
                    | "__setitem__"
                    | "delitem"
                    | "__delitem__"
                    | "ior"
                    | "__ior__"
                    | "getitem"
                    | "__getitem__"
            ) =>
        {
            Some(name)
        }
        "builtins" | "__builtin__" | "__builtins__" => name.strip_prefix("dict."),
        "collections" if !name.ends_with(".__init__") => name
            .strip_prefix("ChainMap.")
            .or_else(|| name.strip_prefix("UserDict.")),
        "collections.abc" | "_collections_abc" => {
            // These mixins use subscription, not a receiver type check.
            name.strip_prefix("MutableMapping.")
                .or_else(|| (name == "MutableSequence.pop").then_some("pop"))
        }
        _ => None,
    }
}

fn sensitive_mutator_invocation_target(
    scan: &ScanState<'_>,
    callable_ref: &GlobalRef,
    args: &[StackValue],
) -> Option<&'static str> {
    let name = callable_ref.name.trim_end_matches(".__call__");
    let (owner, method) = name.rsplit_once('.').unwrap_or(("", name));
    let bound = sensitive_global_target(&callable_ref.module, owner);
    if bound.is_some() || mapping_method(callable_ref).is_some() {
        let operands = if bound.is_some() {
            args
        } else {
            args.get(1..)?
        };
        if (matches!(method, "update" | "ior" | "__ior__")
            || (bound.is_none() && method == "__init__"))
            && (operands.is_empty()
                || matches!(operands,[source] if scan.is_empty_list(source) || matches!(source,StackValue::Tuple(items) if items.is_empty()) || (matches!(source,StackValue::TrackedDict{..}) && scan.empty_build_state(source))))
        {
            return None;
        }
        if method == "setdefault" && bound.is_none() {
            if let [wrapper, key, ..] = args {
                let key = DictKey::from_value(key, scan.payload);
                let mut uncertain = false;
                if scan.maps(wrapper).is_some()
                    && matches!(
                        scan.mapping_lookup(wrapper, MappingQuery::Key(&key), &mut uncertain),
                        MappingLookup::Value(_)
                    )
                    && !uncertain
                {
                    return None;
                }
            }
        }
        let dest = bound.or_else(|| {
            args.first()
                .and_then(|v| scan.writable_mapping(v))
                .and_then(sensitive_mutation_target)
        });
        if method == "setdefault"
            && dest == Some("builtins.__dict__")
            && operands
                .first()
                .and_then(|k| literal_text(k, scan.payload, 64))
                .is_some_and(|k| builtin_present(&k))
        {
            return None;
        }
    }
    if matches!(method, "__setattr__" | "__delattr__")
        && args.len() == if method == "__setattr__" { 2 } else { 1 }
    {
        return Some("live global");
    }
    if let Some(target) = sensitive_global_target(&callable_ref.module, owner) {
        if container_mutator_method("dict", method) || container_mutator_method("list", method) {
            return Some(target);
        }
    }
    if !is_container_mutator_callable(callable_ref)
        && !matches!(method, "__setattr__" | "__delattr__")
    {
        return None;
    }
    let target = if mapping_method(callable_ref).is_some() {
        scan.mapping_write_target(callable_ref, args.first()?)?
    } else {
        args.first()?
    };
    if is_unresolved_lookup(target) {
        return None;
    }
    if matches!(callable_ref.module.as_str(), "operator" | "_operator")
        && matches!(method, "iadd" | "imul" | "ior")
        && matches!(target, StackValue::Global(r) if matches!((r.module.as_str(), r.name.as_str()),
            ("math", "pi" | "e" | "tau" | "nan" | "inf")
            | ("sys", "maxsize")
            | ("datetime", "MINYEAR" | "MAXYEAR")
            | ("decimal", "MAX_PREC" | "MAX_EMAX" | "MIN_EMIN" | "MIN_ETINY")
        ))
    {
        return None;
    }
    sensitive_mutation_target(target)
        .or_else(|| matches!(target, StackValue::Global(_)).then_some("live global"))
}

fn operator_mutator_protocol_target(
    callable_ref: &GlobalRef,
    args: &[StackValue],
) -> Option<&'static str> {
    if !matches!(callable_ref.module.as_str(), "operator" | "_operator") {
        return None;
    }
    if !matches!(args.first(), Some(StackValue::Constructed { .. })) {
        return None;
    }
    match callable_ref.name.as_str() {
        "setitem" => Some("object.__setitem__"),
        _ => None,
    }
}

fn is_container_mutator_callable(callable_ref: &GlobalRef) -> bool {
    if mapping_method(callable_ref).is_some_and(|name| container_mutator_method("dict", name)) {
        return true;
    }
    match callable_ref.module.as_str() {
        "builtins" | "__builtin__" | "__builtins__" => callable_ref
            .name
            .split_once('.')
            .is_some_and(|(owner, method)| container_mutator_method(owner, method)),
        "collections" => matches!(
            callable_ref.name.as_str(),
            "ChainMap.__setitem__" | "ChainMap.__delitem__"
        ),
        "operator" | "_operator" => matches!(
            callable_ref.name.as_str(),
            "__delitem__"
                | "__setitem__"
                | "delitem"
                | "iadd"
                | "iconcat"
                | "imul"
                | "ior"
                | "setitem"
        ),
        "heapq" | "_heapq" => matches!(
            callable_ref
                .name
                .trim_end_matches(".__call__")
                .trim_end_matches("_max"),
            "_siftdown"
                | "_siftup"
                | "_heapify"
                | "_heappop"
                | "_heapreplace"
                | "heappush"
                | "heappop"
                | "heappushpop"
                | "heapreplace"
                | "heapify"
        ),
        "bisect" | "_bisect" => matches!(
            callable_ref.name.trim_end_matches(".__call__"),
            "insort" | "insort_left" | "insort_right"
        ),
        _ => false,
    }
}

fn container_mutator_method(owner: &str, method: &str) -> bool {
    matches!(
        (owner, method),
        (
            "dict" | "list",
            "__init__" | "__delitem__" | "__setitem__" | "clear" | "pop"
        ) | ("dict", "__ior__" | "popitem" | "setdefault" | "update")
            | (
                "list",
                "__iadd__"
                    | "__imul__"
                    | "append"
                    | "extend"
                    | "insert"
                    | "remove"
                    | "reverse"
                    | "sort"
            )
    )
}

fn sensitive_mutation_target(value: &StackValue) -> Option<&'static str> {
    let (StackValue::Global(reference) | StackValue::Constructed { reference, .. }) = value else {
        return None;
    };
    sensitive_global_target(&reference.module, &reference.name)
}

fn sensitive_global_target(module: &str, name: &str) -> Option<&'static str> {
    match (module, name) {
        ("builtins" | "__builtin__" | "__builtins__", "__dict__" | ".__dict__") => {
            Some("builtins.__dict__")
        }
        ("sys", "modules") => Some("sys.modules"),
        ("copyreg" | "copy_reg", "dispatch_table") => Some("copyreg.dispatch_table"),
        (
            "copyreg" | "copy_reg",
            "_extension_cache" | "_extension_registry" | "_inverted_registry",
        ) => Some("copyreg extension registry"),
        ("logging", "root.handlers") => Some("logging.root.handlers"),
        ("warnings", "filters") => Some("warnings.filters"),
        _ => None,
    }
}

fn nested_scan_has_only_allowlisted_constructor_refs(scan: &ScanState<'_>) -> bool {
    let mut saw_import_reference = false;
    for details in &scan.import_references {
        let Some(reference) = detail_string(details, "import_reference") else {
            continue;
        };
        saw_import_reference = true;
        if !is_allowlisted_nested_constructor_ref(&reference) {
            return false;
        }
    }
    saw_import_reference
}

fn contains_escaped_hex_marker(value: &str) -> bool {
    value.contains("\\x") || value.contains("\\X")
}

fn capitalize(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::{
        DEFAULT_MAX_NESTED_DEPTH, DEFAULT_MAX_NESTED_PICKLE_BYTES, DEFAULT_MAX_OPCODES,
        DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS, DEFAULT_POST_BUDGET_SCAN_BYTES, DEFAULT_TIMEOUT_S,
    };
    use crate::report::{detail_string, detail_usize};
    use crate::stack::collapse_tuple_values;
    use std::time::Duration;

    #[test]
    fn iterator_callback_selection_respects_input_shape_and_argument_order() {
        let first = StackValue::CallIterator {
            scalar_prefix_at: None,
            sentinel_matches: None,
            callable: IteratorCallback::Known(GlobalRef::new("builtins".into(), "help".into(), 4)),
        };
        let second = StackValue::CallIteratorTuple {
            callable: IteratorCallback::Known(GlobalRef::new("os".into(), "system".into(), 10)),
            item_count: Some(2),
        };
        let position = |module: &str, name: &str, inputs: &[StackValue]| {
            ScanState::consumed_iterator_callable(module, name, inputs).and_then(|cb| {
                if let IteratorCallback::Known(r) = cb {
                    Some(r.position)
                } else {
                    None
                }
            })
        };

        // A tee tuple is not itself an iterator for next. When several arguments
        // may supply a callback, keep the first eligible one and skip receivers.
        let inputs = [first, second];
        assert_eq!(position("__builtin__", "next", &inputs), Some(4));
        assert_eq!(position("__builtin__", "next", &inputs[1..]), None);
        assert_eq!(position("statistics", "fmean", &inputs), Some(4));
        assert_eq!(position("builtins", "set.union", &inputs), Some(10));
        assert_eq!(position("builtins", "str.join", &inputs), None);
        assert_eq!(position("other", "list", &inputs[..1]), None);
        assert_eq!(position("builtins", "list", &inputs), None);
    }

    #[test]
    fn global_invocation_precedes_its_callback() {
        let options = default_test_options();
        let payload = b"\x80\x04cre\nsub\n\x8c\x01xcbuiltins\nhelp\n\x8c\x01x\x87R.";
        let scan = run_test_scan("callback.pkl", payload, &options);
        let names: Vec<_> = scan
            .callable_invocations
            .iter()
            .filter_map(|(_, call)| detail_string(call, "import_reference"))
            .collect();
        assert_eq!(names, ["re.sub", "builtins.help"]);
    }

    #[test]
    fn regex_callbacks_only_rule_out_definite_mismatches() {
        let cases = [
            ("one|two", "three", Some(0), false),
            ("one|[a-z]", "3", Some(0), true), // unsupported range
            (r"one\|two", "", Some(0), true),  // escaped alternation
            ("^abc$", "abc\n", Some(0), true),
            ("^abc$", "x\nabc", Some(0), false),
            ("^abc$", "x\nabc", Some(REGEX_FLAG_MULTILINE), true),
            ("^abc$", "x\nabc", None, true),
            ("^🦀$", "🦀", Some(0), true),
            ("[^ab]", "AB", Some(REGEX_FLAG_IGNORECASE), false),
            ("a+", "b", Some(0), false),
            ("a+", "A", None, true),
            (".+?", "\n", Some(0), false),
            (".+?", "\n", Some(REGEX_FLAG_DOTALL), true),
            ("a?", "", Some(0), true),
        ];
        for (pattern, input, flags, expected) in cases {
            assert_eq!(
                ScanState::regex_pattern_may_match_literal(pattern, input, flags),
                expected,
                "{pattern:?} {input:?} {flags:?}"
            );
        }
    }

    fn factoryless_defaultdict() -> StackValue {
        StackValue::Constructed {
            instance_id: 0,
            reference: GlobalRef::new("collections".into(), "defaultdict".into(), 0),
            defaultdict_without_factory: true,
        }
    }

    #[test]
    fn factoryless_defaultdict_retains_operator_iterator_dispatch() {
        let options = default_test_options();
        for arguments in [b")".as_slice(), b"N\x85".as_slice()] {
            let mut payload = b"\x80\x04coperator\nior\nccollections\ndefaultdict\n".to_vec();
            payload.extend_from_slice(arguments);
            payload.extend_from_slice(
                b"R\x940h\x00cbuiltins\niter\ncbuiltins\nhelp\n\x8c\x04stop\x86R\x86R.",
            );
            let scan = run_test_scan("factoryless-defaultdict-ior.pkl", &payload, &options);
            assert!(scan.callable_invocations.iter().any(|(_, details)| {
                detail_string(details, "module").as_deref() == Some("builtins")
                    && detail_string(details, "name").as_deref() == Some("help")
                    && detail_usize(details, "positional_arg_count") == Some(0)
            }));
        }
    }

    #[test]
    fn constructor_provenance_survives_memo_without_blessing_unknown_aliases() {
        let options = default_test_options();
        let mut scan = new_test_scan("constructor-proof", b"", &options);
        let known = factoryless_defaultdict();
        let StackValue::Constructed { reference, .. } = &known else {
            panic!("constructed fixture")
        };
        let unknown = StackValue::Constructed {
            instance_id: 0,
            reference: reference.clone(),
            defaultdict_without_factory: false,
        };
        for (value, expected) in [(&known, true), (&unknown, false), (&known, true)] {
            let value = ScanState::set_memo_index(value.clone(), 7);
            let value = ScanState::memo_value_for_stack(7, &value, true);
            let value = ScanState::memo_read_stack_value(&value, true);
            let StackValue::Constructed {
                reference,
                defaultdict_without_factory,
                ..
            } = value
            else {
                panic!("memo must preserve constructed identity");
            };
            assert_eq!(defaultdict_without_factory, expected);
            assert!(reference.memo_read);
            assert_eq!(reference.symbol(), "collections.defaultdict");
            assert_eq!(reference.position, 0);
            assert!(!reference.malformed);
        }
        let values = [
            StackValue::Global(reference.clone()),
            StackValue::Tuple(Default::default()),
        ];
        assert!(matches!(
            scan.modeled_reducer_result(&values, "REDUCE"),
            Some(StackValue::Constructed {
                defaultdict_without_factory: true,
                ..
            })
        ));
        assert!(scan.modeled_reducer_result(&values, "NEWOBJ").is_none());
        assert!(scan
            .modeled_reducer_result(&[values[0].clone(), StackValue::Other], "REDUCE")
            .is_none());
    }

    #[test]
    fn template_lookup_proof_respects_canonical_identifier_and_error_order() {
        for (template, substitute, safe_substitute) in [
            ("plain", false, false),
            ("", false, false),
            ("$$name", false, false),
            ("$", false, false),
            ("$9", false, false),
            ("${}", false, false),
            ("${not-closed", false, false),
            ("$x", true, true),
            ("${_X2}", true, true),
            ("$$$x", true, true),
            ("$!$x", false, true),
            ("${!$x}", false, true),
            ("$x$!", true, true),
            ("$é", false, false),
        ] {
            assert_eq!(
                ScanState::template_has_reachable_lookup(template, false),
                substitute,
                "{template:?}",
            );
            assert_eq!(
                ScanState::template_has_reachable_lookup(template, true),
                safe_substitute,
                "{template:?}",
            );
        }
    }

    #[test]
    fn template_unicode_byte_stream_preserves_lookup_proof_and_callbacks() {
        let options = default_test_options();
        let cases: &[(&[u8], bool)] = &[
            (br"\u0024$x", false),
            (br"\\u0024$x", true),
            (br"\\\u0024$x", false),
            (br"\\\\u0024$x", true),
            (br"\U00000024$x", false),
            (br"\\U00000024$x", true),
            (br"\\\U00000024$x", false),
            (br"\\\\U00000024$x", true),
            (br"\ud800$x", true),
            (br"\U0000dfff$x", true),
            (br"\q$x", true),
            (br"\", false),
            (br"\u0024x", true),
            (b"\xff$x", true),
            (br"\u00e9$x", true),
            (br"\U0001f40d$x", true),
        ];
        for method in ["Template.substitute", "Template.safe_substitute"] {
            for (raw, lookup) in cases {
                let mut payload = b"\x80\x04ccollections\ndefaultdict\ncbuiltins\nhelp\n\x85Rq\x000cstring\nTemplate\nV".to_vec();
                payload.extend_from_slice(raw);
                payload.extend_from_slice(b"\n\x85Rq\x010cstring\n");
                payload.extend_from_slice(method.as_bytes());
                payload.extend_from_slice(b"\nh\x01h\x00\x86R.");
                let scan = run_test_scan("template-unicode.pkl", &payload, &options);
                let invocation = scan
                    .callable_invocations
                    .iter()
                    .map(|(_, details)| details)
                    .find(|details| detail_string(details, "name").as_deref() == Some(method))
                    .expect("Template invocation");
                assert!(invocation.iter().any(|(key, value)| {
                    *key == "template_mapping_callbacks_complete"
                        && matches!(value, DetailValue::Bool(proven) if *proven != *lookup)
                }));
                assert_ne!(scan.template_execution_is_complete(), *lookup);
                let help = scan.callable_invocations.iter().any(|(_, details)| {
                    detail_string(details, "module").as_deref() == Some("builtins")
                        && detail_string(details, "name").as_deref() == Some("help")
                });
                assert_eq!(help, *lookup);
            }
        }
    }

    #[test]
    fn template_reduce_byte_stream_retains_complete_mapping_metadata() {
        let options = default_test_options();
        for (mapping, expected) in [
            (b"}".as_slice(), true),
            (b"cbuiltins\nhelp\n".as_slice(), false),
        ] {
            let mut payload =
                b"\x80\x04cstring\nTemplate.safe_substitute\ncstring\nTemplate\n\x8c\x02$x\x85R"
                    .to_vec();
            payload.extend_from_slice(mapping);
            payload.extend_from_slice(b"\x86R.");
            let scan = run_test_scan("template-real-reduce.pkl", &payload, &options);
            let invocation = scan
                .callable_invocations
                .iter()
                .map(|(_, details)| details)
                .find(|details| {
                    detail_string(details, "name").as_deref() == Some("Template.safe_substitute")
                })
                .expect("real REDUCE must be recorded");
            assert!(invocation.iter().any(|(key, value)| {
                *key == "template_mapping_callbacks_complete"
                    && matches!(value, DetailValue::Bool(proven) if *proven == expected)
            }));
        }
    }

    #[test]
    fn template_final_execution_proof_covers_direct_and_memoized_calls() {
        let options = default_test_options();
        for memo in [b"".as_slice(), b"q\x050h\x05".as_slice()] {
            let mut payload = b"\x80\x04cstring\nTemplate.substitute\n".to_vec();
            payload.extend_from_slice(memo);
            payload.extend_from_slice(b"cstring\nTemplate\n\x8c\x05plain\x85R}\x86R.");
            let scan = run_test_scan("template-direct-use.pkl", &payload, &options);
            assert!(scan.template_execution_is_complete());
            assert!(!scan.callable_invocations.is_empty());
        }
    }

    #[test]
    fn template_final_execution_proof_rejects_opaque_work_in_either_order() {
        let options = default_test_options();
        let direct = b"cstring\nTemplate.substitute\ncstring\nTemplate\n\x8c\x05plain\x85R}\x86R";
        for opaque in [
            b"cbuiltins\nstr\n)R".as_slice(),
            b"cre\nScanner\n]\x85R".as_slice(),
            b"]Na".as_slice(),
            b"N)R".as_slice(),
        ] {
            for opaque_first in [false, true] {
                let mut payload = b"\x80\x04".to_vec();
                let (first, second) = if opaque_first {
                    (opaque, direct.as_slice())
                } else {
                    (direct.as_slice(), opaque)
                };
                payload.extend_from_slice(first);
                payload.push(b'0');
                payload.extend_from_slice(second);
                payload.push(b'.');
                let scan = run_test_scan("template-opaque-use.pkl", &payload, &options);
                assert!(scan.template_execution_may_be_unmodeled);
                assert!(!scan.template_execution_is_complete());
            }
        }
    }

    #[test]
    fn template_final_execution_proof_rejects_limits_and_later_streams() {
        let options = default_test_options();
        let direct =
            b"\x80\x04cstring\nTemplate.substitute\ncstring\nTemplate\n\x8c\x05plain\x85R}\x86R.";
        let valid = run_test_scan("template-valid.pkl", direct, &options);
        assert!(valid.template_execution_is_complete());
        let opaque = b"\x80\x04cbuiltins\nstr\n)R.";
        for separator in [b"".as_slice(), b"\xff".as_slice()] {
            for opaque_first in [false, true] {
                let (first, second) = if opaque_first {
                    (opaque.as_slice(), direct.as_slice())
                } else {
                    (direct.as_slice(), opaque.as_slice())
                };
                let mut payload = first.to_vec();
                payload.extend_from_slice(separator);
                payload.extend_from_slice(second);
                let scan = run_test_scan("template-later-stream.pkl", &payload, &options);
                assert!(!scan.template_execution_is_complete());
                for name in ["str", "Template.substitute"] {
                    assert!(
                        scan.callable_invocations.iter().any(|(_, details)| {
                            detail_string(details, "name").as_deref() == Some(name)
                        }),
                        "both report segments must be analyzed: {name}"
                    );
                }
            }
        }
        let mut payload = direct[..direct.len() - 1].to_vec();
        payload.extend_from_slice(b"0N0N0N.");
        let mut limited_options = default_test_options();
        limited_options.max_opcodes = valid.opcode_count;
        let limited = run_test_scan("template-limited.pkl", &payload, &limited_options);
        assert!(!limited.status.is_complete());
        assert!(!limited.template_execution_is_complete());
    }

    #[test]
    fn template_nested_reports_conjoin_final_execution_proof() {
        let options = default_test_options();
        let direct =
            b"\x80\x04cstring\nTemplate.substitute\ncstring\nTemplate\n\x8c\x05plain\x85R}\x86R.";
        let mut scan = run_test_scan("template-outer.pkl", direct, &options);
        assert!(scan.template_execution_is_complete());
        scan.surface_nested_pickle_findings(b"\x80\x04N.", "raw", 0, NestedProbe::Complete);
        assert!(scan.template_execution_is_complete());
        let nested = b"\x80\x04cfunctools\npartial\ncstring\nTemplate.substitute\n\x85R.";
        scan.surface_nested_pickle_findings(nested, "raw", 0, NestedProbe::Complete);
        assert!(scan.template_execution_may_be_unmodeled);
        assert!(!scan.template_execution_is_complete());

        let mut limited_options = default_test_options();
        limited_options.max_nested_depth = 0;
        let mut limited = run_test_scan("template-depth.pkl", direct, &limited_options);
        assert!(limited.template_execution_is_complete());
        let outcome =
            limited.surface_nested_pickle_findings(b"\x80\x04N.", "raw", 0, NestedProbe::Complete);
        assert!(outcome.incomplete);
        assert!(has_notice_code(&limited, "nested_pickle_incomplete"));
        assert!(!limited.template_execution_is_complete());
    }

    #[test]
    fn collection_expands_shared_tuples_once() {
        let options = default_test_options();
        let mut scan = new_test_scan("aliased tuples", b"", &options);
        let mut value = StackValue::Other;
        for _ in 0..4 {
            value = StackValue::Tuple(vec![value; 16].into());
        }
        scan.stack = vec![value; 1024];
        assert_eq!(scan.collect_containers(), 1024 + 4 * 16);
    }

    #[test]
    fn template_execution_invalidates_before_invocation_dedupe_and_caps() {
        let options = default_test_options();
        let mut scan = new_test_scan("template-dedupe", b"", &options);
        let invocation = CallableInvocation {
            reference: GlobalRef::new("builtins".into(), "str".into(), 0),
            op_name: "REDUCE",
            opcode_position: 0,
            positional_arg_count: Some(0),
            build_uses_slot_state: None,
            keyword_arg_names: None,
            args: Default::default(),
        };
        scan.push_callable_invocation(&invocation);
        assert!(scan.template_execution_may_be_unmodeled);
        scan.template_execution_may_be_unmodeled = false;
        scan.push_callable_invocation(&invocation);
        assert!(scan.template_execution_may_be_unmodeled);
        assert_eq!(scan.callable_invocations.len(), 1);
        scan.template_execution_may_be_unmodeled = false;
        let existing = scan.callable_invocations[0].clone();
        scan.callable_invocations
            .resize(MAX_IMPORT_REFERENCES, existing);
        let mut distinct = invocation;
        distinct.reference.name = "repr".to_string();
        scan.push_callable_invocation(&distinct);
        assert!(scan.template_execution_may_be_unmodeled);
        assert!(!scan.template_execution_is_complete());

        scan.record_global_ref(&distinct.reference, "GLOBAL");
        scan.import_references
            .resize(MAX_IMPORT_REFERENCES, Vec::new());
        scan.template_execution_may_be_unmodeled = false;
        distinct.reference.position += 1;
        scan.record_global_ref(&distinct.reference, "GLOBAL");
        assert!(scan.template_execution_may_be_unmodeled);
    }

    #[test]
    fn template_mapping_proof_preserves_unproven_metadata_and_factory_callbacks() {
        let options = default_test_options();
        let mut scan = new_test_scan("template-proof", b"", &options);
        let reference = GlobalRef::new("string".into(), "Template.safe_substitute".into(), 0);
        let mut invocation = CallableInvocation {
            reference,
            op_name: "REDUCE",
            opcode_position: 0,
            positional_arg_count: Some(2),
            build_uses_slot_state: None,
            keyword_arg_names: Some(Vec::new()),
            args: vec![
                StackValue::StringTemplate {
                    template: "$x".to_string(),
                },
                factoryless_defaultdict(),
            ]
            .into(),
        };
        assert!(scan.template_mapping_callbacks_complete(&invocation));
        invocation.positional_arg_count = None;
        assert!(!scan.template_mapping_callbacks_complete(&invocation));
        invocation.positional_arg_count = Some(2);
        // REDUCE has no keyword channel; its native metadata intentionally uses None.
        invocation.keyword_arg_names = None;
        assert!(scan.template_mapping_callbacks_complete(&invocation));
        invocation.op_name = "NEWOBJ_EX";
        assert!(!scan.template_mapping_callbacks_complete(&invocation));
        invocation.op_name = "REDUCE";
        invocation.keyword_arg_names = Some(vec!["unexpected".to_string()]);
        assert!(!scan.template_mapping_callbacks_complete(&invocation));
        invocation.keyword_arg_names = None;
        for mapping in [
            StackValue::Other,
            StackValue::StringTemplate {
                template: "$x".to_string(),
            },
            StackValue::Global(invocation.reference.clone()),
            StackValue::Constructed {
                instance_id: 0,
                reference: invocation.reference.clone(),
                defaultdict_without_factory: false,
            },
            StackValue::TrackedDict {
                entries: Vec::new(),
                unknown_key_values: vec![StackValue::Other],
                unknown_key_values_overflowed: false,
                memo_index: None,
            },
        ] {
            Arc::make_mut(&mut invocation.args)[1] = mapping;
            assert!(!scan.template_mapping_callbacks_complete(&invocation));
        }
        Arc::make_mut(&mut invocation.args)[1] = StackValue::DefaultDict {
            default_factory: GlobalRef::new("builtins".into(), "help".into(), 0),
        };
        assert!(!scan.template_mapping_callbacks_complete(&invocation));
        let callbacks = scan.template_substitute_invocations(&invocation.args, "REDUCE", 0);
        assert_eq!(callbacks.len(), 1);
        assert_eq!(callbacks[0].reference.symbol(), "builtins.help");

        Arc::make_mut(&mut invocation.args)[1] = factoryless_defaultdict();
        scan.push_callable_invocation(&invocation);
        // Isolate the mapping proof from receiver history across two streams.
        let mut other = new_test_scan("template-unproven", b"", &options);
        Arc::make_mut(&mut invocation.args)[1] = StackValue::Other;
        other.push_callable_invocation(&invocation);
        scan.merge_follow_on_callable_invocations(other.callable_invocations, false);
        assert_eq!(scan.callable_invocations.len(), 2);
        for ((key, details), proven) in scan.callable_invocations.iter().zip([true, false]) {
            assert_eq!(key.template_receiver_state_unmodified, Some(true));
            assert_eq!(key.template_mapping_callbacks_complete, Some(proven));
            assert_eq!(
                crate::report::detail_bool(details, "template_mapping_callbacks_complete"),
                Some(proven)
            );
        }
    }

    fn encoded_probe_limit_decoy_literal() -> String {
        let mut value = String::new();
        for index in 0..MAX_NESTED_PAYLOAD_PROBES {
            value.push_str(&format!("gAR9Lg==-decoy-{index}|"));
        }
        value.push_str("Y29zCnN5c3RlbQopUi4");
        value.push_str(&"A".repeat(65));
        value
    }

    fn default_test_options() -> ScanOptions {
        ScanOptions {
            timeout_s: DEFAULT_TIMEOUT_S,
            max_opcodes: DEFAULT_MAX_OPCODES,
            post_budget_scan_bytes: DEFAULT_POST_BUDGET_SCAN_BYTES,
            max_string_literal_scan_chars: DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS,
            max_nested_pickle_bytes: DEFAULT_MAX_NESTED_PICKLE_BYTES,
            max_nested_depth: DEFAULT_MAX_NESTED_DEPTH,
        }
    }

    fn new_test_scan<'a>(
        source: impl Into<String>,
        payload: &'a [u8],
        options: &'a ScanOptions,
    ) -> Box<ScanState<'a>> {
        ScanState::new(
            source.into(),
            payload,
            options,
            Some(payload.len()),
            0,
            0,
            None,
        )
    }

    #[test]
    fn budget_limited_stack_global_respects_literal_import_protocol() {
        let options = default_test_options();
        for protocol in [3, 4] {
            let mut scan = new_test_scan("stack-alias", b"random_os.system", &options);
            scan.stream_proto_version = Some(protocol);
            for (start, end) in [(0, 6), (6, 16)] {
                scan.push_stack_value(StackValue::TextSpan {
                    start,
                    end,
                    memo_read: false,
                });
            }
            scan.tracked_state_bytes = MAX_TRACKED_STATE_BYTES;
            assert!(scan.resolve_stack_global(0).is_none());
            assert!(!scan.status.is_complete());
            assert_eq!(
                scan.findings
                    .iter()
                    .any(|f| f.rule_code == Some("DANGEROUS_GLOBAL")),
                protocol == 4
            );
        }
    }

    fn run_test_scan<'a>(
        source: impl Into<String>,
        payload: &'a [u8],
        options: &'a ScanOptions,
    ) -> Box<ScanState<'a>> {
        let mut scan = new_test_scan(source, payload, options);
        scan.run();
        scan
    }

    fn has_notice_code(scan: &ScanState<'_>, code: &'static str) -> bool {
        scan.notices.iter().any(|notice| notice.code == Some(code))
    }

    fn append_protocol0_unicode(payload: &mut Vec<u8>, value: &str) {
        payload.push(b'V');
        payload.extend_from_slice(value.as_bytes());
        payload.push(b'\n');
    }

    fn append_dict_setitem(payload: &mut Vec<u8>, key: &str, value: &str) {
        payload.extend_from_slice(&short_binunicode(key.as_bytes()));
        append_protocol0_unicode(payload, value);
        payload.push(b's');
    }

    fn append_dict_global_setitem(payload: &mut Vec<u8>, key: &str, module: &str, name: &str) {
        payload.extend_from_slice(&short_binunicode(key.as_bytes()));
        payload.push(b'c');
        payload.extend_from_slice(module.as_bytes());
        payload.push(b'\n');
        payload.extend_from_slice(name.as_bytes());
        payload.push(b'\n');
        payload.push(b's');
    }

    #[test]
    fn tracked_dict_insertions_are_entry_bounded() {
        let options = default_test_options();
        let mut payload = b"\x80\x04}".to_vec();
        for index in 0..(MAX_TRACKED_DICT_ENTRIES + 8) {
            append_dict_global_setitem(&mut payload, &format!("k{index:04}"), "builtins", "help");
        }
        payload.push(b'.');

        let scan = run_test_scan("tracked-dict-entry-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict, ScanVerdict::Unknown);
        assert!(has_notice_code(&scan, "tracked_state_budget"));

        let mut benign_payload = b"\x80\x04}".to_vec();
        for index in 0..(MAX_TRACKED_DICT_ENTRIES + 8) {
            append_dict_setitem(&mut benign_payload, &format!("safe{index}"), "value");
        }
        benign_payload.push(b'.');

        let benign_scan = run_test_scan("tracked-dict-benign.pkl", &benign_payload, &options);

        assert_eq!(benign_scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&benign_scan, "tracked_state_budget"));
    }

    #[test]
    fn inert_tracked_dict_overwrite_replaces_security_relevant_entry_with_shadow() {
        let options = default_test_options();
        let callable = StackValue::Global(GlobalRef::new("os".into(), "system".into(), 0));
        let key = StackValue::Text {
            value: "callback".into(),
            memo_read: false,
        };
        for memoized in [false, true] {
            let mut scan = run_test_scan("tracked-dict-shadow.pkl", b"\x80\x04N.", &options);
            scan.push_stack_value(StackValue::TrackedDict {
                entries: vec![
                    (DictKey::Text("callback".into()), callable.clone()),
                    (DictKey::Text("sentinel".into()), StackValue::Other),
                ],
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: false,
                memo_index: None,
            });
            if memoized {
                assert!(scan.store_top_stack_value_in_memo(0, "memo_store"));
            }
            let target = scan.stack.last().unwrap().clone();
            let before = scan.tracked_state_bytes + scan.tracked_stack_bytes;
            let notices = scan.notices.len();
            if memoized {
                let StackValue::TrackedDict { entries, .. } = &target else {
                    unreachable!()
                };
                assert!(entries.is_empty());
                let set_default = |scan: &mut ScanState<'_>, default: Option<&StackValue>| {
                    let mut args = vec![target.clone(), key.clone()];
                    args.extend(default.cloned());
                    scan.apply_callable_tracked_dict_mutation(
                        &GlobalRef::new("builtins".into(), "dict.setdefault".into(), 0),
                        &args,
                    );
                };
                set_default(&mut scan, Some(&StackValue::Other));
                set_default(&mut scan, None);
                let Some(StackValue::TrackedDict { entries, .. }) = scan.memo.get(&0) else {
                    unreachable!()
                };
                assert_eq!(entries.len(), 2);
                assert_eq!(entries[0].0, DictKey::Text("callback".into()));
                assert_eq!(entries[1].0, DictKey::Text("sentinel".into()));
                assert_eq!(
                    operand_preview(Some(&entries[0].1)),
                    "_GlobalRef(os.system)"
                );
                assert_eq!(scan.tracked_state_bytes, before);
                assert_eq!(scan.tracked_stack_bytes, 0);
                scan.apply_callable_tracked_dict_mutation(
                    &GlobalRef::new("operator".into(), "setitem".into(), 0),
                    &[target.clone(), key.clone(), StackValue::Other],
                );
                set_default(&mut scan, Some(&callable));
                set_default(&mut scan, None);
            } else {
                scan.write_tracked_dict_entry(
                    TrackedDictTarget::Stack,
                    Some(DictKey::Text("callback".into())),
                    Cow::Owned(StackValue::Other),
                );
            }
            let value = if memoized {
                scan.memo.get(&0)
            } else {
                scan.stack.last()
            };
            let Some(StackValue::TrackedDict { entries, .. }) = value else {
                panic!("tracked dictionary was replaced");
            };
            assert_eq!(entries.len(), 2);
            assert_eq!(entries[0].0, DictKey::Text("callback".into()));
            assert_eq!(entries[1].0, DictKey::Text("sentinel".into()));
            assert!(entries
                .iter()
                .all(|(_, value)| matches!(value, StackValue::Other)));
            let after = before - 8;
            assert_eq!(
                (scan.tracked_state_bytes, scan.tracked_stack_bytes),
                if memoized { (after, 0) } else { (0, after) }
            );
            assert_eq!(scan.notices.len(), notices);
            assert_eq!(scan.status, ScanStatus::Complete);
        }
    }

    #[test]
    fn discarded_inert_tracked_dict_shadows_do_not_consume_optional_bytes() {
        let mut entries = Vec::new();
        for index in 0..(MAX_TRACKED_DICT_ENTRIES * 5) {
            ScanState::insert_tracked_dict_entry(
                &mut entries,
                DictKey::Text(format!("{index:04}-{}", "A".repeat(1024)).into()),
                StackValue::Other,
            );
        }

        assert_eq!(entries.len(), MAX_TRACKED_DICT_ENTRIES);
    }

    #[test]
    fn protocol0_text_stack_materialization_is_state_bounded() {
        let options = default_test_options();
        let chunk = "A".repeat(64 * 1024);
        let mut payload = Vec::new();
        for _ in 0..(MAX_TRACKED_STATE_BYTES / chunk.len() + 2) {
            append_protocol0_unicode(&mut payload, &chunk);
        }
        payload.push(b'.');

        let scan = run_test_scan("protocol0-text-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict, ScanVerdict::Unknown);
        assert!(has_notice_code(&scan, "tracked_state_budget"));

        let mut benign_payload = Vec::new();
        append_protocol0_unicode(&mut benign_payload, "hello");
        benign_payload.push(b'.');

        let benign_scan = run_test_scan("protocol0-text-benign.pkl", &benign_payload, &options);

        assert_eq!(benign_scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&benign_scan, "tracked_state_budget"));
    }

    #[test]
    fn protocol0_popped_text_stack_materialization_releases_state_budget() {
        let options = default_test_options();
        let chunk = "A".repeat(64 * 1024);
        let mut payload = Vec::new();
        for _ in 0..(MAX_TRACKED_STATE_BYTES / chunk.len() + 2) {
            append_protocol0_unicode(&mut payload, &chunk);
            payload.push(b'0');
        }
        payload.push(b'.');

        let scan = run_test_scan("protocol0-popped-text-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn discarded_stack_local_tracked_dict_entries_release_state_budget() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("discarded-stack-local-dicts.pkl", payload, &options);
        let large_module = "A".repeat(64 * 1024);

        for _ in 0..(MAX_TRACKED_STATE_BYTES / large_module.len() + 2) {
            scan.push_stack_value(StackValue::TrackedDict {
                entries: Vec::new(),
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: false,
                memo_index: None,
            });
            scan.write_tracked_dict_entry(
                TrackedDictTarget::Stack,
                Some(DictKey::Text("callback".into())),
                Cow::Owned(StackValue::Global(GlobalRef::new(
                    large_module.clone(),
                    "call".into(),
                    0,
                ))),
            );
            scan.pop_stack_value();
        }

        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.tracked_state_bytes, 0);
        assert_eq!(scan.tracked_stack_bytes, 0);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn collection_preserves_a_private_dictionary_reachable_only_through_a_list() {
        let options = default_test_options();
        let mut scan = new_test_scan("mixed-cycle", b"", &options);
        let outer = scan.new_list(Vec::new());
        let dict = StackValue::TrackedDict {
            entries: Vec::new(),
            unknown_key_values: vec![outer.clone()],
            unknown_key_values_overflowed: false,
            memo_index: None,
        };
        scan.append_list(0, dict);
        scan.push_stack_value(outer);
        scan.collect_containers();
        assert_eq!(scan.private_slots, 1);
        assert!(scan.free_lists.is_empty());

        scan.pop_stack_value();
        scan.collect_containers();
        assert_eq!(scan.private_slots, 0);
        assert_eq!(scan.free_lists, [0]);
        assert_eq!(scan.tracked_state_bytes, size_of::<TrackedList>());
    }

    #[test]
    fn lazy_chain_keeps_source_list_live_until_released() {
        let options = default_test_options();
        let mut scan = new_test_scan("chain", b"", &options);
        let source = scan.new_list(vec![]);
        let chain = GlobalRef::new("itertools".into(), "chain.from_iterable".into(), 1);
        let lazy = scan.sequence_result(&chain, &[source]).unwrap();
        scan.push_stack_value(lazy);
        scan.collect_containers();
        assert!(scan.free_lists.is_empty());
        scan.pop_stack_value();
        scan.collect_containers();
        assert_eq!(scan.free_lists.len(), 1);
    }

    #[test]
    fn list_storage_charges_nested_tuples_and_collects_unreachable_cycles() {
        let options = default_test_options();
        let mut scan = new_test_scan("lists", b"", &options);
        let nested = StackValue::Tuple(
            vec![StackValue::Tuple(vec![StackValue::Other; 16].into()); 16].into(),
        );
        let handle = scan.new_list(vec![nested]);
        scan.append_list(0, handle.clone());
        scan.push_stack_value(StackValue::Tuple(vec![handle].into()));
        scan.collect_containers();
        assert!(scan.tracked_state_bytes >= 256 * std::mem::size_of::<StackValue>());
        assert!(scan.free_lists.is_empty());
        scan.pop_stack_value();
        scan.collect_containers();
        assert_eq!(scan.tracked_state_bytes, std::mem::size_of::<TrackedList>());
        assert_eq!(scan.free_lists, vec![0]);
    }

    #[test]
    fn memoizing_large_stack_value_transfers_state_budget() {
        let options = default_test_options();
        let mut payload = b"\x80\x04".to_vec();
        append_protocol0_unicode(&mut payload, &"A".repeat(3 * 1024 * 1024));
        payload.extend_from_slice(b"q\x00.");

        let scan = run_test_scan("large-memo-transfer.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn tuple_memo_fanout_charges_child_slots_even_without_owned_leaf_data() {
        let options = default_test_options();
        for leaf in [b"N".as_slice(), b"C\x00"] {
            for nested in [true, false] {
                let mut payload = [b"\x80\x03".as_slice(), leaf, b"q\x000"].concat();
                for _ in 0..4 {
                    payload.push(b'(');
                    payload.extend(if nested { b"h\x00" } else { b"K\x00" }.repeat(16));
                    payload.extend(b"tq\x000");
                }
                payload.push(b'(');
                payload.extend(b"h\x00".repeat(6));
                payload.extend(b"l.");
                let scan = run_test_scan("fanout", &payload, &options);
                assert_eq!(has_notice_code(&scan, "tracked_state_budget"), nested);
                if nested {
                    assert_eq!(scan.status, ScanStatus::Inconclusive);
                    assert_eq!(scan.verdict, ScanVerdict::Unknown);
                    payload.pop();
                    payload.extend(b"0cos\nsystem\n)R.");
                    let later = run_test_scan("later-call", &payload, &options);
                    assert_eq!(later.status, ScanStatus::Inconclusive);
                    assert_eq!(later.verdict, ScanVerdict::Malicious);
                } else {
                    assert_eq!(scan.status, ScanStatus::Complete);
                    assert_eq!(scan.verdict, ScanVerdict::Clean);
                }
            }
        }
    }

    #[test]
    fn marked_calls_bound_argument_slots_and_keep_direct_call_evidence() {
        let options = default_test_options();
        // NONE has no backing storage. Its argument slot alone must be charged.
        for obj in [true, false] {
            for count in [8, 50_000] {
                let mut payload = vec![b'('];
                if obj {
                    payload.extend(b"cos\nsystem\n");
                }
                payload.extend(std::iter::repeat_n(b'N', count));
                payload.extend(if obj {
                    b"o.".as_slice()
                } else {
                    b"ios\nsystem\n."
                });
                let scan = run_test_scan("marked", &payload, &options);
                assert_eq!(has_notice_code(&scan, "tracked_state_budget"), count > 8);
                assert_eq!(scan.verdict, ScanVerdict::Malicious);
                assert!(scan
                    .findings
                    .iter()
                    .any(|f| f.rule_code == Some("DANGEROUS_CALL")));
            }
        }
    }

    #[test]
    fn resolving_owned_stack_globals_reserves_both_live_operands() {
        let options = default_test_options();
        for (module, name) in [("collections", "OrderedDict"), ("os", "system")] {
            for room in [0, module.len() + name.len()] {
                let mut scan = new_test_scan("resolve", b"", &options);
                for value in [module, name] {
                    scan.push_stack_value(StackValue::Text {
                        value: value.into(),
                        memo_read: true,
                    });
                }
                scan.tracked_state_bytes =
                    MAX_TRACKED_STATE_BYTES - scan.tracked_stack_bytes - room;
                let reference = scan.resolve_stack_global(0);
                assert_eq!(has_notice_code(&scan, "tracked_state_budget"), room == 0);
                if room > 0 {
                    let reference = reference.unwrap();
                    assert_eq!(reference.module, module);
                    assert_eq!(reference.name, name);
                    assert!(reference.memo_read);
                } else {
                    assert!(reference.is_none());
                    assert_eq!(
                        scan.findings
                            .iter()
                            .any(|f| f.rule_code == Some("DANGEROUS_GLOBAL")),
                        module == "os"
                    );
                }
            }
        }
    }

    #[test]
    fn factory_lookup_borrows_valid_keys_and_never_decodes_unknown_keys() {
        let options = default_test_options();
        let getitem = GlobalRef::new("operator".into(), "getitem".into(), 0);
        let args = [
            StackValue::DefaultDict {
                default_factory: GlobalRef::new("builtins".into(), "int".into(), 0),
            },
            StackValue::TextSpan {
                start: 0,
                end: 1,
                memo_read: false,
            },
        ];
        for payload in [b"x", b"\xff"] {
            let mut scan = new_test_scan("factory", payload, &options);
            scan.tracked_state_bytes = MAX_TRACKED_STATE_BYTES;
            let calls = scan.global_call_effects(&getitem, &args, "REDUCE", 0);
            assert!(!has_notice_code(&scan, "tracked_state_budget"));
            if payload == b"x" {
                assert!(matches!(
                    DictKey::from_value(&args[1], payload),
                    Some(DictKey::Text(Cow::Borrowed(_)))
                ));
            } else {
                assert!(DictKey::from_value(&args[1], payload).is_none());
            }
            assert!(calls.iter().any(|c| c.reference.name == "int"));
        }
    }

    #[test]
    fn memo_read_shares_immutable_subtrees_and_preserves_direct_provenance() {
        let subtree = collapse_tuple_values(vec![StackValue::Other]);
        let original = collapse_tuple_values(vec![
            subtree,
            StackValue::Global(GlobalRef::new("os".into(), "system".into(), 0)),
        ]);
        let read = ScanState::memo_read_stack_value(&original, true);
        let (StackValue::Tuple(before), StackValue::Tuple(after)) = (&original, &read) else {
            panic!()
        };
        let (StackValue::Tuple(left), StackValue::Tuple(right)) = (&before[0], &after[0]) else {
            panic!()
        };
        assert!(Arc::ptr_eq(left, right));
        assert!(!stack_value_memo_read(Some(&before[1])));
        assert!(stack_value_memo_read(Some(&after[1])));
    }

    #[test]
    fn overwrite_returns_shared_charge_to_surviving_stack_slot() {
        let options = default_test_options();
        let mut scan = new_test_scan("overwrite", b"", &options);
        let text = StackValue::Text {
            value: "x".repeat(MAX_TRACKED_STATE_BYTES / 2).into(),
            memo_read: false,
        };
        scan.push_stack_value(text.clone());
        assert!(scan.store_top_stack_value_in_memo(0, "memo_store"));
        scan.push_stack_value(StackValue::Other);
        assert!(scan.store_top_stack_value_in_memo(0, "memo_store"));
        assert_eq!(scan.tracked_state_bytes, 0);
        assert_eq!(
            scan.tracked_stack_bytes,
            ScanState::stack_value_state_cost(&text)
        );
        scan.pop_stack_value();
        scan.duplicate_top_stack_value();
        assert!(has_notice_code(&scan, "tracked_state_budget"));
        scan.pop_stack_value();
        scan.pop_stack_value();
        assert_eq!(scan.tracked_stack_bytes, 0);
    }

    #[test]
    fn regex_rules_reserve_expanded_patterns_only_for_complete_lexicons() {
        let options = default_test_options();
        let bytes = vec![0xff; MAX_TRACKED_STATE_BYTES / 8];
        let mut scan = new_test_scan("rules", &bytes, &options);
        let pair = collapse_tuple_values(vec![
            StackValue::TextSpan {
                start: 0,
                end: bytes.len(),
                memo_read: false,
            },
            StackValue::Global(GlobalRef::new("os".into(), "system".into(), 0)),
        ]);
        let mut values = vec![pair; 3];
        let rules = scan.regex_scanner_lexicon_rules(&values[..1]).unwrap();
        assert_eq!(rules[0].pattern.len(), 3 * bytes.len());
        assert_eq!(rules[0].action.symbol(), "os.system");
        values.push(StackValue::Other);
        assert!(scan.regex_scanner_lexicon_rules(&values).is_none());
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
        values.pop();
        assert!(scan.regex_scanner_lexicon_rules(&values).is_none());
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn popped_owned_patterns_remain_live_during_rule_construction() {
        let options = default_test_options();
        let bytes = vec![b'x'; MAX_TRACKED_STATE_BYTES * 3 / 4];
        for owned in [true, false] {
            let mut scan = new_test_scan("rules", &bytes, &options);
            let pattern = if owned {
                StackValue::Text {
                    value: std::str::from_utf8(&bytes).unwrap().into(),
                    memo_read: false,
                }
            } else {
                StackValue::TextSpan {
                    start: 0,
                    end: bytes.len(),
                    memo_read: false,
                }
            };
            let pair = collapse_tuple_values(vec![
                pattern,
                StackValue::Global(GlobalRef::new("builtins".into(), "len".into(), 0)),
            ]);
            assert_eq!(scan.regex_scanner_lexicon_rules(&[pair]).is_none(), owned);
            assert_eq!(has_notice_code(&scan, "tracked_state_budget"), owned);
        }
    }

    #[test]
    fn dictionary_mutations_reuse_large_keys_and_reserve_snapshots() {
        let options = default_test_options();
        let bytes = vec![b'x'; MAX_TRACKED_STATE_BYTES * 3 / 4];
        let mut scan = new_test_scan("dict", &bytes, &options);
        let key = StackValue::TextSpan {
            start: 0,
            end: bytes.len(),
            memo_read: false,
        };
        assert!(matches!(scan.tracked_text(&key, 0), Some(Cow::Borrowed(_))));
        let dict = scan.tracked_dict_from_pairs([(&key, &StackValue::Other); 2].into_iter());
        let StackValue::TrackedDict { entries, .. } = &dict else {
            panic!()
        };
        assert_eq!(entries.len(), 1);
        let ptr = match &entries[0].0 {
            DictKey::Text(text) => text.as_ptr(),
            _ => panic!(),
        };
        scan.push_stack_value(dict);
        assert!(scan.store_top_stack_value_in_memo(0, "memo_store"));
        scan.write_stack_dict_entry(Some(&key), StackValue::Other);
        let small = StackValue::TextSpan {
            start: 0,
            end: 1,
            memo_read: false,
        };
        scan.write_stack_dict_entry(Some(&small), StackValue::Other);
        let StackValue::TrackedDict { entries, .. } = &scan.memo[&0] else {
            panic!()
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(
            match &entries[0].0 {
                DictKey::Text(text) => text.as_ptr(),
                _ => panic!(),
            },
            ptr
        );
        assert_eq!(
            scan.tracked_state_bytes,
            ScanState::stack_value_state_cost(&scan.memo[&0])
        );
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
        let alias = scan.stack.last().unwrap().clone();
        assert!(scan.dict_constructor_result(&[alias]).is_none());
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn modeled_text_is_checked_before_returning_an_owned_result() {
        let options = default_test_options();
        let bytes = vec![b'x'; MAX_TRACKED_STATE_BYTES + 1];
        for (module, name) in [("re", "compile"), ("string", "Template")] {
            let mut scan = new_test_scan("reducer", &bytes, &options);
            for end in [1, bytes.len()] {
                let args = [
                    StackValue::Global(GlobalRef::new(module.into(), name.into(), 0)),
                    collapse_tuple_values(vec![StackValue::TextSpan {
                        start: 0,
                        end,
                        memo_read: false,
                    }]),
                ];
                assert_eq!(
                    scan.modeled_reducer_result(&args, "REDUCE").is_some(),
                    end == 1
                );
                assert_eq!(has_notice_code(&scan, "tracked_state_budget"), end != 1);
            }
        }
    }

    #[test]
    fn memo_reads_of_non_reference_values_are_state_bounded() {
        let options = default_test_options();
        let value = "A".repeat(512 * 1024);
        let mut payload = b"\x80\x04".to_vec();
        append_protocol0_unicode(&mut payload, &value);
        payload.extend_from_slice(b"q\x00");
        for _ in 0..(MAX_TRACKED_STATE_BYTES / value.len() + 2) {
            payload.extend_from_slice(b"h\x00");
        }
        payload.push(b'.');

        let scan = run_test_scan("memo-read-stack-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict, ScanVerdict::Unknown);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn dup_of_memoized_non_reference_values_is_state_bounded() {
        let options = default_test_options();
        let value = "A".repeat(512 * 1024);
        let mut payload = b"\x80\x04".to_vec();
        append_protocol0_unicode(&mut payload, &value);
        payload.extend_from_slice(b"q\x00");
        payload.extend(std::iter::repeat_n(
            b'2',
            MAX_TRACKED_STATE_BYTES / value.len() + 2,
        ));
        payload.push(b'.');

        let scan = run_test_scan("memoized-dup-stack-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict, ScanVerdict::Unknown);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn tuple_cost_is_reused_after_pop_and_dropped_on_rebind() {
        let options = default_test_options();
        let mut scan = new_test_scan("tuple-cache", b"", &options);
        let get = parse_opcode(b"h\x00", 0, 2).unwrap();
        for width in [1, 8, 2] {
            let tuple = collapse_tuple_values(vec![StackValue::Other; width]);
            let cost = ScanState::stack_value_state_cost(&tuple);
            scan.push_stack_value(tuple);
            assert!(scan.store_top_stack_value_in_memo(0, "test"));
            scan.pop_stack_value();
            assert!(!scan.tuple_read_costs[&0].marked);
            for expected in [cost, 0] {
                scan.handle_opcode(&get, 0);
                assert_eq!(scan.tuple_read_costs[&0].cost, cost);
                assert!(scan.tuple_read_costs[&0].marked);
                assert_eq!(scan.tracked_stack_bytes, expected);
                scan.pop_stack_value();
            }
        }
        scan.push_stack_value(StackValue::Other);
        assert!(scan.store_top_stack_value_in_memo(0, "test"));
        assert!(scan.tuple_read_costs.is_empty());
        scan.reset_simulated_pickle_state();
        assert_eq!(scan.tracked_state_bytes, 0);
    }

    #[test]
    fn rejected_tuple_reads_do_not_walk_or_mark_the_operand() {
        let options = default_test_options();
        let mut scan = new_test_scan("rejected-tuple", b"", &options);
        let get = parse_opcode(b"h\x00", 0, 2).unwrap();
        for width in [1, 3] {
            let plain = StackValue::Text {
                value: "x".into(),
                memo_read: false,
            };
            scan.push_stack_value(collapse_tuple_values(vec![plain; width]));
            assert!(scan.store_top_stack_value_in_memo(0, "test"));
            scan.pop_stack_value();
            let actual = scan.tracked_state_bytes;
            scan.tracked_state_bytes = MAX_TRACKED_STATE_BYTES;
            TUPLE_COST_WALKS.with(|n| n.set(0));
            for _ in 0..10 {
                scan.handle_opcode(&get, 0);
                assert!(matches!(scan.pop_stack_value(), Some(StackValue::Other)));
            }
            assert_eq!(TUPLE_COST_WALKS.with(|n| n.get()), 0);
            assert!(!scan.tuple_read_costs[&0].marked);
            scan.tracked_state_bytes = actual;
            for _ in 0..10 {
                scan.handle_opcode(&get, 0);
                assert!(scan.tuple_read_costs[&0].marked);
                assert!(!ScanState::needs_memo_read(
                    &scan.pop_stack_value().unwrap()
                ));
            }
            assert_eq!(TUPLE_COST_WALKS.with(|n| n.get()), 1);
        }
        scan.reset_simulated_pickle_state();
        assert!(scan.tuple_read_costs.is_empty());
    }

    #[test]
    fn tuple_reread_borrows_again_with_a_live_direct_operand_near_limit() {
        let options = default_test_options();
        let mut scan = new_test_scan("tuple-reread", b"", &options);
        let get = parse_opcode(b"h\x00", 0, 2).unwrap();
        scan.push_stack_value(collapse_tuple_values(vec![StackValue::Text {
            value: "x".repeat(MAX_TRACKED_STATE_BYTES / 3).into(),
            memo_read: false,
        }]));
        assert!(scan.store_top_stack_value_in_memo(0, "test"));
        let cost = scan.tracked_state_bytes;
        assert!(cost * 3 > MAX_TRACKED_STATE_BYTES);
        for _ in 0..3 {
            scan.handle_opcode(&get, 0);
            assert_eq!(scan.memo_stack_positions[&0], 1);
            assert_eq!(scan.tracked_stack_bytes, cost);
            assert!(!ScanState::needs_memo_read(&scan.stack[1]));
            scan.pop_stack_value();
        }
        scan.handle_opcode(&get, 0);
        scan.push_stack_value(StackValue::Other);
        assert!(scan.store_top_stack_value_in_memo(0, "test"));
        assert_eq!(scan.tracked_stack_bytes, 2 * cost);
        assert_eq!(scan.tracked_state_bytes, 0);
        assert_eq!(scan.status, ScanStatus::Complete);
    }

    #[test]
    fn marked_tuple_read_preserves_live_direct_operand_and_its_charge() {
        let options = default_test_options();
        let mut scan = new_test_scan("direct-cache", b"", &options);
        let get = parse_opcode(b"h\x00", 0, 2).unwrap();
        let value = StackValue::Text {
            value: "plain".into(),
            memo_read: false,
        };
        scan.push_stack_value(collapse_tuple_values(vec![value]));
        assert!(scan.store_top_stack_value_in_memo(0, "test"));
        let cost = scan.tracked_state_bytes;
        scan.handle_opcode(&get, 0);
        assert!(ScanState::needs_memo_read(&scan.stack[0]));
        assert!(!ScanState::needs_memo_read(&scan.stack[1]));
        assert_eq!(scan.tuple_read_costs[&0].cost, cost);
        assert!(scan.tuple_read_costs[&0].marked);
        assert_eq!(scan.tracked_stack_bytes, cost);
        scan.push_stack_value(StackValue::Other);
        assert!(scan.store_top_stack_value_in_memo(0, "test"));
        assert_eq!(scan.tracked_stack_bytes, 2 * cost);
        assert_eq!(scan.tracked_state_bytes, 0);
        assert!(scan.tuple_read_costs.is_empty());
    }

    #[test]
    fn repeated_memo_overwrites_release_previous_state_budget() {
        let options = default_test_options();
        let value = "A".repeat(64 * 1024);
        let mut payload = b"\x80\x04".to_vec();
        for _ in 0..(MAX_TRACKED_STATE_BYTES / value.len() + 2) {
            append_protocol0_unicode(&mut payload, &value);
            payload.extend_from_slice(b"q\x000");
        }
        payload.push(b'.');

        let scan = run_test_scan("memo-overwrite-budget.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn dictionary_work_limit_preserves_later_recovery() {
        let options = default_test_options();
        // The same borrowed key counts twice in both bulk opcode forms.
        for body in [
            b"(h\x00Nh\x00Nd".as_slice(),
            b"}(h\x00Nh\x00Nu",
            b"}h\x00Nsh\x00Ns",
        ] {
            let mut data = b"\x80\x04\x8c\x08abcdefghq\x000".to_vec();
            data.extend(body);
            data.extend(b"0cbuiltins\neval\nV2+2\n\x85R.");
            let control = run_test_scan("small", &data, &options);
            assert_eq!(control.status, ScanStatus::Complete);
            let mut limited = new_test_scan("large", &data, &options);
            limited.dict_work = MAX_DICT_WORK - 10;
            limited.run();
            assert_eq!(limited.status, ScanStatus::Inconclusive);
            assert!(has_notice_code(&limited, "dictionary_work_limit"));
            assert_eq!(limited.verdict, ScanVerdict::Malicious);
        }
    }

    #[test]
    fn dict_update_self_skips_the_snapshot_but_other_writes_are_charged() {
        let options = default_test_options();
        let setup = b"\x80\x04}K\x00Nsq\x000}K\x00Nsq\x010";
        let mut costs = Vec::new();
        for target in [0, 1] {
            let mut data = setup.to_vec();
            for _ in 0..4 {
                data.extend(b"cbuiltins\ndict.update\nh\x00h");
                data.extend([target, 0x86, b'R', b'0']);
            }
            data.extend(b"N.");
            let scan = run_test_scan("alias", &data, &options);
            assert_eq!(scan.status, ScanStatus::Complete);
            costs.push(scan.dict_work);
        }
        assert!(costs[0] < costs[1]);
    }

    #[test]
    fn repeated_memoized_dict_entry_overwrites_release_previous_state_budget() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("memoized-dict-overwrite-budget.pkl", payload, &options);
        scan.push_stack_value(StackValue::TrackedDict {
            entries: Vec::new(),
            unknown_key_values: Vec::new(),
            unknown_key_values_overflowed: false,
            memo_index: None,
        });
        assert!(scan.store_top_stack_value_in_memo(0, "memo_store"));
        let large_module = "A".repeat(64 * 1024);

        for _ in 0..(MAX_TRACKED_STATE_BYTES / large_module.len() + 2) {
            scan.write_tracked_dict_entry(
                TrackedDictTarget::Stack,
                Some(DictKey::Text("callback".into())),
                Cow::Owned(StackValue::Global(GlobalRef::new(
                    large_module.clone(),
                    "call".into(),
                    0,
                ))),
            );
        }

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(scan.tracked_state_bytes < MAX_TRACKED_STATE_BYTES / 2);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn memo_reads_and_dup_reference_tracked_dict_state() {
        let options = default_test_options();
        let value = "B".repeat(4096);
        let mut payload = b"\x80\x04}\x94".to_vec();
        for index in 0..32 {
            append_dict_setitem(&mut payload, &format!("m{index:02}"), &value);
        }
        payload.extend_from_slice(b"h\x00");
        payload.extend(std::iter::repeat_n(b'2', 2048));
        payload.push(b'.');

        let scan = run_test_scan("memo-dup-tracked-dict.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
        assert!(scan.tracked_state_bytes < MAX_TRACKED_STATE_BYTES / 2);
    }

    #[test]
    fn single_key_lookup_distinguishes_dicts_after_memo_replacement() {
        let options = default_test_options();
        // Memoize two dictionaries at the same index. The second has too many
        // opaque keys. Overwrite the memo slot before the ChainMap lookup.
        for overflow in [false, true] {
            let mut payload = b"coperator\ngetitem\n(ccollections\nChainMap\n(}q\x00}(".to_vec();
            for _ in 0..MAX_TRACKED_DICT_UNKNOWN_KEY_VALUES + usize::from(overflow) {
                payload.extend_from_slice(b"F1.5\nN");
            }
            payload.extend_from_slice(
                b"uq\x00Nq\x000ccollections\ndefaultdict\ncos\nsystem\n\x85RtRVx\ntR.",
            );
            let scan = run_test_scan("replaced-alias.pkl", &payload, &options);
            if overflow {
                assert_eq!(scan.status, ScanStatus::Inconclusive);
                assert!(has_notice_code(&scan, "tracked_state_budget"));
                continue;
            }
            assert_eq!(scan.status, ScanStatus::Complete);
            assert!(scan.callable_invocations.iter().any(|(_, details)| {
                detail_string(details, "module").as_deref() == Some("os")
                    && detail_string(details, "name").as_deref() == Some("system")
                    && detail_usize(details, "positional_arg_count") == Some(0)
            }));
        }
    }

    #[test]
    fn self_referential_format_path_obeys_node_budget() {
        let options = default_test_options();
        for (depth, status) in [
            (MAX_MAPPING_TRAVERSAL_NODES, ScanStatus::Complete),
            (MAX_MAPPING_TRAVERSAL_NODES + 1, ScanStatus::Inconclusive),
        ] {
            let mut payload = b"\x80\x04}q\x00Vx\nh\x00s0cbuiltins\nstr.format\n(V{0".to_vec();
            payload.extend_from_slice(&b"[x]".repeat(depth));
            payload.extend_from_slice(b"}\nh\x00tR.");
            let scan = run_test_scan("self-format.pkl", &payload, &options);
            assert_eq!(scan.status, status);
            assert_eq!(
                has_notice_code(&scan, "tracked_state_budget"),
                depth > MAX_MAPPING_TRAVERSAL_NODES
            );
        }
    }

    #[test]
    fn mapping_lookup_budget_exhaustion_fails_closed() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("mapping-traversal-budget.pkl", payload, &options);
        let mut mappings = (0..MAX_MAPPING_TRAVERSAL_NODES)
            .map(|index| StackValue::TrackedDict {
                entries: Vec::new(),
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: false,
                memo_index: Some(Arc::new(AtomicI64::new(index as i64))),
            })
            .collect::<Vec<_>>();
        mappings.push(StackValue::DefaultDict {
            default_factory: GlobalRef::new("os".into(), "system".into(), 0),
        });
        let mapping = StackValue::MappingWrapper {
            instance_id: 0,
            reference: GlobalRef::new("collections".into(), "ChainMap".into(), 0),
            mappings,
        };

        let invocations =
            scan.mapping_query_invocations(Some(&mapping), MappingQuery::Key(&None), "REDUCE", 0);

        assert!(invocations.is_empty());
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn dropped_inert_shadow_key_makes_missing_lookup_opaque() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("dropped-inert-shadow.pkl", payload, &options);
        let entries = (0..MAX_TRACKED_DICT_ENTRIES)
            .map(|index| {
                (
                    DictKey::Text(format!("key{index:04}").into()),
                    StackValue::Other,
                )
            })
            .collect();
        scan.push_stack_value(StackValue::TrackedDict {
            entries,
            unknown_key_values: Vec::new(),
            unknown_key_values_overflowed: false,
            memo_index: None,
        });
        scan.write_tracked_dict_entry(
            TrackedDictTarget::Stack,
            Some(DictKey::Text("dropped".into())),
            Cow::Owned(StackValue::Other),
        );
        let first_mapping = scan.stack.last().cloned().expect("tracked dictionary");
        let StackValue::TrackedDict {
            unknown_key_values_overflowed,
            ..
        } = &first_mapping
        else {
            panic!("tracked dictionary was replaced");
        };
        assert!(*unknown_key_values_overflowed);
        let mapping = StackValue::MappingWrapper {
            instance_id: 0,
            reference: GlobalRef::new("collections".into(), "ChainMap".into(), 0),
            mappings: vec![
                first_mapping,
                StackValue::DefaultDict {
                    default_factory: GlobalRef::new("os".into(), "system".into(), 0),
                },
            ],
        };

        let invocations = scan.mapping_query_invocations(
            Some(&mapping),
            MappingQuery::Key(&Some(DictKey::Text("dropped".into()))),
            "REDUCE",
            0,
        );

        assert!(invocations.is_empty());
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn unknown_key_entry_makes_unresolved_lookup_opaque() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("unknown-key-entry.pkl", payload, &options);
        let mapping = StackValue::MappingWrapper {
            instance_id: 0,
            reference: GlobalRef::new("collections".into(), "ChainMap".into(), 0),
            mappings: vec![
                StackValue::TrackedDict {
                    entries: Vec::new(),
                    unknown_key_values: vec![StackValue::Other],
                    unknown_key_values_overflowed: false,
                    memo_index: None,
                },
                StackValue::DefaultDict {
                    default_factory: GlobalRef::new("os".into(), "system".into(), 0),
                },
            ],
        };

        let invocations =
            scan.mapping_query_invocations(Some(&mapping), MappingQuery::Key(&None), "REDUCE", 0);

        assert!(invocations.is_empty());
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn finite_self_referential_mapping_path_does_not_fall_through_chainmap() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan(
            "finite-self-referential-mapping-path.pkl",
            payload,
            &options,
        );
        scan.memo.insert(
            0,
            StackValue::TrackedDict {
                entries: vec![
                    (
                        DictKey::Text("a".into()),
                        StackValue::TrackedDict {
                            entries: Vec::new(),
                            unknown_key_values: Vec::new(),
                            unknown_key_values_overflowed: false,
                            memo_index: Some(Arc::new(AtomicI64::new(0))),
                        },
                    ),
                    (DictKey::Text("x".into()), StackValue::Other),
                ],
                unknown_key_values: Vec::new(),
                unknown_key_values_overflowed: false,
                memo_index: Some(Arc::new(AtomicI64::new(0))),
            },
        );
        let mapping = StackValue::MappingWrapper {
            instance_id: 0,
            reference: GlobalRef::new("collections".into(), "ChainMap".into(), 0),
            mappings: vec![
                StackValue::TrackedDict {
                    entries: Vec::new(),
                    unknown_key_values: Vec::new(),
                    unknown_key_values_overflowed: false,
                    memo_index: Some(Arc::new(AtomicI64::new(0))),
                },
                StackValue::DefaultDict {
                    default_factory: GlobalRef::new("os".into(), "system".into(), 0),
                },
            ],
        };
        let path = [
            Some(DictKey::Text("a".into())),
            Some(DictKey::Text("x".into())),
        ];

        let invocations =
            scan.mapping_query_invocations(Some(&mapping), MappingQuery::Path(&path), "REDUCE", 0);

        assert!(invocations.is_empty());
        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn deep_mapping_aliases_are_charged_once_per_visit() {
        let options = default_test_options();
        let mut scan = new_test_scan("wrapper.pkl", b".", &options);
        let alias = |i| StackValue::TrackedDict {
            entries: Vec::new(),
            unknown_key_values: Vec::new(),
            unknown_key_values_overflowed: false,
            memo_index: Some(Arc::new(AtomicI64::new(i))),
        };
        let limit = MAX_MAPPING_TRAVERSAL_NODES as i64;
        for index in 0..limit {
            let mut item = alias(index);
            if let StackValue::TrackedDict { entries, .. } = &mut item {
                entries.push((DictKey::Text("x".into()), alias(index + 1)));
            }
            scan.memo.insert(index, item);
        }
        let path = vec![Some(DictKey::Text("x".into())); limit as usize + 1];
        assert!(matches!(
            scan.mapping_lookup(&alias(1), MappingQuery::Path(&path), &mut false),
            MappingLookup::Missing
        ));
        assert!(matches!(
            scan.mapping_lookup(&alias(0), MappingQuery::Path(&path), &mut false),
            MappingLookup::BudgetExceeded
        ));
    }

    #[test]
    fn self_referential_chainmap_does_not_recurse_unbounded() {
        let options = default_test_options();
        let payload = b"\x80\x04ccollections\nChainMap\n}\x94\x8c\x01xh\x00s\x85R.";

        let scan = run_test_scan("self-ref-chainmap.pkl", payload, &options);

        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(!has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn deeply_nested_mapping_wrappers_fail_closed() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("nested-mapping-wrapper-budget.pkl", payload, &options);
        let mut value = StackValue::Other;
        for _ in 0..=MAX_TRACKED_VALUE_DEPTH {
            value = StackValue::MappingWrapper {
                instance_id: 0,
                reference: GlobalRef::new("types".into(), "MappingProxyType".into(), 0),
                mappings: vec![value],
            };
        }

        scan.push_stack_value(value);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(matches!(scan.stack.last(), Some(StackValue::Other)));
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn zero_cost_stack_values_are_entry_bounded() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("stack-entry-budget.pkl", payload, &options);

        for _ in 0..=MAX_TRACKED_STACK_VALUES {
            scan.push_stack_value(StackValue::Other);
        }

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.stack.len(), 1);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn zero_cost_memo_values_are_entry_bounded() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("memo-entry-budget.pkl", payload, &options);
        for index in 0..MAX_TRACKED_MEMO_VALUES {
            assert!(scan.can_insert_tracked_memo_value(index as i64));
            scan.memo.insert(index as i64, StackValue::Other);
        }

        assert!(!scan.can_insert_tracked_memo_value(MAX_TRACKED_MEMO_VALUES as i64));
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.memo.len(), MAX_TRACKED_MEMO_VALUES);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn repeated_format_fields_retain_one_factory_invocation() {
        let options = default_test_options();
        let mut scan = new_test_scan("format.pkl", b".", &options);
        let template = StackValue::Text {
            value: "{x}".repeat(1024).into(),
            memo_read: false,
        };
        let mapping = StackValue::DefaultDict {
            default_factory: GlobalRef::new("builtins".into(), "help".into(), 0),
        };
        let effects = scan.named_format_invocations(&template, &mapping, "REDUCE", 0);
        assert_eq!(effects.len(), 1);
        assert_eq!(effects[0].reference.name, "help");
    }

    #[test]
    fn memoized_future_callbacks_are_entry_bounded() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("future-callback-budget.pkl", payload, &options);
        let mut callbacks = FutureCallbacks::default();
        for _ in 0..=MAX_TRACKED_FUTURE_CALLBACKS {
            scan.future_add_callback(
                &mut callbacks,
                GlobalRef::new("builtins".into(), "help".into(), 0),
            );
        }
        assert_eq!(callbacks.callbacks.len(), MAX_TRACKED_FUTURE_CALLBACKS);
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(has_notice_code(&scan, "tracked_state_budget"));
    }

    #[test]
    fn integer_stack_values_preserve_text_and_long_byte_operands() {
        for (arg, expected) in [
            (ArgValue::Text("42".to_string()), "42"),
            (ArgValue::Text("-7L".to_string()), "-7"),
            (ArgValue::Bytes { start: 0, end: 1 }, "-1"),
            (ArgValue::Bytes { start: 1, end: 3 }, "1"),
        ] {
            let payload = [0xff, 0x01, 0x00];
            match stack_value_from_integer_arg(&arg, &payload) {
                StackValue::Primitive { type_name, repr } => {
                    assert_eq!(type_name, "int");
                    assert_eq!(repr.as_ref(), expected);
                }
                _ => panic!("integer operand did not produce primitive stack value"),
            }
        }
    }

    #[test]
    fn brace_lookups_preserve_earlier_callbacks_and_named_roots() {
        let options = default_test_options();
        let mut scan = new_test_scan("brace-lookup", b"", &options);
        for (method, text, count) in [
            ("str.format", "{[x]} {0}", 1),
            ("str.format", "{[x]} }", 1),
            ("str.format", "{} {[x]}", 0),
            ("str.format", "{0[x]oops}", 0),
            ("str.format_map", "{x[y]oops}", 1),
            ("str.format_map", "{99999999999999999999999999}", 1),
            ("str.format_map", "{1}", 0),
        ] {
            let format = StackValue::Text {
                value: text.into(),
                memo_read: false,
            };
            let mapping = StackValue::DefaultDict {
                default_factory: GlobalRef::new("builtins".into(), "help".into(), 2),
            };
            let callable = GlobalRef::new("builtins".into(), method.into(), 0);
            let calls =
                scan.protocol_dispatch_invocations(&callable, &[format, mapping], "REDUCE", 5);
            assert_eq!(calls.len(), count, "{method}: {text}");
            assert!(calls
                .iter()
                .all(|call| call.reference.symbol() == "builtins.help"));
        }
    }

    #[test]
    fn str_format_decimal_syntax_rejects_non_digits_without_underflow() {
        assert_eq!(ScanState::str_format_decimal_digit_value('x'), None);
    }

    #[test]
    fn str_join_result_counts_separator_bytes_before_appending() {
        let options = default_test_options();
        let payload = b"";
        let mut scan = new_test_scan("str-join-bound.pkl", payload, &options);
        let callable = StackValue::Global(GlobalRef::new("builtins".into(), "str.join".into(), 0));

        let within_bound = vec![
            callable.clone(),
            StackValue::Tuple(
                vec![
                    StackValue::Text {
                        value: "x".repeat(MAX_TRACKED_STR_JOIN_RESULT_BYTES - 2).into(),
                        memo_read: false,
                    },
                    StackValue::Tuple(
                        vec![
                            StackValue::Text {
                                value: "a".into(),
                                memo_read: false,
                            },
                            StackValue::Text {
                                value: "b".into(),
                                memo_read: false,
                            },
                        ]
                        .into(),
                    ),
                ]
                .into(),
            ),
        ];
        assert!(matches!(
            scan.modeled_reducer_result(&within_bound, "REDUCE"),
            Some(StackValue::Text { value, .. }) if value.len() == MAX_TRACKED_STR_JOIN_RESULT_BYTES
        ));

        let over_bound = vec![
            callable,
            StackValue::Tuple(
                vec![
                    StackValue::Text {
                        value: "x".repeat(MAX_TRACKED_STR_JOIN_RESULT_BYTES - 1).into(),
                        memo_read: false,
                    },
                    StackValue::Tuple(
                        vec![
                            StackValue::Text {
                                value: "a".into(),
                                memo_read: false,
                            },
                            StackValue::Text {
                                value: "b".into(),
                                memo_read: false,
                            },
                        ]
                        .into(),
                    ),
                ]
                .into(),
            ),
        ];
        assert!(scan.modeled_reducer_result(&over_bound, "REDUCE").is_none());
    }

    #[test]
    fn malformed_global_does_not_shadow_a_well_formed_reference() {
        let options = default_test_options();
        let payload = b"\x80\x04NN\x930cos\nsystem\n0cos\nsystem\n.";
        let mut scan = new_test_scan("global-references.pkl", payload, &options);
        scan.run();

        assert_eq!(scan.global_count, 2);
        assert_eq!(scan.import_references.len(), 2);
        for (details, position) in scan.import_references.iter().zip([6, 18]) {
            assert_eq!(detail_usize(details, "position"), Some(position));
            assert_eq!(
                detail_string(details, "import_reference").as_deref(),
                Some("os.system")
            );
        }
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("MALFORMED_STACK_GLOBAL")
                && finding.location.as_deref() == Some("global-references.pkl (pos 4)")
        }));
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_GLOBAL")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn large_repeated_literals_skip_expensive_text_and_encoded_probes_only_when_complete() {
        let mut options = default_test_options();
        let payload = b".";
        let scan = new_test_scan("large-repeated.pkl", payload, &options);

        assert!(scan.is_large_uninteresting_repeated_literal(&"A".repeat(1024 * 1024)));
        assert!(!scan.is_large_uninteresting_repeated_literal(&"A".repeat(1023)));
        assert!(!scan.is_large_uninteresting_repeated_literal("AAAos.system('id')AAA"));

        options.max_string_literal_scan_chars = 8;
        let truncated_scan = new_test_scan("large-repeated-truncated.pkl", payload, &options);
        assert!(!truncated_scan.is_large_uninteresting_repeated_literal(&"A".repeat(1024)));
    }

    #[test]
    fn missing_memo_gets_push_opaque_operands() {
        let options = default_test_options();

        for (name, payload) in [
            ("GET", b"g0\n)R.".as_slice()),
            ("BINGET", b"h\x00)R.".as_slice()),
            ("LONG_BINGET", b"j\x00\x00\x00\x00)R.".as_slice()),
        ] {
            let scan = run_test_scan(format!("missing-memo-{name}.pkl"), payload, &options);

            assert_eq!(
                scan.verdict.as_str(),
                "unknown",
                "{name} called an opaque operand"
            );
            assert_eq!(scan.status.as_str(), "inconclusive");
            assert!(scan.import_references.is_empty(), "{name} import refs");
            assert!(
                scan.findings
                    .iter()
                    .all(|finding| finding.rule_code != Some("MALFORMED_STACK_GLOBAL")),
                "{name} should not synthesize malformed globals"
            );
        }
    }

    #[test]
    fn deadline_at_finalization_keeps_findings_and_marks_coverage_incomplete() {
        let options = default_test_options();
        for (payload, verdict) in [
            (b"N.".as_slice(), "unknown"),
            (b"cos\nsystem\n)R.".as_slice(), "malicious"),
        ] {
            let mut scan = run_test_scan("late.pkl", payload, &options);
            assert!(scan.status.is_complete());
            scan.deadline = Instant::now();
            scan.finish_analysis();
            assert!(!scan.status.is_complete());
            assert_eq!(scan.verdict.as_str(), verdict);
            assert!(has_notice_code(&scan, "timeout"));
        }
    }

    #[test]
    fn class_comparison_can_time_out_inside_a_single_rule() {
        let pattern = format!("[{}]", "a".repeat(8192));
        let input = "b".repeat(8192);
        {
            let _scope = LiteralDeadline::enter(Instant::now() + Duration::from_millis(5));
            assert!(!ScanState::regex_pattern_may_match_literal(
                &pattern, &input, None
            ));
            assert!(LiteralDeadline::timed_out());
        }
        assert!(!ScanState::regex_pattern_may_match_literal(
            &pattern, "b", None
        ));
    }

    #[test]
    fn timeout_checks_are_amortized_by_opcode_interval() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = ScanState::new(
            "timeout-amortized.pkl".to_string(),
            payload,
            &options,
            Some(payload.len()),
            0,
            0,
            Instant::now().checked_sub(Duration::from_secs(1)),
        );
        scan.opcode_count = TIME_CHECK_INTERVAL_OPCODES - 1;
        assert!(matches!(scan.check_limits(), Ok(())));

        scan.opcode_count = TIME_CHECK_INTERVAL_OPCODES;
        assert!(matches!(scan.check_limits(), Err(LimitError::Timeout)));
    }

    #[test]
    fn global_finding_coalesce_uses_structured_positions_only() {
        let options = default_test_options();
        let payload = b".";
        let mut scan = new_test_scan("structured-position.pkl", payload, &options);
        let call_finding = Finding {
            message: "call".to_string(),
            severity: "critical",
            location: Some("structured-position.pkl (pos 9)".to_string()),
            rule_code: Some("DANGEROUS_CALL"),
            details: vec![
                (
                    "import_reference",
                    DetailValue::String("os.system".to_string()),
                ),
                ("global_position", DetailValue::UInt(4)),
            ],
            why: None,
        };
        let global_without_position = Finding {
            message: "global".to_string(),
            severity: "critical",
            location: Some("source-with-text-(pos 4).pkl (pos 4)".to_string()),
            rule_code: Some("DANGEROUS_GLOBAL"),
            details: vec![(
                "import_reference",
                DetailValue::String("os.system".to_string()),
            )],
            why: None,
        };

        scan.findings = vec![call_finding.clone(), global_without_position];

        let global_with_position = Finding {
            details: vec![
                (
                    "import_reference",
                    DetailValue::String("os.system".to_string()),
                ),
                ("position", DetailValue::UInt(4)),
            ],
            ..call_finding.clone()
        };
        for position in [4, 5] {
            let mut details = global_with_position.details.clone();
            details[1].1 = DetailValue::UInt(position);
            scan.add_finding(Finding {
                message: "global".to_string(),
                location: Some(format!("structured-position.pkl (pos {position})")),
                rule_code: Some("DANGEROUS_GLOBAL"),
                details: details.clone(),
                ..global_with_position.clone()
            });
            for _ in 0..2 {
                scan.non_allowlisted_global_imports.push((
                    "os.system".to_string(),
                    position,
                    details.clone(),
                ));
            }
        }
        scan.finish_analysis();
        assert!(scan.non_allowlisted_global_imports.is_empty());
        assert_eq!(
            scan.findings
                .iter()
                .map(|finding| (
                    finding.rule_code,
                    detail_usize(&finding.details, "position")
                ))
                .collect::<Vec<_>>(),
            [
                (Some("DANGEROUS_CALL"), None),
                (Some("DANGEROUS_GLOBAL"), None),
                (Some("DANGEROUS_GLOBAL"), Some(5)),
                (Some("NON_ALLOWLISTED_GLOBAL"), Some(5)),
            ]
        );
        assert_eq!(scan.verdict, ScanVerdict::Malicious);
    }

    #[test]
    fn stack_global_rejects_byte_operands_fail_closed() {
        let options = default_test_options();

        for (name, payload) in [
            (
                "bytes-module-and-name",
                b"\x80\x04C\x02osC\x06system\x93.".as_slice(),
            ),
            (
                "bytes-module",
                b"\x80\x04C\x02os\x8c\x06system\x93.".as_slice(),
            ),
            (
                "bytes-name",
                b"\x80\x04\x8c\x02osC\x06system\x93.".as_slice(),
            ),
        ] {
            let scan = run_test_scan(format!("stack-global-{name}.pkl"), payload, &options);

            assert_eq!(scan.verdict.as_str(), "malicious", "{name}");
            assert!(
                scan.findings
                    .iter()
                    .any(|finding| finding.rule_code == Some("MALFORMED_STACK_GLOBAL")),
                "{name} should fail closed"
            );
            assert!(
                scan.findings
                    .iter()
                    .all(|finding| finding.rule_code != Some("DANGEROUS_CALL")),
                "{name} should not reinterpret bytes as text globals"
            );
        }
    }

    #[test]
    fn notice_dedupe_state_survives_frame_warning_rewrites() {
        let options = default_test_options();
        let payload = b"\x95\xff\xff\0\0\0\0\0\0\x80\x04\x95\xff\xff\0\0\0\0\0\0N.";
        let mut scan = new_test_scan("notice-dedupe.pkl", payload, &options);
        for position in [0, 9, 11, 20, 21] {
            let opcode = parse_opcode(payload, position, payload.len()).unwrap();
            scan.record_structural_opcode(&opcode, position);
        }
        assert_eq!(scan.notices.len(), 2);
        assert_eq!(scan.seen_notice_keys.len(), 2);
        assert_eq!(scan.findings.len(), 3);
        assert_eq!(scan.seen_finding_keys.len(), 3);
        assert_eq!(
            detail_string(&scan.findings[0].details, "tamper_type").as_deref(),
            Some("misplaced_proto")
        );
        for (index, boundary) in ["next_frame", "stop"].iter().enumerate() {
            let notice = scan.notices[index].clone();
            assert_eq!(
                detail_string(&notice.details, "overrun_boundary").as_deref(),
                Some(*boundary)
            );
            scan.add_notice(notice);
            scan.add_finding(scan.findings[index + 1].clone());
        }
        assert_eq!(scan.notices.len(), 2);
        assert_eq!(scan.findings.len(), 3);
    }

    #[test]
    fn inst_dispatch_flags_dangerous_global_calls() {
        let options = default_test_options();
        let payload = b"(ios\nsystem\n.";
        let scan = run_test_scan("inst-dispatch.pkl", payload, &options);

        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "opcode").as_deref() == Some("INST")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn obj_dispatch_uses_first_mark_value_as_callable() {
        let options = default_test_options();
        let payload = b"(cos\nsystem\nU\x04echoo.";
        let scan = run_test_scan("obj-dispatch.pkl", payload, &options);

        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "opcode").as_deref() == Some("OBJ")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn newobj_ex_dispatch_consumes_callable_args_and_kwargs() {
        let options = default_test_options();
        let payload = b"\x80\x04cos\nsystem\n)}\x92.";
        let scan = run_test_scan("newobj-ex-dispatch.pkl", payload, &options);

        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "opcode").as_deref() == Some("NEWOBJ_EX")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn newobj_ex_records_complete_bounded_keyword_argument_names() {
        let options = default_test_options();
        let payload = b"\x80\x04cprivate_payload\nGadget\n)}\x8c\x05token\x8c\x01xs\x92.";
        let scan = run_test_scan("newobj-ex-keywords.pkl", payload, &options);

        let invocation = scan
            .callable_invocations
            .iter()
            .map(|(_, details)| details)
            .find(|details| detail_string(details, "opcode").as_deref() == Some("NEWOBJ_EX"))
            .expect("NEWOBJ_EX should emit callable metadata");
        assert!(invocation.iter().any(|(key, value)| {
            *key == "keyword_args_complete" && matches!(value, DetailValue::Bool(true))
        }));
        assert!(invocation.iter().any(|(key, value)| {
            *key == "keyword_arg_names"
                && matches!(
                    value,
                    DetailValue::List(values)
                        if matches!(values.as_slice(), [DetailValue::String(name)] if name == "token")
                )
        }));
    }

    #[test]
    fn protocol5_buffer_opcodes_create_opaque_stack_context() {
        let options = default_test_options();
        let payload = b"\x80\x05\x97\x98\x93.";
        let scan = run_test_scan("buffer-stack-global.pkl", payload, &options);

        assert_eq!(scan.verdict.as_str(), "malicious");
        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("MALFORMED_STACK_GLOBAL"))
            .expect("malformed STACK_GLOBAL finding");
        assert_eq!(
            detail_string(&finding.details, "module_operand").as_deref(),
            Some("NoneType:None")
        );
        assert_eq!(
            detail_string(&finding.details, "name_operand").as_deref(),
            Some("external_buffer")
        );
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("buffer_opcode")));
    }

    #[test]
    fn protocol5_buffer_opcode_notices_are_collapsed() {
        let options = default_test_options();
        let payload = b"\x80\x05\x97\x97\x98\x97\x98.";
        let scan = run_test_scan("many-buffer-opcodes.pkl", payload, &options);

        let buffer_notices = scan
            .notices
            .iter()
            .filter(|notice| notice.code == Some("buffer_opcode"))
            .collect::<Vec<_>>();
        assert_eq!(buffer_notices.len(), 1);
        let notice = buffer_notices[0];
        assert_eq!(
            detail_usize(&notice.details, "buffer_opcode_count"),
            Some(5)
        );
        assert_eq!(detail_usize(&notice.details, "next_buffer_count"), Some(3));
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_count"),
            Some(2)
        );
        assert!(notice
            .details
            .iter()
            .any(|(key, value)| *key == "analysis_incomplete"
                && matches!(value, DetailValue::Bool(true))));
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict.as_str(), "unknown");
    }

    #[test]
    fn in_band_readonly_buffer_preserves_complete_coverage() {
        let options = default_test_options();
        let payload = b"\x80\x05\x96\x01\x00\x00\x00\x00\x00\x00\x00A\x98.";
        let scan = run_test_scan("in-band-readonly-buffer.pkl", payload, &options);

        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("buffer_opcode"))
            .expect("buffer opcode notice");
        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.verdict.as_str(), "clean");
        assert_eq!(detail_usize(&notice.details, "next_buffer_count"), Some(0));
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_count"),
            Some(1)
        );
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_invalid_stack_count"),
            Some(0)
        );
        assert!(notice.details.iter().any(|(key, value)| {
            *key == "requires_external_buffer_context" && matches!(value, DetailValue::Bool(false))
        }));
        assert!(notice.details.iter().any(|(key, value)| {
            *key == "analysis_incomplete" && matches!(value, DetailValue::Bool(false))
        }));
    }

    #[test]
    fn non_buffer_readonly_operand_fails_closed() {
        let options = default_test_options();
        let payload = b"\x80\x05G\x00\x00\x00\x00\x00\x00\x00\x00\x98.";
        let scan = run_test_scan("non-buffer-readonly.pkl", payload, &options);

        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("buffer_opcode"))
            .expect("buffer opcode notice");
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict.as_str(), "unknown");
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_empty_stack_count"),
            Some(0)
        );
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_invalid_stack_count"),
            Some(1)
        );
    }

    #[test]
    fn readonly_buffer_empty_stack_does_not_fabricate_operand() {
        let options = default_test_options();
        let payload = b"\x80\x05\x98\x93.";
        let scan = run_test_scan("readonly-empty-stack.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("MALFORMED_STACK_GLOBAL"))
            .expect("malformed STACK_GLOBAL finding");
        assert_eq!(
            detail_string(&finding.details, "module_operand").as_deref(),
            Some("NoneType:None")
        );
        assert_eq!(
            detail_string(&finding.details, "name_operand").as_deref(),
            Some("NoneType:None")
        );
        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("buffer_opcode"))
            .expect("buffer opcode notice");
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict.as_str(), "malicious");
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_empty_stack_count"),
            Some(1)
        );
        assert_eq!(
            detail_usize(&notice.details, "readonly_buffer_invalid_stack_count"),
            Some(1)
        );
        assert!(notice
            .details
            .iter()
            .any(|(key, value)| *key == "analysis_incomplete"
                && matches!(value, DetailValue::Bool(true))));
    }

    #[test]
    fn empty_collection_operands_report_precise_stack_preview_types() {
        let options = default_test_options();

        for (opcode, expected_preview) in
            [(b']', "list:[]"), (b'}', "dict:{}"), (b'\x8f', "set:set()")]
        {
            let payload = [
                b"\x80\x04".as_slice(),
                &[opcode],
                b"\x8c\x06system\x94\x93.".as_slice(),
            ]
            .concat();
            let scan = run_test_scan(
                format!("empty-operand-{expected_preview}.pkl"),
                &payload,
                &options,
            );

            let finding = scan
                .findings
                .iter()
                .find(|finding| finding.rule_code == Some("MALFORMED_STACK_GLOBAL"))
                .expect("malformed STACK_GLOBAL finding");
            assert_eq!(
                detail_string(&finding.details, "module_operand").as_deref(),
                Some(expected_preview)
            );
        }
    }

    #[test]
    fn literal_windows_preserve_split_calls_and_character_budgets() {
        let options = ScanOptions {
            max_string_literal_scan_chars: 16,
            ..default_test_options()
        };
        for filler in ["a", "界", "🟠"] {
            let mut scan = new_test_scan("window.pkl", b"", &options);
            let value = filler.repeat(MIN_SUSPICIOUS_LITERAL_SCAN_WINDOW_CHARS - 5)
                + " os.system('marker')";
            scan.scan_string_literal(&value, "BINUNICODE", 3, false);
            let notice = scan
                .notices
                .iter()
                .find(|n| n.code == Some("literal_scan_truncated"))
                .unwrap();
            assert_eq!(
                detail_usize(&notice.details, "literal_length"),
                Some(value.chars().count())
            );
            assert!(scan
                .findings
                .iter()
                .any(|f| f.rule_code == Some("SUSPICIOUS_STRING")));
        }
    }

    #[test]
    fn truncated_proto0_nested_payloads_are_not_silently_dropped() {
        let options = ScanOptions {
            max_nested_pickle_bytes: 4,
            ..default_test_options()
        };
        let inner = b"cos\nsystem\n.";
        let payload = [
            b"\x80\x04C".as_slice(),
            &[inner.len() as u8],
            inner.as_slice(),
            b".".as_slice(),
        ]
        .concat();
        let scan = run_test_scan("truncated-proto0-nested.pkl", &payload, &options);

        assert_eq!(scan.status.as_str(), "inconclusive");
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("S213")
                && finding.details.iter().any(|(key, value)| {
                    *key == "analysis_incomplete" && matches!(value, DetailValue::Bool(true))
                })
        }));
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("nested_payload_truncated")));
    }

    #[test]
    fn encoded_nested_probe_limit_fails_closed_after_decoys() {
        let options = default_test_options();
        let literal = encoded_probe_limit_decoy_literal();
        let mut payload = b"\x80\x04X".to_vec();
        payload.extend_from_slice(&(literal.len() as u32).to_le_bytes());
        payload.extend_from_slice(literal.as_bytes());
        payload.push(b'.');
        let scan = run_test_scan("encoded-nested-probe-limit.pkl", &payload, &options);

        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict.as_str(), "malicious");
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("S601")
                && detail_string(&finding.details, "encoding").as_deref() == Some("base64")
                && detail_usize(&finding.details, "max_nested_payload_probes")
                    == Some(MAX_NESTED_PAYLOAD_PROBES)
                && finding.details.iter().any(|(key, value)| {
                    *key == "analysis_incomplete" && matches!(value, DetailValue::Bool(true))
                })
        }));
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("nested_probe_limit")));
    }

    #[test]
    fn callable_operand_underflow_does_not_clear_stack_state() {
        let options = default_test_options();
        let mut scan = new_test_scan("operand-underflow.pkl", b"", &options);
        scan.stack.push(StackValue::Text {
            value: "survivor".into(),
            memo_read: false,
        });

        assert!(scan.consume_top_operand_values(2, "REDUCE").is_none());

        assert_eq!(scan.stack.len(), 2);
        assert_eq!(stack_value_preview(&scan.stack[0], 0), "str:\"survivor\"");
        assert!(matches!(scan.stack[1], StackValue::Other));
    }

    #[test]
    fn tuple_shortcuts_do_not_wrap_mark_sentinels() {
        let options = default_test_options();
        let mut scan = new_test_scan("tuple-mark.pkl", b"", &options);
        scan.stack.push(StackValue::Mark);

        scan.collapse_top_n(1);

        assert_eq!(scan.stack.len(), 2);
        assert!(matches!(scan.stack[0], StackValue::Mark));
        assert!(matches!(scan.stack[1], StackValue::Other));
    }

    #[test]
    fn follow_on_streams_do_not_consume_nested_depth_budget() {
        let options = ScanOptions {
            max_nested_depth: 1,
            ..default_test_options()
        };
        let payload = b"padding\x00\x80\x04cos\nsystem\n)R.";
        let mut scan = ScanState::new(
            "follow-on-depth.pkl".to_string(),
            payload,
            &options,
            Some(payload.len()),
            0,
            1,
            None,
        );

        scan.scan_follow_on_pickle_streams(0);

        assert!(scan
            .findings
            .iter()
            .any(|finding| finding.rule_code == Some("DANGEROUS_CALL")));
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("follow_on_stream_detected")));
    }

    #[test]
    fn import_reference_metadata_is_capped_with_notice() {
        let options = default_test_options();
        let mut scan = new_test_scan("import-cap.pkl", b"", &options);

        for index in 0..=MAX_IMPORT_REFERENCES {
            scan.push_import_reference(vec![("position", DetailValue::UInt(index))]);
        }

        assert_eq!(scan.import_references.len(), MAX_IMPORT_REFERENCES);
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(
            scan.notices
                .iter()
                .filter(|notice| notice.code == Some("import_references_truncated"))
                .count(),
            1
        );
    }

    #[test]
    fn import_review_only_flags_unclassified_globals() {
        let options = default_test_options();
        for (module, name, requires_review) in [
            ("_xxsubinterpreters", "run_string", false),
            ("dotenv.main", "set_key", false),
            ("_xxsubinterpreters", "create", true),
            ("_xxsubinterpreters", "Gadget", true),
            ("dotenv.main", "Gadget", true),
            ("modelaudit_custom_payload", "Gadget", true),
            ("numpy.evil", "Gadget", true),
            ("torch.evil", "Gadget", true),
            ("vendor.package", "Gadget", true),
            ("copy_reg", "_reconstructor", false),
            ("copy_reg", "Gadget", true),
            ("exceptions", "ValueError", false),
            ("exceptions", "Gadget", true),
        ] {
            let payload = format!("c{module}\n{name}\n.");
            let scan = run_test_scan("review.pkl", payload.as_bytes(), &options);
            assert_eq!(
                scan.findings
                    .iter()
                    .any(|f| f.rule_code == Some("NON_ALLOWLISTED_GLOBAL")),
                requires_review,
                "{module}.{name}"
            );
        }
    }

    #[test]
    fn non_allowlisted_global_findings_are_capped_with_notice() {
        let options = default_test_options();
        let mut scan = new_test_scan("non-allowlisted-global-cap.pkl", b"", &options);

        for index in 0..=MAX_IMPORT_REFERENCES {
            scan.push_non_allowlisted_global_import((
                format!("custom.module.Gadget{index}"),
                index,
                vec![("position", DetailValue::UInt(index))],
            ));
        }

        assert_eq!(
            scan.non_allowlisted_global_imports.len(),
            MAX_IMPORT_REFERENCES
        );
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(
            scan.notices
                .iter()
                .filter(|notice| notice.code == Some("non_allowlisted_global_imports_truncated"))
                .count(),
            1
        );
    }

    #[test]
    fn global_import_byte_limit_includes_detail_keys() {
        let options = default_test_options();
        let mut scan = new_test_scan("global-byte-cap.pkl", b"", &options);
        scan.push_non_allowlisted_global_import((
            "x".repeat(MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES - "position".len()),
            0,
            vec![("position", DetailValue::UInt(0))],
        ));
        assert_eq!(
            scan.non_allowlisted_global_import_bytes,
            MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES
        );
        assert!(!scan.non_allowlisted_global_imports_truncated);
    }

    #[test]
    fn non_allowlisted_global_findings_are_byte_bounded_with_notice() {
        let options = default_test_options();
        let mut scan = new_test_scan("non-allowlisted-global-byte-cap.pkl", b"", &options);

        scan.push_non_allowlisted_global_import((
            "x".repeat(MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES + 1),
            0,
            Vec::new(),
        ));

        assert!(scan.non_allowlisted_global_imports.is_empty());
        assert_eq!(scan.non_allowlisted_global_import_bytes, 0);
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(scan.non_allowlisted_global_imports_truncated);
        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("non_allowlisted_global_imports_truncated"))
            .expect("byte budget exhaustion should emit a truncation notice");
        assert_eq!(
            detail_usize(&notice.details, "max_non_allowlisted_global_import_bytes"),
            Some(MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES)
        );
        assert_eq!(
            detail_usize(
                &notice.details,
                "observed_non_allowlisted_global_import_bytes"
            ),
            Some(MAX_NON_ALLOWLISTED_GLOBAL_IMPORT_BYTES + 1)
        );
    }

    #[test]
    fn duplicate_import_reference_over_cap_does_not_mark_metadata_truncated() {
        let options = default_test_options();
        let mut scan = new_test_scan("duplicate-import-cap.pkl", b"", &options);

        for index in 0..=MAX_IMPORT_REFERENCES {
            scan.push_import_reference(vec![
                ("module", DetailValue::String("cmath".to_string())),
                ("name", DetailValue::String("sin".to_string())),
                ("opcode", DetailValue::String("GLOBAL".to_string())),
                ("position", DetailValue::UInt(index)),
            ]);
        }

        assert_eq!(scan.import_references.len(), MAX_IMPORT_REFERENCES);
        assert!(!scan.import_references_truncated);
        assert_eq!(scan.status, ScanStatus::Complete);
        assert!(scan
            .notices
            .iter()
            .all(|notice| notice.code != Some("import_references_truncated")));
    }

    #[test]
    fn security_distinct_import_reference_overflow_marks_metadata_truncated() {
        let options = default_test_options();

        for (module, name, overflow_opcode) in [
            ("cmath", "sin", "STACK_GLOBAL"),
            ("torch", "FloatStorage", "GLOBAL"),
        ] {
            let mut scan = new_test_scan(format!("{module}-{name}-import-cap.pkl"), b"", &options);

            let mut reference =
                GlobalRef::new(module.to_string(), name.to_string(), MAX_IMPORT_REFERENCES);
            let mut child = new_test_scan("nested.pkl", b"", &options);
            child.record_global_ref(&reference, "GLOBAL");
            scan.merge_follow_on_import_references(child.import_references, false);
            for position in 0..MAX_IMPORT_REFERENCES - 1 {
                reference.position = position;
                scan.record_global_ref(&reference, "GLOBAL");
            }

            assert_eq!(scan.import_references.len(), MAX_IMPORT_REFERENCES);
            assert!(!scan.import_references_truncated, "{module}.{name}");
            reference.position = MAX_IMPORT_REFERENCES;
            scan.record_global_ref(&reference, overflow_opcode);

            assert!(scan.import_references_truncated, "{module}.{name}");
            assert_eq!(scan.status, ScanStatus::Inconclusive, "{module}.{name}");
        }
    }

    #[test]
    fn callable_invocation_metadata_is_capped_with_notice() {
        let options = default_test_options();
        let mut scan = new_test_scan("callable-invocation-cap.pkl", b"", &options);

        for index in 0..=MAX_IMPORT_REFERENCES {
            let invocation = ScanState::callable_invocation(
                GlobalRef::new("module".into(), format!("call_{index}"), index),
                "REDUCE",
                index,
                Some(0),
            );
            scan.push_callable_invocation(&invocation);
        }

        assert_eq!(scan.callable_invocations.len(), MAX_IMPORT_REFERENCES);
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(
            scan.notices
                .iter()
                .filter(|notice| notice.code == Some("callable_invocations_truncated"))
                .count(),
            1
        );
    }

    #[test]
    fn follow_on_callable_invocation_truncation_is_propagated() {
        let options = default_test_options();
        let mut scan = new_test_scan("follow-on-truncated-invocations.pkl", b"", &options);

        scan.merge_follow_on_callable_invocations(Vec::new(), true);

        assert!(scan.callable_invocations_truncated);
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("callable_invocations_truncated")));
    }

    #[test]
    fn repeated_callable_invocations_preserve_each_semantic_opcode() {
        let options = default_test_options();
        let mut scan = new_test_scan("repeated-invocations.pkl", b"", &options);
        let first = ScanState::callable_invocation(
            GlobalRef::new("module".into(), "Gadget".into(), 4),
            "NEWOBJ",
            20,
            Some(0),
        );
        let second = ScanState::callable_invocation(
            GlobalRef::new("module".into(), "Gadget".into(), 24),
            "REDUCE",
            40,
            Some(0),
        );
        let duplicate_reduce = ScanState::callable_invocation(
            GlobalRef::new("module".into(), "Gadget".into(), 44),
            "REDUCE",
            60,
            Some(0),
        );

        scan.push_callable_invocation(&first);
        scan.push_callable_invocation(&second);
        scan.push_callable_invocation(&duplicate_reduce);

        assert_eq!(scan.callable_invocations.len(), 2);
        assert!(!scan.callable_invocations_truncated);
    }

    #[test]
    fn follow_on_import_reference_truncation_is_propagated() {
        let options = default_test_options();
        let mut scan = new_test_scan("follow-on-truncated-imports.pkl", b"", &options);

        scan.merge_follow_on_import_references(Vec::new(), true);
        let reference = GlobalRef::new("builtins".to_string(), "list".to_string(), 2);
        scan.record_global_ref(&reference, "GLOBAL");

        assert_eq!(scan.import_references.len(), 1);
        assert!(scan.import_references_truncated);
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("import_references_truncated")));
    }

    #[test]
    fn follow_on_duplicate_callable_invocations_do_not_mark_metadata_truncated() {
        let options = default_test_options();
        let mut scan = new_test_scan("follow-on-duplicate-invocation.pkl", b"", &options);

        for index in 0..MAX_IMPORT_REFERENCES {
            let invocation = ScanState::callable_invocation(
                GlobalRef::new("module".into(), format!("call_{index}"), index),
                "REDUCE",
                index,
                Some(0),
            );
            scan.push_callable_invocation(&invocation);
        }

        scan.merge_follow_on_callable_invocations(
            vec![scan.callable_invocations[0].clone()],
            false,
        );

        assert!(!scan.callable_invocations_truncated);
        assert_eq!(scan.status, ScanStatus::Complete);
    }

    #[test]
    fn persistent_id_opcodes_are_flagged() {
        let options = default_test_options();
        let payload = b"Pexternal-storage-key\n.";
        let scan = run_test_scan("persistent.pkl", payload, &options);

        assert_eq!(scan.verdict.as_str(), "suspicious");
        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("PERSISTENT_ID"))
            .expect("persistent ID finding");
        assert_eq!(
            detail_string(&finding.details, "opcode").as_deref(),
            Some("PERSID")
        );
    }

    #[test]
    fn repeated_persistent_id_opcodes_are_summarized() {
        let options = default_test_options();
        let payload = b"Pa\nPb\nPc\n.";
        let scan = run_test_scan("persistent-many.pkl", payload, &options);

        assert_eq!(
            scan.findings
                .iter()
                .filter(|finding| finding.rule_code == Some("PERSISTENT_ID"))
                .count(),
            1
        );
        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("persistent_id_summary"))
            .expect("persistent ID summary notice");
        assert_eq!(
            detail_usize(&notice.details, "persistent_id_count"),
            Some(3)
        );
    }

    #[test]
    fn data_only_nested_payloads_emit_notice_not_finding() {
        let options = default_test_options();
        let payload = b"\x80\x04C\x04\x80\x04}.\x94.";
        let scan = run_test_scan("data-only-nested.pkl", payload, &options);

        assert_eq!(scan.verdict.as_str(), "clean");
        assert!(scan.findings.is_empty());
        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("nested_payload_detected"))
            .expect("data-only nested payload notice");
        assert_eq!(
            detail_string(&notice.details, "encoding").as_deref(),
            Some("raw")
        );
    }

    #[test]
    fn benign_nested_constructor_payloads_emit_notice_not_finding() {
        let options = default_test_options();
        let nested_payload = b"ccollections\nOrderedDict\n)R.";
        let mut payload = b"\x80\x04C".to_vec();
        payload.push(nested_payload.len() as u8);
        payload.extend_from_slice(nested_payload);
        payload.extend_from_slice(b"\x94.");
        let scan = run_test_scan("benign-constructor-nested.pkl", &payload, &options);

        assert_eq!(scan.verdict.as_str(), "clean");
        assert!(scan.findings.is_empty());
        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("nested_payload_detected"))
            .expect("benign constructor nested payload notice");
        assert_eq!(
            detail_string(&notice.details, "encoding").as_deref(),
            Some("raw")
        );
        assert!(notice
            .details
            .iter()
            .any(|(key, value)| *key == "nested_has_execution_opcode"
                && matches!(value, DetailValue::Bool(true))));
    }

    #[test]
    fn raw_probe_budget_counts_eligible_starts_inside_consumed_spans() {
        let options = default_test_options();
        let value = format!("V{}\n.", "(".repeat(MAX_NESTED_PAYLOAD_PROBES));
        for raw_bytes in [true, false] {
            let mut scan = new_test_scan("probe-budget", b"", &options);
            scan.scan_raw_nested_pickle_bytes_with_policy(value.as_bytes(), 0, raw_bytes);
            assert_eq!(
                scan.notices
                    .iter()
                    .any(|n| n.code == Some("nested_probe_limit")),
                raw_bytes
            );
            assert_eq!(scan.status.is_complete(), !raw_bytes);
        }
    }

    #[test]
    fn raw_nested_payload_scan_continues_after_data_only_payloads() {
        let options = default_test_options();
        let nested_bytes = b"AAAAAA\x80\x04}.BBBBBBcos\nsystem\n)R.CCCC";
        let mut payload = b"\x80\x04B".to_vec();
        payload.extend_from_slice(&(nested_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(nested_bytes);
        payload.push(b'.');
        let scan = run_test_scan("raw-nested-benign-before-malicious.pkl", &payload, &options);

        assert_eq!(scan.verdict.as_str(), "malicious");
        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("nested_payload_detected")));
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("S213")
                && detail_string(&finding.details, "encoding").as_deref() == Some("raw")
                && detail_usize(&finding.details, "payload_size") == Some(14)
        }));
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn raw_nested_byte_literal_scan_honors_string_literal_budget() {
        for (label, max_string_literal_scan_chars) in [("zero", 0), ("small", 8)] {
            let options = ScanOptions {
                max_string_literal_scan_chars,
                ..default_test_options()
            };
            let mut nested_bytes = vec![b'A'; 64];
            nested_bytes.extend_from_slice(b"cos\nsystem\n)R.");
            nested_bytes.extend_from_slice(&[b'B'; 64]);
            let mut payload = b"\x80\x04B".to_vec();
            payload.extend_from_slice(&(nested_bytes.len() as u32).to_le_bytes());
            payload.extend_from_slice(&nested_bytes);
            payload.push(b'.');
            let scan = run_test_scan(
                format!("raw-nested-{label}-literal-budget.pkl"),
                &payload,
                &options,
            );

            assert_eq!(
                scan.status.as_str(),
                "inconclusive",
                "literal budget was not surfaced for {label}"
            );
            assert!(
                !scan.findings.iter().any(|finding| {
                    finding.rule_code == Some("DANGEROUS_CALL")
                        && detail_string(&finding.details, "import_reference").as_deref()
                            == Some("os.system")
                }),
                "raw nested scan exceeded the {label} string literal budget"
            );
            assert!(scan.notices.iter().any(|notice| {
                notice.code == Some("literal_scan_truncated")
                    && detail_usize(&notice.details, "max_string_literal_scan_chars")
                        == Some(max_string_literal_scan_chars)
            }));
        }
    }

    #[test]
    fn legacy_string_opcodes_scan_raw_nested_payloads() {
        let options = default_test_options();
        let nested_bytes = b"AAAAAAcos\nsystem\n)R.BBBB";
        let mut binstring_payload = b"\x80\x02T".to_vec();
        binstring_payload.extend_from_slice(&(nested_bytes.len() as u32).to_le_bytes());
        binstring_payload.extend_from_slice(nested_bytes);
        binstring_payload.push(b'.');
        let mut short_binstring_payload = b"\x80\x02U".to_vec();
        short_binstring_payload.push(nested_bytes.len() as u8);
        short_binstring_payload.extend_from_slice(nested_bytes);
        short_binstring_payload.push(b'.');
        let payloads = [
            ("binstring", binstring_payload),
            ("short-binstring", short_binstring_payload),
            (
                "protocol0-string",
                b"\x80\x02S'AAAAAAcos\\x0asystem\\x0a)R.BBBB'\n.".to_vec(),
            ),
        ];

        for (label, payload) in payloads {
            let scan = run_test_scan(
                format!("legacy-string-raw-nested-{label}.pkl"),
                &payload,
                &options,
            );

            assert_eq!(scan.verdict.as_str(), "malicious", "missed {label}");
            assert!(scan.findings.iter().any(|finding| {
                finding.rule_code == Some("S213")
                    && detail_string(&finding.details, "encoding").as_deref() == Some("raw")
                    && detail_usize(&finding.details, "payload_size") == Some(14)
            }));
            assert!(scan.findings.iter().any(|finding| {
                finding.rule_code == Some("DANGEROUS_CALL")
                    && detail_string(&finding.details, "import_reference").as_deref()
                        == Some("os.system")
            }));
        }
    }

    #[test]
    fn unicode_string_opcodes_scan_raw_nested_payloads() {
        let options = default_test_options();
        let nested_bytes = b"AAAAAAcos\nsystem\n)R.BBBB";
        let payloads = [
            ("short-binunicode", {
                let mut payload = b"\x80\x04".to_vec();
                payload.extend_from_slice(&short_binunicode(nested_bytes));
                payload.push(b'.');
                payload
            }),
            ("binunicode", {
                let mut payload = b"\x80\x02X".to_vec();
                payload.extend_from_slice(&(nested_bytes.len() as u32).to_le_bytes());
                payload.extend_from_slice(nested_bytes);
                payload.push(b'.');
                payload
            }),
            ("binunicode8", {
                let mut payload = b"\x80\x04\x8d".to_vec();
                payload.extend_from_slice(&(nested_bytes.len() as u64).to_le_bytes());
                payload.extend_from_slice(nested_bytes);
                payload.push(b'.');
                payload
            }),
            (
                "protocol0-unicode",
                b"VAAAAAAcos\\u000asystem\\u000a)R.BBBB\n.".to_vec(),
            ),
        ];

        for (label, payload) in payloads {
            let scan = run_test_scan(
                format!("unicode-raw-nested-{label}.pkl"),
                &payload,
                &options,
            );

            assert_eq!(scan.verdict.as_str(), "malicious", "missed {label}");
            assert!(scan.findings.iter().any(|finding| {
                finding.rule_code == Some("S213")
                    && detail_string(&finding.details, "encoding").as_deref() == Some("raw")
                    && detail_usize(&finding.details, "payload_size") == Some(14)
            }));
            assert!(scan.findings.iter().any(|finding| {
                finding.rule_code == Some("DANGEROUS_CALL")
                    && detail_string(&finding.details, "import_reference").as_deref()
                        == Some("os.system")
            }));
        }
    }

    #[test]
    fn unicode_string_opcodes_fail_closed_for_malformed_protocol0_container_payloads() {
        let options = default_test_options();
        let nested_bytes = b"(cos\nsystem\n)R";
        let mut payload = b"\x80\x04".to_vec();
        payload.extend_from_slice(&short_binunicode(nested_bytes));
        payload.push(b'.');
        let scan = run_test_scan(
            "unicode-malformed-protocol0-container.pkl",
            &payload,
            &options,
        );

        assert_eq!(scan.status.as_str(), "inconclusive");
        assert_eq!(scan.verdict.as_str(), "malicious");
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("S213")
                && detail_string(&finding.details, "encoding").as_deref() == Some("raw")
                && finding.details.iter().any(|(key, value)| {
                    *key == "analysis_incomplete" && matches!(value, DetailValue::Bool(true))
                })
        }));
    }

    #[test]
    fn unicode_string_opcodes_scan_large_ascii_literals_without_copying() {
        let options = ScanOptions {
            max_string_literal_scan_chars: 1024,
            ..default_test_options()
        };
        let mut nested_bytes = vec![b'A'; 128 * 1024];
        nested_bytes.extend_from_slice(b"cos\nsystem\n)R.");
        let mut payload = b"\x80\x04X".to_vec();
        payload.extend_from_slice(&(nested_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(&nested_bytes);
        payload.push(b'.');
        let scan = run_test_scan("unicode-large-ascii-raw-nested.pkl", &payload, &options);

        assert_eq!(scan.status.as_str(), "inconclusive");
        assert_eq!(scan.verdict.as_str(), "malicious");
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn unicode_raw_nested_scan_detects_payload_across_bounded_conversion_chunks() {
        let options = ScanOptions {
            max_string_literal_scan_chars: 0,
            max_nested_pickle_bytes: 32,
            ..default_test_options()
        };
        let mut scan = new_test_scan("unicode-chunk-boundary.pkl", b"", &options);
        let value = format!("{}{}", "\u{ff}".repeat(60), "cos\nsystem\n)R.");

        scan.scan_raw_nested_unicode_text(&value, 0);
        scan.finalize_verdict();

        assert_eq!(scan.verdict.as_str(), "malicious");
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("S213")
                && detail_string(&finding.details, "encoding").as_deref() == Some("raw")
                && detail_usize(&finding.details, "payload_size") == Some(14)
        }));
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("DANGEROUS_CALL")
                && detail_string(&finding.details, "import_reference").as_deref()
                    == Some("os.system")
        }));
    }

    #[test]
    fn oversized_frame_lengths_emit_structural_tamper_finding() {
        let options = default_test_options();
        let payload = b"\x80\x04\x95\xfe\xff\xff\xff\xff\xff\xff\xff}.";
        let scan = run_test_scan("oversized-frame.pkl", payload, &options);

        let notice = scan
            .notices
            .iter()
            .find(|notice| notice.code == Some("oversized_frame"))
            .expect("oversized FRAME notice");
        assert_eq!(detail_usize(&notice.details, "position"), Some(2));
        assert_eq!(detail_usize(&notice.details, "remaining_bytes"), Some(2));

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("STRUCTURAL_TAMPER"))
            .expect("oversized FRAME finding");
        assert_eq!(
            detail_string(&finding.details, "tamper_type").as_deref(),
            Some("oversized_frame")
        );
        assert_eq!(
            detail_usize(&finding.details, "frame_length"),
            Some(usize::MAX - 1)
        );
        assert_eq!(detail_usize(&finding.details, "remaining_bytes"), Some(2));
        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.verdict.as_str(), "suspicious");
    }

    #[test]
    fn slightly_oversized_frame_lengths_emit_structural_tamper_finding() {
        let options = default_test_options();
        let payload = b"\x80\x04\x95\x03\x00\x00\x00\x00\x00\x00\x00}.";
        let scan = run_test_scan("slightly-oversized-frame.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("STRUCTURAL_TAMPER"))
            .expect("slightly oversized FRAME finding");
        assert_eq!(
            detail_string(&finding.details, "tamper_type").as_deref(),
            Some("oversized_frame")
        );
        assert_eq!(detail_usize(&finding.details, "frame_length"), Some(3));
        assert_eq!(detail_usize(&finding.details, "remaining_bytes"), Some(2));
        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.verdict.as_str(), "suspicious");
    }

    #[test]
    fn frame_crossing_stop_emits_structural_tamper_finding() {
        let options = default_test_options();
        let payload = b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}.\x80\x04N.";
        let scan = run_test_scan("frame-crossing-stop.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| {
                finding.rule_code == Some("STRUCTURAL_TAMPER")
                    && detail_string(&finding.details, "overrun_boundary").as_deref()
                        == Some("stop")
            })
            .expect("FRAME crossing STOP finding");
        assert_eq!(detail_usize(&finding.details, "frame_length"), Some(5));
        assert_eq!(detail_usize(&finding.details, "remaining_bytes"), Some(2));
        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.verdict.as_str(), "suspicious");
    }

    #[test]
    fn frame_ending_before_stop_is_not_oversized() {
        let options = default_test_options();
        let payload = b"\x80\x04\x95\x01\x00\x00\x00\x00\x00\x00\x00}.";
        let scan = run_test_scan("short-frame.pkl", payload, &options);

        assert!(scan.findings.iter().all(|finding| {
            detail_string(&finding.details, "tamper_type").as_deref() != Some("oversized_frame")
        }));
        assert!(scan
            .notices
            .iter()
            .all(|notice| notice.code != Some("oversized_frame")));
        assert_eq!(scan.status, ScanStatus::Complete);
        assert_eq!(scan.verdict.as_str(), "clean");
    }

    #[test]
    fn post_budget_tail_reports_oversized_frame_tamper() {
        let options = ScanOptions {
            max_opcodes: 2,
            ..default_test_options()
        };
        let payload = b"\x80\x04N\x95\x03\x00\x00\x00\x00\x00\x00\x00}.";
        let scan = run_test_scan("post-budget-oversized-frame.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("STRUCTURAL_TAMPER"))
            .expect("post-budget oversized FRAME finding");
        assert_eq!(
            detail_string(&finding.details, "tamper_type").as_deref(),
            Some("oversized_frame")
        );
        assert_eq!(detail_usize(&finding.details, "frame_length"), Some(3));
        assert_eq!(detail_usize(&finding.details, "remaining_bytes"), Some(2));
        assert_eq!(scan.status, ScanStatus::Inconclusive);
        assert_eq!(scan.verdict.as_str(), "suspicious");
    }

    #[test]
    fn post_budget_tail_reports_expanded_needles_at_precise_positions() {
        let options = ScanOptions {
            max_opcodes: 1,
            ..default_test_options()
        };
        let payload = b"\x80\x04cos\npopen\n.";
        let scan = run_test_scan("post-budget.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("POST_BUDGET_GLOBAL"))
            .expect("post-budget global finding");
        assert_eq!(
            detail_string(&finding.details, "pattern").as_deref(),
            Some("os\npopen")
        );
        assert_eq!(detail_usize(&finding.details, "position"), Some(2));
        assert_eq!(finding.location.as_deref(), Some("post-budget.pkl (pos 2)"));
    }

    #[test]
    fn post_budget_tail_detects_policy_dangerous_globals() {
        let options = ScanOptions {
            max_opcodes: 1,
            ..default_test_options()
        };

        for (module, name) in [
            ("subprocess", "run"),
            ("subprocess", "check_call"),
            ("importlib", "reload"),
            ("ctypes", "CDLL"),
            ("runpy", "run_path"),
            ("__main__", "Evil"),
        ] {
            let mut payload = b"\x80\x04c".to_vec();
            payload.extend_from_slice(module.as_bytes());
            payload.push(b'\n');
            payload.extend_from_slice(name.as_bytes());
            payload.extend_from_slice(b"\n.");
            let expected_pattern = format!("{module}\n{name}");
            let scan = run_test_scan(
                format!("post-budget-{expected_pattern}.pkl"),
                &payload,
                &options,
            );

            assert!(
                scan.findings.iter().any(|finding| {
                    finding.rule_code == Some("POST_BUDGET_GLOBAL")
                        && detail_string(&finding.details, "pattern").as_deref()
                            == Some(expected_pattern.as_str())
                }),
                "missing post-budget pattern {expected_pattern:?}"
            );
        }
    }

    fn assert_post_budget_subprocess_run(label: &str, payload: &[u8], max_opcodes: usize) {
        let options = ScanOptions {
            max_opcodes,
            ..default_test_options()
        };
        let scan = run_test_scan(label, payload, &options);
        assert!(
            scan.findings.iter().any(|finding| {
                finding.rule_code == Some("POST_BUDGET_GLOBAL")
                    && finding.severity == "critical"
                    && detail_string(&finding.details, "pattern").as_deref()
                        == Some("subprocess\nrun")
            }),
            "missing critical subprocess.run after the opcode budget for {label}"
        );
    }

    #[test]
    fn post_budget_tail_detects_modern_stack_global_forms() {
        for (label, operands) in [
            (
                "short-binunicode",
                b"\x8c\nsubprocess\x94\x8c\x03run\x94".as_slice(),
            ),
            ("protocol0-string", b"S'sub\\x70rocess'\nS'run'\n"),
            ("protocol0-unicode", b"Vsub\\u0070rocess\nVrun\n"),
            ("binunicode", b"X\x0a\0\0\0subprocess\x94X\x03\0\0\0run\x94"),
            (
                "binunicode8",
                b"\x8d\x0a\0\0\0\0\0\0\0subprocess\x94\x8d\x03\0\0\0\0\0\0\0run\x94",
            ),
            (
                "resync-after-unknown-opcode",
                b"\xff\x8c\nsubprocess\x94\x8c\x03run\x94",
            ),
        ] {
            let payload = [b"\x80\x04\x88\x88".as_slice(), operands, b"\x93)R."].concat();
            assert_post_budget_subprocess_run(label, &payload, 2);
        }
    }

    #[test]
    fn post_budget_tail_does_not_resolve_tuple_wrapped_globals_after_malformed_bytes() {
        let options = ScanOptions {
            max_opcodes: 2,
            ..default_test_options()
        };
        let payload = b"\x80\x04\x88\x88\xff\x8c\nsubprocess\x94\x8c\x03run\x94\x86\x93)R.";
        let scan = run_test_scan(
            "post-budget-malformed-tuple-wrapped-global.pkl",
            payload,
            &options,
        );

        assert!(
            !scan.findings.iter().any(|finding| {
                finding.rule_code == Some("POST_BUDGET_GLOBAL")
                    && detail_string(&finding.details, "pattern").as_deref()
                        == Some("subprocess\nrun")
            }),
            "tuple-wrapped STACK_GLOBAL operands after malformed bytes should stay unresolved"
        );
    }

    #[test]
    fn post_budget_tail_does_not_resynchronize_inside_truncated_literals() {
        let options = ScanOptions {
            max_opcodes: 2,
            post_budget_scan_bytes: 32,
            ..default_test_options()
        };
        let inert_inner_bytes = b"\x8c\nsubprocess\x94\x8c\x03run\x94\x93)R.";
        let mut payload = b"\x80\x04\x88\x88X".to_vec();
        payload.extend_from_slice(&(64_u32).to_le_bytes());
        payload.extend_from_slice(inert_inner_bytes);
        payload.resize(4 + 1 + 4 + 64, b'A');
        payload.push(b'.');
        let scan = run_test_scan("post-budget-truncated-literal.pkl", &payload, &options);

        assert!(
            !scan.findings.iter().any(|finding| {
                finding.rule_code == Some("POST_BUDGET_GLOBAL")
                    && detail_string(&finding.details, "pattern").as_deref()
                        == Some("subprocess\nrun")
            }),
            "truncated literal bodies must not be reparsed as executable opcodes"
        );
    }

    fn short_binunicode(value: &[u8]) -> Vec<u8> {
        assert!(value.len() <= u8::MAX as usize);
        let mut payload = vec![0x8c, value.len() as u8];
        payload.extend_from_slice(value);
        payload
    }

    fn pre_memoized_post_budget_stack_global_payload(tail: &[u8]) -> Vec<u8> {
        let mut payload = b"\x80\x04".to_vec();
        payload.extend_from_slice(&short_binunicode(b"subprocess"));
        payload.push(0x94);
        payload.extend_from_slice(&short_binunicode(b"run"));
        payload.push(0x94);
        payload.extend_from_slice(b"\x880\x880\x880\x880");
        payload.extend_from_slice(tail);
        payload
    }

    #[test]
    fn post_budget_tail_resolves_memoized_stack_global_operands() {
        for (label, operands) in [
            ("binget", b"h\x00h\x01".as_slice()),
            ("long-binget", b"j\0\0\0\0j\x01\0\0\0"),
            ("get", b"g0\ng1\n"),
            ("memo-module-inline-name", b"h\x00\x8c\x03run"),
            ("inline-module-memo-name", b"\x8c\x0asubprocessh\x01"),
            ("memo-module-inline-short-binstring-name", b"h\x00U\x03run"),
            ("memo-module-inline-protocol0-string-name", b"h\x00S'run'\n"),
            ("inline-protocol0-module-memo-name", b"S'subprocess'\nh\x01"),
            ("dup-pop", b"h\x00h\x0120"),
            ("mark-pop", b"h\x00(0h\x01"),
            ("none-pop", b"h\x00N0h\x01"),
        ] {
            let tail = [operands, b"\x93)R."].concat();
            let payload = pre_memoized_post_budget_stack_global_payload(&tail);
            assert_post_budget_subprocess_run(label, &payload, 7);
        }
    }

    #[test]
    fn post_budget_tail_treats_tuple_wrapped_stack_global_operands_as_malformed() {
        let options = ScanOptions {
            max_opcodes: 7,
            ..default_test_options()
        };
        let payload = pre_memoized_post_budget_stack_global_payload(b"h\x00h\x01\x86\x93)R.");
        let scan = run_test_scan(
            "post-budget-tuple-wrapped-stack-global.pkl",
            &payload,
            &options,
        );

        assert!(
            !scan.findings.iter().any(|finding| {
                finding.rule_code == Some("POST_BUDGET_GLOBAL")
                    && detail_string(&finding.details, "pattern").as_deref()
                        == Some("subprocess\nrun")
            }),
            "tuple-wrapped STACK_GLOBAL operands are malformed and should not be reported as a resolved executable global"
        );
    }

    fn tail_only_post_budget_payload(tail: &[u8]) -> Vec<u8> {
        let mut payload = b"\x80\x04\x88".to_vec();
        payload.extend_from_slice(tail);
        payload
    }

    #[test]
    fn post_budget_tail_tracks_tail_local_put_and_get_memos() {
        for (label, write_module, write_name, reads) in [
            (
                "binput-binget",
                b"q\x05".as_slice(),
                b"q\x06".as_slice(),
                b"h\x05h\x06".as_slice(),
            ),
            ("put-get", b"p5\n", b"p6\n", b"g5\ng6\n"),
            ("memoize-binget", b"\x94", b"\x94", b"h\x00h\x01"),
            // Indices 0 and 256 collide if either long memo opcode loses its high byte.
            (
                "long-binput-long-binget",
                b"r\0\x01\0\0",
                b"r\0\0\0\0",
                b"j\0\x01\0\0j\0\0\0\0",
            ),
        ] {
            let mut tail = short_binunicode(b"subprocess");
            tail.extend_from_slice(write_module);
            tail.extend_from_slice(&short_binunicode(b"run"));
            tail.extend_from_slice(write_name);
            tail.extend_from_slice(reads);
            tail.extend_from_slice(b"\x93)R.");
            assert_post_budget_subprocess_run(label, &tail_only_post_budget_payload(&tail), 2);
        }
    }

    #[test]
    fn post_budget_calls_keep_the_position_of_inherited_references() {
        let prefix = b"\x80\x02c__main__\nplaceholder\n";
        let collision = b"q\x000NNc__main__\nplaceholder\n0h\x00)R.";
        let second_global = prefix.len() + b"q\x000NN".len();
        for (suffix, max_opcodes, expected_positions) in [
            (b")R.".as_slice(), 2, vec![2]),
            (b"q\x000h\x00)R.", 4, vec![2]),
            // The second GLOBAL starts at tail index 2, the first GLOBAL's absolute position.
            (collision, 4, vec![second_global, 2]),
        ] {
            let payload = [prefix.as_slice(), suffix].concat();
            let options = ScanOptions {
                max_opcodes,
                ..default_test_options()
            };
            for offset in [0, 137] {
                let mut scan = ScanState::new(
                    "inherited.pkl".to_string(),
                    &payload,
                    &options,
                    Some(payload.len()),
                    offset,
                    0,
                    None,
                );
                scan.run();
                let findings: Vec<_> = scan
                    .findings
                    .iter()
                    .filter(|finding| finding.rule_code == Some("POST_BUDGET_GLOBAL"))
                    .collect();
                assert_eq!(findings.len(), expected_positions.len());
                for (finding, expected) in findings.iter().zip(&expected_positions) {
                    let expected = offset + expected;
                    assert_eq!(finding.severity, "critical");
                    assert_eq!(detail_usize(&finding.details, "position"), Some(expected));
                    assert_eq!(
                        finding.location,
                        Some(format!("inherited.pkl (pos {expected})"))
                    );
                }
            }
        }
    }

    #[test]
    fn post_budget_tail_promotes_distant_memoized_calls_at_nonzero_positions() {
        let options = ScanOptions {
            max_opcodes: 2,
            ..default_test_options()
        };
        for (suffix, invoke) in [
            (b"h\x07.".as_slice(), false),
            (b"h\x07)R.", true),
            (b"h\x07)\x81.", true),
            (b"h\x07)}\x92.", true),
            (b"h\x07)b.", true),
            (b"(h\x07o.", true),
        ] {
            let (severity, verdict) = if invoke {
                ("critical", "malicious")
            } else {
                ("warning", "suspicious")
            };
            let mut tail = short_binunicode(b"__main__");
            tail.extend_from_slice(&short_binunicode(b"callback"));
            tail.extend_from_slice(b"\x93q\x070");
            tail.extend_from_slice(&b"N0".repeat(40));
            tail.extend_from_slice(suffix);
            let payload = tail_only_post_budget_payload(&tail);
            let mut scan = ScanState::new(
                "distant.pkl".to_string(),
                &payload,
                &options,
                Some(payload.len()),
                137,
                0,
                None,
            );
            scan.run();
            let findings: Vec<_> = scan
                .findings
                .iter()
                .filter(|finding| finding.rule_code == Some("POST_BUDGET_GLOBAL"))
                .collect();
            assert_eq!(findings.len(), 1);
            let finding = findings[0];
            assert_eq!(finding.severity, severity);
            assert_eq!(
                detail_string(&finding.details, "pattern").as_deref(),
                Some("__main__\ncallback")
            );
            assert_eq!(detail_usize(&finding.details, "position"), Some(160));
            assert_eq!(finding.location.as_deref(), Some("distant.pkl (pos 160)"));
            assert!(finding.details.iter().any(|(key, value)| {
                *key == "reduce_proximate"
                    && matches!(value, DetailValue::Bool(flag) if *flag == invoke)
            }));
            assert_eq!(scan.bytes_scanned, payload.len());
            assert_eq!(scan.status, ScanStatus::Inconclusive);
            assert_eq!(scan.verdict.as_str(), verdict);
            assert!(has_notice_code(&scan, "opcode_budget"));
        }
    }

    #[test]
    fn post_budget_tail_detects_inst_and_extension_refs() {
        let options = ScanOptions {
            max_opcodes: 2,
            ..default_test_options()
        };

        let inst_payload = b"\x80\x04\x88\x88(isubprocess\nrun\n.".to_vec();
        let inst_scan = run_test_scan("post-budget-inst.pkl", &inst_payload, &options);
        assert!(inst_scan.findings.iter().any(|finding| {
            finding.rule_code == Some("POST_BUDGET_GLOBAL")
                && detail_string(&finding.details, "pattern").as_deref() == Some("subprocess\nrun")
        }));

        let expected = [
            "copyreg.extension\ncode_7",
            "copyreg.extension\ncode_4294967295",
        ];
        for (payload, expected_patterns) in [
            (b"\x80\x04\x88\x88\x82\x07R.".as_slice(), &expected[..1]),
            // The raw sweep continues past STOP and preserves the unsigned EXT4 code.
            (
                b"\x80\x04\x88\x88\x82\x07R.\x84\xff\xff\xff\xffR",
                &expected[..],
            ),
        ] {
            let ext_scan = run_test_scan("post-budget-ext.pkl", payload, &options);
            let patterns: Vec<_> = ext_scan
                .findings
                .iter()
                .filter(|finding| finding.rule_code == Some("POST_BUDGET_GLOBAL"))
                .map(|finding| {
                    assert_eq!(finding.severity, "critical");
                    detail_string(&finding.details, "pattern")
                        .expect("post-budget extension pattern")
                })
                .collect();
            assert_eq!(patterns, expected_patterns);
        }
    }

    #[test]
    fn post_budget_tail_promotes_reduce_proximate_globals_to_critical() {
        let options = ScanOptions {
            max_opcodes: 1,
            ..default_test_options()
        };
        let payload = b"\x80\x04cos\npopen\n)R.";
        let scan = run_test_scan("post-budget-critical.pkl", payload, &options);

        let finding = scan
            .findings
            .iter()
            .find(|finding| finding.rule_code == Some("POST_BUDGET_GLOBAL"))
            .expect("post-budget global finding");
        assert_eq!(finding.severity, "critical");
        assert_eq!(
            detail_string(&finding.details, "pattern").as_deref(),
            Some("os\npopen")
        );
    }

    #[test]
    fn timeout_limit_still_scans_post_budget_tail() {
        let options = ScanOptions {
            timeout_s: 0.001,
            ..default_test_options()
        };
        let payload = b"\x80\x04csubprocess\nrun\n)R.";
        let mut scan = ScanState::new(
            "post-budget-timeout.pkl".to_string(),
            payload,
            &options,
            Some(payload.len()),
            0,
            0,
            Some(Instant::now() - Duration::from_secs(1)),
        );

        scan.run();

        assert!(scan
            .notices
            .iter()
            .any(|notice| notice.code == Some("timeout")));
        assert!(scan.findings.iter().any(|finding| {
            finding.rule_code == Some("POST_BUDGET_GLOBAL") && finding.severity == "critical"
        }));
    }
}
