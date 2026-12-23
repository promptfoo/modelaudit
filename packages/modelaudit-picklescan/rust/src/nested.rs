use crate::opcode::{decode_hex_byte, parse_opcode, ParseError, ParseErrorKind, ParsedOpcode};
use crate::options::{
    LiteralDeadline, DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS, TIME_CHECK_INTERVAL_OPCODES,
};
use crate::policy::global_severity;

const TIME_CHECK_INTERVAL_OFFSETS: usize = 256;
const ENCODED_LITERAL_PROBE_CHARS: usize = 64;
const MIN_BASE64_LITERAL_CHARS: usize = 4;
const MIN_GENERAL_ENCODED_LITERAL_CHARS: usize = 16;
const MIN_NON_EXECUTING_BASE64_PICKLE_BYTES: usize = 4;
const PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES: usize = 256;
const LONG_PROTOCOL0_LINE_PROBE_BYTES: usize = PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES + 1;
const LONG_PROTOCOL0_LINE_PROBE_CHARS: usize = LONG_PROTOCOL0_LINE_PROBE_BYTES.div_ceil(3) * 4;
const MAX_CONTEXTUAL_PROTOCOL0_LINE_STEPS: usize = 20_000;
const NESTED_STRUCTURAL_PROBE_BYTES: usize = 1024;
pub(crate) const MAX_NESTED_PAYLOAD_PROBES: usize = 64;
const MAX_ENCODED_LITERAL_MID_SCAN_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES: usize =
    MAX_ENCODED_LITERAL_MID_SCAN_BYTES + ENCODED_LITERAL_PROBE_CHARS;

pub(crate) struct EncodedNestedProbeWindows {
    pub(crate) windows: Vec<EncodedNestedProbeWindow>,
    pub(crate) limit_exceeded_encoding: Option<&'static str>,
}

pub(crate) struct EncodedNestedProbeWindow {
    pub(crate) value: String,
    pub(crate) synthetic_prefix_bytes: usize,
}

pub(crate) struct DecodedNestedPayload {
    pub(crate) encoding: &'static str,
    pub(crate) payload: Vec<u8>,
    pub(crate) analysis_incomplete: bool,
}

pub(crate) struct PicklePayloadExtentError {
    pub(crate) scan_incomplete_prefix: bool,
    pub(crate) invalid_id_end: Option<usize>,
}

pub(crate) fn decode_possible_encoded_pickle(
    value: &str,
    max_nested_pickle_bytes: usize,
) -> Vec<DecodedNestedPayload> {
    let stripped = value.trim();
    if stripped.len() < MIN_BASE64_LITERAL_CHARS || !encoded_literal_may_contain_pickle(stripped) {
        return Vec::new();
    }

    let mut retained_bytes = 0usize;
    let mut decoded_values: Vec<DecodedNestedPayload> = Vec::new();
    let decoded_probe_bytes = max_nested_pickle_bytes.max(DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS);
    let max_base64_nested_pickle_chars = decoded_probe_bytes.div_ceil(3).saturating_mul(4);
    let max_hex_nested_pickle_chars = decoded_probe_bytes.saturating_mul(2);
    let max_escaped_hex_nested_pickle_chars = decoded_probe_bytes.saturating_mul(4);

    for candidate in encoded_literal_candidates(stripped) {
        if base64_structural_prefix_has_pickle_prefix(&candidate)
            || short_base64_literal_has_security_evidence(&candidate)
        {
            for literal in base64_literal_candidates(
                &candidate,
                max_base64_nested_pickle_chars,
                candidate.len(),
            ) {
                let token = literal.text();
                let Some(decoded) = decode_base64_candidate(token) else {
                    continue;
                };
                let mut payloads = decoded_pickle_payloads(&decoded, max_nested_pickle_bytes);
                if payloads.is_empty()
                    && token.len() < MIN_GENERAL_ENCODED_LITERAL_CHARS
                    && token.ends_with('=')
                    && explicitly_padded_short_base64_prefix_requires_fail_closed(&decoded)
                {
                    payloads.push((&decoded, true));
                }
                for (payload, analysis_incomplete) in payloads {
                    if base64_nested_payload_has_sufficient_evidence(
                        token,
                        payload,
                        analysis_incomplete,
                        matches!(literal, Base64Token::Lenient(_)),
                    ) && !decoded_values.iter().any(|existing| {
                        existing.encoding == "base64"
                            && existing.payload == payload
                            && existing.analysis_incomplete == analysis_incomplete
                    }) {
                        retained_bytes = retained_bytes.saturating_add(payload.len());
                        if decoded_values.len() >= MAX_NESTED_PAYLOAD_PROBES
                            || retained_bytes > 16 * 1024 * 1024
                        {
                            LiteralDeadline::charge_nested(usize::MAX);
                            return decoded_values;
                        }
                        decoded_values.push(DecodedNestedPayload {
                            encoding: "base64",
                            payload: payload.to_vec(),
                            analysis_incomplete,
                        });
                    }
                }
            }
        }

        if stripped.len() >= MIN_GENERAL_ENCODED_LITERAL_CHARS
            && hex_structural_prefix_has_pickle_prefix(&candidate)
        {
            let hex_token = take_hex_literal_prefix(&candidate, candidate.len());
            if let Some(decoded) = decode_hex_candidate(
                hex_token,
                max_escaped_hex_nested_pickle_chars,
                max_hex_nested_pickle_chars,
            ) {
                let encoding = hex_encoding_label(hex_token);
                for (payload, analysis_incomplete) in
                    decoded_pickle_payloads(&decoded, max_nested_pickle_bytes)
                {
                    retained_bytes = retained_bytes.saturating_add(payload.len());
                    if decoded_values.len() >= MAX_NESTED_PAYLOAD_PROBES
                        || retained_bytes > 16 * 1024 * 1024
                    {
                        LiteralDeadline::charge_nested(usize::MAX);
                        return decoded_values;
                    }
                    decoded_values.push(DecodedNestedPayload {
                        encoding,
                        payload: payload.to_vec(),
                        analysis_incomplete,
                    });
                }
            }
        }
    }

    decoded_values
}

fn base64_nested_payload_has_sufficient_evidence(
    encoded_candidate: &str,
    payload: &[u8],
    analysis_incomplete: bool,
    is_lenient_candidate: bool,
) -> bool {
    // A single Base64 quartet can prefix an ordinary word. Preserve explicit
    // tokens and security-relevant candidates while dropping that weak match.
    if analysis_incomplete {
        return base64_prefix_len_for_payload(encoded_candidate, payload)
            == Some(encoded_candidate.len())
            || has_high_confidence_truncated_execution_prefix(payload)
            || protocol0_global_or_inst_prefix_has_import_reference_lines(payload);
    }
    if is_lenient_candidate {
        return has_execution_opcode(payload) || has_opaque_external_context_opcode(payload);
    }
    if encoded_candidate.len() < MIN_GENERAL_ENCODED_LITERAL_CHARS {
        return short_base64_payload_has_evidence(encoded_candidate, payload);
    }
    payload.len() >= MIN_NON_EXECUTING_BASE64_PICKLE_BYTES
        || has_execution_opcode(payload)
        || has_opaque_external_context_opcode(payload)
}

fn short_base64_payload_has_evidence(token: &str, payload: &[u8]) -> bool {
    has_execution_opcode(payload)
        || (base64_prefix_len_for_payload(token, payload) == Some(token.len())
            && (payload.len() >= MIN_NON_EXECUTING_BASE64_PICKLE_BYTES
                || has_opaque_external_context_opcode(payload)))
}

// Keep probes as slices and only copy payloads that pass the evidence checks.
fn decoded_pickle_payloads(decoded: &[u8], max_nested_pickle_bytes: usize) -> Vec<(&[u8], bool)> {
    let mut payloads = Vec::new();
    let mut search_start = 0usize;
    match pickle_payload_extent_result(decoded, max_nested_pickle_bytes) {
        Ok(Some(payload_len)) => {
            payloads.push((&decoded[..payload_len], false));
            search_start = payload_len;
            if search_start >= decoded.len() {
                return payloads;
            }
        }
        Err(error) if error.scan_incomplete_prefix => {
            payloads.push((decoded, true));
            return payloads;
        }
        Ok(None) | Err(_) => {}
    }

    if let Some(payload_len) = opaque_buffer_pickle_extent(&decoded[search_start..]) {
        let payload_end = search_start.saturating_add(payload_len);
        payloads.push((&decoded[search_start..payload_end], false));
        search_start = payload_end;
        if search_start >= decoded.len() {
            return payloads;
        }
    }

    let remaining = &decoded[search_start..];
    let remaining_is_complete = looks_like_pickle_payload(remaining, max_nested_pickle_bytes);
    if remaining.len() <= max_nested_pickle_bytes
        && !remaining_is_complete
        && (has_high_confidence_truncated_execution_prefix(remaining)
            || protocol0_dangerous_global_prefix(remaining))
    {
        payloads.push((remaining, true));
        return payloads;
    }

    for offset in nested_pickle_probe_offsets(remaining) {
        let offset = search_start.saturating_add(offset);
        let end = decoded
            .len()
            .min(offset.saturating_add(max_nested_pickle_bytes));
        let probe = &decoded[offset..end];
        let (payload_len, analysis_incomplete) =
            match pickle_payload_extent_result(probe, max_nested_pickle_bytes) {
                Ok(Some(payload_len)) => (payload_len, false),
                Err(error) if error.scan_incomplete_prefix => (probe.len(), true),
                Ok(None) | Err(_)
                    if (has_binary_pickle_prefix(probe)
                        || protocol0_global_or_inst_prefix_has_import_reference_lines(probe))
                        && (has_high_confidence_truncated_execution_prefix(probe)
                            || protocol0_dangerous_global_prefix(probe)) =>
                {
                    (probe.len(), true)
                }
                Ok(None) | Err(_) => continue,
            };
        if payloads.len() >= MAX_NESTED_PAYLOAD_PROBES {
            LiteralDeadline::charge_nested(usize::MAX);
            break;
        }
        payloads.push((&probe[..payload_len], analysis_incomplete));
        if analysis_incomplete {
            break;
        }
    }
    payloads
}

fn has_high_confidence_truncated_execution_prefix(value: &[u8]) -> bool {
    let first_is_persid = parse_opcode(value, 0, value.len())
        .is_ok_and(|opcode| opcode.name == "PERSID" && !opcode.has_invalid_persistent_id());
    first_is_persid
        || ((has_binary_pickle_prefix(value)
            || protocol0_global_or_inst_prefix_has_import_reference_lines(value))
            && has_structurally_valid_execution_prefix(value))
}

pub(crate) fn detect_oversized_encoded_pickle_prefixes(
    value: &str,
    max_nested_pickle_bytes: usize,
) -> Vec<(&'static str, usize)> {
    let stripped = value.trim();
    if stripped.len() < 16 || !encoded_literal_may_contain_pickle(stripped) {
        return Vec::new();
    }

    let mut detected = Vec::new();
    let probe_decoded_bytes = max_nested_pickle_bytes
        .saturating_add(1)
        .max(DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS);

    if base64_structural_prefix_has_pickle_prefix(stripped) {
        let max_base64_probe_chars = probe_decoded_bytes.div_ceil(3).saturating_mul(4).max(16);
        let oversized_prefix_found =
            base64_literal_candidates(stripped, max_base64_probe_chars, stripped.len()).any(
                |bounded| {
                    decode_base64_candidate(bounded.text()).is_some_and(|decoded| {
                        oversized_decoded_pickle_prefix_requires_fail_closed(
                            &decoded,
                            max_nested_pickle_bytes,
                        )
                    })
                },
            );
        if oversized_prefix_found {
            let strict_token = take_base64_literal_prefix(stripped, stripped.len());
            let payload_size = estimate_base64_decoded_size(strict_token)
                .max(estimate_lenient_base64_decoded_size(stripped));
            if payload_size > max_nested_pickle_bytes {
                detected.push(("base64", payload_size));
            }
        }
    }

    if hex_structural_prefix_has_pickle_prefix(stripped) {
        let hex_token = take_hex_literal_prefix(stripped, stripped.len());
        let max_hex_probe_chars = probe_decoded_bytes
            .saturating_mul(4)
            .max(ENCODED_LITERAL_PROBE_CHARS);
        if decode_hex_candidate(hex_token, max_hex_probe_chars, usize::MAX).is_some_and(|decoded| {
            oversized_decoded_pickle_prefix_requires_fail_closed(&decoded, max_nested_pickle_bytes)
        }) {
            detected.push((
                hex_encoding_label(hex_token),
                estimate_hex_decoded_size(hex_token),
            ));
        }
    }

    detected
}

fn oversized_decoded_pickle_prefix_requires_fail_closed(
    decoded: &[u8],
    max_nested_pickle_bytes: usize,
) -> bool {
    nested_pickle_probe_offsets(decoded).any(|offset| {
        let candidate = &decoded[offset..];
        if candidate.len() <= max_nested_pickle_bytes {
            return false;
        }
        bounded_truncated_pickle_prefix_requires_fail_closed(candidate, max_nested_pickle_bytes)
    })
}

fn looks_like_pickle_payload(value: &[u8], max_bytes: usize) -> bool {
    pickle_payload_extent(value, max_bytes).is_some()
}

fn pickle_payload_extent(value: &[u8], max_bytes: usize) -> Option<usize> {
    pickle_payload_extent_result(value, max_bytes)
        .ok()
        .flatten()
}

pub(crate) fn pickle_payload_extent_result(
    value: &[u8],
    max_bytes: usize,
) -> Result<Option<usize>, PicklePayloadExtentError> {
    if value.len() < 2 || value.len() > max_bytes || !has_pickle_prefix(value) {
        return Ok(None);
    }
    confirmed_pickle_payload_extent_result(value)
}

// Only inspect the first pickle in a probe. A parse failure ends the stream,
// but extent and truncation checks need the error to report incomplete scans.
fn first_stream(value: &[u8]) -> impl Iterator<Item = Result<ParsedOpcode, ParseError>> + '_ {
    let mut index = 0;
    let mut count = 0usize;
    std::iter::from_fn(move || {
        count += 1;
        if index >= value.len()
            || (count % TIME_CHECK_INTERVAL_OPCODES == 0 && LiteralDeadline::expired())
        {
            return None;
        }
        if LiteralDeadline::nested_limit_reached() {
            return None;
        }
        let parsed = parse_opcode(value, index, value.len());
        let cost = match &parsed {
            Ok(op) => op.next.saturating_sub(index).max(1),
            // Line operands can search the remaining suffix before failing.
            Err(_) if b"VSPILFcgpi".contains(&value[index]) => value.len() - index,
            Err(_) => 1,
        };
        if !LiteralDeadline::charge_nested(cost) {
            return None;
        }
        index = match &parsed {
            Ok(op) if op.name != "STOP" => op.next,
            _ => value.len(),
        };
        Some(parsed)
    })
}

fn confirmed_pickle_payload_extent_result(
    value: &[u8],
) -> Result<Option<usize>, PicklePayloadExtentError> {
    let mut stack_depth = 0usize;
    let mut mark_depths: Vec<usize> = Vec::new();
    let mut structured_pickle_evidence = has_binary_pickle_prefix(value);
    for parsed in first_stream(value) {
        let parsed = parsed.map_err(|error| PicklePayloadExtentError {
            scan_incomplete_prefix: structured_pickle_evidence
                && error.kind == ParseErrorKind::Protocol0LineOperandLimit,
            invalid_id_end: None,
        })?;
        // A malformed ID alone cannot establish a nested stream. Retain a recognized prefix
        // so the scanner can surface operations that run before the unpickler rejects the ID.
        if parsed.has_invalid_persistent_id() {
            return Err(PicklePayloadExtentError {
                scan_incomplete_prefix: parsed.pos > 0,
                invalid_id_end: (parsed.pos > 0).then_some(parsed.next),
            });
        }
        if !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths) {
            return Ok(None);
        }
        structured_pickle_evidence |= is_structured_nested_probe_anchor(parsed.name);
        if parsed.name == "STOP" {
            return Ok((stack_depth > 0).then_some(parsed.next));
        }
    }
    Ok(None)
}

fn is_execution_opcode(name: &str) -> bool {
    matches!(
        name,
        "INST" | "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" | "OBJ" | "BUILD" | "PERSID" | "BINPERSID"
    )
}

pub(crate) fn has_execution_opcode(value: &[u8]) -> bool {
    first_stream(value)
        .map_while(Result::ok)
        .take_while(|op| !op.has_invalid_persistent_id())
        .any(|op| {
            is_execution_opcode(op.name)
                && (op.name != "INST" || protocol0_opcode_operands_are_plausible(&op))
        })
}

fn is_buffer_opcode(op: &ParsedOpcode) -> bool {
    matches!(op.name, "NEXT_BUFFER" | "READONLY_BUFFER")
}

fn has_opaque_external_context_opcode(value: &[u8]) -> bool {
    first_stream(value)
        .map_while(Result::ok)
        .any(|op| is_buffer_opcode(&op))
}

fn opaque_buffer_pickle_extent(value: &[u8]) -> Option<usize> {
    let mut stack_depth = 0;
    let mut mark_depths = Vec::new();
    let mut saw_buffer_opcode = false;
    for parsed in first_stream(value).map_while(Result::ok) {
        if !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths) {
            return None;
        }
        saw_buffer_opcode |= is_buffer_opcode(&parsed);
        if parsed.name == "STOP" {
            return (saw_buffer_opcode && stack_depth > 0).then_some(parsed.next);
        }
    }
    None
}

fn has_structurally_valid_execution_prefix(value: &[u8]) -> bool {
    if !has_pickle_prefix(value) {
        return false;
    }
    let mut stack_depth = 0;
    let mut mark_depths = Vec::new();
    for parsed in first_stream(value).map_while(Result::ok) {
        if parsed.has_invalid_persistent_id()
            || !has_valid_import_operands(&parsed)
            || !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths)
        {
            return false;
        }
        if is_execution_opcode(parsed.name) || matches!(parsed.name, "EXT1" | "EXT2" | "EXT4") {
            return true;
        }
    }
    false
}

fn validate_pickle_stack_effect(
    opcode: &ParsedOpcode,
    stack_depth: &mut usize,
    mark_depths: &mut Vec<usize>,
) -> bool {
    // Most opcodes replace a fixed number of operands with one result.
    // Marks, stack manipulation and metadata have separate effects.
    let operands = match opcode.name {
        "MARK" => {
            mark_depths.push(*stack_depth);
            return true;
        }
        "POP" if mark_depths.last() == Some(stack_depth) => {
            mark_depths.pop();
            return true;
        }
        "POP" => {
            if *stack_depth == 0 {
                return false;
            }
            *stack_depth -= 1;
            return true;
        }
        "POP_MARK" | "APPENDS" | "SETITEMS" | "ADDITEMS" => {
            let Some(depth) = mark_depths.pop() else {
                return false;
            };
            *stack_depth = depth;
            return true;
        }
        "TUPLE" | "LIST" | "DICT" | "FROZENSET" | "OBJ" | "INST" => {
            let Some(depth) = mark_depths.pop() else {
                return false;
            };
            *stack_depth = depth;
            0
        }
        "TUPLE1" | "BINPERSID" => 1,
        "TUPLE2" | "APPEND" | "REDUCE" | "NEWOBJ" | "BUILD" | "STACK_GLOBAL" => 2,
        "TUPLE3" | "SETITEM" | "NEWOBJ_EX" => 3,
        "DUP" if *stack_depth == 0 => return false,
        "PUT" | "BINPUT" | "LONG_BINPUT" | "MEMOIZE" | "PROTO" | "FRAME" | "STOP"
        | "READONLY_BUFFER" => return true,
        _ => 0,
    };
    let Some(remaining) = stack_depth.checked_sub(operands) else {
        return false;
    };
    *stack_depth = remaining + 1;
    true
}

fn hex_encoding_label(value: &str) -> &'static str {
    if contains_escaped_hex_marker(value) {
        "escaped_hex"
    } else {
        "hex"
    }
}

pub(crate) fn has_pickle_prefix(value: &[u8]) -> bool {
    if value.len() < 2 {
        return false;
    }
    if !is_pickle_prefix_start_byte(value[0]) {
        return false;
    }
    has_binary_pickle_prefix(value)
        || protocol0_global_or_inst_prefix_has_complete_lines(value)
        || matches!(value[0], b'(' | b'd' | b'l')
        || is_protocol0_long_line_probe_opcode(value[0])
        || pickle_prefix_has_structured_opcodes(value, false)
}

fn has_nested_probe_prefix(value: &[u8]) -> bool {
    match value.first() {
        Some(b'c') => {
            return protocol0_global_prefix_is_nested_probe(value);
        }
        Some(b'd' | b'i' | b'l') => return false,
        _ => {}
    }
    has_pickle_prefix(value)
        && (!value
            .first()
            .is_some_and(|byte| is_protocol0_long_line_probe_opcode(*byte))
            || protocol0_line_prefix_has_bounded_operand(value))
}

fn protocol0_global(probe: &[u8]) -> Option<(String, String)> {
    let global = parse_opcode(probe, 0, probe.len()).ok()?;
    if global.name != "GLOBAL" || !protocol0_opcode_operands_are_plausible(&global) {
        return None;
    }
    let (module, name) = global.arg.global_parts();
    (is_protocol0_import_reference(module.as_bytes())
        && is_protocol0_import_reference(name.as_bytes()))
    .then_some((module, name))
}

fn protocol0_global_prefix_is_nested_probe(value: &[u8]) -> bool {
    let probe = &value[..value.len().min(NESTED_STRUCTURAL_PROBE_BYTES)];
    let Some((module, name)) = protocol0_global(probe) else {
        return false;
    };
    global_severity(&module, &name).is_some()
        || (value.len() <= DEFAULT_MAX_STRING_LITERAL_SCAN_CHARS
            && looks_like_pickle_payload(value, value.len()))
        || pickle_prefix_has_structured_opcodes_with_minimum_anchors(probe, false, 2)
}

fn protocol0_dangerous_global_prefix(value: &[u8]) -> bool {
    protocol0_global(&value[..value.len().min(NESTED_STRUCTURAL_PROBE_BYTES)])
        .is_some_and(|(module, name)| global_severity(&module, &name).is_some())
}

fn protocol0_line_prefix_has_bounded_operand(value: &[u8]) -> bool {
    value
        .first()
        .is_some_and(|byte| is_protocol0_long_line_probe_opcode(*byte))
        && value
            .iter()
            .skip(1)
            .take(PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES)
            .any(|byte| *byte == b'\n')
}

fn is_protocol0_long_line_probe_opcode(byte: u8) -> bool {
    matches!(byte, b'F' | b'I' | b'L' | b'P' | b'S' | b'V' | b'g' | b'p')
}

pub(crate) fn has_binary_pickle_prefix(value: &[u8]) -> bool {
    value.len() >= 2 && value[0] == 0x80 && matches!(value[1], 0..=5)
}

pub(crate) fn truncated_pickle_prefix_requires_fail_closed(value: &[u8]) -> bool {
    is_minimum_binary_pickle_prefix(value)
        || (has_binary_pickle_prefix(value) && pickle_prefix_has_structured_opcodes(value, true))
        || protocol0_global_or_inst_prefix_has_lines(value)
        || has_execution_opcode(value)
}

fn explicitly_padded_short_base64_prefix_requires_fail_closed(value: &[u8]) -> bool {
    is_minimum_binary_pickle_prefix(value)
        || (!value.is_empty() && value.iter().all(|byte| matches!(*byte, 0x97 | 0x98)))
}

pub(crate) fn bounded_truncated_pickle_prefix_requires_fail_closed(
    value: &[u8],
    max_nested_pickle_bytes: usize,
) -> bool {
    let probe_len = value
        .len()
        .min(max_nested_pickle_bytes.max(NESTED_STRUCTURAL_PROBE_BYTES));
    truncated_pickle_prefix_requires_fail_closed(&value[..probe_len])
}

fn is_minimum_binary_pickle_prefix(value: &[u8]) -> bool {
    value.len() == 2 && has_binary_pickle_prefix(value)
}

// A partial name is useful for truncation checks. Other callers require both fields.
fn protocol0_global_fields(value: &[u8]) -> Option<(&[u8], &[u8])> {
    let [b'c' | b'i', rest @ ..] = value else {
        return None;
    };
    let mut fields = rest.splitn(3, |&byte| byte == b'\n');
    Some((fields.next()?, fields.next().unwrap_or_default()))
}

pub(crate) fn protocol0_global_or_inst_prefix_has_import_reference_lines(value: &[u8]) -> bool {
    protocol0_global_fields(value).is_some_and(|(module, name)| {
        is_protocol0_import_reference(module) && is_protocol0_import_reference(name)
    })
}

fn pickle_prefix_has_structured_opcodes(value: &[u8], allow_truncated: bool) -> bool {
    pickle_prefix_has_structured_opcodes_with_minimum_anchors(value, allow_truncated, 1)
}

fn pickle_prefix_has_structured_opcodes_with_minimum_anchors(
    value: &[u8],
    allow_truncated: bool,
    minimum_incomplete_anchors: usize,
) -> bool {
    let mut stack_depth = 0;
    let mut mark_depths = Vec::new();
    let mut parsed_count = 0;
    let mut probe_anchor_count = 0;
    for parsed in first_stream(value).take(4) {
        let parsed = match parsed {
            Ok(parsed) => parsed,
            Err(error) => {
                if allow_truncated {
                    // Operand errors carry an offset; an unknown opcode does not.
                    return parsed_count > 0 && error.report_index.is_some();
                }
                return probe_anchor_count >= minimum_incomplete_anchors && parsed_count >= 2;
            }
        };
        if !has_valid_import_operands(&parsed) {
            return false;
        }
        if !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths) {
            return false;
        }
        probe_anchor_count += usize::from(is_structured_nested_probe_anchor(parsed.name));
        parsed_count += 1;
        if parsed.name == "STOP" {
            return stack_depth > 0 && (allow_truncated || probe_anchor_count > 0);
        }
    }
    parsed_count >= 2
        && stack_depth > 0
        && (allow_truncated || probe_anchor_count >= minimum_incomplete_anchors)
}

fn is_structured_nested_probe_anchor(name: &str) -> bool {
    is_execution_opcode(name)
        || matches!(name, "GLOBAL" | "STACK_GLOBAL" | "EXT1" | "EXT2" | "EXT4")
}

fn is_pickle_prefix_start_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')'
            | b'B'
            | b'C'
            | b'F'
            | b'G'
            | b'I'
            | b'J'
            | b'K'
            | b'L'
            | b'M'
            | b'N'
            | b'P'
            | b'S'
            | b'T'
            | b'U'
            | b'V'
            | b'X'
            | b']'
            | b'c'
            | b'd'
            | b'i'
            | b'l'
            | b'}'
            | 0x80..=0x98
    )
}

fn protocol0_global_or_inst_prefix_has_lines(value: &[u8]) -> bool {
    protocol0_global_fields(value).is_some_and(|(module, name)| {
        is_protocol0_global_operand(module)
            && (name.is_empty() || is_protocol0_global_operand(name))
    })
}

fn protocol0_global_or_inst_prefix_has_complete_lines(value: &[u8]) -> bool {
    protocol0_global_fields(value).is_some_and(|(module, name)| {
        is_protocol0_global_operand(module) && is_protocol0_global_operand(name)
    })
}

fn protocol0_opcode_operands_are_plausible(opcode: &ParsedOpcode) -> bool {
    let (module, name) = opcode.arg.global_parts();
    is_protocol0_global_operand(module.as_bytes()) && is_protocol0_global_operand(name.as_bytes())
}

fn has_valid_import_operands(opcode: &ParsedOpcode) -> bool {
    if !matches!(opcode.name, "GLOBAL" | "INST") {
        return true;
    }
    let (module, name) = opcode.arg.global_parts();
    is_protocol0_import_reference(module.as_bytes())
        && is_protocol0_import_reference(name.as_bytes())
}

fn is_protocol0_global_operand(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .iter()
            .all(|byte| matches!(*byte, b'\t' | b' '..=b'~'))
}

fn is_protocol0_import_reference(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.split(|byte| *byte == b'.').all(|component| {
            component
                .first()
                .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && component
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        })
}

pub(crate) fn nested_pickle_probe_offsets(value: &[u8]) -> impl Iterator<Item = usize> + '_ {
    // Poll before prefix and Unicode filtering: rejected probes can each
    // parse the entire suffix without ever consuming a probe budget.
    (0..value.len().saturating_sub(1))
        .take_while(|index| index % TIME_CHECK_INTERVAL_OFFSETS != 0 || !LiteralDeadline::expired())
        .filter(|&index| has_nested_probe_prefix(&value[index..]))
        .take_while(|_| !LiteralDeadline::nested_limit_reached() && !LiteralDeadline::expired())
}

pub(crate) fn is_unicode_nested_probe(value: &[u8], max_bytes: usize) -> bool {
    let probe = &value[..value.len().min(max_bytes)];
    pickle_payload_extent_result(probe, max_bytes).map_or_else(
        |error| error.scan_incomplete_prefix,
        |extent| extent.is_some(),
    ) || (has_execution_opcode(probe)
        && (has_binary_pickle_prefix(probe)
            || protocol0_global_or_inst_prefix_has_import_reference_lines(probe)))
        || (value.len() > max_bytes
            && bounded_truncated_pickle_prefix_requires_fail_closed(value, max_bytes))
}

#[cfg(test)]
pub(crate) fn encoded_nested_literal_probe_windows(
    value: &str,
    max_window_chars: usize,
) -> Vec<String> {
    encoded_nested_literal_probe_windows_with_limit(value, max_window_chars)
        .windows
        .into_iter()
        .map(|window| window.value)
        .collect()
}

pub(crate) fn encoded_nested_literal_probe_windows_with_limit(
    value: &str,
    max_window_chars: usize,
) -> EncodedNestedProbeWindows {
    let value = value.trim();
    let mut windows = Vec::new();
    let prefix_has_base64_pickle = base64_prefix_has_pickle_prefix(value);
    let prefix_has_hex_pickle = !prefix_has_base64_pickle && hex_prefix_has_pickle_prefix(value);
    let mut prefix_consumes_literal = false;
    if prefix_has_base64_pickle || prefix_has_hex_pickle {
        push_unique_window(&mut windows, take_chars(value, max_window_chars));
        prefix_consumes_literal = encoded_probe_prefix_consumes_literal(
            value,
            prefix_has_base64_pickle,
            prefix_has_hex_pickle,
            MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES,
            max_window_chars,
        );
    }
    if !prefix_consumes_literal {
        let suffix_probe = take_last_chars(value, ENCODED_LITERAL_PROBE_CHARS);
        if encoded_prefix_has_pickle_prefix(&suffix_probe) {
            push_unique_window(&mut windows, take_last_chars(value, max_window_chars));
        }
    }
    if prefix_consumes_literal {
        return EncodedNestedProbeWindows {
            windows,
            limit_exceeded_encoding: None,
        };
    }

    let prefix_is_complete_long_protocol0 = encoded_base64_first_byte(value.as_bytes())
        .is_some_and(is_protocol0_long_line_probe_opcode)
        && base64_protocol0_line_has_terminator(value, 0, 0)
        && base64_prefix_has_complete_protocol0_line(value, value.len());
    let confirmed_spans = if value
        .as_bytes()
        .first()
        .is_none_or(|byte| base64_value(*byte).is_none())
        || prefix_has_base64_pickle
        || prefix_is_complete_long_protocol0
    {
        confirmed_base64_pickle_spans(value.as_bytes(), max_window_chars)
    } else {
        Vec::new()
    };
    for (start, end) in confirmed_spans.iter().copied() {
        push_unique_window(&mut windows, value[start..end].to_string());
    }
    let mut limit_exceeded_encoding =
        (confirmed_spans.len() >= MAX_NESTED_PAYLOAD_PROBES).then_some("base64");

    let leading_base64_prefix = take_base64_literal_prefix(value, value.len());
    let leading_prefix_is_exact_pickle = (prefix_has_base64_pickle
        || prefix_is_complete_long_protocol0)
        && decode_possible_encoded_pickle(leading_base64_prefix, max_window_chars)
            .iter()
            .any(|decoded| {
                base64_prefix_len_for_payload(leading_base64_prefix, &decoded.payload)
                    == Some(leading_base64_prefix.len())
            });
    let padded_prefix_end =
        if leading_base64_prefix.ends_with('=') && leading_prefix_is_exact_pickle {
            leading_base64_prefix.len()
        } else {
            0
        };
    let long_line_windows =
        embedded_long_protocol0_base64_probe_windows(&value[padded_prefix_end..], max_window_chars);
    for candidate in long_line_windows.windows.into_iter().rev() {
        if windows.iter().any(|window| window.value == candidate.value) {
            continue;
        }
        if windows.len() >= MAX_NESTED_PAYLOAD_PROBES {
            limit_exceeded_encoding = Some("base64");
            break;
        }
        windows.insert(0, candidate);
    }
    limit_exceeded_encoding = long_line_windows
        .limit_exceeded_encoding
        .or(limit_exceeded_encoding);
    let mid_scan_len = value.len().min(MAX_ENCODED_LITERAL_MID_SCAN_BYTES);
    for index in padded_prefix_end..mid_scan_len {
        if index % TIME_CHECK_INTERVAL_OFFSETS == 0 && LiteralDeadline::expired() {
            break;
        }
        if !value.is_char_boundary(index) {
            continue;
        }
        if confirmed_spans.len() < MAX_NESTED_PAYLOAD_PROBES
            && confirmed_spans
                .iter()
                .any(|(start, end)| *start <= index && index < *end)
        {
            continue;
        }
        if let Some(encoding) = encoded_pickle_prefix_probe_limit_kind_at(value, index) {
            let suffix = &value[index..];
            let normalized = if encoding == "base64" {
                normalize_base64_literal(suffix, max_window_chars, suffix.len())
            } else {
                normalize_hex_literal(suffix, max_window_chars, suffix.len())
            };
            push_unique_window(&mut windows, normalized);
            break;
        }
        let Some(candidate_encoding) = encoded_pickle_kind_at(value, index) else {
            continue;
        };
        if windows.len() >= MAX_NESTED_PAYLOAD_PROBES {
            limit_exceeded_encoding = Some(candidate_encoding);
            break;
        }
        push_unique_window(
            &mut windows,
            take_bytes_str(&value[index..], max_window_chars),
        );
    }

    EncodedNestedProbeWindows {
        windows,
        limit_exceeded_encoding,
    }
}

pub(crate) fn encoded_nested_literal_probe_coverage_incomplete(
    value: &str,
    max_window_chars: usize,
    max_nested_pickle_bytes: usize,
) -> bool {
    if value.len() <= MAX_ENCODED_LITERAL_MID_SCAN_BYTES {
        return false;
    }

    let stripped = value.trim();
    let prefix_has_base64_pickle =
        base64_prefix_has_pickle_prefix_with_limit(stripped, stripped.len());
    let prefix_has_hex_pickle = !prefix_has_base64_pickle
        && hex_prefix_has_pickle_prefix_with_limit(stripped, stripped.len());
    !encoded_probe_prefix_consumes_literal(
        stripped,
        prefix_has_base64_pickle,
        prefix_has_hex_pickle,
        max_nested_pickle_bytes.div_ceil(3) * 4,
        max_window_chars,
    )
}

pub(crate) fn encoded_literal_may_contain_pickle(value: &str) -> bool {
    let stripped = value.trim();
    if stripped.len() < MIN_BASE64_LITERAL_CHARS {
        return false;
    }
    if stripped.len() < MIN_GENERAL_ENCODED_LITERAL_CHARS {
        return (0..stripped.len()).any(|index| {
            if !stripped.is_char_boundary(index) {
                return false;
            }
            let suffix = &stripped[index..];
            starts_base64_token_at(stripped, index)
                && short_base64_literal_has_security_evidence(suffix)
        });
    }
    if wrapped_encoded_literal_candidates(stripped)
        .iter()
        .any(|candidate| encoded_structural_prefix_has_pickle_prefix(candidate))
    {
        return true;
    }
    if encoded_structural_prefix_has_pickle_prefix(stripped) {
        return true;
    }
    let leading_base64_token = take_base64_literal_prefix(stripped, stripped.len());
    if leading_base64_token.len() == stripped.len()
        && encoded_base64_first_byte(stripped.as_bytes())
            .is_some_and(is_protocol0_long_line_probe_opcode)
        && !base64_protocol0_line_has_terminator(stripped, 0, 0)
    {
        return false;
    }

    let suffix_probe = take_last_chars(stripped, ENCODED_LITERAL_PROBE_CHARS);
    if encoded_prefix_has_pickle_prefix(&suffix_probe) {
        return true;
    }
    let long_line_windows =
        embedded_long_protocol0_base64_probe_windows(stripped, LONG_PROTOCOL0_LINE_PROBE_CHARS);
    if !long_line_windows.windows.is_empty() || long_line_windows.limit_exceeded_encoding.is_some()
    {
        return true;
    }

    for index in 0..stripped.len() {
        if index % TIME_CHECK_INTERVAL_OFFSETS == 0 && LiteralDeadline::expired() {
            break;
        }
        if stripped.is_char_boundary(index)
            && (starts_encoded_pickle_at(stripped, index)
                || encoded_pickle_prefix_probe_limit_kind_at(stripped, index).is_some())
        {
            return true;
        }
    }
    false
}

fn embedded_long_protocol0_base64_probe_windows(
    value: &str,
    max_window_chars: usize,
) -> EncodedNestedProbeWindows {
    let tail_compact_chars = max_window_chars
        .max(LONG_PROTOCOL0_LINE_PROBE_CHARS)
        .saturating_add(ENCODED_LITERAL_PROBE_CHARS);
    let max_compact_chars = MAX_ENCODED_LITERAL_MID_SCAN_BYTES.saturating_add(tail_compact_chars);
    let mut compact = String::with_capacity(value.len().min(max_compact_chars));
    let mut raw_positions = Vec::with_capacity(value.len().min(max_compact_chars));
    let mut compact_chars_at_mid_scan = None;
    for (raw_index, byte) in value.bytes().enumerate() {
        if raw_index % TIME_CHECK_INTERVAL_OFFSETS == 0 && LiteralDeadline::expired() {
            break;
        }
        if raw_index >= MAX_ENCODED_LITERAL_MID_SCAN_BYTES {
            let compact_chars_at_mid_scan = *compact_chars_at_mid_scan.get_or_insert(compact.len());
            if compact.len().saturating_sub(compact_chars_at_mid_scan) >= tail_compact_chars {
                break;
            }
        }
        if base64_value(byte).is_some() {
            compact.push(char::from(byte));
            raw_positions.push(raw_index);
        }
    }

    let mut windows = Vec::new();
    for alignment in 0..4usize {
        if compact.len().saturating_sub(alignment) < LONG_PROTOCOL0_LINE_PROBE_CHARS {
            continue;
        }
        let mut probe_end = compact.len();
        if (probe_end - alignment) % 4 == 1 {
            probe_end -= 1;
        }
        let Some(decoded) = decode_base64_candidate(&compact[alignment..probe_end]) else {
            continue;
        };

        let contextual_starts = decoded
            .iter()
            .enumerate()
            .filter_map(|(index, byte)| is_pickle_prefix_start_byte(*byte).then_some(index))
            .take(MAX_NESTED_PAYLOAD_PROBES + 1)
            .collect::<Vec<_>>();
        let mut contextual_steps = 0usize;
        let mut decoded_index = 0usize;
        while decoded_index.saturating_add(LONG_PROTOCOL0_LINE_PROBE_BYTES) <= decoded.len() {
            if !decoded
                .get(decoded_index)
                .is_some_and(|byte| is_protocol0_long_line_probe_opcode(*byte))
            {
                decoded_index += 1;
                continue;
            }

            let encoded_start = alignment + (decoded_index / 3) * 4;
            let decoded_prefix_skip = decoded_index % 3;
            let Some(line_end_offset) = decoded[decoded_index + 1..]
                .iter()
                .position(|byte| *byte == b'\n')
            else {
                let Some(raw_start) = raw_positions.get(encoded_start).copied() else {
                    break;
                };
                if base64_protocol0_line_has_terminator(value, raw_start, decoded_prefix_skip) {
                    return EncodedNestedProbeWindows {
                        windows,
                        limit_exceeded_encoding: Some("base64"),
                    };
                }
                // An unterminated line consumes the remainder of the decoded value, so
                // later bytes cannot be interpreted as pickle opcodes.
                break;
            };
            let long_operand_prefix_bytes = LONG_PROTOCOL0_LINE_PROBE_BYTES - 1;
            if line_end_offset < long_operand_prefix_bytes {
                decoded_index = decoded_index
                    .saturating_add(line_end_offset)
                    .saturating_add(2);
                continue;
            }
            let newline_offset = line_end_offset - long_operand_prefix_bytes;

            let candidate_start = if matches!(decoded[decoded_index], b'g' | b'p') {
                match contextual_protocol0_line_candidate_start(
                    &decoded,
                    decoded_index,
                    &contextual_starts,
                    &mut contextual_steps,
                ) {
                    Ok(Some(start)) => start,
                    Ok(None) => {
                        decoded_index += 1;
                        continue;
                    }
                    Err(()) => {
                        return EncodedNestedProbeWindows {
                            windows,
                            limit_exceeded_encoding: Some("base64"),
                        };
                    }
                }
            } else {
                decoded_index
            };
            let candidate_encoded_start = alignment + (candidate_start / 3) * 4;
            let starts_within_mid_scan = raw_positions
                .get(candidate_encoded_start)
                .is_some_and(|raw_index| *raw_index < MAX_ENCODED_LITERAL_MID_SCAN_BYTES);
            let probe = &decoded[candidate_start..];
            let extent = if candidate_start == decoded_index {
                pickle_payload_extent_result(probe, probe.len())
            } else {
                confirmed_pickle_payload_extent_result(probe)
            };
            if extent.map_or_else(
                |error| error.scan_incomplete_prefix,
                |length| length.is_some(),
            ) {
                if !starts_within_mid_scan {
                    return EncodedNestedProbeWindows {
                        windows,
                        limit_exceeded_encoding: Some("base64"),
                    };
                }
                let (candidate, synthetic_prefix_bytes) = if candidate_start == decoded_index {
                    (
                        encode_base64_with_prefix_limit(&[], probe, max_window_chars),
                        0,
                    )
                } else {
                    (
                        encode_base64_with_prefix_limit(
                            b"\x80\x04",
                            probe,
                            max_window_chars.saturating_add(4),
                        ),
                        2,
                    )
                };
                if !candidate.is_empty() && !windows.iter().any(|window| window.value == candidate)
                {
                    if windows.len() >= MAX_NESTED_PAYLOAD_PROBES {
                        return EncodedNestedProbeWindows {
                            windows,
                            limit_exceeded_encoding: Some("base64"),
                        };
                    }
                    windows.push(EncodedNestedProbeWindow {
                        value: candidate,
                        synthetic_prefix_bytes,
                    });
                }
            }
            decoded_index = decoded_index
                .saturating_add(LONG_PROTOCOL0_LINE_PROBE_BYTES)
                .saturating_add(newline_offset)
                .saturating_add(1);
        }
    }

    EncodedNestedProbeWindows {
        windows,
        limit_exceeded_encoding: None,
    }
}

fn contextual_protocol0_line_candidate_start(
    decoded: &[u8],
    line_index: usize,
    candidate_starts: &[usize],
    steps: &mut usize,
) -> Result<Option<usize>, ()> {
    let mut candidate_count = 0usize;
    for start in candidate_starts
        .iter()
        .copied()
        .take_while(|start| *start < line_index)
    {
        candidate_count += 1;
        *steps = steps.saturating_add(1);
        if candidate_count > MAX_NESTED_PAYLOAD_PROBES
            || *steps > MAX_CONTEXTUAL_PROTOCOL0_LINE_STEPS
        {
            return Err(());
        }
        if pickle_prefix_reaches_protocol0_line(decoded, start, line_index, steps)? {
            return Ok(Some(start));
        }
    }
    Ok(None)
}

fn pickle_prefix_reaches_protocol0_line(
    value: &[u8],
    start: usize,
    line_index: usize,
    steps: &mut usize,
) -> Result<bool, ()> {
    let mut index = start;
    let mut stack_depth = 0usize;
    let mut mark_depths = Vec::new();
    let mut parsed_count = 0usize;
    let mut saw_memo_write = false;
    while index < line_index {
        *steps = steps.saturating_add(1);
        if *steps > MAX_CONTEXTUAL_PROTOCOL0_LINE_STEPS {
            return Err(());
        }
        let Ok(parsed) = parse_opcode(value, index, line_index) else {
            return Ok(false);
        };
        if parsed.next > line_index
            || !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths)
        {
            return Ok(false);
        }
        saw_memo_write |= matches!(parsed.name, "PUT" | "BINPUT" | "LONG_BINPUT" | "MEMOIZE");
        parsed_count += 1;
        index = parsed.next;
    }
    if index != line_index || parsed_count == 0 {
        return Ok(false);
    }
    Ok(match value.get(line_index) {
        Some(b'p') => stack_depth > 0,
        Some(b'g') => saw_memo_write,
        _ => false,
    })
}

fn base64_protocol0_line_has_terminator(
    value: &str,
    raw_start: usize,
    decoded_prefix_skip: usize,
) -> bool {
    let Some(raw_candidate) = value.as_bytes().get(raw_start..) else {
        return false;
    };
    let mut quartet = [0u8; 4];
    let mut quartet_len = 0usize;
    let mut decoded_index = 0usize;

    let mut is_terminator = |byte: u8| {
        let result = decoded_index
            >= LONG_PROTOCOL0_LINE_PROBE_BYTES.saturating_add(decoded_prefix_skip)
            && byte == b'\n';
        decoded_index = decoded_index.saturating_add(1);
        result
    };

    for byte in raw_candidate {
        let Some(value) = base64_value(*byte) else {
            continue;
        };
        quartet[quartet_len] = value;
        quartet_len += 1;
        if quartet_len < quartet.len() {
            continue;
        }

        for decoded in [
            (quartet[0] << 2) | (quartet[1] >> 4),
            (quartet[1] << 4) | (quartet[2] >> 2),
            (quartet[2] << 6) | quartet[3],
        ] {
            if is_terminator(decoded) {
                return true;
            }
        }
        quartet_len = 0;
    }

    if quartet_len >= 2 && is_terminator((quartet[0] << 2) | (quartet[1] >> 4)) {
        return true;
    }
    quartet_len >= 3 && is_terminator((quartet[1] << 4) | (quartet[2] >> 2))
}

pub(crate) fn encoded_pickle_consumes_literal(value: &str) -> bool {
    let stripped = value.trim();
    let prefix_has_base64_pickle = base64_structural_prefix_has_pickle_prefix(stripped);
    let prefix_has_hex_pickle =
        !prefix_has_base64_pickle && hex_structural_prefix_has_pickle_prefix(stripped);
    encoded_prefix_consumes_literal(stripped, prefix_has_base64_pickle, prefix_has_hex_pickle)
}

fn starts_encoded_pickle_at(value: &str, index: usize) -> bool {
    encoded_pickle_kind_at(value, index).is_some()
}

fn encoded_pickle_kind_at(value: &str, index: usize) -> Option<&'static str> {
    let suffix = &value[index..];
    let suffix_bytes = suffix.as_bytes();
    let starts_base64_pickle =
        encoded_base64_first_byte(suffix_bytes).is_some_and(is_pickle_prefix_start_byte);
    let starts_hex_pickle =
        encoded_hex_first_byte(suffix_bytes).is_some_and(is_pickle_prefix_start_byte);
    if !starts_base64_pickle && !starts_hex_pickle {
        return None;
    }

    let probe = take_bytes_str_slice(suffix, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
    let starts_base64_token = starts_base64_token_at(value, index);
    if !starts_base64_token && follows_terminal_base64_padding(value, index) {
        return None;
    }
    let base64_token = take_base64_literal_prefix(suffix, MIN_GENERAL_ENCODED_LITERAL_CHARS);
    let base64_data_len = base64_token.trim_end_matches('=').len();
    if base64_data_len < MIN_GENERAL_ENCODED_LITERAL_CHARS
        && index > 0
        && follows_terminal_base64_padding(value, index)
    {
        return None;
    }
    let is_short_base64_candidate = base64_data_len < MIN_GENERAL_ENCODED_LITERAL_CHARS
        && (!starts_base64_token
            || normalize_base64_literal(probe, MIN_GENERAL_ENCODED_LITERAL_CHARS, probe.len())
                .len()
                < MIN_GENERAL_ENCODED_LITERAL_CHARS);
    let base64_has_pickle_prefix = if is_short_base64_candidate {
        (starts_base64_token
            || base64_token.ends_with('=')
            || short_base64_literal_has_complete_payload(probe))
            && short_base64_literal_has_security_evidence(probe)
    } else if starts_base64_token {
        base64_prefix_has_pickle_prefix(probe)
    } else {
        base64_prefix_has_nested_probe_prefix(probe, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)
    };
    if starts_base64_pickle && base64_has_pickle_prefix {
        return Some("base64");
    }
    if starts_hex_pickle && hex_prefix_has_pickle_prefix(probe) {
        return Some("hex");
    }
    None
}

fn encoded_pickle_prefix_probe_limit_kind_at(value: &str, index: usize) -> Option<&'static str> {
    let suffix = &value[index..];
    if suffix.len() <= MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES {
        return None;
    }

    let suffix_bytes = suffix.as_bytes();
    let base64_first_byte = encoded_base64_first_byte_unbounded(suffix_bytes);
    let starts_base64_pickle = base64_first_byte.is_some_and(is_pickle_prefix_start_byte);
    let starts_hex_pickle =
        encoded_hex_first_byte(suffix_bytes).is_some_and(is_pickle_prefix_start_byte);
    if !starts_base64_pickle && !starts_hex_pickle {
        return None;
    }

    let probe = take_bytes_str_slice(suffix, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
    let starts_base64_token = starts_base64_token_at(value, index);
    let base64_after_padding =
        !starts_base64_token && follows_terminal_base64_padding(value, index);
    let probe_has_base64_pickle = if base64_after_padding {
        false
    } else if starts_base64_token {
        base64_prefix_has_pickle_prefix(probe)
    } else {
        base64_prefix_has_nested_probe_prefix(probe, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)
    };
    if starts_base64_pickle && !base64_after_padding && !probe_has_base64_pickle {
        let suffix_has_base64_pickle = if starts_base64_token {
            base64_prefix_has_pickle_prefix_with_limit(suffix, suffix.len())
        } else {
            base64_prefix_has_nested_probe_prefix(suffix, suffix.len())
        };
        if suffix_has_base64_pickle {
            return Some("base64");
        }
    }

    if starts_hex_pickle
        && !hex_prefix_has_pickle_prefix(probe)
        && hex_prefix_has_pickle_prefix_with_limit(suffix, suffix.len())
    {
        return Some(hex_encoding_label(suffix));
    }
    None
}

fn encoded_prefix_has_pickle_prefix(value: &str) -> bool {
    base64_prefix_has_pickle_prefix(value) || hex_prefix_has_pickle_prefix(value)
}

fn encoded_structural_prefix_has_pickle_prefix(value: &str) -> bool {
    base64_structural_prefix_has_pickle_prefix(value)
        || hex_structural_prefix_has_pickle_prefix(value)
}

fn encoded_prefix_consumes_literal(
    value: &str,
    prefix_has_base64_pickle: bool,
    prefix_has_hex_pickle: bool,
) -> bool {
    (prefix_has_base64_pickle
        && take_base64_literal_prefix(value, value.len()).len() == value.len()
        && base64_candidate_unpadded(value).is_some())
        || (prefix_has_hex_pickle
            && take_hex_literal_prefix(value, value.len()).len() == value.len())
}

fn encoded_probe_prefix_consumes_literal(
    value: &str,
    prefix_has_base64_pickle: bool,
    prefix_has_hex_pickle: bool,
    max_encoded_chars: usize,
    max_window_chars: usize,
) -> bool {
    let prefix_may_be_long_protocol0_line = encoded_base64_first_byte_unbounded(value.as_bytes())
        .is_some_and(is_protocol0_long_line_probe_opcode);
    encoded_prefix_consumes_literal(value, prefix_has_base64_pickle, prefix_has_hex_pickle)
        || ((prefix_has_base64_pickle || prefix_may_be_long_protocol0_line)
            && lenient_base64_decodes_to_single_pickle(value, max_encoded_chars, max_window_chars))
}

fn lenient_base64_decodes_to_single_pickle(
    value: &str,
    max_encoded_chars: usize,
    max_input_bytes: usize,
) -> bool {
    if value.len() > max_input_bytes || !is_lenient_base64_candidate(value) {
        return false;
    }
    let normalized =
        normalize_base64_literal(value, max_encoded_chars.saturating_add(1), value.len());
    if normalized.len() > max_encoded_chars {
        return false;
    }
    decode_base64_candidate(&normalized).is_some_and(|decoded| {
        pickle_payload_extent(&decoded, decoded.len()) == Some(decoded.len())
    })
}

fn encoded_literal_candidates(stripped: &str) -> Vec<String> {
    let mut candidates = vec![stripped.to_string()];
    for candidate in wrapped_encoded_literal_candidates(stripped) {
        if !candidates.iter().any(|existing| existing == &candidate) {
            candidates.push(candidate);
        }
    }
    candidates
}

fn wrapped_encoded_literal_candidates(value: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    let mut current = String::new();
    for line in value.lines() {
        let line_body = line
            .trim_start()
            .strip_prefix('#')
            .map(str::trim_start)
            .unwrap_or_else(|| line.trim_start());
        let compact = line_body
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect::<String>();
        if compact.is_empty() {
            continue;
        }
        let starts_encoded = encoded_prefix_has_pickle_prefix(&compact);
        let continues_encoded =
            !current.is_empty() && compact.len() >= 8 && uses_base64_alphabet(&compact);
        if starts_encoded || continues_encoded {
            current.push_str(&compact);
            continue;
        }
        push_current_encoded_candidate(&mut candidates, &mut current);
    }
    push_current_encoded_candidate(&mut candidates, &mut current);
    candidates
}

fn push_current_encoded_candidate(candidates: &mut Vec<String>, current: &mut String) {
    if current.len() >= 16 {
        candidates.push(std::mem::take(current));
    } else {
        current.clear();
    }
}

fn push_unique_window(windows: &mut Vec<EncodedNestedProbeWindow>, candidate: String) {
    if candidate.is_empty() || windows.iter().any(|window| window.value == candidate) {
        return;
    }
    windows.push(EncodedNestedProbeWindow {
        value: candidate,
        synthetic_prefix_bytes: 0,
    });
}

pub(crate) fn encoded_nested_window_char_limit(
    value: &str,
    max_nested_pickle_bytes: usize,
) -> usize {
    let probe = encoded_literal_probe(value);
    let encoded_chars = if contains_escaped_hex_marker(&probe) {
        max_nested_pickle_bytes.saturating_mul(4)
    } else if !probe.is_empty() && probe.as_bytes().iter().all(u8::is_ascii_hexdigit) {
        max_nested_pickle_bytes.saturating_mul(2)
    } else if uses_base64_alphabet(&probe) {
        max_nested_pickle_bytes.div_ceil(3).saturating_mul(4)
    } else {
        // Mixed content needs the largest possible window.
        max_nested_pickle_bytes.saturating_mul(4)
    };
    MAX_ENCODED_LITERAL_MID_SCAN_BYTES
        .saturating_add(encoded_chars.max(ENCODED_LITERAL_PROBE_CHARS))
}

fn encoded_literal_probe(value: &str) -> String {
    let text = value.trim();
    let Some((start, _)) = text.char_indices().nth(ENCODED_LITERAL_PROBE_CHARS) else {
        return text.to_owned();
    };
    // Inspect only the two edges, even when the middle contains non-ASCII text.
    let Some((end, _)) = text[start..]
        .char_indices()
        .nth_back(ENCODED_LITERAL_PROBE_CHARS - 1)
    else {
        return text.to_owned();
    };
    format!("{}{}", &text[..start], &text[start + end..])
}

fn uses_base64_alphabet(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte == b'=' || base64_value(byte).is_some())
}

// Ignore noise and padding between complete groups. Only whole-literal
// validation needs to reject additional data following terminal padding.
fn lenient_base64_span(value: &str) -> (usize, &str) {
    let mut count = 0;
    for (index, byte) in value.bytes().enumerate() {
        if byte == b'=' && count % 4 != 0 {
            return (count, &value[index..]);
        }
        if base64_value(byte).is_some() {
            count += 1;
        }
    }
    (count, "")
}

fn is_lenient_base64_candidate(value: &str) -> bool {
    let (count, tail) = lenient_base64_span(value);
    count > 0 && count % 4 != 1 && tail.bytes().all(|byte| base64_value(byte).is_none())
}

fn is_unpadded_base64(value: &[u8]) -> bool {
    !value.is_empty()
        && value.len() % 4 != 1
        && value.iter().all(|&byte| base64_value(byte).is_some())
}

fn base64_candidate_unpadded(value: &str) -> Option<&str> {
    let unpadded = value.trim_end_matches('=');
    is_unpadded_base64(unpadded.as_bytes()).then_some(unpadded)
}

pub(crate) fn is_strict_base64_literal(value: &[u8]) -> bool {
    let Some(start) = value.iter().position(|&byte| byte == b'=') else {
        return is_unpadded_base64(value);
    };
    let (unpadded, padding) = value.split_at(start);
    value.len() % 4 == 0
        && padding.len() <= 2
        && padding.iter().all(|&byte| byte == b'=')
        && is_unpadded_base64(unpadded)
}

fn has_raw_persistent_id_prefix(value: &[u8], last_q: usize) -> bool {
    let mut index = 0usize;
    let mut stack_depth = 0usize;
    let mut mark_depths = Vec::new();
    for _ in 0..MAX_NESTED_PAYLOAD_PROBES {
        if index > last_q {
            return false;
        }
        // Strict Base64 cannot contain the newline required by protocol-0 line operands.
        // Reject these opcodes before parse_opcode performs a linear terminator search.
        if matches!(
            value[index],
            b'F' | b'I' | b'L' | b'P' | b'S' | b'V' | b'g' | b'p' | b'c' | b'i'
        ) {
            return false;
        }
        let parsed = match parse_opcode(value, index, value.len()) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        if !validate_pickle_stack_effect(&parsed, &mut stack_depth, &mut mark_depths) {
            return false;
        }
        match parsed.name {
            "PERSID" | "BINPERSID" => return true,
            "INST" | "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" | "OBJ" | "BUILD" => return false,
            _ => {}
        }
        index = parsed.next;
        if parsed.name == "STOP" {
            return false;
        }
    }
    // After the opcode budget, only a Q beyond the parsed operands can still be a PID.
    index <= last_q
}

// Call only for strict Base64. It has no newlines, so only BINPERSID (Q) is possible.
fn raw_persistent_id_offsets(value: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let last_q = value.iter().rposition(|&byte| byte == b'Q');
    last_q.into_iter().flat_map(move |last_q| {
        (0..=last_q)
            .take_while(|index| {
                index % TIME_CHECK_INTERVAL_OFFSETS != 0 || !LiteralDeadline::expired()
            })
            .filter(move |&offset| {
                is_pickle_prefix_start_byte(value[offset])
                    && has_raw_persistent_id_prefix(&value[offset..], last_q - offset)
            })
    })
}

pub(crate) fn strict_base64_execution_probe(value: &[u8], found_encoded: bool) -> Option<usize> {
    debug_assert!(is_strict_base64_literal(value));
    let text = std::str::from_utf8(value).ok()?;
    if !found_encoded && !strict_base64_has_encoded_pickle_candidate(text) {
        return None;
    }
    let mut first = None;
    for (count, offset) in raw_persistent_id_offsets(value).enumerate() {
        if count == MAX_NESTED_PAYLOAD_PROBES {
            return first;
        }
        if offset <= 16 || encoded_pickle_consumes_literal(&text[..offset]) {
            return Some(offset);
        }
        first.get_or_insert(offset);
    }
    None
}

fn strict_base64_has_encoded_pickle_candidate(text: &str) -> bool {
    if text.len() > NESTED_STRUCTURAL_PROBE_BYTES {
        if encoded_base64_first_byte(text.as_bytes())
            .is_some_and(is_protocol0_long_line_probe_opcode)
            && !base64_protocol0_line_has_terminator(text, 0, 0)
        {
            return false;
        }
        return encoded_literal_may_contain_pickle(text);
    }
    if raw_persistent_id_offsets(text.as_bytes()).next() == Some(0) {
        return true;
    }
    if encoded_literal_may_contain_pickle(text) {
        return true;
    }
    (0..text.len()).any(|index| {
        let suffix = &text[index..];
        encoded_pickle_kind_at(text, index).is_some()
            || (encoded_base64_first_byte(suffix.as_bytes())
                .is_some_and(is_protocol0_long_line_probe_opcode)
                && base64_prefix_has_complete_protocol0_line(suffix, suffix.len()))
    })
}

fn base64_prefix_len_for_payload(value: &str, payload: &[u8]) -> Option<usize> {
    let padded_len = payload.len().div_ceil(3).checked_mul(4)?;
    let padding = (3 - payload.len() % 3) % 3;
    let unpadded_len = padded_len - padding;
    for candidate_len in [padded_len, unpadded_len] {
        let Some(candidate) = value.get(..candidate_len) else {
            continue;
        };
        let next_is_base64 = value
            .as_bytes()
            .get(candidate_len)
            .is_some_and(|byte| base64_value(*byte).is_some());
        if candidate_len == unpadded_len && candidate_len % 4 != 0 && next_is_base64 {
            continue;
        }
        if !is_strict_base64_literal(candidate.as_bytes()) {
            continue;
        }
        if decode_base64_candidate(candidate).as_deref() == Some(payload) {
            return Some(candidate_len);
        }
    }
    None
}

pub(crate) fn confirmed_base64_pickle_spans(
    value: &[u8],
    max_nested_pickle_bytes: usize,
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let Ok(text) = std::str::from_utf8(value) else {
        return spans;
    };
    if is_strict_base64_literal(value) && raw_persistent_id_offsets(value).next().is_some() {
        return spans;
    }
    let mut candidate_count = 0usize;
    let scan_len = value.len().min(MAX_ENCODED_LITERAL_MID_SCAN_BYTES);
    let mut index = 0usize;
    while index < scan_len {
        if !text.is_char_boundary(index) {
            index += 1;
            continue;
        }
        let suffix = &text[index..];
        if !encoded_base64_first_byte(&value[index..value.len().min(index + 2)])
            .is_some_and(is_pickle_prefix_start_byte)
        {
            index += 1;
            continue;
        }
        candidate_count += 1;
        if candidate_count > MAX_NESTED_PAYLOAD_PROBES {
            break;
        }
        let starts_long_protocol0_pickle = encoded_base64_first_byte(suffix.as_bytes())
            .is_some_and(is_protocol0_long_line_probe_opcode)
            && base64_prefix_has_complete_protocol0_line(suffix, suffix.len());
        if encoded_pickle_kind_at(text, index) != Some("base64") && !starts_long_protocol0_pickle {
            index += 1;
            continue;
        }
        let mut confirmed_end = None;
        for decoded in decode_possible_encoded_pickle(suffix, max_nested_pickle_bytes) {
            let Some(token_len) = base64_prefix_len_for_payload(suffix, &decoded.payload) else {
                continue;
            };
            if token_len < MIN_BASE64_LITERAL_CHARS {
                continue;
            }
            let token = &suffix.as_bytes()[..token_len];
            if raw_persistent_id_offsets(token)
                .next()
                .is_some_and(|raw_offset| raw_offset <= 16)
            {
                continue;
            }
            confirmed_end = Some(index.saturating_add(token_len));
            break;
        }
        if let Some(end) = confirmed_end {
            spans.push((index, end));
            index = end;
        } else {
            index += 1;
        }
    }
    spans
}

fn decode_hex_candidate(token: &str, max_input_bytes: usize, max_digits: usize) -> Option<Vec<u8>> {
    let bounded = take_hex_literal_prefix(token, max_input_bytes);
    let digits = strip_escaped_hex_markers(bounded);
    let digits = &digits[..digits.len() / 2 * 2];
    // Test repetition before applying the decoded payload budget.
    if digits.len() < MIN_GENERAL_ENCODED_LITERAL_CHARS
        || digits.bytes().all(|byte| byte == digits.as_bytes()[0])
    {
        return None;
    }
    decode_hex(&digits[..digits.len().min(max_digits)])
}

fn base64_prefix_has_pickle_prefix(value: &str) -> bool {
    base64_prefix_has_pickle_prefix_with_limit(value, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)
}

fn base64_structural_prefix_has_pickle_prefix(value: &str) -> bool {
    let max_encoded_chars = NESTED_STRUCTURAL_PROBE_BYTES.div_ceil(3) * 4;
    base64_prefix_has_pickle_prefix_with_probe_chars(
        value,
        MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES,
        max_encoded_chars,
    ) || base64_prefix_has_complete_protocol0_line(value, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)
}

fn base64_prefix_has_pickle_prefix_with_limit(value: &str, max_input_bytes: usize) -> bool {
    base64_prefix_has_pickle_prefix_with_probe_chars(
        value,
        max_input_bytes,
        ENCODED_LITERAL_PROBE_CHARS,
    )
}

fn base64_prefix_has_pickle_prefix_with_probe_chars(
    value: &str,
    max_input_bytes: usize,
    max_encoded_chars: usize,
) -> bool {
    base64_literal_candidates(value, max_encoded_chars, max_input_bytes).any(|candidate| {
        decode_base64_candidate(candidate.text()).is_some_and(|decoded| match candidate {
            Base64Token::Strict(_) => decoded_contains_pickle_prefix(&decoded),
            Base64Token::Lenient(_) => has_nested_probe_prefix(&decoded),
        })
    })
}

fn base64_prefix_has_nested_probe_prefix(value: &str, max_input_bytes: usize) -> bool {
    // Interior probes require a viable opcode at decoded offset zero.
    // Strict and lenient decoders agree on two leading alphabet characters.
    if let [a, b, ..] = value.as_bytes() {
        if let (Some(a), Some(b)) = (base64_value(*a), base64_value(*b)) {
            let opcode = (a << 2) | (b >> 4);
            // NEWOBJ(_EX) needs a nonempty stack. For 8-byte lengths the
            // high nibble of the first length byte alone may exceed the probe.
            if matches!(opcode, 0x81 | 0x92)
                || (matches!(opcode, 0x8d | 0x8e | 0x96)
                    && usize::from(b << 4) > ENCODED_LITERAL_PROBE_CHARS)
            {
                return false;
            }
        }
    }
    base64_literal_candidates(value, ENCODED_LITERAL_PROBE_CHARS, max_input_bytes).any(|prefix| {
        decode_base64_candidate(prefix.text())
            .is_some_and(|decoded| has_nested_probe_prefix(&decoded))
    })
}

fn base64_prefix_has_complete_protocol0_line(value: &str, max_input_bytes: usize) -> bool {
    let strict_limit = max_input_bytes.min(MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
    let strict = take_base64_literal_prefix(value, strict_limit);
    if strict.len() <= ENCODED_LITERAL_PROBE_CHARS
        || !encoded_base64_first_byte(strict.as_bytes())
            .is_some_and(is_protocol0_long_line_probe_opcode)
    {
        return false;
    }

    decode_base64_candidate(strict).is_some_and(|decoded| {
        decoded
            .first()
            .is_some_and(|byte| is_protocol0_long_line_probe_opcode(*byte))
            && looks_like_pickle_payload(&decoded, decoded.len())
    })
}

fn short_base64_token_has_security_evidence(value: &str) -> bool {
    let token = take_base64_literal_prefix(value, MIN_GENERAL_ENCODED_LITERAL_CHARS);
    if token.trim_end_matches('=').len() >= MIN_GENERAL_ENCODED_LITERAL_CHARS {
        return false;
    }
    let Some(decoded) = decode_base64_candidate(token) else {
        return false;
    };
    let explicitly_padded = token.ends_with('=');
    if explicitly_padded && explicitly_padded_short_base64_prefix_requires_fail_closed(&decoded) {
        return true;
    }
    let exact_opaque_buffer_payload = opaque_buffer_pickle_extent(&decoded).is_some_and(|length| {
        base64_prefix_len_for_payload(token, &decoded[..length]) == Some(token.len())
    });
    if exact_opaque_buffer_payload
        || (explicitly_padded && has_opaque_external_context_opcode(&decoded))
    {
        return true;
    }
    decoded_pickle_payloads(&decoded, decoded.len())
        .into_iter()
        .any(|(payload, analysis_incomplete)| {
            if analysis_incomplete {
                has_high_confidence_truncated_execution_prefix(payload)
            } else {
                short_base64_payload_has_evidence(token, payload)
            }
        })
}

fn short_base64_literal_has_security_evidence(value: &str) -> bool {
    base64_literal_candidates(value, MIN_GENERAL_ENCODED_LITERAL_CHARS, value.len())
        .any(|token| short_base64_token_has_security_evidence(token.text()))
}

fn short_base64_literal_has_complete_payload(value: &str) -> bool {
    base64_literal_candidates(value, MIN_GENERAL_ENCODED_LITERAL_CHARS, value.len())
        .filter_map(|token| decode_base64_candidate(token.text()))
        .any(|decoded| {
            decoded_pickle_payloads(&decoded, decoded.len())
                .into_iter()
                .any(|(payload, incomplete)| !incomplete && has_execution_opcode(payload))
        })
}

fn starts_base64_token_at(value: &str, index: usize) -> bool {
    index == 0
        || value
            .as_bytes()
            .get(index - 1)
            .is_some_and(|&byte| base64_value(byte).is_none())
}

fn follows_terminal_base64_padding(value: &str, index: usize) -> bool {
    const PADDING_SUFFIX_LOOKBACK_BYTES: usize = 64;

    let lookback_start = index.saturating_sub(PADDING_SUFFIX_LOOKBACK_BYTES);
    let lookback = &value.as_bytes()[lookback_start..index];
    let Some(padding_end) = lookback
        .iter()
        .rposition(|&byte| base64_value(byte).is_none())
    else {
        return false;
    };
    if lookback[padding_end] != b'=' {
        return false;
    }
    let padding_start = lookback[..=padding_end]
        .iter()
        .rposition(|byte| *byte != b'=')
        .map_or(0, |position| position.saturating_add(1));
    if padding_start == 0 || base64_value(lookback[padding_start - 1]).is_none() {
        return false;
    }

    let padding_start = lookback_start.saturating_add(padding_start);
    let data_scan_start = padding_start.saturating_sub(MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
    let data_run_start = value.as_bytes()[data_scan_start..padding_start]
        .iter()
        .rposition(|byte| base64_value(*byte).is_none())
        .map_or(data_scan_start, |position| {
            data_scan_start.saturating_add(position).saturating_add(1)
        });
    if data_run_start == data_scan_start
        && data_scan_start > 0
        && value
            .as_bytes()
            .get(data_scan_start - 1)
            .is_some_and(|byte| base64_value(*byte).is_some())
    {
        // The bounded scan cannot prove that this padding terminates an
        // incomplete quartet, so keep the security-relevant suffix visible.
        return false;
    }

    (padding_start - data_run_start) % 4 != 0
}

fn hex_prefix_has_pickle_prefix(value: &str) -> bool {
    hex_prefix_has_pickle_prefix_with_limit(value, MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)
}

fn hex_structural_prefix_has_pickle_prefix(value: &str) -> bool {
    hex_prefix_has_pickle_prefix_with_probe_digits(
        value,
        MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES,
        NESTED_STRUCTURAL_PROBE_BYTES * 2,
    )
}

fn hex_prefix_has_pickle_prefix_with_limit(value: &str, max_input_bytes: usize) -> bool {
    hex_prefix_has_pickle_prefix_with_probe_digits(
        value,
        max_input_bytes,
        ENCODED_LITERAL_PROBE_CHARS * 4,
    )
}

fn hex_prefix_has_pickle_prefix_with_probe_digits(
    value: &str,
    max_input_bytes: usize,
    max_hex_digits: usize,
) -> bool {
    let mut hex_candidate = normalize_hex_literal(value, max_hex_digits, max_input_bytes);
    if hex_candidate.len() % 2 == 1 {
        hex_candidate.pop();
    }
    if hex_candidate.len() < 4 {
        return false;
    }
    decode_hex(&hex_candidate).is_some_and(|decoded| decoded_contains_pickle_prefix(&decoded))
}

fn decoded_contains_pickle_prefix(decoded: &[u8]) -> bool {
    (0..decoded.len().saturating_sub(1)).any(|offset| {
        let candidate = &decoded[offset..];
        if candidate
            .first()
            .is_some_and(|byte| is_protocol0_long_line_probe_opcode(*byte))
        {
            has_nested_probe_prefix(candidate)
        } else {
            has_pickle_prefix(candidate)
        }
    })
}

fn take_base64_literal_prefix(value: &str, max_chars: usize) -> &str {
    let bytes = value.as_bytes();
    let limit = bytes.len().min(max_chars);
    let mut end = 0usize;
    while end < limit && base64_value(bytes[end]).is_some() {
        end += 1;
    }
    while end < limit && bytes[end] == b'=' {
        end += 1;
    }
    &value[..end]
}

fn normalize_base64_literal(
    value: &str,
    max_encoded_chars: usize,
    max_input_bytes: usize,
) -> String {
    if value
        .as_bytes()
        .first()
        .is_none_or(|byte| base64_value(*byte).is_none())
    {
        return String::new();
    }
    let mut normalized = String::with_capacity(value.len().min(max_encoded_chars));
    let mut pending_padding = 0;
    for byte in value.bytes().take(max_input_bytes) {
        if base64_value(byte).is_some() {
            normalized.push(char::from(byte));
            pending_padding = 0;
        } else if byte == b'=' {
            // Ignore noise between padding characters. A lone '=' after a
            // two-digit group is not yet terminal, so wait for the next byte.
            let required = match normalized.len() % 4 {
                2 => 2,
                3 => 1,
                _ => 0,
            };
            pending_padding += 1;
            if pending_padding == required {
                normalized.extend(std::iter::repeat_n('=', required));
                break;
            }
        }
        if normalized.len() >= max_encoded_chars {
            break;
        }
    }
    normalized
}

enum Base64Token<'a> {
    Strict(&'a str),
    Lenient(String),
}

impl Base64Token<'_> {
    fn text(&self) -> &str {
        match self {
            Self::Strict(token) => token,
            Self::Lenient(token) => token,
        }
    }
}

// Only a distinct normalized token needs stronger evidence.
// Defer allocating it until the caller asks for another candidate.
fn base64_literal_candidates(
    value: &str,
    max_encoded_chars: usize,
    max_input_bytes: usize,
) -> impl Iterator<Item = Base64Token<'_>> {
    let strict = take_base64_literal_prefix(value, max_encoded_chars.min(max_input_bytes));
    let lenient = std::iter::once_with(move || {
        normalize_base64_literal(value, max_encoded_chars, max_input_bytes)
    })
    .filter(move |token| !token.is_empty() && token != strict)
    .map(Base64Token::Lenient);
    (!strict.is_empty())
        .then_some(Base64Token::Strict(strict))
        .into_iter()
        .chain(lenient)
}

// Only consume complete escape sequences. A digit limit also bounds the work of
// prefix probes when the full input is much larger than the decoded window.
fn hex_prefix(value: &str, max_input_bytes: usize, max_digits: usize) -> &str {
    let limit = value.len().min(max_input_bytes);
    let mut remaining = &value.as_bytes()[..limit];
    let mut digits = 0;
    while digits < max_digits {
        match remaining {
            [b'\\', b'x' | b'X', high, low, rest @ ..]
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                digits += 2;
                remaining = rest;
            }
            [byte, rest @ ..] if byte.is_ascii_hexdigit() || byte.is_ascii_whitespace() => {
                digits += usize::from(byte.is_ascii_hexdigit());
                remaining = rest;
            }
            _ => break,
        }
    }
    &value[..limit - remaining.len()]
}

fn take_hex_literal_prefix(value: &str, max_chars: usize) -> &str {
    hex_prefix(value, max_chars, usize::MAX)
}

fn normalize_hex_literal(value: &str, max_hex_digits: usize, max_input_bytes: usize) -> String {
    let mut digits = strip_escaped_hex_markers(hex_prefix(value, max_input_bytes, max_hex_digits));
    digits.truncate(max_hex_digits);
    digits
}

fn encoded_base64_first_byte(value: &[u8]) -> Option<u8> {
    encoded_base64_first_byte_unbounded(
        &value[..value.len().min(1 + MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES)],
    )
}

fn encoded_base64_first_byte_unbounded(value: &[u8]) -> Option<u8> {
    let first = base64_value(*value.first()?)?;
    let second = value.iter().skip(1).find_map(|byte| base64_value(*byte))?;
    Some((first << 2) | (second >> 4))
}

fn encoded_hex_first_byte(value: &[u8]) -> Option<u8> {
    let mut index = 0usize;
    if value.first() == Some(&b'\\') && matches!(value.get(1), Some(b'x' | b'X')) {
        index = 2;
    }
    decode_hex_byte(*value.get(index)?, *value.get(index + 1)?)
}

fn decode_base64_candidate(value: &str) -> Option<Vec<u8>> {
    crate::strings::decode_base64(base64_candidate_unpadded(value)?.as_bytes())
}

fn encode_base64(value: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(value.len().div_ceil(3) * 4);
    for chunk in value.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(char::from(ALPHABET[(first >> 2) as usize]));
        encoded.push(char::from(
            ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize],
        ));
        if chunk.len() > 1 {
            encoded.push(char::from(
                ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize],
            ));
        } else {
            encoded.push('=');
        }
        if chunk.len() > 2 {
            encoded.push(char::from(ALPHABET[(third & 0x3f) as usize]));
        } else {
            encoded.push('=');
        }
    }
    encoded
}

fn encode_base64_with_prefix_limit(prefix: &[u8], value: &[u8], max_chars: usize) -> String {
    let max_input_bytes = max_chars.div_ceil(4).saturating_mul(3);
    let prefix_len = prefix.len().min(max_input_bytes);
    let value_len = value.len().min(max_input_bytes.saturating_sub(prefix_len));
    let mut bounded = Vec::with_capacity(prefix_len.saturating_add(value_len));
    bounded.extend_from_slice(&prefix[..prefix_len]);
    bounded.extend_from_slice(&value[..value_len]);
    take_bytes_str(&encode_base64(&bounded), max_chars)
}

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| decode_hex_byte(pair[0], pair[1]))
        .collect()
}

fn estimate_base64_decoded_size(value: &str) -> usize {
    value.trim_end_matches('=').len().saturating_mul(3) / 4
}

fn estimate_lenient_base64_decoded_size(value: &str) -> usize {
    lenient_base64_span(value).0.saturating_mul(3) / 4
}

fn estimate_hex_decoded_size(token: &str) -> usize {
    token.bytes().filter(u8::is_ascii_hexdigit).count() / 2
}

// The input is a validated hex prefix, so only escape markers and whitespace
// can be non-hexadecimal.
fn strip_escaped_hex_markers(token: &str) -> String {
    token
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(char::from)
        .collect()
}

fn contains_escaped_hex_marker(value: &str) -> bool {
    value.contains("\\x") || value.contains("\\X")
}

fn take_chars(value: &str, count: usize) -> String {
    if value.is_ascii() {
        return value[..value.len().min(count)].to_string();
    }
    value.chars().take(count).collect()
}

fn take_last_chars(value: &str, count: usize) -> String {
    if value.is_ascii() {
        let start = value.len().saturating_sub(count);
        return value[start..].to_string();
    }
    let start = value
        .char_indices()
        .nth_back(count)
        .map_or(0, |(i, c)| i + c.len_utf8());
    value[start..].to_owned()
}

fn take_bytes_str(value: &str, count: usize) -> String {
    take_bytes_str_slice(value, count).to_string()
}

fn take_bytes_str_slice(value: &str, count: usize) -> &str {
    if count >= value.len() {
        return value;
    }
    let mut end = count;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_candidates_charge_before_retaining_unbounded_views() {
        let _scope =
            LiteralDeadline::enter(std::time::Instant::now() + std::time::Duration::from_secs(5));
        let encoded = b"\x80\x02N.".repeat(2 * MAX_NESTED_PAYLOAD_PROBES);
        assert!(
            decoded_pickle_payloads(&encoded, encoded.len()).len() <= MAX_NESTED_PAYLOAD_PROBES
        );
        assert!(LiteralDeadline::nested_limit_reached());
    }

    const TEST_MAX_NESTED_PICKLE_BYTES: usize = 2 * 1024 * 1024;

    #[test]
    fn base64_interior_probe_keeps_viable_length_prefixed_payloads() {
        for opcode in [0x8d, 0x8e, 0x96] {
            let mut data = vec![opcode];
            data.extend(16_u64.to_le_bytes());
            data.extend([b'x'; 16]);
            data.extend(b"Q.");
            let mut token = encode_base64_for_test(&data);
            assert!(base64_prefix_has_nested_probe_prefix(&token, token.len()));
            token.insert(2, '!');
            assert!(base64_prefix_has_nested_probe_prefix(&token, token.len()));
        }
        // A token boundary still probes subsequent decoded offsets.
        let token = encode_base64_for_test(b"\x92\x80\x04N.");
        assert!(!base64_prefix_has_nested_probe_prefix(&token, token.len()));
        assert!(base64_prefix_has_pickle_prefix(&token));
    }

    #[test]
    fn base64_tokens_preserve_origin_and_bounds() {
        // The short-token gate counts non-padding bytes. At exactly 16
        // encoded characters, a data-only prefix with trailing noise is weak.
        let padded = encode_base64_for_test(b"\x80\x04N.README");
        assert_eq!(padded.len(), MIN_GENERAL_ENCODED_LITERAL_CHARS);
        assert!(!short_base64_token_has_security_evidence(&padded));
        let mut candidates = base64_literal_candidates("gA!ROLg==", 8, 9);
        assert!(matches!(candidates.next(), Some(Base64Token::Strict("gA"))));
        assert!(matches!(candidates.next(), Some(Base64Token::Lenient(s)) if s == "gAROLg=="));
        assert!(candidates.next().is_none());
        assert_eq!(base64_literal_candidates("gAROLg==", 8, 8).count(), 1);
        assert_eq!(base64_literal_candidates("gA!ROLg==", 8, 2).count(), 1);
    }

    #[test]
    fn literal_probe_handles_multibyte_edges_without_overlap() {
        for len in [63, 64, 65, 127, 128, 129, 500] {
            let text = format!("{}💡{}", "é".repeat(len), "你".repeat(len));
            let probe = encoded_literal_probe(&text);
            let expected = if len < 64 {
                text
            } else {
                format!("{}{}", "é".repeat(64), "你".repeat(64))
            };
            assert_eq!(probe, expected);
        }
    }

    fn encode_base64_for_test(value: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = String::with_capacity(value.len().div_ceil(3) * 4);
        for chunk in value.chunks(3) {
            let first = chunk[0];
            let second = chunk.get(1).copied().unwrap_or(0);
            let third = chunk.get(2).copied().unwrap_or(0);
            encoded.push(char::from(ALPHABET[(first >> 2) as usize]));
            encoded.push(char::from(
                ALPHABET[(((first & 0x03) << 4) | (second >> 4)) as usize],
            ));
            if chunk.len() > 1 {
                encoded.push(char::from(
                    ALPHABET[(((second & 0x0f) << 2) | (third >> 6)) as usize],
                ));
            } else {
                encoded.push('=');
            }
            if chunk.len() > 2 {
                encoded.push(char::from(ALPHABET[(third & 0x3f) as usize]));
            } else {
                encoded.push('=');
            }
        }
        encoded
    }

    fn long_protocol0_line_payload_for_test(opcode: u8) -> Vec<u8> {
        let mut payload = match opcode {
            b'F' => b"F".to_vec(),
            b'I' => b"I".to_vec(),
            b'L' => b"L".to_vec(),
            b'P' => b"P".to_vec(),
            b'S' => b"S'".to_vec(),
            b'V' => b"V".to_vec(),
            b'g' => b"Np0\n0g".to_vec(),
            b'p' => b"Np".to_vec(),
            _ => unreachable!(),
        };
        let fill = match opcode {
            b'F' | b'I' | b'L' => b'1',
            b'g' | b'p' => b'0',
            _ => b'A',
        };
        let fill_len = if opcode == b'L' {
            PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES
        } else {
            PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES + 1
        };
        payload.extend(std::iter::repeat_n(fill, fill_len));
        if matches!(opcode, b'L' | b'S') {
            payload.push(if opcode == b'L' { b'L' } else { b'\'' });
        }
        payload.extend_from_slice(b"\n0cos\nsystem\n(S'id'\ntR.");
        payload
    }

    #[test]
    fn encoded_prefix_gates_recognize_pickle_prefixes() {
        for (encoded, expected) in [("YQ==", b"a".as_slice()), ("YWI=", b"ab"), ("YWJj", b"abc")] {
            assert_eq!(decode_base64_candidate(encoded), Some(expected.to_vec()));
        }
        for (encoded, expected) in [("YQ", b"a".as_slice()), ("YWI", b"ab"), ("YR====", b"a")] {
            assert_eq!(decode_base64_candidate(encoded), Some(expected.to_vec()));
        }
        for encoded in ["", "A", "-AAA", "_AAA", "Y=AA"] {
            assert!(decode_base64_candidate(encoded).is_none());
        }
        assert!(base64_prefix_has_pickle_prefix("gAR9Lg=="));
        assert!(hex_prefix_has_pickle_prefix("80047d2e"));
        assert!(hex_prefix_has_pickle_prefix(r"\x80\x04\x7d\x2e"));
    }

    #[test]
    fn complete_base64_constructor_pickle_has_no_truncated_candidates() {
        let decoded = concat!(
            "gASVNQAAAAAAAACMC2NvbGxlY3Rpb25zlIwHQ291bnRlcpSTlH2UKIwBYZRLA4wB",
            "YpRLAowBY5RLAXWFlFKULg==",
        );

        let candidates = decode_possible_encoded_pickle(decoded, TEST_MAX_NESTED_PICKLE_BYTES);
        assert_eq!(candidates.len(), 1);
        assert!(!candidates[0].analysis_incomplete);
        assert_eq!(candidates[0].payload.len(), 64);
        let windows = encoded_nested_literal_probe_windows_with_limit(
            decoded,
            encoded_nested_window_char_limit(decoded, TEST_MAX_NESTED_PICKLE_BYTES),
        );
        assert_eq!(
            windows
                .windows
                .iter()
                .map(|window| window.value.as_str())
                .collect::<Vec<_>>(),
            vec![decoded],
        );
    }

    #[test]
    fn encoded_mid_scan_uses_resolved_base64_first_bytes() {
        let benign = "YA".repeat((MAX_ENCODED_LITERAL_MID_SCAN_BYTES / 2) + 65);

        assert!(!encoded_literal_may_contain_pickle(&benign));
        assert!(encoded_nested_literal_probe_windows(&benign, 64).is_empty());
    }

    #[test]
    fn encoded_windows_include_probe_allowance_and_payload_budget() {
        let max_nested_pickle_bytes = 4;
        let window_chars = encoded_nested_window_char_limit("Y!...", max_nested_pickle_bytes);

        assert!(
            window_chars
                >= MAX_ENCODED_LITERAL_MID_SCAN_BYTES
                    + max_nested_pickle_bytes
                        .saturating_mul(4)
                        .max(ENCODED_LITERAL_PROBE_CHARS)
        );
    }

    #[test]
    fn nested_probes_stop_at_first_stream_or_invalid_opcode() {
        for prefix in [b"N.", b"N\xff"] {
            assert!(!has_execution_opcode(
                &[&prefix[..], b"cos\nsystem\n)R."].concat()
            ));
            assert!(!has_opaque_external_context_opcode(
                &[&prefix[..], b"\x97."].concat()
            ));
        }
        assert!(has_execution_opcode(b"cos\nsystem\n)R.N."));
        assert!(has_opaque_external_context_opcode(b"\x97.N."));
    }

    #[test]
    fn hex_probes_distinguish_input_and_digit_limits() {
        let token = r"63 \x6f\X73 0a!";
        assert_eq!(take_hex_literal_prefix(token, 6), "63 ");
        assert_eq!(take_hex_literal_prefix(token, 7), r"63 \x6f");
        assert_eq!(normalize_hex_literal(token, 3, token.len()), "636");
        assert_eq!(normalize_hex_literal(token, 8, 10), "636f");
        assert_eq!(normalize_hex_literal(token, 8, token.len()), "636f730a");
        assert_eq!(normalize_hex_literal("63é6f", 8, 3), "63");
    }

    #[test]
    fn lenient_padding_must_complete_the_group_before_stopping() {
        assert_eq!(normalize_base64_literal("YQ=!=tail", 16, 16), "YQ==");
        assert_eq!(normalize_base64_literal("YQ=!Ag", 16, 16), "YQAg");
        assert_eq!(normalize_base64_literal("YQ=!=tail", 16, 4), "YQ");
        assert!(!is_lenient_base64_candidate("YQ=!=tail"));
        assert_eq!(estimate_lenient_base64_decoded_size("YQ=!=tail"), 1);
    }

    #[test]
    fn encoded_token_prefixes_stop_at_boundaries_and_terminal_padding() {
        assert_eq!(
            take_base64_literal_prefix("Y29zCnN5c3RlbQopUi4=suffix", usize::MAX),
            "Y29zCnN5c3RlbQopUi4="
        );
        assert_eq!(
            take_base64_literal_prefix("Y29zCnN5c3RlbQopUi4=-suffix", usize::MAX),
            "Y29zCnN5c3RlbQopUi4="
        );
        assert_eq!(
            take_hex_literal_prefix("636f730a73797374656d0a29522e-suffix", usize::MAX),
            "636f730a73797374656d0a29522e"
        );
        assert_eq!(
            normalize_base64_literal("Y29z!CnN5c3RlbQopUi4=", usize::MAX, usize::MAX),
            "Y29zCnN5c3RlbQopUi4="
        );
        assert_eq!(
            strip_escaped_hex_markers("63 6f 73 0a 73 79 73 74 65 6d 0a 29 52 2e"),
            "636f730a73797374656d0a29522e"
        );
        assert!(!follows_terminal_base64_padding("AAAA=ly4=", 5));
        assert!(!follows_terminal_base64_padding("AAAA==ly4=", 6));
        assert!(follows_terminal_base64_padding("AAA=ly4=", 4));
        assert!(follows_terminal_base64_padding("AA==ly4=", 4));
        assert_eq!(encoded_pickle_kind_at("AAAA=ly4=", 5), Some("base64"));
        assert_eq!(encoded_pickle_kind_at("AAA=ly4=", 4), None);

        let bounded_aligned_prefix = format!("{}=ly4=", "A".repeat(64));
        assert!(!follows_terminal_base64_padding(
            &bounded_aligned_prefix,
            65
        ));
        assert_eq!(
            encoded_pickle_kind_at(&bounded_aligned_prefix, 65),
            Some("base64")
        );

        let bounded_terminal_prefix = format!("{}=ly4=", "A".repeat(63));
        assert!(follows_terminal_base64_padding(
            &bounded_terminal_prefix,
            64
        ));
        assert_eq!(encoded_pickle_kind_at(&bounded_terminal_prefix, 64), None);

        for (prefix_chars, padding_chars) in [(63, "=="), (66, "==")] {
            let padded_prefix = format!("{}{}ly4=", "A".repeat(prefix_chars), padding_chars);
            let payload_index = prefix_chars + padding_chars.len();
            assert!(follows_terminal_base64_padding(
                &padded_prefix,
                payload_index
            ));
            assert_eq!(encoded_pickle_kind_at(&padded_prefix, payload_index), None);
        }
    }

    #[test]
    fn oversized_encoded_detection_uses_delimited_token_prefixes() {
        assert_eq!(
            detect_oversized_encoded_pickle_prefixes(
                "gASVCgAAAAAAAAB9lIwBYZRLAXMu-trailing-suffix",
                4
            ),
            vec![("base64", 31)]
        );
        assert_eq!(
            detect_oversized_encoded_pickle_prefixes(
                "8004950a000000000000007d948c0161944b01732e-trailing-suffix",
                4
            ),
            vec![("hex", 21)]
        );
    }

    #[test]
    fn encoded_prefix_gates_recognize_binary_protocols_0_to_5() {
        for encoded in [
            "gAB9Lg==", "gAF9Lg==", "gAJ9Lg==", "gAN9Lg==", "gAR9Lg==", "gAV9Lg==",
        ] {
            assert!(base64_prefix_has_pickle_prefix(encoded));
            let wrapped = format!("prefix-{encoded}-suffix");
            let windows = encoded_nested_literal_probe_windows(&wrapped, 64);
            assert!(windows.iter().any(|window| window.starts_with(encoded)));
        }

        for protocol in 0..=5 {
            let encoded = format!("800{protocol}7d2e");
            assert!(hex_prefix_has_pickle_prefix(&encoded));
            let wrapped = format!("prefix-{encoded}-suffix");
            let windows = encoded_nested_literal_probe_windows(&wrapped, 64);
            assert!(windows.iter().any(|window| window.starts_with(&encoded)));
        }
    }

    #[test]
    fn whole_encoded_pickle_detection_requires_full_literal_consumption() {
        assert!(encoded_pickle_consumes_literal("gAR9Lg==\n"));
        assert!(encoded_pickle_consumes_literal("80047d2e"));
        assert!(encoded_pickle_consumes_literal(r"\x80\x04\x7d\x2e"));
        assert!(!encoded_pickle_consumes_literal("prefix-gAR9Lg=="));
        assert!(!encoded_pickle_consumes_literal("# gAR9Lg==\n# metadata"));
        assert!(!encoded_pickle_consumes_literal("gAROLg!cos\nsystem\n)R."));
    }

    #[test]
    fn pickle_prefix_recognizes_protocol1_binary_header() {
        let payload = b"\x80\x01}.";

        assert!(has_binary_pickle_prefix(payload));
        assert!(looks_like_pickle_payload(
            payload,
            TEST_MAX_NESTED_PICKLE_BYTES
        ));
        assert_eq!(
            pickle_payload_extent(payload, TEST_MAX_NESTED_PICKLE_BYTES),
            Some(payload.len())
        );
    }

    #[test]
    fn protocol0_scalar_prefixes_require_bounded_line_operands() {
        assert!(has_nested_probe_prefix(b"I1\n."));
        assert!(has_nested_probe_prefix(b"S'x'\n."));
        assert!(has_nested_probe_prefix(b"Vtext\n."));
        assert!(has_pickle_prefix(b"I$$$$$$$$"));
        assert!(!has_nested_probe_prefix(b"I$$$$$$$$"));
        assert!(!has_nested_probe_prefix(
            format!("S{}", "A".repeat(PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES + 1)).as_bytes()
        ));
    }

    #[test]
    fn encoded_prefix_gates_reject_benign_repeated_literals() {
        assert!(!base64_prefix_has_pickle_prefix("AAAAAAAAAAAAAAAA"));
        assert!(!hex_prefix_has_pickle_prefix("4141414141414141"));
        assert!(!encoded_literal_may_contain_pickle(&"A".repeat(1024)));
        assert!(
            decode_possible_encoded_pickle(&"A".repeat(1024), TEST_MAX_NESTED_PICKLE_BYTES)
                .is_empty()
        );
        assert!(detect_oversized_encoded_pickle_prefixes(
            &"A".repeat(1024),
            TEST_MAX_NESTED_PICKLE_BYTES
        )
        .is_empty());
    }

    #[test]
    fn encoded_probe_windows_reject_benign_hexish_large_literals() {
        let value = format!("{}os.system('id'){}", "A".repeat(4096), "B".repeat(4096));

        assert!(encoded_nested_literal_probe_windows(&value, 4096).is_empty());
    }

    #[test]
    fn encoded_probe_windows_keep_embedded_encoded_pickle_candidates() {
        let value = format!("{}gAR9Lg=={}", "A".repeat(128), "B".repeat(128));
        let windows = encoded_nested_literal_probe_windows(&value, 64);

        assert!(encoded_literal_may_contain_pickle(&value));
        assert!(windows.iter().any(|window| window.starts_with("gAR9Lg==")));
    }

    #[test]
    fn encoded_probe_windows_report_limit_after_decoys_exhaust_cap() {
        let mut value = String::new();
        for index in 0..MAX_NESTED_PAYLOAD_PROBES {
            value.push_str(&format!("gAR9Lg==-decoy-{index}|"));
        }
        let hidden_payload = "Y29zCnN5c3RlbQopUi4";
        value.push_str(hidden_payload);
        value.push_str(&"A".repeat(ENCODED_LITERAL_PROBE_CHARS + 1));

        let probed = encoded_nested_literal_probe_windows_with_limit(&value, 64);

        assert_eq!(probed.limit_exceeded_encoding, Some("base64"));
        assert_eq!(probed.windows.len(), MAX_NESTED_PAYLOAD_PROBES);
        assert!(!probed
            .windows
            .iter()
            .any(|window| window.value.starts_with(hidden_payload)));
    }

    #[test]
    fn encoded_probe_windows_normalize_candidates_beyond_prefix_probe() {
        let gap = "!".repeat(MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES + 1);
        for (value, expected_prefix) in [
            (format!("Y{gap}29zCnN5c3RlbQopUi4="), "Y29zCnN5c3RlbQopUi4="),
            (format!("g{gap}AROLg=="), "gAROLg=="),
            (
                format!(
                    "80{}044e2e",
                    " ".repeat(MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES + 1)
                ),
                "80044e2e",
            ),
        ] {
            assert!(encoded_literal_may_contain_pickle(&value));
            let probed = encoded_nested_literal_probe_windows_with_limit(&value, 64);
            assert!(probed
                .windows
                .iter()
                .any(|window| window.value.starts_with(expected_prefix)));
        }
    }

    #[test]
    fn encoded_probe_windows_skip_mid_scan_for_whole_encoded_literals() {
        for value in [
            "gAR9Lg==",
            "gAR9Lg==\n",
            "80047d2e",
            "80047d2e\n",
            r"\x80\x04\x7d\x2e",
        ] {
            let windows = encoded_nested_literal_probe_windows(value, 64);

            assert_eq!(windows, vec![value.trim().to_string()]);
        }
    }

    #[test]
    fn encoded_probe_windows_bound_mid_literal_scan_cost() {
        let within_bound = format!(
            "{}gAR9Lg=={}",
            "A".repeat(MAX_ENCODED_LITERAL_MID_SCAN_BYTES.saturating_sub(16)),
            "B".repeat(128)
        );
        let within_windows = encoded_nested_literal_probe_windows(&within_bound, 64);
        assert!(within_windows
            .iter()
            .any(|window| window.starts_with("gAR9Lg==")));

        let beyond_bound = format!(
            "{}gAR9Lg=={}",
            "A".repeat(MAX_ENCODED_LITERAL_MID_SCAN_BYTES + 16),
            "B".repeat(ENCODED_LITERAL_PROBE_CHARS + 1)
        );
        let beyond_windows = encoded_nested_literal_probe_windows(&beyond_bound, 64);
        assert!(!beyond_windows
            .iter()
            .any(|window| window.starts_with("gAR9Lg==")));
        assert!(encoded_nested_literal_probe_coverage_incomplete(
            &beyond_bound,
            64,
            64,
        ));
    }

    #[test]
    fn encoded_probe_coverage_treats_trimmed_whole_literals_as_complete() {
        let whole_literal = format!("gAR9{}\n", "A".repeat(MAX_ENCODED_LITERAL_MID_SCAN_BYTES));

        assert!(!encoded_nested_literal_probe_coverage_incomplete(
            &whole_literal,
            whole_literal.len(),
            whole_literal.len(),
        ));
    }

    #[test]
    fn encoded_probe_windows_keep_protocol0_embedded_encoded_pickle_candidates() {
        let value = format!("{}Y29zCnN5c3RlbQopUi4={}", "A".repeat(128), "B".repeat(128));
        let windows = encoded_nested_literal_probe_windows(&value, 64);

        assert!(windows
            .iter()
            .any(|window| window.starts_with("Y29zCnN5c3RlbQopUi4=")));
    }

    #[test]
    fn base64_prefix_gate_recognizes_complete_long_protocol0_scalar_pickle() {
        for opcode in *b"FILPSV" {
            let payload = long_protocol0_line_payload_for_test(opcode);
            let encoded = encode_base64_for_test(&payload);

            assert!(base64_structural_prefix_has_pickle_prefix(&encoded));
            assert!(
                decode_possible_encoded_pickle(&encoded, TEST_MAX_NESTED_PICKLE_BYTES)
                    .iter()
                    .any(|candidate| candidate.payload == payload)
            );
        }
    }

    #[test]
    fn encoded_probe_windows_keep_embedded_long_protocol0_scalar_candidates() {
        let mut payload = b"V".to_vec();
        payload.extend(std::iter::repeat_n(
            b'A',
            PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES + 1,
        ));
        payload.extend_from_slice(b"\n0cos\nsystem\n(S'id'\ntR.");
        let encoded = encode_base64_for_test(&payload);
        let unpadded = encoded.trim_end_matches('=');
        let separated = encoded
            .as_bytes()
            .chunks(4)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join("!");

        for value in [format!("A{encoded}"), format!("={encoded}"), separated] {
            assert!(encoded_literal_may_contain_pickle(&value));
            let windows = encoded_nested_literal_probe_windows(&value, value.len());
            assert!(
                windows.iter().any(|window| window.starts_with(unpadded)),
                "missing normalized payload for value prefix {:?}: {:?}",
                take_chars(&value, 16),
                windows
            );
        }

        let beyond_mid_scan = format!(
            "{}{}{}",
            "A".repeat(MAX_ENCODED_LITERAL_MID_SCAN_BYTES + 1),
            encoded,
            "B".repeat(ENCODED_LITERAL_PROBE_CHARS + 1)
        );
        assert!(encoded_literal_may_contain_pickle(&beyond_mid_scan));
        let probed = encoded_nested_literal_probe_windows_with_limit(
            &beyond_mid_scan,
            beyond_mid_scan.len(),
        );
        assert_eq!(probed.limit_exceeded_encoding, Some("base64"));
    }

    #[test]
    fn encoded_probe_windows_keep_long_scalar_candidates_at_each_decoded_offset() {
        for opcode in *b"FILPSVgp" {
            let payload = long_protocol0_line_payload_for_test(opcode);
            for prefix_len in 0..3usize {
                let mut wrapped = vec![b'X'; prefix_len];
                wrapped.extend_from_slice(&payload);
                let encoded = encode_base64_for_test(&wrapped);
                let windows = encoded_nested_literal_probe_windows(&encoded, encoded.len());

                assert!(
                    windows.iter().any(|window| {
                        decode_possible_encoded_pickle(window, TEST_MAX_NESTED_PICKLE_BYTES)
                            .iter()
                            .any(|candidate| {
                                candidate.payload == payload
                                    || (matches!(opcode, b'g' | b'p')
                                        && candidate.payload.starts_with(b"\x80\x04")
                                        && candidate.payload[2..] == payload)
                            })
                    }),
                    "missing opcode {} at decoded offset {prefix_len}",
                    char::from(opcode)
                );
            }
        }
    }

    #[test]
    fn encoded_probe_windows_keep_benign_long_scalar_candidates_at_decoded_offsets() {
        let mut payload = b"V".to_vec();
        payload.extend(std::iter::repeat_n(
            b'A',
            PROTOCOL0_SCALAR_PREFIX_PROBE_BYTES + 1,
        ));
        payload.extend_from_slice(b"\n.");

        for prefix_len in 1..3usize {
            let mut wrapped = vec![b'X'; prefix_len];
            wrapped.extend_from_slice(&payload);
            let encoded = encode_base64_for_test(&wrapped);

            assert!(encoded_literal_may_contain_pickle(&encoded));
            let windows = encoded_nested_literal_probe_windows(&encoded, encoded.len());
            assert!(
                windows.iter().any(|window| {
                    decode_possible_encoded_pickle(window, TEST_MAX_NESTED_PICKLE_BYTES)
                        .iter()
                        .any(|candidate| candidate.payload == payload)
                }),
                "missing benign payload at decoded offset {prefix_len}: {windows:?}",
            );
        }
    }

    #[test]
    fn encoded_probe_windows_continue_after_lenient_benign_prefix() {
        let benign = encode_base64_for_test(b"I42\n.")
            .trim_end_matches('=')
            .to_string();
        let malicious = encode_base64_for_test(b"cos\nsystem\n)R.")
            .trim_end_matches('=')
            .to_string();
        let value = format!("{benign}!{malicious}");
        let windows = encoded_nested_literal_probe_windows(&value, value.len());

        assert!(windows.iter().any(|window| window.starts_with(&malicious)));
    }

    #[test]
    fn encoded_probe_coverage_accepts_large_lenient_single_pickle() {
        let body_len = (MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES * 3 / 4) + 1024;
        let mut payload = b"\x80\x04X".to_vec();
        payload.extend_from_slice(&(body_len as u32).to_le_bytes());
        payload.extend(std::iter::repeat_n(b'A', body_len));
        payload.push(b'.');
        let encoded = encode_base64_for_test(&payload);
        let separated = encoded
            .as_bytes()
            .chunks(76)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join(" ");

        assert!(separated.len() > MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
        assert!(!encoded_nested_literal_probe_coverage_incomplete(
            &separated,
            separated.len(),
            payload.len(),
        ));
    }

    #[test]
    fn long_protocol0_base64_probe_ignores_unterminated_scalar_without_structure() {
        let body_len = (MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES * 3 / 4) + 1024;
        let mut payload = b"V".to_vec();
        payload.extend(std::iter::repeat_n(b'A', body_len));
        let encoded = encode_base64_for_test(&payload);

        let probes =
            embedded_long_protocol0_base64_probe_windows(&encoded, LONG_PROTOCOL0_LINE_PROBE_CHARS);

        assert!(encoded.len() > MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
        assert!(probes.windows.is_empty());
        assert!(probes.limit_exceeded_encoding.is_none());
    }

    #[test]
    fn long_protocol0_base64_probe_fails_closed_on_terminator_beyond_window() {
        let body_len = (MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES * 3 / 4) + 1024;
        let mut payload = b"V".to_vec();
        payload.extend(std::iter::repeat_n(b'A', body_len));
        payload.extend_from_slice(b"\n0cos\nsystem\n(S'id'\ntR.");
        let encoded = encode_base64_for_test(&payload);

        let probes =
            embedded_long_protocol0_base64_probe_windows(&encoded, LONG_PROTOCOL0_LINE_PROBE_CHARS);

        assert!(encoded.len() > MAX_ENCODED_LITERAL_PREFIX_SCAN_BYTES);
        assert!(probes.windows.is_empty());
        assert_eq!(probes.limit_exceeded_encoding, Some("base64"));
    }

    #[test]
    fn wrapped_base64_nested_literals_ignore_comment_leaders() {
        let value = "# this is doc\n# Y29zCnN5\n# c3RlbQopUi4=\n# more";
        let decoded = decode_possible_encoded_pickle(value, TEST_MAX_NESTED_PICKLE_BYTES);

        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].encoding, "base64");
        assert_eq!(decoded[0].payload, b"cos\nsystem\n)R.");
        assert!(!decoded[0].analysis_incomplete);
    }

    #[test]
    fn inline_encoded_pickle_candidates_stop_before_suffixes() {
        let payload = b"cos\nsystem\n)R.";
        for (value, encoding) in [
            ("Y29zCnN5c3RlbQopUi4=-suffix", "base64"),
            ("Y29zCnN5c3RlbQopUi4-suffix", "base64"),
            ("636f730a73797374656d0a29522e-suffix", "hex"),
        ] {
            let decoded = decode_possible_encoded_pickle(value, TEST_MAX_NESTED_PICKLE_BYTES);

            assert!(decoded
                .iter()
                .any(|candidate| candidate.encoding == encoding && candidate.payload == payload));
        }
    }

    #[test]
    fn inline_encoded_pickle_candidates_model_lenient_decoder_tails() {
        let payload = b"cos\nsystem\n)R.";
        for (value, encoding) in [
            ("Y29zCnN5c3RlbQopUi4===-suffix", "base64"),
            ("Y29z!CnN5c3RlbQopUi4=-suffix", "base64"),
            ("636f730a73797374656d0a29522ef-suffix", "hex"),
            ("63 6f 73 0a 73 79 73 74 65 6d 0a 29 52 2e-suffix", "hex"),
        ] {
            let decoded = decode_possible_encoded_pickle(value, TEST_MAX_NESTED_PICKLE_BYTES);
            assert!(decoded
                .iter()
                .any(|candidate| candidate.encoding == encoding && candidate.payload == payload));
            assert_eq!(
                detect_oversized_encoded_pickle_prefixes(value, 4),
                vec![(encoding, payload.len())]
            );
        }
    }

    #[test]
    fn encoded_nested_literals_keep_later_decoded_payloads() {
        let decoded = decode_possible_encoded_pickle(
            "gAR9LmNvcwpzeXN0ZW0KKVIu",
            TEST_MAX_NESTED_PICKLE_BYTES,
        );

        assert!(decoded
            .iter()
            .any(|candidate| candidate.encoding == "base64" && candidate.payload == b"\x80\x04}."));
        assert!(decoded
            .iter()
            .any(|candidate| candidate.encoding == "base64"
                && candidate.payload == b"cos\nsystem\n)R."));
    }

    #[test]
    fn decoded_payloads_preserve_protocol0_operand_limit_failures() {
        let mut payload = b"cos\nsystem\n(S'".to_vec();
        payload.resize(
            payload.len() + crate::opcode::MAX_PROTOCOL0_LINE_OPERAND_BYTES,
            b'A',
        );
        payload.extend_from_slice(b"'\ntR.");

        let decoded = decoded_pickle_payloads(&payload, payload.len() + 16);

        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, payload);
        assert!(decoded[0].1);
    }

    #[test]
    fn decoded_payloads_preserve_protocol0_operand_limit_after_inst() {
        let mut payload = b"(ios\nsystem\n(S'".to_vec();
        payload.resize(
            payload.len() + crate::opcode::MAX_PROTOCOL0_LINE_OPERAND_BYTES,
            b'A',
        );
        payload.extend_from_slice(b"'\ntR.");

        let decoded = decoded_pickle_payloads(&payload, payload.len() + 16);

        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, payload);
        assert!(decoded[0].1);
    }

    #[test]
    fn decoded_payloads_ignore_unstructured_protocol0_operand_limit_failures() {
        let mut payload = b"S'".to_vec();
        payload.resize(
            payload.len() + crate::opcode::MAX_PROTOCOL0_LINE_OPERAND_BYTES + 1,
            b'A',
        );

        assert!(decoded_pickle_payloads(&payload, payload.len() + 16).is_empty());
        let error = pickle_payload_extent_result(&payload, payload.len() + 16)
            .expect_err("overlong protocol 0 string should preserve its parse error");
        assert!(!error.scan_incomplete_prefix);
    }

    #[test]
    fn decoded_payloads_preserve_truncated_execution_prefixes() {
        for payload in [b"Pevil\nAAAAAAAA".as_slice(), b"\x80\x04N.Pevil\n"] {
            let decoded = decoded_pickle_payloads(payload, payload.len() + 16);

            assert!(decoded.iter().any(|(candidate, analysis_incomplete)| {
                *analysis_incomplete && candidate.starts_with(b"Pevil\n")
            }));
        }
    }

    #[test]
    fn short_base64_payload_evidence_distinguishes_prefixes_from_security_signals() {
        let has_evidence = |encoded: &str, payload: &[u8], analysis_incomplete| {
            base64_nested_payload_has_sufficient_evidence(
                encoded,
                payload,
                analysis_incomplete,
                false,
            )
        };
        assert!(!has_evidence("grouped", b"\x82\xba.", false));
        assert!(!has_evidence("grou", b"\x82\xba.", false));
        assert!(has_evidence("TlEu", b"NQ.", false));
        assert!(has_evidence("ly4=", b"\x97.", false));
        assert!(!has_evidence("grouped", b"\x82\xba.", true));
        assert!(has_evidence("UApY", b"P\nX", true));
        assert!(has_high_confidence_truncated_execution_prefix(b"P\nX"));
        assert!(!has_high_confidence_truncated_execution_prefix(b"P\x80\nX"));

        for value in ["!ly4!=", "!UAo!u", "!gAQ!="] {
            assert!(encoded_literal_may_contain_pickle(value));
            let windows = encoded_nested_literal_probe_windows(value, 64);
            assert!(
                windows.iter().any(|window| {
                    !decode_possible_encoded_pickle(window, TEST_MAX_NESTED_PICKLE_BYTES).is_empty()
                }),
                "missing decodable short payload window for {value:?}: {windows:?}",
            );
        }

        for value in [
            "g(x) = yc*lxc*10**(-p-b-1+ye) =",
            "lxc*10**(-p-b-1+ye) =",
            "if group and not (len(group)==1 and group[0][0] == 'equal'):",
            "if group.title not in title_group_map:",
        ] {
            let decoded = decode_possible_encoded_pickle(value, TEST_MAX_NESTED_PICKLE_BYTES);
            assert!(
                decoded.is_empty(),
                "unexpected decoded payloads for {value:?}: {:?}",
                decoded
                    .iter()
                    .map(|payload| (&payload.payload, payload.analysis_incomplete))
                    .collect::<Vec<_>>(),
            );
            let windows = encoded_nested_literal_probe_windows(value, 64);
            assert!(
                windows.iter().all(|window| {
                    decode_possible_encoded_pickle(window, TEST_MAX_NESTED_PICKLE_BYTES).is_empty()
                }),
                "unexpected decodable windows for {value:?}: {windows:?}",
            );
        }
    }

    #[test]
    fn decoded_payloads_ignore_execution_like_benign_text_and_suffixes() {
        let payloads = decoded_pickle_payloads(b"\x80\x04N.README", 64);
        assert_eq!(payloads, vec![(b"\x80\x04N.".as_slice(), false)]);

        assert!(decoded_pickle_payloads(b"(README benign text", 64).is_empty());
    }

    #[test]
    fn decoded_payloads_ignore_unstructured_execution_opcode_near_matches() {
        for payload in [
            b"\x80\x04N.README".as_slice(),
            b"(README is ordinary text",
            b"README is ordinary text",
            b"G12345678Q ordinary text",
            b"J1234Q ordinary text",
            b"K1Q ordinary text",
            b"NQ ordinary text",
        ] {
            assert!(!decoded_pickle_payloads(payload, payload.len() + 16)
                .iter()
                .any(|(_, analysis_incomplete)| *analysis_incomplete));
        }
    }

    #[test]
    fn execution_fallback_requires_valid_pickle_structure() {
        assert!(has_structurally_valid_execution_prefix(b"Pevil\n"));
        assert!(has_structurally_valid_execution_prefix(
            b"cos\nsystem\n(S'id'\ntR"
        ));
        assert!(!has_structurally_valid_execution_prefix(b"RREADME"));
        assert!(!has_structurally_valid_execution_prefix(
            b"(README is ordinary text"
        ));
        assert!(has_structurally_valid_execution_prefix(b"NQAAgAROLgAAAAAA"));
    }

    #[test]
    fn decoded_payloads_ignore_truncated_data_only_scalars() {
        for payload in [
            b"F1".as_slice(),
            b"I1",
            b"L1",
            b"S'value'",
            b"Vvalue",
            b"g0",
            b"p0",
        ] {
            assert!(decoded_pickle_payloads(payload, payload.len() + 16).is_empty());
        }
    }

    #[test]
    fn strict_base64_probes_distinguish_operand_bytes_and_budget_overflow() {
        for (pair, expected) in [("KQ", None), ("NQ", Some(0))] {
            let literal = format!("{}{pair}AAAgAROLg", "N".repeat(63));
            assert_eq!(
                strict_base64_execution_probe(literal.as_bytes(), false),
                expected
            );
        }
        for (count, expected) in [(64, None), (65, Some(22))] {
            let literal = format!(
                "{}{}gAROLg",
                "A".repeat(152 - 2 * count),
                "NQ".repeat(count)
            );
            assert_eq!(
                strict_base64_execution_probe(literal.as_bytes(), false),
                expected
            );
        }
    }

    #[test]
    fn strict_base64_literals_require_terminal_canonical_padding() {
        assert!(is_strict_base64_literal(b"gAR9Lg=="));
        assert!(is_strict_base64_literal(b"gAR9Lg"));
        assert!(!is_strict_base64_literal(b"gAR9Lg==NQ"));
        assert!(!is_strict_base64_literal(b"=gAR9Lg="));
        assert!(!is_strict_base64_literal(b"g=AR9Lg="));
        assert!(!is_strict_base64_literal(b"gAR9Lg===="));
        let has_raw_execution_probe = |encoded: &[u8]| {
            is_strict_base64_literal(encoded)
                && strict_base64_execution_probe(encoded, false).is_some()
        };
        let raw_probes: &[&[u8]] = &[
            b"NQAAAAAAgAROLg==",
            b"NNQAgAROLgAAAAAA",
            b"N0NQgAROLgAAAAAA",
            b"AAAANQAAAAAAgAROLg==",
        ];
        for &probe in raw_probes {
            assert!(has_raw_execution_probe(probe), "{probe:?}");
        }
        let mut separated_raw_probe = b"NQ".to_vec();
        separated_raw_probe.extend_from_slice(&[b'A'; 18]);
        separated_raw_probe.extend_from_slice(b"VkFBQUFBQUFBQUFBQUFBQUEKLg==");
        assert!(has_raw_execution_probe(&separated_raw_probe));
        let mut long_raw_probe = Vec::new();
        for _ in 0..6 {
            long_raw_probe.extend_from_slice(b"C+");
            long_raw_probe.extend_from_slice(&[b'A'; 43]);
        }
        long_raw_probe.extend_from_slice(b"QgAROLgAAAAAA");
        assert!(has_raw_execution_probe(&long_raw_probe));
        let mut opcode_budget_raw_probe = b"N".to_vec();
        opcode_budget_raw_probe.extend_from_slice(&[b'2'; 80]);
        opcode_budget_raw_probe.extend_from_slice(b"QgAROLgAAAAAA");
        assert!(has_raw_execution_probe(&opcode_budget_raw_probe));
        assert!(!has_raw_execution_probe(
            b"KFJFQURNRSBpcyBvcmRpbmFyeSB0ZXh0"
        ));
        assert!(!has_raw_execution_probe(b"ordinaryCNQHtext"));
        assert!(!has_raw_execution_probe(&vec![b'V'; 500_000]));
        assert!(!has_raw_execution_probe(
            &[b"junk".repeat(25_000), b"Q".to_vec()].concat()
        ));
        assert_eq!(
            confirmed_base64_pickle_spans(b"!VkFBQUFBQUFBQUFBQUFBQUEKLg==ab", 64),
            vec![(1, 29)]
        );
        let long_scalar = concat!(
            "VkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
            "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB",
            "QUFBQUFBQUFBQUFBQUFBQUFBCi4=",
        );
        assert_eq!(
            confirmed_base64_pickle_spans(
                format!("!{long_scalar}ab").as_bytes(),
                TEST_MAX_NESTED_PICKLE_BYTES,
            ),
            vec![(1, 1 + long_scalar.len())]
        );
        assert!(confirmed_base64_pickle_spans(b"gAR9LgNQ", 64).is_empty());
        assert!(confirmed_base64_pickle_spans(b"=gAR9Lg=", 64).is_empty());
        assert!(confirmed_base64_pickle_spans(b"NQAAAAAAgAROLg==", 64).is_empty());
    }

    #[test]
    fn protocol0_operand_limit_requires_prior_structured_opcode() {
        let mut payload = b"cos\nsystem\n(S'".to_vec();
        payload.resize(
            payload.len() + crate::opcode::MAX_PROTOCOL0_LINE_OPERAND_BYTES,
            b'A',
        );

        let error = pickle_payload_extent_result(&payload, payload.len() + 16)
            .expect_err("overlong nested operand should preserve its parse error");
        assert!(error.scan_incomplete_prefix);
    }

    #[test]
    fn protocol0_operand_limit_tracks_structured_evidence_beyond_prefix_probe() {
        let mut payload = b"(NNNNcos\nsystem\n(S'".to_vec();
        payload.resize(
            payload.len() + crate::opcode::MAX_PROTOCOL0_LINE_OPERAND_BYTES,
            b'A',
        );

        let error = pickle_payload_extent_result(&payload, payload.len() + 16)
            .expect_err("structured evidence after setup opcodes should survive the operand cap");
        assert!(error.scan_incomplete_prefix);
    }

    #[test]
    fn encoded_probe_windows_keep_protocol0_escaped_hex_pickle_candidates() {
        for encoded in [
            r"\x28\x64\x2e",
            r"\x49\x31\x0a\x2e",
            r"\x53\x27\x78\x27\x0a\x2e",
            r"\x56\x78\x0a\x2e",
            r"\x63\x6f\x73\x0a\x73\x79\x73\x74\x65\x6d\x0a\x2e",
            r"\X63\X6f\X73\X0a\X73\X79\X73\X74\X65\X6d\X0a\X2e",
            r"\x64\x2e",
            r"\x6c\x2e",
            r"\x69\x6f\x73\x0a\x73\x79\x73\x74\x65\x6d\x0a\x2e",
        ] {
            let value = format!("prefix-{encoded}-suffix");
            let windows = encoded_nested_literal_probe_windows(&value, 64);

            assert!(
                windows.iter().any(|window| window.starts_with(encoded)),
                "missing escaped-hex candidate window for {encoded}"
            );
        }
    }

    #[test]
    fn execution_opcode_detection_distinguishes_structural_nested_payloads() {
        assert!(!has_execution_opcode(b"\x80\x04}q\x00."));
        assert!(has_execution_opcode(
            b"\x80\x04\x8c\x08builtins\x94\x8c\x05print\x94\x93\x8c\x02hi\x85R."
        ));
        assert!(has_execution_opcode(b"\x80\x04cos\nsystem\nPfake_id\n."));
        assert!(looks_like_pickle_payload(
            b"\x80\x04cos\nsystem\nPfake_id\n.",
            TEST_MAX_NESTED_PICKLE_BYTES
        ));
        assert!(!has_execution_opcode(
            b"i\x69\xb2\x09\x48\xbe\x7d\x02\x6b\x23\x5f\xe0\xf7\x0a\x8a\x5c\x77"
        ));
    }

    #[test]
    fn truncated_prefix_fail_closed_handles_minimum_evidence_and_near_matches() {
        let cases: &[(&[u8], bool)] = &[
            (b"\x80\x00", true),
            (b"\x80\x04", true),
            (b"\x80\x06", false),
            (b"cp", true),
            (b"cposix\n", true),
            (b"c", false),
            (b"c\xff", false),
            (b"\x80\x04]K\x01aK\x02aK\x03a", true),
            (b"\x80\x04\x95\x1f\x00\x00\x00\x00", true),
            (b"\x80\x04AAAAAAAA", false),
            (b"\x80\x04\xff\xff\xff\xff", false),
            (b"cos\nsystem\nAAAAAAAA", true),
            (b"ios\nsystem\nAAAAAAAA", true),
            (
                b"i\x69\xb2\x09\x48\xbe\x7d\x02\x6b\x23\x5f\xe0\xf7\x0a\x8a\x5c\x77",
                false,
            ),
            (b"inner\x94\x8c\x04data\x94s.BBBBB", false),
            (b"S'not-a-full-pickle'\nAAAA", false),
            (b"Vnot-a-full-pickle\nAAAA", false),
            (b"}q\x00BBBBBBBB", false),
        ];
        for &(prefix, expected) in cases {
            assert_eq!(
                truncated_pickle_prefix_requires_fail_closed(prefix),
                expected,
                "{prefix:?}"
            );
        }
        fn offsets(payload: &[u8]) -> Vec<usize> {
            nested_pickle_probe_offsets(payload).collect()
        }
        assert_eq!(offsets(b"cxxx\nxxx\n)R."), vec![0]);
        let near_matches: &[&[u8]] = &[
            b"config\nvalue\nplain prose",
            b"config\nvalue\nplain prose\n",
            b"instance\nvalue\nplain prose",
            b"instance\nvalue\nplain prose\n",
            b"instance prose instance instance audit\nlist status prose nested config nested list\nclient budget value\nstatus audit audit audit nested plain client\n",
            b"client config instance\nvalue list budget client\nclient nested model\naudit instance plain config budget client report\n",
            b"client plain config report instance list client instance\nstatus\nconfig\ninstance budget report value\n",
            b"audit client\nbudget instance instance budget instance\nplain\nprose client status\n",
            b"client\nstatus\njust plain prose\nget\n",
        ];
        for &payload in near_matches {
            assert!(offsets(payload).is_empty(), "{payload:?}");
        }
        let mut long_global = b"cattacker\nfactory\n(".to_vec();
        long_global.extend_from_slice(&vec![b'N'; 2000]);
        long_global.extend_from_slice(b"tR.");
        assert!(offsets(&long_global).contains(&0));
        let mut long_global_operand = b"cattacker\nfactory\n(V".to_vec();
        long_global_operand.extend_from_slice(&vec![b'A'; 2000]);
        long_global_operand.extend_from_slice(b"\ntR.");
        assert!(offsets(&long_global_operand).contains(&0));
        let mut long_binary_operand = b"cattacker\nfactory\nX".to_vec();
        long_binary_operand.extend_from_slice(&2000u32.to_le_bytes());
        long_binary_operand.extend_from_slice(&vec![b'A'; 2000]);
        long_binary_operand.extend_from_slice(b"\x85R.");
        assert!(offsets(&long_binary_operand).contains(&0));
        assert!(offsets(b"cos\nsystem\nAAAAAAAA").contains(&0));
        assert_eq!(offsets(b"(ios\nsystem\n."), vec![0]);
        assert_eq!(offsets(b"(d."), vec![0]);
        assert_eq!(offsets(b"(l."), vec![0]);
        assert!(oversized_decoded_pickle_prefix_requires_fail_closed(
            b"\x80\x06cos\nsystem\n)R.",
            2
        ));
        assert!(!oversized_decoded_pickle_prefix_requires_fail_closed(
            b"config\nvalue\nplain prose",
            2
        ));
    }

    #[test]
    fn grouped_stack_effects_preserve_validity_depth_and_marks() {
        let check = |name,
                     before,
                     initial_marks: &[usize],
                     after: Option<usize>,
                     expected_marks: &[usize]| {
            let opcode = ParsedOpcode {
                name,
                ..parse_opcode(b"N", 0, 1).unwrap()
            };
            let mut depth = before;
            let mut marks = initial_marks.to_vec();
            let valid = validate_pickle_stack_effect(&opcode, &mut depth, &mut marks);
            let context = format!("{name}: depth={before}, marks={initial_marks:?}");
            assert_eq!(valid, after.is_some(), "{context}");
            assert_eq!(depth, after.unwrap_or(before), "{context}");
            assert_eq!(marks, expected_marks, "{context}");
        };
        let mark_states: &[&[usize]] = &[&[], &[0], &[0, 2], &[0, 6]];
        for (names, expected_depths) in [
            (
                "TUPLE1 BINPERSID",
                [None, Some(1), Some(2), Some(3), Some(4)],
            ),
            (
                "TUPLE2 APPEND REDUCE NEWOBJ BUILD STACK_GLOBAL",
                [None, None, Some(1), Some(2), Some(3)],
            ),
            (
                "TUPLE3 SETITEM NEWOBJ_EX",
                [None, None, None, Some(1), Some(2)],
            ),
            (
                "PERSID GET BINGET LONG_BINGET NEXT_BUFFER",
                [Some(1), Some(2), Some(3), Some(4), Some(5)],
            ),
        ] {
            for name in names.split_whitespace() {
                for (before, after) in expected_depths.into_iter().enumerate() {
                    for &marks in mark_states {
                        check(name, before, marks, after, marks);
                    }
                }
            }
        }
        // Fixed outcomes include empty, nested, and inconsistent marks; do not repair them.
        for (names, expected_depths) in [
            (
                "POP_MARK APPENDS SETITEMS ADDITEMS",
                [None, Some(0), Some(2), Some(6)],
            ),
            (
                "TUPLE LIST DICT FROZENSET OBJ INST",
                [None, Some(1), Some(3), Some(7)],
            ),
        ] {
            for name in names.split_whitespace() {
                for before in 0..=4 {
                    for ((&marks, after), expected_marks) in mark_states
                        .iter()
                        .zip(expected_depths)
                        .zip([&[][..], &[], &[0], &[0]])
                    {
                        check(name, before, marks, after, expected_marks);
                    }
                }
            }
        }
    }

    #[test]
    fn stack_validation_models_batch_container_mutation_and_protocol5_buffers() {
        assert!(!looks_like_pickle_payload(
            b"\x80\x04](ea.",
            TEST_MAX_NESTED_PICKLE_BYTES
        ));
        assert!(looks_like_pickle_payload(
            b"\x80\x05\x97.",
            TEST_MAX_NESTED_PICKLE_BYTES
        ));
    }

    #[test]
    fn byte_bounded_string_windows_preserve_utf8_boundaries() {
        assert_eq!(take_bytes_str("abc", 2), "ab");
        assert_eq!(take_bytes_str("a\u{2603}b", 2), "a");
        assert_eq!(take_bytes_str("a\u{2603}b", 4), "a\u{2603}");
    }
}
