use std::collections::{BTreeSet, HashMap};

use crate::opcode::{parse_opcode, ArgValue, ParsedOpcode, STACK_GLOBAL_STRING_OPCODES};
use crate::policy::global_severity;
use crate::stack::{stack_value_from_text_arg, GlobalRef, StackValue};

const POST_BUDGET_REDUCE_PROXIMITY_BYTES: usize = 64;
const POST_BUDGET_REDUCE_BYTES: &[u8] = b"Rob\x81\x92";

// A byte cap on the input alone does not bound overlapping raw candidates,
// repeated memo reads, or the number of Python objects in the report.
const MAX_PASS_WORK_BYTES: usize = 4 * 1024 * 1024;
const MAX_RAW_LINE_WORK_BYTES: usize = 256 * 1024;
const MAX_EVIDENCE_BYTES_PER_SEVERITY: usize = 256 * 1024;
const MIN_EVIDENCE_COST: usize = 256;
const MAX_TAIL_STATE_ENTRIES: usize = 65_536;

// Even an unresolved write cannot remove an occupied public slot. Thus
// MEMOIZE targets a slot in [occupied, occupied + unresolved_writes].
// Build an ordered index only after uncertainty arises. Remove invalidated
// keys from it so repeated writes never rescan a large unaffected memo.
#[derive(Default)]
pub(crate) struct MemoSlots {
    occupied: i64,
    pub(crate) unresolved_writes: i64,
    live: Option<BTreeSet<i64>>,
}

impl MemoSlots {
    pub(crate) fn next_index(&self) -> Option<i64> {
        (self.unresolved_writes == 0).then_some(self.occupied)
    }

    pub(crate) fn record_write(&mut self, index: i64, fresh: bool) {
        if index >= 0 {
            self.occupied += i64::from(fresh);
            if let Some(live) = self.live.as_mut() {
                live.insert(index);
            }
        }
    }

    pub(crate) fn invalidate(
        &mut self,
        opcode: &ParsedOpcode,
        keys: impl Iterator<Item = i64>,
    ) -> Vec<i64> {
        let upper = self.occupied.saturating_add(self.unresolved_writes);
        self.unresolved_writes = self.unresolved_writes.saturating_add(1);
        if matches!(opcode.arg, ArgValue::OversizedMemoIndex) {
            return vec![];
        }
        let live = self
            .live
            .get_or_insert_with(|| keys.filter(|key| *key >= 0).collect());
        if opcode.name != "MEMOIZE" {
            return std::mem::take(live).into_iter().collect();
        }
        let aliases: Vec<_> = live.range(self.occupied..=upper).copied().collect();
        for index in &aliases {
            live.remove(index);
        }
        aliases
    }
}

pub(crate) struct PostBudgetGlobalMatch {
    pub(crate) module: String,
    pub(crate) name: String,
    pub(crate) position: usize,
    pub(crate) reduce_proximate: bool,
    pub(crate) severity: &'static str,
}

impl PostBudgetGlobalMatch {
    pub(crate) fn pattern(&self) -> String {
        format!("{}\n{}", self.module, self.name)
    }
}

#[derive(Default)]
struct PostBudgetMatches {
    position_offset: usize,
    slots: HashMap<usize, Vec<usize>>,
    matches: Vec<PostBudgetGlobalMatch>,
    work_bytes: usize,
    evidence_bytes: [usize; 2],
    incomplete: bool,
}

impl PostBudgetMatches {
    // References inherited from the main scan already carry absolute positions.
    fn absolute_position(&self, index: usize) -> usize {
        self.position_offset.saturating_add(index)
    }

    fn charge_work(&mut self, bytes: usize) -> Option<()> {
        if bytes > MAX_PASS_WORK_BYTES - self.work_bytes {
            self.incomplete = true;
            return None;
        }
        self.work_bytes += bytes;
        Some(())
    }

    fn severity(&mut self, module: &str, name: &str) -> Option<&'static str> {
        self.charge_work((module.len() + name.len()).max(64))?;
        // Dotted policy checks every possible module/name split in each suffix.
        let dots = name.bytes().filter(|&b| b == b'.').take(64).count();
        self.charge_work(dots * dots * 64)?;
        if module == "__main__" {
            return Some("warning");
        }
        global_severity(module, name)
    }

    fn record(
        &mut self,
        module: &str,
        name: &str,
        position: usize,
        severity: &'static str,
        reduce_proximate: bool,
        raw_only: bool,
    ) {
        // Store a reference's strings just once. Updates to an existing slot
        // remain possible even when the report has no room for new evidence.
        if let Some(indices) = self.slots.get(&position) {
            for &index in indices {
                let found = &mut self.matches[index];
                if found.module == module && found.name == name {
                    if !raw_only {
                        found.reduce_proximate |= reduce_proximate;
                    }
                    return;
                }
            }
        }
        let critical = reduce_proximate || severity == "critical";
        let used = &mut self.evidence_bytes[usize::from(critical)];
        let cost = (module.len() + name.len()).max(MIN_EVIDENCE_COST);
        if cost > MAX_EVIDENCE_BYTES_PER_SEVERITY - *used {
            self.incomplete = true;
            return;
        }
        *used += cost;
        self.slots
            .entry(position)
            .or_default()
            .push(self.matches.len());
        self.matches.push(PostBudgetGlobalMatch {
            module: module.to_owned(),
            name: name.to_owned(),
            // The raw pass historically reports the module's first byte.
            position: position.saturating_add(usize::from(raw_only)),
            reduce_proximate,
            severity,
        });
    }
}

pub(crate) fn post_budget_global_matches(
    payload: &[u8],
    tail_start: usize,
    position_offset: usize,
    initial_stack: &[StackValue],
    initial_memo: &HashMap<i64, StackValue>,
    unresolved_writes: i64,
) -> (Vec<PostBudgetGlobalMatch>, bool) {
    let mut sink = PostBudgetMatches {
        position_offset,
        ..Default::default()
    };
    record_post_budget_opcode_stream(
        payload,
        tail_start,
        initial_stack,
        initial_memo,
        unresolved_writes,
        &mut sink,
    );
    sink.work_bytes = 0;

    // Raw GLOBAL and INST candidates on one line share their name and
    // both delimiters. Advance only when a marker needs another line.
    let bytes = payload.iter().enumerate().skip(tail_start);
    let mut ends = bytes
        .clone()
        .filter_map(|(i, &b)| (b == b'\n').then_some(i))
        .peekable();
    let mut mid = 0;
    let mut module_line = "";
    let mut name = "";
    let mut line_work = 0;
    for (index, &byte) in bytes {
        match byte {
            b'c' | b'i' => {
                let start = index + 1;
                if index >= mid {
                    line_work = 0;
                    mid = ends.find(|&pos| pos > index).unwrap_or(payload.len());
                    name = ends
                        .peek()
                        .and_then(|&end| std::str::from_utf8(&payload[mid + 1..end]).ok())
                        .unwrap_or("");
                    // A marker after invalid bytes may still begin a valid reference.
                    module_line = payload[start..mid]
                        .utf8_chunks()
                        .last()
                        .filter(|chunk| chunk.invalid().is_empty())
                        .map_or("", |chunk| chunk.valid());
                }
                if name.is_empty() || start == mid || start < mid - module_line.len() {
                    continue;
                }
                // The byte before start is ASCII, so this is a character boundary.
                let module = &module_line[start - (mid - module_line.len())..];
                // Leave work for subsequent lines even if this name is shared
                // by thousands of overlapping candidate modules.
                let cost = module.len() + name.len();
                if cost > MIN_EVIDENCE_COST {
                    if cost > MAX_RAW_LINE_WORK_BYTES - line_work {
                        sink.incomplete = true;
                        continue;
                    }
                    line_work += cost;
                }
                let Some(severity) = sink.severity(module, name) else {
                    continue;
                };
                sink.record(
                    module,
                    name,
                    sink.absolute_position(index),
                    severity,
                    has_reduce_class_byte_nearby(payload, mid + name.len() + 2),
                    true,
                );
            }
            0x82..=0x84 if sink.charge_work(64).is_some() => {
                record_post_budget_extension_ref(payload, index, &mut sink)
            }
            _ => {}
        }
    }
    (sink.matches, sink.incomplete)
}

// Both passes use the same bounded payload, so inherited text spans need
// no materialization. Convert a memo value only when a GET reads it.
fn inherited_stack_value(value: &StackValue) -> StackValue {
    match value {
        StackValue::Constructed { reference, .. } => StackValue::Global(reference.clone()),
        StackValue::TextSpan { .. }
        | StackValue::Text { .. }
        | StackValue::Global(_)
        | StackValue::Mark => value.clone(),
        _ => StackValue::Other,
    }
}

fn copy_cost(value: &StackValue, materialize_span: bool) -> usize {
    match value {
        StackValue::Text { value, .. } => value.len(),
        StackValue::TextSpan { start, end, .. } if materialize_span => end - start,
        StackValue::Global(reference) | StackValue::Constructed { reference, .. } => {
            reference.module.len() + reference.name.len()
        }
        _ => 0,
    }
}

fn record_post_budget_opcode_stream(
    payload: &[u8],
    mut index: usize,
    initial_stack: &[StackValue],
    initial_memo: &HashMap<i64, StackValue>,
    unresolved_writes: i64,
    sink: &mut PostBudgetMatches,
) {
    let mut stack: Vec<_> = initial_stack.iter().map(inherited_stack_value).collect();
    let mut memo_overlay: HashMap<i64, StackValue> = HashMap::new();
    // The main interpreter uses negative keys for internal object identities.
    // Only public slots contribute to pickle's len(memo) for MEMOIZE.
    let initial_memo_len = initial_memo.keys().filter(|key| **key >= 0).count() as i64;
    let mut slots = MemoSlots {
        occupied: initial_memo_len,
        unresolved_writes,
        ..MemoSlots::default()
    };

    while index < payload.len() {
        let parsed = match parse_opcode(payload, index, payload.len()) {
            Ok(parsed) => parsed,
            Err(error) if error.report_index.is_none() => {
                stack.clear();
                // Do not restore inherited bindings invalidated by an uncertain write.
                if slots.next_index().is_some() {
                    // HashMap::clear keeps its allocation. Many tiny valid
                    // writes followed by errors would repeatedly sweep the
                    // previous high-water capacity. Retain only small maps.
                    if memo_overlay.capacity() > 64 {
                        memo_overlay = HashMap::new();
                    } else {
                        memo_overlay.clear();
                    }
                    slots.occupied = initial_memo_len;
                }
                index += 1;
                continue;
            }
            Err(_) => break,
        };

        if stack.len() + memo_overlay.len() > MAX_TAIL_STATE_ENTRIES {
            sink.incomplete = true;
            break;
        }
        if handle_post_budget_opcode(
            &parsed,
            payload,
            &mut stack,
            &mut memo_overlay,
            &mut slots,
            initial_memo,
            sink,
        )
        .is_none()
        {
            break;
        }

        index = parsed.next;
        if parsed.name == "STOP" {
            break;
        }
    }
}

fn handle_post_budget_opcode(
    opcode: &ParsedOpcode,
    payload: &[u8],
    stack: &mut Vec<StackValue>,
    memo_overlay: &mut HashMap<i64, StackValue>,
    slots: &mut MemoSlots,
    initial_memo: &HashMap<i64, StackValue>,
    sink: &mut PostBudgetMatches,
) -> Option<()> {
    match opcode.name {
        name if STACK_GLOBAL_STRING_OPCODES.contains(&name) => {
            if let ArgValue::Text(text) | ArgValue::DecodedString { text, .. } = &opcode.arg {
                sink.charge_work(text.len())?;
            }
            stack.push(stack_value_from_text_arg(&opcode.arg, payload));
        }
        // Only text operands and callable references need their values in this pass.
        "NONE" | "NEWTRUE" | "NEWFALSE" | "BININT" | "BININT1" | "BININT2" | "LONG" | "LONG1"
        | "LONG4" | "INT" | "FLOAT" | "BINFLOAT" | "BINBYTES" | "BINBYTES8" | "SHORT_BINBYTES"
        | "BYTEARRAY8" | "NEXT_BUFFER" | "EMPTY_TUPLE" | "EMPTY_LIST" | "EMPTY_DICT"
        | "EMPTY_SET" => stack.push(StackValue::Other),
        "MARK" => stack.push(StackValue::Mark),
        "POP" => {
            stack.pop();
        }
        "DUP" => {
            if let Some(value) = stack.last() {
                sink.charge_work(copy_cost(value, false))?;
                stack.push(value.clone());
            }
        }
        "TUPLE" | "LIST" | "DICT" | "SET" | "FROZENSET" => {
            pop_to_mark(stack);
            stack.push(StackValue::Other);
        }
        "TUPLE1" => collapse_top_n(stack, 1),
        "TUPLE2" => collapse_top_n(stack, 2),
        "TUPLE3" => collapse_top_n(stack, 3),
        "APPEND" | "SETITEM" => {
            discard_value_operand_preserving_mark(stack);
            if opcode.name == "SETITEM" {
                discard_value_operand_preserving_mark(stack);
            }
        }
        "POP_MARK" | "APPENDS" | "SETITEMS" | "ADDITEMS" => {
            pop_to_mark(stack);
        }
        "PUT" | "BINPUT" | "LONG_BINPUT" | "MEMOIZE" => {
            let index = if opcode.name == "MEMOIZE" {
                slots.next_index()
            } else {
                opcode.arg.as_i64().filter(|&key| key >= 0)
            };
            let Some(index) = index else {
                // The live-key filter also masks inherited values without
                // copying them into the bounded tail overlay.
                slots.invalidate(
                    opcode,
                    initial_memo.keys().chain(memo_overlay.keys()).copied(),
                );
                return Some(());
            };
            if let Some(value) = stack.last() {
                sink.charge_work(copy_cost(value, false))?;
                let fresh = memo_overlay.insert(index, value.clone()).is_none()
                    && !initial_memo.contains_key(&index);
                slots.record_write(index, fresh);
            }
        }
        "GET" | "BINGET" | "LONG_BINGET" => {
            if let Some(index) = opcode
                .arg
                .as_i64()
                .filter(|index| slots.live.as_ref().is_none_or(|live| live.contains(index)))
            {
                let value = memo_overlay
                    .get(&index)
                    .or_else(|| initial_memo.get(&index))
                    .unwrap_or(&StackValue::Other);
                sink.charge_work(copy_cost(value, false))?;
                stack.push(inherited_stack_value(value));
            } else {
                stack.push(StackValue::Other);
            }
        }
        "GLOBAL" | "INST" | "STACK_GLOBAL" | "EXT1" | "EXT2" | "EXT4" => {
            let position = sink.absolute_position(opcode.pos);
            let reference = match opcode.name {
                "GLOBAL" | "INST" => {
                    sink.charge_work(opcode.next - opcode.pos)?;
                    if opcode.name == "INST" {
                        pop_to_mark(stack);
                    }
                    let (module, name) = opcode.arg.global_parts();
                    GlobalRef::new(module, name, position)
                }
                "STACK_GLOBAL" => {
                    let name = stack.pop();
                    let module = stack.pop();
                    for value in name.iter().chain(&module) {
                        sink.charge_work(copy_cost(value, true))?;
                    }
                    GlobalRef::from_stack_operands(
                        module.as_ref(),
                        name.as_ref(),
                        payload,
                        position,
                    )
                }
                _ => GlobalRef::extension(opcode.arg.as_i64().unwrap_or_default(), position),
            };
            record_post_budget_global_ref(
                &reference,
                opcode.name == "INST",
                opcode.next,
                payload,
                sink,
            );
            stack.push(StackValue::Global(reference));
        }
        "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" | "BUILD" | "OBJ" => {
            let callable = if opcode.name == "OBJ" {
                pop_to_mark(stack)
            } else {
                let count = if opcode.name == "NEWOBJ_EX" { 3 } else { 2 };
                stack
                    .len()
                    .checked_sub(count)
                    .and_then(|start| stack.drain(start..).next())
            };
            if let Some(StackValue::Global(reference)) = callable {
                record_post_budget_global_ref(&reference, true, opcode.next, payload, sink);
                if !reference.malformed {
                    stack.push(StackValue::Global(reference));
                    return Some(());
                }
            }
            stack.push(StackValue::Other);
        }
        _ => {}
    }
    Some(())
}

fn record_post_budget_global_ref(
    reference: &GlobalRef,
    force_reduce_proximate: bool,
    proximity_start: usize,
    payload: &[u8],
    sink: &mut PostBudgetMatches,
) {
    if reference.malformed && reference.module != "copyreg.extension" {
        return;
    }
    let Some(severity) = sink.severity(&reference.module, &reference.name) else {
        return;
    };
    if reference.module.is_empty() || reference.name.is_empty() {
        return;
    }
    sink.record(
        &reference.module,
        &reference.name,
        reference.position,
        severity,
        force_reduce_proximate || has_reduce_class_byte_nearby(payload, proximity_start),
        false,
    );
}

fn discard_value_operand_preserving_mark(stack: &mut Vec<StackValue>) {
    if !matches!(stack.last(), Some(StackValue::Mark)) {
        stack.pop();
    }
}

fn pop_to_mark(stack: &mut Vec<StackValue>) -> Option<StackValue> {
    let mut first = None;
    while let Some(item) = stack.pop() {
        if matches!(item, StackValue::Mark) {
            break;
        }
        first = Some(item);
    }
    first
}

fn collapse_top_n(stack: &mut Vec<StackValue>, count: usize) {
    if let Some(start) = stack.len().checked_sub(count) {
        if !stack[start..]
            .iter()
            .any(|value| matches!(value, StackValue::Mark))
        {
            stack.truncate(start);
        }
    }
    stack.push(StackValue::Other);
}

fn record_post_budget_extension_ref(payload: &[u8], index: usize, sink: &mut PostBudgetMatches) {
    let Ok(ParsedOpcode {
        arg: ArgValue::Int(extension_code),
        next,
        ..
    }) = parse_opcode(payload, index, payload.len())
    else {
        return;
    };
    sink.record(
        "copyreg.extension",
        &format!("code_{extension_code}"),
        sink.absolute_position(index),
        "warning",
        has_reduce_class_byte_nearby(payload, next),
        false,
    );
}

fn has_reduce_class_byte_nearby(payload: &[u8], start: usize) -> bool {
    let end = start
        .saturating_add(POST_BUDGET_REDUCE_PROXIMITY_BYTES)
        .min(payload.len());
    payload[start..end]
        .iter()
        .any(|byte| POST_BUDGET_REDUCE_BYTES.contains(byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncertain_memo_targets_keep_occupied_slots_and_discard_live_aliases_once() {
        let mut slots = MemoSlots::default();
        let keys = [-1, 0, 3];
        for key in keys {
            slots.record_write(key, true);
        }
        assert_eq!(slots.next_index(), Some(2));
        let parse = |payload: &[u8]| parse_opcode(payload, 0, payload.len()).ok().unwrap();
        let oversized = parse(b"p9223372036854775808\n");
        assert!(slots.invalidate(&oversized, keys.into_iter()).is_empty());
        let implicit = parse(b"\x94");
        assert_eq!(slots.invalidate(&implicit, keys.into_iter()), [3]);
        assert!(slots.invalidate(&implicit, keys.into_iter()).is_empty());
        slots.record_write(3, false);
        assert_eq!(slots.occupied, 2);
        assert_eq!(slots.invalidate(&implicit, keys.into_iter()), [3]);
        let invalid = parse(b"p?\n");
        assert_eq!(slots.invalidate(&invalid, keys.into_iter()), [0]);
        assert!(slots.invalidate(&invalid, keys.into_iter()).is_empty());
    }

    #[test]
    fn raw_lines_preserve_offsets_and_interleaved_extensions_after_stop() {
        let tail = b".\xffcos\nsystem\n\x82\x0ai__main__\nf\nc\nignored\ncos\nsystem";
        let (matches, incomplete) =
            post_budget_global_matches(tail, 0, 100, &[], &HashMap::new(), 0);
        assert!(!incomplete);
        let observed: Vec<_> = matches
            .iter()
            .map(|m| (m.position, m.module.as_str(), m.name.as_str()))
            .collect();
        assert_eq!(
            observed,
            [
                (103, "os", "system"),
                (113, "copyreg.extension", "code_10"),
                (116, "__main__", "f")
            ]
        );
    }

    #[test]
    fn structured_and_raw_hits_share_opcode_keys_but_keep_distinct_offsets() {
        let payload = b"cos\nsystem\nios\nsystem\n.cos\nsystem\n";
        let (matches, incomplete) =
            post_budget_global_matches(payload, 0, 100, &[], &HashMap::new(), 0);
        assert!(!incomplete);
        let positions: Vec<_> = matches.iter().map(|m| m.position).collect();
        assert_eq!(positions, [100, 111, 124]);
        assert!(matches[1].reduce_proximate); // Structured INST retains its stronger evidence.
    }

    #[test]
    fn repeated_markers_in_an_unterminated_tail_do_not_hide_extensions() {
        let mut tail = b".\n".to_vec();
        tail.extend_from_slice(&[b'c'; 16384]);
        tail.extend_from_slice(b"\x83\x01\x00R");
        let (matches, incomplete) =
            post_budget_global_matches(&tail, 0, 0, &[], &HashMap::new(), 0);
        assert!(!incomplete);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].position, 16386);
        assert!(matches[0].reduce_proximate);
    }

    #[test]
    fn overlapping_non_matches_leave_work_for_a_short_dangerous_suffix() {
        let mut tail = b".".to_vec();
        tail.extend_from_slice(&[b'c'; 4096]);
        tail.extend_from_slice(b"cos\nsystem\n");
        let (matches, incomplete) =
            post_budget_global_matches(&tail, 0, 0, &[], &HashMap::new(), 0);
        assert!(incomplete);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern(), "os\nsystem");
    }

    #[test]
    fn full_warning_budget_keeps_critical_hits_and_updates_existing_slots() {
        let warning_capacity = MAX_EVIDENCE_BYTES_PER_SEVERITY / MIN_EVIDENCE_COST;
        let mut sink = PostBudgetMatches::default();
        for pos in 0..=warning_capacity {
            sink.record("__main__", "f", pos, "warning", false, false);
        }
        assert!(sink.incomplete);
        assert_eq!(sink.matches.len(), warning_capacity);
        sink.record("__main__", "f", 0, "warning", true, false);
        sink.record(
            "os",
            "system",
            warning_capacity + 1,
            "critical",
            false,
            false,
        );
        assert_eq!(sink.matches.len(), warning_capacity + 1);
        assert!(sink.matches[0].reduce_proximate);
        assert_eq!(sink.matches[warning_capacity].pattern(), "os\nsystem");
    }

    #[test]
    fn repeated_memo_copies_stop_without_disabling_raw_evidence() {
        let value = StackValue::Text {
            value: "v".repeat(64 * 1024).into(),
            memo_read: false,
        };
        let mut payload = b"h\x000".repeat(MAX_PASS_WORK_BYTES / (64 * 1024) + 1);
        payload.extend_from_slice(b".cos\nsystem\n");
        let (matches, incomplete) =
            post_budget_global_matches(&payload, 0, 0, &[], &HashMap::from([(0, value)]), 0);
        assert!(incomplete);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].pattern(), "os\nsystem");
    }

    #[test]
    fn raw_sweep_and_structured_pass_share_bounded_positions() {
        let payload = b"cos\nsystem\nfoo\x8c\x06system\x93.cbuiltins\neval\n";
        let start = 14;
        let inherited = StackValue::TextSpan {
            start: 1,
            end: 3,
            memo_read: false,
        };
        let bounded = &payload[..payload.len() - 1];
        let (matches, incomplete) =
            post_budget_global_matches(bounded, start, 160, &[inherited], &HashMap::new(), 0);
        assert!(!incomplete);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].position, 160 + start + 8);
        assert_eq!(matches[0].pattern(), "os\nsystem");
    }
}
