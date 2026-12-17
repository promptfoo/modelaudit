use std::collections::{hash_map::Entry, HashMap};

use crate::opcode::{parse_opcode, ArgValue, ParsedOpcode, STACK_GLOBAL_STRING_OPCODES};
use crate::policy::global_severity;
use crate::stack::{stack_value_from_text_arg, GlobalRef, StackValue};

const POST_BUDGET_REDUCE_PROXIMITY_BYTES: usize = 64;
const POST_BUDGET_REDUCE_BYTES: &[u8] = b"Rob\x81\x92";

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
    slots: HashMap<(usize, Box<str>, Box<str>), usize>,
    matches: Vec<PostBudgetGlobalMatch>,
}

impl PostBudgetMatches {
    // References inherited from the main scan already carry absolute positions.
    fn absolute_position(&self, index: usize) -> usize {
        self.position_offset.saturating_add(index)
    }

    fn get_or_insert(
        &mut self,
        module: &str,
        name: &str,
        position: usize,
        severity: &'static str,
    ) -> (&mut PostBudgetGlobalMatch, bool) {
        let index = match self.slots.entry((position, module.into(), name.into())) {
            Entry::Occupied(slot) => return (&mut self.matches[*slot.get()], false),
            Entry::Vacant(slot) => *slot.insert(self.matches.len()),
        };
        self.matches.push(PostBudgetGlobalMatch {
            module: module.to_owned(),
            name: name.to_owned(),
            position,
            reduce_proximate: false,
            severity,
        });
        (&mut self.matches[index], true)
    }
}

pub(crate) fn post_budget_global_matches(
    payload: &[u8],
    tail_start: usize,
    position_offset: usize,
    initial_stack: &[StackValue],
    initial_memo: &HashMap<i64, StackValue>,
) -> Vec<PostBudgetGlobalMatch> {
    let mut sink = PostBudgetMatches {
        position_offset,
        ..Default::default()
    };
    record_post_budget_opcode_stream(payload, tail_start, initial_stack, initial_memo, &mut sink);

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
    for (index, &byte) in bytes {
        match byte {
            b'c' | b'i' => {
                let start = index + 1;
                if index >= mid {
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
                let Some(severity) = post_budget_global_severity(module, name) else {
                    continue;
                };
                // Both passes key on the opcode. A raw-only match still reports
                // the module's first byte, as it did before deduplication.
                let raw_position = sink.absolute_position(start);
                let (found, inserted) =
                    sink.get_or_insert(module, name, sink.absolute_position(index), severity);
                if inserted {
                    found.position = raw_position;
                    found.reduce_proximate =
                        has_reduce_class_byte_nearby(payload, mid + name.len() + 2);
                }
            }
            0x82..=0x84 => record_post_budget_extension_ref(payload, index, &mut sink),
            _ => {}
        }
    }
    sink.matches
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

fn record_post_budget_opcode_stream(
    payload: &[u8],
    mut index: usize,
    initial_stack: &[StackValue],
    initial_memo: &HashMap<i64, StackValue>,
    sink: &mut PostBudgetMatches,
) {
    let mut stack: Vec<_> = initial_stack.iter().map(inherited_stack_value).collect();
    let mut memo_overlay: HashMap<i64, StackValue> = HashMap::new();
    let initial_memo_len = i64::try_from(initial_memo.len()).unwrap_or(i64::MAX);
    let mut memo_len = initial_memo_len;

    while index < payload.len() {
        let parsed = match parse_opcode(payload, index, payload.len()) {
            Ok(parsed) => parsed,
            Err(error) if error.report_index.is_none() => {
                stack.clear();
                memo_overlay.clear();
                memo_len = initial_memo_len;
                index += 1;
                continue;
            }
            Err(_) => break,
        };

        handle_post_budget_opcode(
            &parsed,
            payload,
            &mut stack,
            &mut memo_overlay,
            &mut memo_len,
            initial_memo,
            sink,
        );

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
    memo_len: &mut i64,
    initial_memo: &HashMap<i64, StackValue>,
    sink: &mut PostBudgetMatches,
) {
    match opcode.name {
        name if STACK_GLOBAL_STRING_OPCODES.contains(&name) => {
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
            if let Some(value) = stack.last().cloned() {
                stack.push(value);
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
        "PUT" | "BINPUT" | "LONG_BINPUT" => {
            if let (Some(index), Some(value)) = (opcode.arg.as_i64(), stack.last().cloned()) {
                if memo_overlay.insert(index, value).is_none() && !initial_memo.contains_key(&index)
                {
                    *memo_len = (*memo_len).saturating_add(1);
                }
            }
        }
        "MEMOIZE" => {
            if let Some(value) = stack.last().cloned() {
                memo_overlay.insert(*memo_len, value);
                *memo_len = (*memo_len).saturating_add(1);
            }
        }
        "GET" | "BINGET" | "LONG_BINGET" => {
            if let Some(index) = opcode.arg.as_i64() {
                let value = memo_overlay
                    .get(&index)
                    .cloned()
                    .or_else(|| initial_memo.get(&index).map(inherited_stack_value))
                    .unwrap_or(StackValue::Other);
                stack.push(value);
            }
        }
        "GLOBAL" | "INST" | "STACK_GLOBAL" | "EXT1" | "EXT2" | "EXT4" => {
            let position = sink.absolute_position(opcode.pos);
            let reference = match opcode.name {
                "GLOBAL" | "INST" => {
                    if opcode.name == "INST" {
                        pop_to_mark(stack);
                    }
                    let (module, name) = opcode.arg.global_parts();
                    GlobalRef::new(module, name, position)
                }
                "STACK_GLOBAL" => {
                    let name = stack.pop();
                    let module = stack.pop();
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
                    return;
                }
            }
            stack.push(StackValue::Other);
        }
        _ => {}
    }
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
    let Some(severity) = post_budget_global_severity(&reference.module, &reference.name) else {
        return;
    };
    if reference.module.is_empty() || reference.name.is_empty() {
        return;
    }
    let (found, _) = sink.get_or_insert(
        &reference.module,
        &reference.name,
        reference.position,
        severity,
    );
    found.reduce_proximate |=
        force_reduce_proximate || has_reduce_class_byte_nearby(payload, proximity_start);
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
    let (found, _) = sink.get_or_insert(
        "copyreg.extension",
        &format!("code_{extension_code}"),
        sink.absolute_position(index),
        "warning",
    );
    found.reduce_proximate |= has_reduce_class_byte_nearby(payload, next);
}

fn post_budget_global_severity(module: &str, name: &str) -> Option<&'static str> {
    if module == "__main__" {
        return Some("warning");
    }
    global_severity(module, name)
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
    fn raw_lines_preserve_offsets_and_interleaved_extensions_after_stop() {
        let tail = b".\xffcos\nsystem\n\x82\x0ai__main__\nf\nc\nignored\ncos\nsystem";
        let matches = post_budget_global_matches(tail, 0, 100, &[], &HashMap::new());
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
        let matches = post_budget_global_matches(payload, 0, 100, &[], &HashMap::new());
        let positions: Vec<_> = matches.iter().map(|m| m.position).collect();
        assert_eq!(positions, [100, 111, 124]);
        assert!(matches[1].reduce_proximate); // Structured INST retains its stronger evidence.
    }

    #[test]
    fn repeated_markers_in_an_unterminated_tail_do_not_hide_extensions() {
        let mut tail = b".\n".to_vec();
        tail.extend_from_slice(&[b'c'; 16384]);
        tail.extend_from_slice(b"\x83\x01\x00R");
        let matches = post_budget_global_matches(&tail, 0, 0, &[], &HashMap::new());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].position, 16386);
        assert!(matches[0].reduce_proximate);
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
        let matches =
            post_budget_global_matches(bounded, start, 160, &[inherited], &HashMap::new());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].position, 160 + start + 8);
        assert_eq!(matches[0].pattern(), "os\nsystem");
    }
}
