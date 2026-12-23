use std::borrow::Cow;
use std::sync::Arc;

use crate::opcode::ArgValue;

pub(crate) const MAX_TRACKED_TUPLE_ITEMS: usize = 16;
pub(crate) const MAX_TRACKED_TUPLE_DEPTH: usize = 4;
pub(crate) const MAX_STACK_BYTES_PREVIEW: usize = 4096;

#[derive(Clone)]
pub(crate) struct GlobalRef {
    pub(crate) module: String,
    pub(crate) name: String,
    pub(crate) position: usize,
    pub(crate) malformed: bool,
    pub(crate) memo_read: bool,
    pub(crate) dynamic_call: bool,
}

impl GlobalRef {
    pub(crate) fn new(module: String, name: String, position: usize) -> Self {
        Self {
            module,
            name,
            position,
            malformed: false,
            memo_read: false,
            dynamic_call: false,
        }
    }

    pub(crate) fn canonical(mut self) -> Self {
        if let Some((module, name)) = crate::policy::canonical_global(&self.module, &self.name) {
            self.module = module.to_owned();
            self.name = name;
        }
        self
    }

    pub(crate) fn from_stack_operands(
        module: Option<&StackValue>,
        name: Option<&StackValue>,
        payload: &[u8],
        position: usize,
    ) -> Self {
        let module = resolve_global_operand(module, payload);
        let name = resolve_global_operand(name, payload);
        Self {
            malformed: module.is_none() || name.is_none(),
            ..Self::new(
                module.unwrap_or_else(|| "__unknown__".to_owned()),
                name.unwrap_or_else(|| "__unknown__".to_owned()),
                position,
            )
        }
    }

    pub(crate) fn extension(code: i64, position: usize) -> Self {
        let name = format!("code_{code}");
        Self {
            malformed: true,
            ..Self::new("copyreg.extension".to_owned(), name, position)
        }
    }

    pub(crate) fn symbol(&self) -> String {
        self.to_string()
    }
}

impl std::fmt::Display for GlobalRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.module, self.name)
    }
}

#[derive(Clone)]
pub(crate) struct RegexScannerRule {
    pub(crate) pattern: String,
    pub(crate) action: GlobalRef,
    pub(crate) all_actions_tracked: bool,
}

#[derive(Default)]
pub(crate) struct FutureCallbacks {
    pub(crate) callbacks: Vec<GlobalRef>,
    pub(crate) done: bool,
}

#[derive(Clone, Debug)]
pub(crate) enum DictKey<'a> {
    Text(Cow<'a, str>),
    Bytes(Cow<'a, [u8]>, usize),
    Bool(bool),
    Integer(i128),
    Tuple(Vec<DictKey<'a>>),
    None,
}

impl PartialEq for DictKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytes(a, _), Self::Bytes(b, _)) => a == b,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Integer(i), Self::Bool(b)) | (Self::Bool(b), Self::Integer(i)) => {
                *i == i128::from(*b)
            }
            (Self::Tuple(a), Self::Tuple(b)) => a == b,
            (Self::None, Self::None) => true,
            _ => false,
        }
    }
}

impl<'a> DictKey<'a> {
    pub(crate) fn into_owned(self) -> DictKey<'static> {
        match self {
            Self::Text(s) => DictKey::Text(Cow::Owned(s.into_owned())),
            Self::Bytes(b, i) => DictKey::Bytes(Cow::Owned(b.into_owned()), i),
            Self::Integer(i) => DictKey::Integer(i),
            Self::Bool(b) => DictKey::Bool(b),
            Self::Tuple(parts) => DictKey::Tuple(parts.into_iter().map(Self::into_owned).collect()),
            Self::None => DictKey::None,
        }
    }

    pub(crate) fn as_value(&self) -> StackValue {
        match self {
            Self::Text(s) => StackValue::Text {
                value: s.as_ref().into(),
                memo_read: false,
            },
            Self::Bytes(bytes, start) => StackValue::Bytes {
                start: *start,
                end: start + bytes.len(),
            },
            Self::Integer(i) => StackValue::Primitive {
                type_name: "int",
                repr: i.to_string().into(),
            },
            Self::Bool(b) => StackValue::Primitive {
                type_name: "bool",
                repr: if *b { "True" } else { "False" }.into(),
            },
            Self::Tuple(parts) => StackValue::Tuple(parts.iter().map(Self::as_value).collect()),
            Self::None => StackValue::Primitive {
                type_name: "NoneType",
                repr: "None".into(),
            },
        }
    }

    pub(crate) fn from_value(value: &'a StackValue, payload: &'a [u8]) -> Option<Self> {
        match value {
            StackValue::Tuple(items)
                if items.len() <= MAX_TRACKED_TUPLE_ITEMS
                    && !items.iter().any(|v| matches!(v, StackValue::Tuple(_))) =>
            {
                let parts = items
                    .iter()
                    .map(|v| Self::from_value(v, payload))
                    .collect::<Option<Vec<_>>>()?;
                Some(Self::Tuple(parts))
            }
            StackValue::Text { value, .. } => Some(Self::Text(Cow::Borrowed(value.as_ref()))),
            StackValue::TextSpan { start, end, .. } => Some(Self::Text(
                std::str::from_utf8(payload.get(*start..*end)?).ok()?.into(),
            )),
            StackValue::Bytes { start, end } => {
                let bytes = payload.get(*start..*end)?;
                (bytes.len() <= MAX_STACK_BYTES_PREVIEW)
                    .then_some(Self::Bytes(Cow::Borrowed(bytes), *start))
            }
            StackValue::Primitive {
                type_name: "int",
                repr,
            } => repr.parse().ok().map(Self::Integer),
            StackValue::Primitive {
                type_name: "bool",
                repr,
            } => Some(Self::Bool(repr.as_ref() == "True")),
            StackValue::Primitive {
                type_name: "NoneType",
                ..
            } => Some(Self::None),
            _ => None,
        }
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        match self {
            Self::Text(value) => value.len(),
            Self::Bytes(value, _) => value.len(),
            Self::Bool(_) => 1,
            Self::Integer(_) => std::mem::size_of::<i128>(),
            Self::Tuple(parts) => {
                std::mem::size_of::<StackValue>() * parts.len()
                    + parts.iter().map(Self::retained_bytes).sum::<usize>()
            }
            Self::None => 4,
        }
    }
}

/// Defer resolution of a chain over a mutable list until a consumer runs.
#[derive(Clone)]
pub(crate) enum IteratorCallback {
    Known(GlobalRef),
    Zip(Arc<[GlobalRef]>),
    ListSource {
        id: usize,
        chain: Option<usize>,
        cursor: Arc<std::sync::atomic::AtomicUsize>,
    },
    Unknown,
}

impl std::fmt::Display for IteratorCallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Known(r) => write!(f, "{r}"),
            Self::Zip(_) => f.write_str("zip"),
            Self::ListSource { chain: None, .. } => f.write_str("list_iterator"),
            Self::ListSource { .. } => f.write_str("itertools.chain.from_iterable"),
            Self::Unknown => f.write_str("unresolved"),
        }
    }
}

#[derive(Clone)]
pub(crate) enum StackValue {
    // Protocol-0 text with a non-scalar escape. Only template token
    // discovery may read its spelling. Never use it as an exact key.
    TemplateSource(usize, usize),
    // A bounded snapshot, shared by aliases. None means unknown contents.
    ByteArray(Arc<std::sync::Mutex<Option<Box<[u8]>>>>, usize),
    Mark,
    Text {
        value: Arc<str>,
        memo_read: bool,
    },
    TextSpan {
        start: usize,
        end: usize,
        memo_read: bool,
    },
    Bytes {
        start: usize,
        end: usize,
    },
    Set(Arc<std::sync::atomic::AtomicU8>),
    FrozenSet(bool),
    ExternalBuffer,
    Global(GlobalRef),
    Constructed {
        reference: GlobalRef,
        instance_id: usize,
        // Constructor provenance only; generic instance dispatch stays unchanged.
        defaultdict_without_factory: bool,
    },
    CallIterator {
        scalar_prefix_at: Option<usize>,
        sentinel_matches: Option<bool>,
        callable: IteratorCallback,
    },
    CallIteratorTuple {
        callable: IteratorCallback,
        item_count: Option<usize>,
    },
    DefaultDict {
        default_factory: GlobalRef,
    },
    DynamicType {
        class_id: usize,
        type_name: Option<String>,
        memo_index: Option<i64>,
    },
    TrackedDict {
        entries: Vec<(DictKey<'static>, StackValue)>,
        unknown_key_values: Vec<StackValue>,
        unknown_key_values_overflowed: bool,
        memo_index: Option<std::sync::Arc<std::sync::atomic::AtomicI64>>,
    },
    MappingWrapper {
        reference: GlobalRef,
        instance_id: usize,
        mappings: Vec<StackValue>,
    },
    StringTemplate {
        template: String,
    },
    RegexPattern {
        pattern: String,
        flags: Option<isize>,
    },
    RegexScannerLexicon {
        rules: Arc<Vec<RegexScannerRule>>,
    },
    RegexScanner {
        rules: Arc<Vec<RegexScannerRule>>,
        flags: Option<isize>,
    },
    FutureCallbacks(Arc<std::sync::Mutex<FutureCallbacks>>),
    LegacyIndex(isize, isize),
    LegacyNames([Arc<str>; 2]),
    Tuple(Arc<[StackValue]>),
    List {
        id: usize,
        memo_read: bool,
    },
    UntrackedTuple(usize),
    TupleGlobals(usize, Arc<[(usize, GlobalRef)]>),
    Primitive {
        type_name: &'static str,
        repr: Arc<str>,
    },
    Other,
}

pub(crate) fn resolve_global_operand(value: Option<&StackValue>, payload: &[u8]) -> Option<String> {
    let value = value?;
    match value {
        StackValue::Text { .. } | StackValue::TextSpan { .. } => stack_value_string(value, payload),
        _ => None,
    }
}

pub(crate) fn operand_preview(value: Option<&StackValue>) -> String {
    fn number(value: Option<impl ToString>, fallback: &str) -> String {
        value.map_or_else(|| fallback.to_owned(), |n| n.to_string())
    }

    let Some(value) = value else {
        return "NoneType:None".to_owned();
    };
    match value {
        StackValue::Global(reference) => format!("_GlobalRef({reference})"),
        StackValue::Constructed { reference, .. } => format!("constructed:{reference}"),
        StackValue::CallIterator { callable, .. } => format!("call_iterator:{callable}"),
        StackValue::CallIteratorTuple {
            callable,
            item_count,
        } => format!(
            "call_iterator_tuple(callable={callable}, len={})",
            number(*item_count, "unknown")
        ),
        StackValue::DefaultDict { default_factory } => {
            format!("defaultdict(factory={default_factory})")
        }
        StackValue::DynamicType {
            type_name,
            memo_index,
            ..
        } => format!(
            "dynamic_type(name={}, memo={})",
            type_name.as_deref().unwrap_or("unknown"),
            number(*memo_index, "none")
        ),
        StackValue::TrackedDict {
            entries,
            unknown_key_values,
            unknown_key_values_overflowed,
            ..
        } => {
            if entries.is_empty() && unknown_key_values.is_empty() {
                return "dict:{}".to_owned();
            }
            let overflow = if *unknown_key_values_overflowed {
                "+overflow"
            } else {
                ""
            };
            format!(
                "dict(keys={}, dynamic_keys={}{})",
                entries.len(),
                unknown_key_values.len(),
                overflow
            )
        }
        StackValue::MappingWrapper {
            reference,
            mappings,
            ..
        } => format!("mapping_wrapper:{reference}(mappings={})", mappings.len()),
        StackValue::StringTemplate { template } => {
            format!("string_template:{template:?}")
        }
        StackValue::RegexPattern { pattern, flags } => {
            format!(
                "regex_pattern:{pattern:?},flags={}",
                number(*flags, "unknown")
            )
        }
        StackValue::RegexScannerLexicon { rules } => {
            format!("regex_scanner_lexicon(rules={})", rules.len())
        }
        StackValue::RegexScanner { rules, flags } => {
            format!(
                "regex_scanner(rules={}, flags={})",
                rules.len(),
                number(*flags, "unknown")
            )
        }
        StackValue::FutureCallbacks(_) => "future".to_string(),
        StackValue::LegacyIndex(_, _) | StackValue::LegacyNames(_) => {
            "ambiguous legacy operand".to_string()
        }
        StackValue::TextSpan { start, end, .. } => {
            format!("str_span(len={})", end.saturating_sub(*start))
        }
        StackValue::Bytes { start, end } => {
            format!("bytes(len={})", end.saturating_sub(*start))
        }
        StackValue::ByteArray(..) => "bytearray".to_string(),
        StackValue::Set(_) => "set".to_string(),
        StackValue::FrozenSet(_) => "frozenset".to_string(),
        StackValue::ExternalBuffer => "external_buffer".to_string(),
        StackValue::Mark => "MARK".to_string(),
        StackValue::Text { value, .. } => format!("str:{value:?}"),
        StackValue::Tuple(values) => format!("tuple(len={})", values.len()),
        StackValue::UntrackedTuple(n) | StackValue::TupleGlobals(n, _) => format!("tuple(len={n})"),
        StackValue::Primitive { type_name, repr } => format!("{type_name}:{repr}"),
        StackValue::List { .. } => "list".to_string(),
        StackValue::TemplateSource(..) | StackValue::Other => "object".to_string(),
    }
}

#[cfg(test)]
pub(crate) fn can_track_tuple(values: &[StackValue]) -> bool {
    values.len() <= MAX_TRACKED_TUPLE_ITEMS && tuple_fits(values, MAX_TRACKED_TUPLE_DEPTH)
}

#[cfg(test)]
pub(crate) fn collapse_tuple_values(values: Vec<StackValue>) -> StackValue {
    if can_track_tuple(&values) {
        StackValue::Tuple(values.into())
    } else {
        StackValue::Other
    }
}

pub(crate) fn tuple_fits(values: &[StackValue], remaining: usize) -> bool {
    remaining > 0
        && values.iter().all(|value| match value {
            StackValue::Tuple(items) => tuple_fits(items, remaining - 1),
            _ => true,
        })
}

pub(crate) fn stack_value_preview(value: &StackValue, depth: usize) -> String {
    if depth >= 3 {
        return "...".to_string();
    }

    match value {
        StackValue::Global(reference) => format!("global:{reference}"),
        StackValue::Tuple(values) => {
            let mut parts: Vec<String> = values
                .iter()
                .take(6)
                .map(|item| stack_value_preview(item, depth + 1))
                .collect();
            if values.len() > 6 {
                parts.push("...".to_string());
            }
            format!("tuple({})", parts.join(", "))
        }
        _ => operand_preview(Some(value)),
    }
}

// Above the limit the raw span length alone suffices to reject the copy.
pub(crate) fn stack_value_string_len(
    value: &StackValue,
    payload: &[u8],
    limit: usize,
) -> Option<usize> {
    if let StackValue::TextSpan { start, end, .. } = value {
        let bytes = payload.get(*start..*end)?;
        if bytes.len() > limit {
            return Some(bytes.len());
        }
        return Some(
            bytes
                .utf8_chunks()
                .map(|chunk| chunk.valid().len() + if chunk.invalid().is_empty() { 0 } else { 3 })
                .sum(),
        );
    }
    stack_value_text(value, payload).map(|text| text.len())
}

pub(crate) fn stack_value_string(value: &StackValue, payload: &[u8]) -> Option<String> {
    stack_value_text(value, payload).map(Cow::into_owned)
}

pub(crate) fn stack_value_from_integer_arg(arg: &ArgValue, payload: &[u8]) -> StackValue {
    let repr = match arg {
        ArgValue::Int(value) => Some(value.to_string()),
        ArgValue::UInt(value) => Some(value.to_string()),
        ArgValue::Text(value) | ArgValue::DecodedString { text: value, .. } => {
            return integer_text_repr(value).map_or(StackValue::Other, |repr| {
                StackValue::Primitive {
                    type_name: "int",
                    repr: repr.into(),
                }
            });
        }
        ArgValue::Bytes { start, end } => payload
            .get(*start..*end)
            .and_then(little_endian_signed_integer_repr),
        _ => None,
    };
    match repr {
        Some(repr) => StackValue::Primitive {
            type_name: "int",
            repr: repr.into(),
        },
        None => StackValue::Other,
    }
}

pub(crate) fn stack_value_from_text_arg(arg: &ArgValue, payload: &[u8]) -> StackValue {
    match arg {
        ArgValue::TextSpan { start, end } | ArgValue::Bytes { start, end }
            if start <= end && *end <= payload.len() =>
        {
            StackValue::TextSpan {
                start: *start,
                end: *end,
                memo_read: false,
            }
        }
        ArgValue::Text(text) | ArgValue::DecodedString { text, .. } => StackValue::Text {
            value: text.as_str().into(),
            memo_read: false,
        },
        _ => StackValue::Text {
            value: arg.coerce_text(payload).into(),
            memo_read: false,
        },
    }
}

pub(crate) fn stack_value_text<'payload>(
    value: &'payload StackValue,
    payload: &'payload [u8],
) -> Option<Cow<'payload, str>> {
    match value {
        StackValue::Text { value, .. } => Some(Cow::Borrowed(value)),
        StackValue::TextSpan { start, end, .. } => {
            payload.get(*start..*end).map(String::from_utf8_lossy)
        }
        StackValue::Primitive { repr, .. } => Some(Cow::Borrowed(repr)),
        StackValue::Bytes { start, end } => {
            let bytes = payload.get(*start..*end)?;
            if bytes.len() > MAX_STACK_BYTES_PREVIEW {
                return None;
            }
            std::str::from_utf8(bytes).ok().map(Cow::Borrowed)
        }
        _ => None,
    }
}

pub(crate) struct PytorchStorageId<'a> {
    pub(crate) descriptor: Option<&'a GlobalRef>,
    pub(crate) key: Cow<'a, str>,
}

pub(crate) fn pytorch_storage_persistent_id<'a>(
    value: &'a StackValue,
    payload: &'a [u8],
) -> Option<PytorchStorageId<'a>> {
    let StackValue::Tuple(items) = value else {
        return None;
    };
    let [tag, descriptor, key, location, size] = items.as_ref() else {
        return None;
    };
    if stack_value_text(tag, payload).as_deref() != Some("storage") {
        return None;
    }
    let descriptor = match descriptor {
        StackValue::Global(reference)
            if is_known_pytorch_storage_global(&reference.module, &reference.name) =>
        {
            Some(reference)
        }
        StackValue::Text { .. } | StackValue::TextSpan { .. }
            if is_known_pytorch_storage_reference_text(&stack_value_text(descriptor, payload)?) =>
        {
            None
        }
        _ => return None,
    };
    let key = stack_value_text(key, payload)?;
    stack_value_text(location, payload)?;
    match size {
        StackValue::Primitive {
            type_name: "int",
            repr,
        } if repr.parse::<u64>().is_ok() => Some(PytorchStorageId { descriptor, key }),
        _ => None,
    }
}

fn is_known_pytorch_storage_name(name: &str) -> bool {
    matches!(
        name,
        "BFloat16Storage"
            | "BoolStorage"
            | "ByteStorage"
            | "CharStorage"
            | "ComplexDoubleStorage"
            | "ComplexFloatStorage"
            | "DoubleStorage"
            | "FloatStorage"
            | "HalfStorage"
            | "IntStorage"
            | "LongStorage"
            | "QInt32Storage"
            | "QInt8Storage"
            | "QUInt8Storage"
            | "QUInt4x2Storage"
            | "QUInt2x4Storage"
            | "ShortStorage"
            | "UntypedStorage"
    )
}

pub(crate) fn is_known_pytorch_storage_global(module: &str, name: &str) -> bool {
    matches!(module, "torch" | "torch.storage") && is_known_pytorch_storage_name(name)
}

fn is_known_pytorch_storage_reference_text(text: &str) -> bool {
    text.strip_prefix("torch.storage.")
        .or_else(|| text.strip_prefix("torch."))
        .is_some_and(is_known_pytorch_storage_name)
}

pub(crate) fn integer_text_repr(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    let trimmed = trimmed.strip_suffix('L').unwrap_or(trimmed);
    trimmed.parse::<i64>().ok()?;
    Some(trimmed)
}

fn little_endian_signed_integer_repr(value: &[u8]) -> Option<String> {
    // LONG1/4 may pad a small integer with redundant sign bytes.
    // Never truncate significant high bits, or allocate a big integer.
    if value.len() > 4096 {
        return None;
    }
    let value = if value.len() > 16 {
        let (low, high) = value.split_at(16);
        let padding = if low[15] & 0x80 == 0 { 0 } else { 0xff };
        if !high.iter().all(|&byte| byte == padding) {
            return None;
        }
        low
    } else {
        value
    };

    let sign_extend = value.last().is_some_and(|byte| byte & 0x80 != 0);
    let mut buffer = if sign_extend { [0xffu8; 16] } else { [0u8; 16] };
    buffer[..value.len()].copy_from_slice(value);
    Some(i128::from_le_bytes(buffer).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuple_collapse_respects_depth_even_for_empty_tuples() {
        let mut value = StackValue::Tuple(vec![].into());
        for _ in 1..MAX_TRACKED_TUPLE_DEPTH {
            assert!(tuple_fits(
                std::slice::from_ref(&value),
                MAX_TRACKED_TUPLE_DEPTH
            ));
            value = StackValue::Tuple(vec![value].into());
        }
        assert!(!tuple_fits(&[value], MAX_TRACKED_TUPLE_DEPTH));
    }

    #[test]
    fn global_operands_require_text_even_when_bytes_look_like_names() {
        let text = StackValue::TextSpan {
            start: 0,
            end: 2,
            memo_read: false,
        };
        let bytes = StackValue::Bytes { start: 0, end: 2 };
        assert_eq!(
            resolve_global_operand(Some(&text), b"os").as_deref(),
            Some("os")
        );
        assert!(resolve_global_operand(Some(&text), b"o").is_none());
        assert!(resolve_global_operand(Some(&bytes), b"os").is_none());
        assert!(resolve_global_operand(None, b"os").is_none());
    }

    #[test]
    fn stack_previews_preserve_recursive_format_and_limits() {
        let global = StackValue::Global(GlobalRef::new("os".into(), "system".into(), 0));
        let nested = StackValue::Tuple(vec![StackValue::Tuple(vec![global.clone()].into())].into());
        for (value, depth, expected) in [
            (global.clone(), 0, "global:os.system"),
            (global.clone(), 2, "global:os.system"),
            (global, 3, "..."),
            (nested.clone(), 0, "tuple(tuple(global:os.system))"),
            (nested, 1, "tuple(tuple(...))"),
            (StackValue::Other, 2, "object"),
            (StackValue::Other, 3, "..."),
            (StackValue::Tuple(vec![].into()), 3, "..."),
            (
                StackValue::Tuple(vec![StackValue::Other; 6].into()),
                0,
                "tuple(object, object, object, object, object, object)",
            ),
            (
                StackValue::Tuple(vec![StackValue::Other; 7].into()),
                0,
                "tuple(object, object, object, object, object, object, ...)",
            ),
        ] {
            assert_eq!(stack_value_preview(&value, depth), expected);
        }
    }
}
