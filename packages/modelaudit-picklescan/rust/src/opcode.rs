use std::borrow::Cow;

pub(crate) const MAX_PROTOCOL0_LINE_OPERAND_BYTES: usize = 8 * 1024 * 1024;

pub(crate) const STACK_GLOBAL_STRING_OPCODES: &[&str] = &[
    "BINSTRING",
    "BINUNICODE",
    "BINUNICODE8",
    "SHORT_BINSTRING",
    "SHORT_BINUNICODE",
    "STRING",
    "UNICODE",
];

#[derive(Clone)]
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum ArgValue {
    OversizedMemoIndex,
    None,
    Int(i64),
    UInt(usize),
    Text(String),
    DecodedString { text: String, bytes: Vec<u8> },
    TextSpan { start: usize, end: usize },
    Bytes { start: usize, end: usize },
    Global { module: String, name: String },
}

impl ArgValue {
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            ArgValue::Int(value) => Some(*value),
            ArgValue::UInt(value) => i64::try_from(*value).ok(),
            ArgValue::Text(value) => value.parse::<i64>().ok(),
            ArgValue::DecodedString { text, .. } => text.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub(crate) fn byte_span(&self, payload_len: usize) -> Option<(usize, usize)> {
        match self {
            ArgValue::Bytes { start, end } if start <= end && *end <= payload_len => {
                Some((*start, *end))
            }
            _ => None,
        }
    }

    pub(crate) fn text<'payload>(&self, payload: &'payload [u8]) -> Cow<'payload, str> {
        match self {
            ArgValue::Text(value) => Cow::Owned(value.clone()),
            ArgValue::DecodedString { text, .. } => Cow::Owned(text.clone()),
            ArgValue::TextSpan { start, end } | ArgValue::Bytes { start, end }
                if start <= end && *end <= payload.len() =>
            {
                String::from_utf8_lossy(&payload[*start..*end])
            }
            ArgValue::Int(value) => Cow::Owned(value.to_string()),
            ArgValue::UInt(value) => Cow::Owned(value.to_string()),
            ArgValue::Global { module, name } => Cow::Owned(format!("{module} {name}")),
            ArgValue::OversizedMemoIndex | ArgValue::None => Cow::Borrowed(""),
            _ => Cow::Borrowed(""),
        }
    }

    pub(crate) fn global_parts(&self) -> (String, String) {
        match self {
            ArgValue::Global { module, name } => (module.clone(), name.clone()),
            _ => ("".to_string(), "".to_string()),
        }
    }

    pub(crate) fn coerce_text(&self, payload: &[u8]) -> String {
        self.text(payload).into_owned()
    }
}

#[derive(Clone)]
pub(crate) struct ParsedOpcode {
    pub(crate) name: &'static str,
    pub(crate) arg: ArgValue,
    pub(crate) pos: usize,
    pub(crate) next: usize,
}

impl ParsedOpcode {
    pub(crate) fn has_invalid_persistent_id(&self) -> bool {
        self.name == "PERSID" && matches!(&self.arg, ArgValue::Text(id) if !id.is_ascii())
    }
}

#[derive(Debug)]
pub(crate) struct ParseError {
    pub(crate) message: String,
    pub(crate) exception_type: &'static str,
    pub(crate) report_index: Option<usize>,
    pub(crate) kind: ParseErrorKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseErrorKind {
    Generic,
    Protocol0LineOperandLimit,
}

impl ParseError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            exception_type: "ValueError",
            report_index: None,
            kind: ParseErrorKind::Generic,
        }
    }

    pub(crate) fn at(mut self, index: usize) -> Self {
        self.report_index = Some(index);
        self
    }

    fn protocol0_line_operand_limit(read_kind: &'static str, index: usize) -> Self {
        Self {
            message: format!(
                "{read_kind} protocol 0 line operand exceeds {MAX_PROTOCOL0_LINE_OPERAND_BYTES} bytes"
            ),
            exception_type: "ValueError",
            report_index: Some(index),
            kind: ParseErrorKind::Protocol0LineOperandLimit,
        }
    }
}
pub(crate) fn parse_opcode(
    payload: &[u8],
    index: usize,
    limit: usize,
) -> Result<ParsedOpcode, ParseError> {
    use LengthPrefix::*;
    let payload = &payload[..limit.min(payload.len())];
    let op = *payload
        .get(index)
        .ok_or_else(|| ParseError::new("unexpected end of pickle stream"))?;
    let mut reader = OperandReader {
        payload,
        cursor: index + 1,
        index,
    };
    let (name, arg) = match op {
        b'I' => ("INT", reader.text()?),
        b'J' => (
            "BININT",
            ArgValue::Int(i32::from_le_bytes(reader.fixed("int4")?).into()),
        ),
        b'K' => ("BININT1", reader.uint1()?),
        b'M' => ("BININT2", reader.uint2()?),
        b'L' => ("LONG", reader.text()?),
        0x8a => ("LONG1", reader.long(U8, "long1")?),
        0x8b => ("LONG4", reader.long(U32, "long4")?),
        b'S' => {
            let bytes = parse_pickle_string_literal_bytes(reader.line("stringnl")?);
            (
                "STRING",
                ArgValue::DecodedString {
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                    bytes,
                },
            )
        }
        b'T' => ("BINSTRING", reader.bytes(U32, "string4")?),
        b'U' => ("SHORT_BINSTRING", reader.bytes(U8, "string1")?),
        b'B' => ("BINBYTES", reader.bytes(U32, "bytes4")?),
        b'C' => ("SHORT_BINBYTES", reader.bytes(U8, "bytes1")?),
        0x8e => ("BINBYTES8", reader.bytes(U64, "bytes8")?),
        0x96 => ("BYTEARRAY8", reader.bytes(U64, "bytearray8")?),
        0x97 => ("NEXT_BUFFER", ArgValue::None),
        0x98 => ("READONLY_BUFFER", ArgValue::None),
        b'N' => ("NONE", ArgValue::None),
        0x88 => ("NEWTRUE", ArgValue::None),
        0x89 => ("NEWFALSE", ArgValue::None),
        b'V' => (
            "UNICODE",
            ArgValue::Text(decode_raw_unicode_escape(reader.line("unicodestringnl")?)),
        ),
        0x8c => ("SHORT_BINUNICODE", reader.unicode(U8, "unicodestring1")?),
        b'X' => ("BINUNICODE", reader.unicode(U32, "unicodestring4")?),
        0x8d => ("BINUNICODE8", reader.unicode(U64, "unicodestring8")?),
        b'F' => ("FLOAT", reader.text()?),
        b'G' => ("BINFLOAT", reader.fixed_bytes(8, "float8")?),
        b']' => ("EMPTY_LIST", ArgValue::None),
        b'a' => ("APPEND", ArgValue::None),
        b'e' => ("APPENDS", ArgValue::None),
        b'l' => ("LIST", ArgValue::None),
        b')' => ("EMPTY_TUPLE", ArgValue::None),
        b't' => ("TUPLE", ArgValue::None),
        0x85 => ("TUPLE1", ArgValue::None),
        0x86 => ("TUPLE2", ArgValue::None),
        0x87 => ("TUPLE3", ArgValue::None),
        b'}' => ("EMPTY_DICT", ArgValue::None),
        b'd' => ("DICT", ArgValue::None),
        b's' => ("SETITEM", ArgValue::None),
        b'u' => ("SETITEMS", ArgValue::None),
        0x8f => ("EMPTY_SET", ArgValue::None),
        0x90 => ("ADDITEMS", ArgValue::None),
        0x91 => ("FROZENSET", ArgValue::None),
        b'0' => ("POP", ArgValue::None),
        b'2' => ("DUP", ArgValue::None),
        b'(' => ("MARK", ArgValue::None),
        b'1' => ("POP_MARK", ArgValue::None),
        b'g' => ("GET", reader.memo_index()?),
        b'h' => ("BINGET", reader.uint1()?),
        b'j' => ("LONG_BINGET", reader.uint4()?),
        b'p' => ("PUT", reader.memo_index()?),
        b'q' => ("BINPUT", reader.uint1()?),
        b'r' => ("LONG_BINPUT", reader.uint4()?),
        0x94 => ("MEMOIZE", ArgValue::None),
        0x82 => ("EXT1", reader.uint1()?),
        0x83 => ("EXT2", reader.uint2()?),
        0x84 => ("EXT4", reader.uint4()?),
        b'c' => ("GLOBAL", reader.global()?),
        0x93 => ("STACK_GLOBAL", ArgValue::None),
        b'R' => ("REDUCE", ArgValue::None),
        b'b' => ("BUILD", ArgValue::None),
        b'i' => ("INST", reader.global()?),
        b'o' => ("OBJ", ArgValue::None),
        0x81 => ("NEWOBJ", ArgValue::None),
        0x92 => ("NEWOBJ_EX", ArgValue::None),
        0x80 => ("PROTO", reader.uint1()?),
        b'.' => ("STOP", ArgValue::None),
        0x95 => ("FRAME", ArgValue::UInt(reader.length(U64, "frame")?)),
        b'P' => ("PERSID", reader.text()?),
        b'Q' => ("BINPERSID", ArgValue::None),
        _ => {
            return Err(ParseError::new(format!(
                "at position {}, opcode {} unknown",
                index,
                python_byte_literal(op)
            )))
        }
    };
    Ok(ParsedOpcode {
        name,
        arg,
        pos: index,
        next: reader.cursor,
    })
}

fn python_byte_literal(byte: u8) -> String {
    match byte {
        b'\'' => "b\"'\"".to_string(),
        b'\\' => r#"b'\\'"#.to_string(),
        0x20..=0x7e => format!("b'{}'", char::from(byte)),
        _ => format!(r#"b'\x{byte:02x}'"#),
    }
}

enum LengthPrefix {
    U8,
    U32,
    U64,
}

// The slice ends at the scan limit. Keep absolute cursors for evidence offsets.
struct OperandReader<'a> {
    payload: &'a [u8],
    cursor: usize,
    index: usize,
}

impl<'a> OperandReader<'a> {
    fn take(
        &mut self,
        len: usize,
        short_read: impl FnOnce(usize) -> String,
    ) -> Result<(usize, usize), ParseError> {
        let start = self.cursor;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ParseError::new("pickle opcode length overflow").at(start))?;
        if end > self.payload.len() {
            return Err(
                ParseError::new(short_read(self.payload.len() - start)).at(self.payload.len())
            );
        }
        self.cursor = end;
        Ok((start, end))
    }

    fn fixed_span(&mut self, len: usize, kind: &str) -> Result<(usize, usize), ParseError> {
        self.take(len, |_| format!("not enough data in stream to read {kind}"))
    }

    fn fixed<const N: usize>(&mut self, kind: &str) -> Result<[u8; N], ParseError> {
        let (start, end) = self.fixed_span(N, kind)?;
        let mut bytes = [0; N];
        bytes.copy_from_slice(&self.payload[start..end]);
        Ok(bytes)
    }

    fn uint1(&mut self) -> Result<ArgValue, ParseError> {
        Ok(ArgValue::Int(
            u8::from_le_bytes(self.fixed("uint1")?).into(),
        ))
    }

    fn uint2(&mut self) -> Result<ArgValue, ParseError> {
        Ok(ArgValue::Int(
            u16::from_le_bytes(self.fixed("uint2")?).into(),
        ))
    }

    fn uint4(&mut self) -> Result<ArgValue, ParseError> {
        Ok(ArgValue::Int(
            u32::from_le_bytes(self.fixed("uint4")?).into(),
        ))
    }

    fn length(&mut self, prefix: LengthPrefix, kind: &str) -> Result<usize, ParseError> {
        match prefix {
            LengthPrefix::U8 => Ok(u8::from_le_bytes(self.fixed("uint1")?) as usize),
            LengthPrefix::U32 => Ok(u32::from_le_bytes(self.fixed("uint4")?) as usize),
            LengthPrefix::U64 => {
                usize::try_from(u64::from_le_bytes(self.fixed("uint8")?)).map_err(|_| {
                    ParseError::new(format!("pickle opcode {kind} length overflow")).at(self.index)
                })
            }
        }
    }

    fn fixed_bytes(&mut self, len: usize, kind: &str) -> Result<ArgValue, ParseError> {
        let (start, end) = self.fixed_span(len, kind)?;
        Ok(ArgValue::Bytes { start, end })
    }

    fn long(&mut self, prefix: LengthPrefix, kind: &str) -> Result<ArgValue, ParseError> {
        let len = self.length(prefix, kind)?;
        self.fixed_bytes(len, kind)
    }

    fn variable_span(
        &mut self,
        prefix: LengthPrefix,
        kind: &str,
    ) -> Result<(usize, usize), ParseError> {
        let len = self.length(prefix, kind)?;
        self.take(len, |available| {
            format!("expected {len} bytes in a {kind}, but only {available} remain")
        })
    }

    fn bytes(&mut self, prefix: LengthPrefix, kind: &str) -> Result<ArgValue, ParseError> {
        let (start, end) = self.variable_span(prefix, kind)?;
        Ok(ArgValue::Bytes { start, end })
    }

    fn unicode(&mut self, prefix: LengthPrefix, kind: &str) -> Result<ArgValue, ParseError> {
        let (start, end) = self.variable_span(prefix, kind)?;
        Ok(ArgValue::TextSpan { start, end })
    }

    fn line(&mut self, kind: &'static str) -> Result<&'a [u8], ParseError> {
        let rest = &self.payload[self.cursor..];
        let search_len = rest.len().min(MAX_PROTOCOL0_LINE_OPERAND_BYTES + 1);
        let Some(len) = rest[..search_len].iter().position(|&byte| byte == b'\n') else {
            return Err(if rest.len() > MAX_PROTOCOL0_LINE_OPERAND_BYTES {
                ParseError::protocol0_line_operand_limit(kind, self.cursor + search_len)
            } else {
                ParseError::new(format!("no newline found when trying to read {kind}"))
                    .at(self.payload.len())
            });
        };
        self.cursor += len + 1;
        Ok(&rest[..len])
    }

    fn line_text(&mut self) -> Result<String, ParseError> {
        Ok(String::from_utf8_lossy(self.line("stringnl")?).into_owned())
    }

    fn text(&mut self) -> Result<ArgValue, ParseError> {
        Ok(ArgValue::Text(self.line_text()?))
    }

    fn memo_index(&mut self) -> Result<ArgValue, ParseError> {
        // A complete line retains its opcode boundary even when the key is
        // unknown. Structural probes must still see the rest of the stream.
        let Ok(text) = std::str::from_utf8(self.line("stringnl")?) else {
            return Ok(ArgValue::None);
        };
        let text = text.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
        // Python accepts single underscores between decimal digits.
        let text = if text.contains('_') {
            let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
            if digits
                .split('_')
                .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
            {
                return Ok(ArgValue::None);
            }
            Cow::Owned(text.replace('_', ""))
        } else {
            Cow::Borrowed(text)
        };
        Ok(match text.parse::<i64>() {
            Ok(index) if index >= 0 => ArgValue::Int(index),
            // A valid oversized key cannot overwrite a tracked slot, but
            // may change the number of distinct keys used by MEMOIZE.
            Err(e)
                if *e.kind() == std::num::IntErrorKind::PosOverflow
                    && text
                        .trim_start_matches('+')
                        .bytes()
                        .all(|b| b.is_ascii_digit()) =>
            {
                ArgValue::OversizedMemoIndex
            }
            _ => ArgValue::None,
        })
    }

    fn global(&mut self) -> Result<ArgValue, ParseError> {
        Ok(ArgValue::Global {
            module: self.line_text()?,
            name: self.line_text()?,
        })
    }
}

pub(crate) fn parse_pickle_string_literal_bytes(value: &[u8]) -> Vec<u8> {
    let mut start = 0usize;
    let mut end = value.len();
    while start < end && value[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && value[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end.saturating_sub(start) >= 2 {
        let quote = value[start];
        if (quote == b'\'' || quote == b'"') && value[end - 1] == quote {
            return decode_python_string_escape(&value[start + 1..end - 1]);
        }
    }
    value[start..end].to_vec()
}

pub(crate) fn raw_unicode_has_surrogate(raw: &[u8]) -> bool {
    // Pairs of backslashes are literal in raw-unicode-escape.
    let mut i = 0;
    while i + 1 < raw.len() {
        if raw[i] != b'\\' {
            i += 1;
            continue;
        }
        let width = match raw[i + 1] {
            b'u' => 4,
            b'U' => 8,
            _ => 0,
        };
        i += 2;
        if width > 0 && i + width <= raw.len() {
            if let Ok(hex) = std::str::from_utf8(&raw[i..i + width]) {
                if matches!(u32::from_str_radix(hex, 16), Ok(0xd800..=0xdfff)) {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn decode_raw_unicode_escape(value: &[u8]) -> String {
    let mut decoded = String::new();
    let mut index = 0usize;
    while index < value.len() {
        if value[index] == b'\\' && index + 1 < value.len() {
            match value[index + 1] {
                b'u' if index + 6 <= value.len() => {
                    if let Some(ch) = decode_hex_codepoint(&value[index + 2..index + 6]) {
                        decoded.push(ch);
                        index += 6;
                        continue;
                    }
                }
                b'U' if index + 10 <= value.len() => {
                    if let Some(ch) = decode_hex_codepoint(&value[index + 2..index + 10]) {
                        decoded.push(ch);
                        index += 10;
                        continue;
                    }
                }
                other if !matches!(other, b'u' | b'U') => {
                    decoded.push('\\');
                    decoded.push(char::from(other));
                    index += 2;
                    continue;
                }
                _ => {}
            }
        }
        decoded.push(char::from(value[index]));
        index += 1;
    }
    decoded
}

fn decode_python_string_escape(value: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut index = 0usize;
    while index < value.len() {
        if value[index] != b'\\' || index + 1 >= value.len() {
            decoded.push(value[index]);
            index += 1;
            continue;
        }

        match value[index + 1] {
            b'x' if index + 4 <= value.len() => {
                if let Some(byte) = decode_hex_byte(value[index + 2], value[index + 3]) {
                    decoded.push(byte);
                    index += 4;
                } else {
                    decoded.push(value[index]);
                    index += 1;
                }
            }
            byte if (b'0'..=b'7').contains(&byte) => {
                let mut octal_value = 0u32;
                let mut octal_len = 0usize;
                while index + 1 + octal_len < value.len()
                    && octal_len < 3
                    && (b'0'..=b'7').contains(&value[index + 1 + octal_len])
                {
                    octal_value =
                        (octal_value * 8) + u32::from(value[index + 1 + octal_len] - b'0');
                    octal_len += 1;
                }
                decoded.push((octal_value & 0xff) as u8);
                index += 1 + octal_len;
            }
            other => {
                // codecs.escape_decode preserves both bytes of an unknown
                // escape. Dropping the slash can turn a companion name into
                // an allowlisted builtin before STACK_GLOBAL.
                if !matches!(
                    other,
                    b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' | b'\\' | b'\'' | b'"'
                ) {
                    decoded.push(b'\\');
                }
                decoded.push(match other {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0b,
                    _ => other,
                });
                index += 2;
            }
        }
    }
    decoded
}

fn decode_hex_codepoint(value: &[u8]) -> Option<char> {
    let mut codepoint = 0u32;
    for byte in value {
        codepoint = codepoint.checked_mul(16)?;
        codepoint = codepoint.checked_add(u32::from(hex_value(*byte)?))?;
    }
    char::from_u32(codepoint)
}

pub(crate) fn decode_hex_byte(high: u8, low: u8) -> Option<u8> {
    Some((hex_value(high)? << 4) | hex_value(low)?)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_unicode_escape_preserves_pairs_and_existing_fallbacks() {
        let cases: &[(&[u8], &str)] = &[
            (br"\u0024$x", "$$x"),
            (br"\\u0024$x", r"\\u0024$x"),
            (br"\\\u0024$x", r"\\$$x"),
            (br"\\\\u0024$x", r"\\\\u0024$x"),
            (br"\U00000024$x", "$$x"),
            (br"\\U00000024$x", r"\\U00000024$x"),
            (br"\\\U00000024$x", r"\\$$x"),
            (br"\\\\U00000024$x", r"\\\\U00000024$x"),
            (br"\q\u0024$x", r"\q$$x"),
            (br"\n", r"\n"),
            (br"\", r"\"),
            (b"\xff", "ÿ"),
            (br"\u00e9", "é"),
            (br"\U0001f40d", "🐍"),
            // Preserve the existing non-scalar/malformed fallback contract.
            (br"\ud800$x", r"\ud800$x"),
            (br"\u12", r"\u12"),
            (br"\u00zz", r"\u00zz"),
            (br"\U00110000", r"\U00110000"),
        ];
        for (raw, expected) in cases {
            assert_eq!(decode_raw_unicode_escape(raw), *expected);
            let mut payload = vec![b'V'];
            payload.extend_from_slice(raw);
            payload.push(b'\n');
            let parsed = parse_opcode(&payload, 0, payload.len()).expect("UNICODE operand");
            assert_eq!(parsed.name, "UNICODE");
            assert_eq!(parsed.next, payload.len());
            assert_eq!(parsed.arg, ArgValue::Text((*expected).to_string()));
        }
    }

    #[test]
    fn parse_arguments_and_positions_after_operand_reads() {
        use ArgValue::*;
        let cases: &[(&[u8], &str, ArgValue)] = &[
            (b"N", "NONE", None),
            (b"J\xff\xff\xff\xff", "BININT", Int(-1)),
            (b"\x95\x05\0\0\0\0\0\0\0", "FRAME", UInt(5)),
            (b"I-12\n", "INT", Text("-12".into())),
            (b"V\\u00e9\n", "UNICODE", Text("é".into())),
            (
                b"X\x02\0\0\0\xc3\xa9",
                "BINUNICODE",
                TextSpan { start: 7, end: 9 },
            ),
            (b"C\x02\xff\0", "SHORT_BINBYTES", Bytes { start: 4, end: 6 }),
            (
                b"S'\\xff\\0'\n",
                "STRING",
                DecodedString {
                    text: "�\0".into(),
                    bytes: vec![255, 0],
                },
            ),
            (
                b"cos\nsystem\n",
                "GLOBAL",
                Global {
                    module: "os".into(),
                    name: "system".into(),
                },
            ),
        ];
        for (data, name, arg) in cases {
            let payload = [b"??".as_slice(), data, b"."].concat();
            let opcode = parse_opcode(&payload, 2, payload.len()).expect(name);
            assert_eq!(
                (opcode.name, opcode.pos, opcode.next),
                (*name, 2, data.len() + 2)
            );
            assert_eq!(&opcode.arg, arg, "{name}");
        }
    }

    #[test]
    fn length_prefixed_operands_respect_every_shorter_scan_limit() {
        for data in [
            b"U\x02xy".as_slice(),
            b"T\x02\0\0\0xy",
            b"C\x02xy",
            b"B\x02\0\0\0xy",
            b"\x8e\x02\0\0\0\0\0\0\0xy",
            b"\x96\x02\0\0\0\0\0\0\0xy",
            b"\x8c\x02xy",
            b"X\x02\0\0\0xy",
            b"\x8d\x02\0\0\0\0\0\0\0xy",
            b"\x8a\x02xy",
            b"\x8b\x02\0\0\0xy",
        ] {
            let payload = [b"_", data, b"."].concat();
            let end = data.len() + 1;
            for limit in 2..end {
                let err = parse_opcode(&payload, 1, limit).err().expect("short read");
                assert_eq!(err.report_index, Some(limit));
            }
            let opcode = parse_opcode(&payload, 1, end).expect("full operand");
            assert_eq!(opcode.next, end);
        }
    }

    #[test]
    fn parse_errors_preserve_messages_and_positions() {
        let cases: &[(&[u8], usize, &str, Option<usize>)] = &[
            (b"?K", 2, "not enough data in stream to read uint1", Some(2)),
            (
                b"?C\x02x.",
                4,
                "expected 2 bytes in a bytes1, but only 1 remain",
                Some(4),
            ),
            (
                b"?cos\nsystem\n.",
                11,
                "no newline found when trying to read stringnl",
                Some(11),
            ),
            (
                b"?Vabc\n.",
                5,
                "no newline found when trying to read unicodestringnl",
                Some(5),
            ),
            (b"?Z", 2, "at position 1, opcode b'Z' unknown", None),
            (b"?", 1, "unexpected end of pickle stream", None),
        ];
        for (payload, limit, message, report_index) in cases {
            let error = parse_opcode(payload, 1, *limit).err().expect("parse error");
            assert_eq!(error.message, *message);
            assert_eq!(error.exception_type, "ValueError");
            assert_eq!(error.report_index, *report_index);
            assert_eq!(error.kind, ParseErrorKind::Generic);
        }
    }

    #[test]
    fn decode_string_ordinary_and_malformed_escapes() {
        let cases: &[(&[u8], &[u8])] = &[
            (
                br#"\\\'\"\a\b\f\n\r\t\v\z"#,
                b"\\'\"\x07\x08\x0c\n\r\t\x0b\\z",
            ),
            (br"\x", br"\x"),
            (br"\x4", br"\x4"),
            (br"\xGG", br"\xGG"),
            (br"\x\n", b"\\x\n"),
            (br"\x00\xff", b"\0\xff"),
            (br"\377\400\777\1234", b"\xff\0\xffS4"),
            (b"trailing\\", b"trailing\\"),
            (b"\\\xff", b"\\\xff"),
        ];
        for (input, expected) in cases {
            assert_eq!(decode_python_string_escape(input), *expected, "{input:?}");
        }
    }

    #[test]
    fn parse_global_operands_and_positions() {
        let payload = b"cos\nsystem\n.";
        let opcode = parse_opcode(payload, 0, payload.len()).expect("GLOBAL opcode");

        assert_eq!(opcode.name, "GLOBAL");
        assert_eq!(opcode.pos, 0);
        assert_eq!(opcode.next, 11);
        assert_eq!(
            opcode.arg.global_parts(),
            ("os".to_string(), "system".to_string())
        );
    }

    #[test]
    fn parse_global_operands_preserve_spaces() {
        let payload = b"imodule with space\ncallable name\n.";
        let opcode = parse_opcode(payload, 0, payload.len()).expect("INST opcode");

        assert_eq!(opcode.name, "INST");
        assert_eq!(
            opcode.arg.global_parts(),
            ("module with space".to_string(), "callable name".to_string())
        );
    }

    #[test]
    fn parse_variable_bytes_as_payload_spans() {
        let payload = b"C\x03abc.";
        let opcode = parse_opcode(payload, 0, payload.len()).expect("SHORT_BINBYTES opcode");

        assert_eq!(opcode.name, "SHORT_BINBYTES");
        assert_eq!(opcode.arg.byte_span(payload.len()), Some((2, 5)));
        assert_eq!(opcode.arg.text(payload).as_ref(), "abc");
    }

    #[test]
    fn parse_long_integer_operands_as_payload_spans() {
        let long1_payload = b"\x8a\x02\x01\x00.";
        let long1 = parse_opcode(long1_payload, 0, long1_payload.len()).expect("LONG1 opcode");
        assert_eq!(long1.name, "LONG1");
        assert_eq!(long1.arg.byte_span(long1_payload.len()), Some((2, 4)));
        assert_eq!(long1.next, 4);

        let long4_payload = b"\x8b\x02\x00\x00\x00\xff\x00.";
        let long4 = parse_opcode(long4_payload, 0, long4_payload.len()).expect("LONG4 opcode");
        assert_eq!(long4.name, "LONG4");
        assert_eq!(long4.arg.byte_span(long4_payload.len()), Some((5, 7)));
        assert_eq!(long4.next, 7);
    }

    #[test]
    fn parse_oversized_long4_reports_bounded_value_error() {
        let payload = b"\x8b\xff\xff\xff\xff.";
        let error = match parse_opcode(payload, 0, payload.len()) {
            Ok(_) => panic!("oversized LONG4 should fail"),
            Err(error) => error,
        };

        assert_eq!(error.exception_type, "ValueError");
        assert!(error.message.contains("long4"));
        assert_eq!(error.report_index, Some(payload.len()));
    }

    #[test]
    fn parse_protocol0_string_escapes() {
        let payload = b"S'\\x6f\\163\\n'\n.";
        let opcode = parse_opcode(payload, 0, payload.len()).expect("STRING opcode");

        assert_eq!(opcode.name, "STRING");
        assert_eq!(opcode.arg.text(payload).as_ref(), "os\n");
    }

    #[test]
    fn parse_protocol0_line_operand_accepts_exact_limit() {
        let mut payload = Vec::with_capacity(MAX_PROTOCOL0_LINE_OPERAND_BYTES + 3);
        payload.extend_from_slice(b"S'");
        payload.resize(payload.len() + MAX_PROTOCOL0_LINE_OPERAND_BYTES - 2, b'a');
        payload.extend_from_slice(b"'\n.");

        let opcode = parse_opcode(&payload, 0, payload.len()).expect("STRING at line limit");

        assert_eq!(opcode.name, "STRING");
        assert_eq!(opcode.next, MAX_PROTOCOL0_LINE_OPERAND_BYTES + 2);
    }

    #[test]
    fn parse_protocol0_line_operand_rejects_over_limit_before_copy() {
        let mut payload = Vec::with_capacity(MAX_PROTOCOL0_LINE_OPERAND_BYTES + 4);
        payload.extend_from_slice(b"S'");
        payload.resize(payload.len() + MAX_PROTOCOL0_LINE_OPERAND_BYTES - 1, b'a');
        payload.extend_from_slice(b"'\n.");

        let error = match parse_opcode(&payload, 0, payload.len()) {
            Ok(_) => panic!("overlong protocol 0 line operand should fail"),
            Err(error) => error,
        };

        assert_eq!(error.exception_type, "ValueError");
        assert_eq!(error.kind, ParseErrorKind::Protocol0LineOperandLimit);
        assert!(error.message.contains("protocol 0 line operand exceeds"));
        assert_eq!(
            error.report_index,
            Some(MAX_PROTOCOL0_LINE_OPERAND_BYTES + 2)
        );
    }

    #[test]
    fn parse_truncated_frame_reports_value_error() {
        let error = match parse_opcode(b"\x95\x01", 0, 2) {
            Ok(_) => panic!("truncated FRAME should fail"),
            Err(error) => error,
        };

        assert_eq!(error.exception_type, "ValueError");
        assert!(error.message.contains("not enough data"));
        assert_eq!(error.report_index, Some(2));
    }
}
