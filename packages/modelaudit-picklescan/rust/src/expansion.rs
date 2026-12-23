use crate::policy::ImportLookup;
use std::collections::HashMap;

use crate::opcode::{parse_opcode, ArgValue, ParsedOpcode};
use crate::report::DetailValue;
use crate::state::{MAX_TRACKED_MEMO_VALUES, MAX_TRACKED_STACK_VALUES};

const EXPANSION_DUP_COUNT_THRESHOLD: usize = 128;
const EXPANSION_DUP_DENSITY_THRESHOLD: f64 = 0.10;
const EXPANSION_GET_PUT_RATIO_THRESHOLD: f64 = 32.0;
const EXPANSION_GET_PUT_MIN_READS: usize = 128;
const EXPANSION_GROWTH_MIN_ALIASES: usize = 64;
const EXPANSION_MEMO_GROWTH_STEPS_THRESHOLD: usize = 32;
const EXPANSION_RATIO_SUPPORTING_DUP_THRESHOLD: usize = 64;
const EXPANSION_RATIO_SUPPORTING_GROWTH_THRESHOLD: usize = 16;

// A tuple can denote exponentially many leaves. Store the count, never
// those leaves. Only sequences that depend on mutable lists need edges.
#[derive(Clone, Copy, Default)]
struct Children {
    levels: u8,
    leaves: u128,
    largest: u128,
}

impl Children {
    fn add(&mut self, leaves: u128) {
        self.largest = self.largest.max(leaves);
        self.leaves = self.leaves.saturating_add(leaves);
    }

    fn levels(self) -> u8 {
        self.levels.saturating_add(u8::from(
            self.leaves > 1 && self.leaves.saturating_sub(self.largest) >= self.largest,
        ))
    }

    fn finish(self, growth: &mut u128) -> u128 {
        // Charge a branching level when the other children together
        // match the largest one. This sums work across separate keys,
        // without charging unary wrappers or every prefix of a linear chain.
        if self.leaves.saturating_sub(self.largest) >= self.largest {
            *growth = growth.saturating_add(self.leaves);
        }
        self.leaves.max(1)
    }
}

const HASH_COST: u128 = 1 << EXPANSION_RATIO_SUPPORTING_GROWTH_THRESHOLD;

// Conservative cumulative traversal threshold for a stream. Hashes are
// uncached on older loaders. Even cached hashes cannot skip equality between
// two independently constructed keys. The original per-key test still applies.
const KEY_WORK_LIMIT: u32 = 1 << 24;

#[derive(Clone, Copy, Default)]
struct Weight {
    // Expanded node visits, including every shared edge and unary wrapper.
    visits: u32,
    leaves: u128,
    origin: usize,
    // First physical leaf edge that could contribute to this expansion.
    leaf_start: usize,
    leaf_end: usize,
    tuple_source: Option<usize>,
    anchor: usize,
    last_anchor: usize,
    levels: u8,
    // Only aliases in a branching descendant contribute to this key.
    shared: bool,
    pair_work: u32,
    pairs_work: u32,
    dict_arg_work: u32,
    first_work: u32,
    member_work: u32,
    first_member_work: u32,
    second_work: u32,
    scalar_tuple: bool,
    first_simple_sequence: bool,
    later_member_work: u32,
    second_pairs_work: u32,
    selected: Option<KeyCall>,
}

impl Weight {
    const UNIT: Self = Self {
        visits: 1,
        leaves: 1,
        origin: 0,
        leaf_start: 0,
        leaf_end: 0,
        tuple_source: None,
        anchor: 0,
        last_anchor: 0,
        levels: 0,
        shared: false,
        pair_work: 0,
        pairs_work: 0,
        dict_arg_work: 0,
        first_work: 0,
        member_work: 0,
        first_member_work: 0,
        second_work: 0,
        scalar_tuple: false,
        first_simple_sequence: false,
        later_member_work: 0,
        second_pairs_work: 0,
        selected: None,
    };
    fn argument(&mut self, index: usize, child: Weight, simple: bool) {
        if index == 0 {
            self.first_work = child.key_work();
            // An unaliased list of scalars cannot recursively compare or hash a tuple key.
            // Preserve the alert for mappings and unknown receivers.
            self.first_simple_sequence = simple;
            self.first_member_work = child.member_work;
        }
        if index > 0 {
            self.later_member_work = self.later_member_work.saturating_add(child.member_work);
        }
        if index == 1 {
            self.second_work = child.key_work();
            self.second_pairs_work = child.pairs_work;
        }
    }

    fn key_argument_work(self, kind: KeyCall) -> u32 {
        match kind {
            KeyCall::First => self.first_work,
            KeyCall::Second if !self.first_simple_sequence => self.second_work,
            KeyCall::UpdateKeys => self.later_member_work,
            KeyCall::Update => self.second_pairs_work,
            KeyCall::Keys => self.first_member_work,
            KeyCall::Second | KeyCall::Getattr => 0,
        }
    }

    fn key_work(self) -> u32 {
        if self.shared && self.leaves >= HASH_COST {
            KEY_WORK_LIMIT
        } else {
            self.visits
        }
    }
}

#[derive(Clone, Copy)]
enum Symbol {
    Builtins,
    Operator,
    Fractions,
    ExportedAdd,
    ExportedKey,
    OperatorName,
    Copy,
    CopyName,
    AddName,
    TupleAddName,
    Method,
    ListClearName,
    KeyName(KeyCall),
    Name(Constructor),
    Unknown,
}

#[derive(Clone, Copy)]
enum Value {
    Mark,
    Fixed(Weight),
    Mutable(usize),
    Scalar,
    // A name may be memoized before the protocol that binds it is known.
    Text { symbol: Symbol, dotted: bool },
    IdentityCopy,
    Concat,
    EmptyTuple,
    Mapping,
    ListClear,
    KeyFunction(KeyCall),
    Constructor(Constructor),
}

#[derive(Clone, Copy)]
enum Constructor {
    Tuple,
    TupleNew,
    List,
    Dict,
    FrozenSet,
}

// Only the selected argument is hashed. A large graph in a value or
// default argument is not evidence of repeated traversal.
#[derive(Clone, Copy)]
enum KeyCall {
    First,
    Second,
    Update,
    Keys,
    UpdateKeys,
    Getattr,
}

impl Value {
    fn resolve(module: Self, name: Self, lookup: ImportLookup) -> Self {
        let (
            Self::Text { symbol: module, .. },
            Self::Text {
                symbol: name,
                dotted,
            },
        ) = (module, name)
        else {
            return Self::Fixed(Weight::UNIT);
        };
        if !lookup.permits(dotted) {
            return Self::Fixed(Weight::UNIT);
        }
        match (module, name) {
            (Symbol::Copy, Symbol::Copy | Symbol::CopyName) => Self::IdentityCopy,
            (Symbol::Operator, Symbol::AddName) | (Symbol::Builtins, Symbol::TupleAddName) => {
                Self::Concat
            }
            (Symbol::Builtins, Symbol::ListClearName) => Self::ListClear,
            (Symbol::Builtins, Symbol::Name(c)) => Self::Constructor(c),
            (Symbol::Builtins, Symbol::KeyName(k)) => Self::KeyFunction(k),
            (Symbol::Operator, Symbol::OperatorName) | (Symbol::Fractions, Symbol::ExportedKey) => {
                Self::KeyFunction(KeyCall::Second)
            }
            (Symbol::Fractions, Symbol::ExportedAdd) => Self::Concat,
            _ => Self::Fixed(Weight::UNIT),
        }
    }

    fn global(arg: &ArgValue, lookup: ImportLookup) -> Self {
        if let ArgValue::Global { module, name } = arg {
            Self::resolve(
                Self::symbol(module.as_bytes()),
                Self::symbol(name.as_bytes()),
                lookup,
            )
        } else {
            Self::Fixed(Weight::UNIT)
        }
    }

    fn symbol(text: &[u8]) -> Self {
        match Symbol::classify(text) {
            Symbol::Unknown => Self::Fixed(Weight::UNIT),
            symbol => Self::Text {
                symbol,
                dotted: text.contains(&b'.'),
            },
        }
    }
}

impl Symbol {
    fn classify(text: &[u8]) -> Self {
        // The expansion scanner also resolves names saved in the memo for
        // STACK_GLOBAL. Normalize known descriptors using the same symbolic
        // resolver as invocation policy, without assuming the outer owner.
        let mut spelling = text;
        if spelling.starts_with(b"operator.") {
            while let Some(owner) = spelling.strip_suffix(b".__call__") {
                spelling = owner;
            }
        }
        if spelling.len() <= 4096 && spelling.contains(&b'.') {
            if let Ok(path) = std::str::from_utf8(spelling) {
                if path.starts_with("operator.") {
                    if let Some(("operator", name)) =
                        crate::policy::canonical_global("fractions", path)
                    {
                        match Self::bare_symbol(name.as_bytes()) {
                            Self::AddName => return Self::ExportedAdd,
                            Self::OperatorName => return Self::ExportedKey,
                            _ => {}
                        }
                    }
                } else if path.contains(".__") {
                    if let Some(("operator", name)) =
                        crate::policy::canonical_global("operator", path)
                    {
                        if let v @ (Self::AddName | Self::OperatorName) =
                            Self::bare_symbol(name.as_bytes())
                        {
                            return v;
                        }
                    }
                    if let Some(("builtins", name)) =
                        crate::policy::canonical_global("builtins", path)
                    {
                        if let v @ (Self::Name(_) | Self::TupleAddName | Self::KeyName(_)) =
                            Self::bare_symbol(name.as_bytes())
                        {
                            return v;
                        }
                    }
                }
            }
        }
        // A direct function/descriptor.__call__ consumes the same arguments.
        // Do not normalize module names or unrelated attribute strings.
        if let Some(mut name) = text.strip_suffix(b".__call__") {
            while let Some(prefix) = name.strip_suffix(b".__call__") {
                name = prefix;
            }
            if let v @ (Self::KeyName(_)
            | Self::OperatorName
            | Self::Name(_)
            | Self::AddName
            | Self::TupleAddName) = Self::bare_symbol(name)
            {
                return v;
            }
        }
        Self::bare_symbol(text)
    }

    fn bare_symbol(text: &[u8]) -> Self {
        match text {
            b"builtins" | b"__builtin__" => Self::Builtins,
            b"copy" => Self::Copy,
            b"copy.__call__" => Self::CopyName,
            b"add" | b"__add__" | b"concat" | b"__concat__" | b"iadd" | b"__iadd__"
            | b"iconcat" | b"__iconcat__" => Self::AddName,
            b"tuple.__add__" => Self::TupleAddName,
            b"operator" | b"_operator" => Self::Operator,
            b"fractions" => Self::Fractions,
            b"setitem" | b"getitem" | b"delitem" | b"contains" | b"__setitem__"
            | b"__getitem__" | b"__delitem__" | b"__contains__" => Self::OperatorName,
            b"get" | b"setdefault" | b"pop" => Self::Method,
            b"hash" | b"tuple.__hash__" => Self::KeyName(KeyCall::First),
            b"set.update" | b"set.__init__" => Self::KeyName(KeyCall::UpdateKeys),
            b"dict.fromkeys" | b"set" => Self::KeyName(KeyCall::Keys),
            b"list.clear" | b"list.clear.__call__" => Self::ListClearName,
            b"getattr" => Self::KeyName(KeyCall::Getattr),
            b"dict.__setitem__"
            | b"dict.__getitem__"
            | b"dict.__delitem__"
            | b"dict.__contains__"
            | b"dict.get"
            | b"dict.setdefault"
            | b"dict.pop"
            | b"set.add"
            | b"set.discard"
            | b"set.remove"
            | b"set.__contains__"
            | b"frozenset.__contains__" => Self::KeyName(KeyCall::Second),
            b"dict.update" | b"dict.__ior__" | b"dict.__init__" => Self::KeyName(KeyCall::Update),
            b"tuple" => Self::Name(Constructor::Tuple),
            b"tuple.__new__" => Self::Name(Constructor::TupleNew),
            b"list" | b"list.__new__" => Self::Name(Constructor::List),
            b"dict" => Self::Name(Constructor::Dict),
            b"frozenset" => Self::Name(Constructor::FrozenSet),
            _ => Self::Unknown,
        }
    }
}

#[derive(Default)]
struct Node {
    literal_list: bool,
    non_scalar: bool,
    escaped: bool,
    len: usize,
    fixed: Children,
    children: Vec<(usize, usize)>,
    content: Weight,
}

#[derive(Default)]
struct Graph {
    nodes: Vec<Node>,
    tuple_sources: Vec<Weight>,
    leaf_edges: usize,
    links: usize,
    link_capacity: usize,
    growth: u128,
    largest: u128,
    expensive_key: bool,
    key_work: u32,
    levels: u8,
    incomplete: bool,
}

impl Graph {
    fn charge_key(&mut self, visits: u32) {
        self.key_work = self.key_work.saturating_add(visits);
        self.expensive_key |= self.key_work >= KEY_WORK_LIMIT;
    }

    fn simple_sequence(&self, value: Value) -> bool {
        match value {
            Value::EmptyTuple => true,
            Value::Fixed(w) => w.scalar_tuple,
            Value::Mutable(i) => {
                let node = &self.nodes[i];
                node.literal_list && !node.non_scalar && !node.escaped
            }
            _ => false,
        }
    }

    fn clear_list(&mut self, i: usize) {
        let list = &mut self.nodes[i];
        if list.literal_list {
            self.links -= list.children.len();
            self.link_capacity -= list.children.capacity();
            // Keep the identity used by memo aliases. Tuple conversions
            // completed earlier already hold an independent snapshot.
            *list = Node {
                literal_list: true,
                escaped: list.escaped,
                ..Node::default()
            };
        }
    }

    fn tuple_new(&self, args: Value) -> Value {
        // Project the iterable itself: the wrapper's second argument is
        // the entire result, not the result's second argument. In particular
        // a dict.get default in that iterable must never count as its key.
        match args {
            Value::Fixed(w) => w.tuple_source.map_or(
                Value::Fixed(Weight {
                    leaves: w.leaves.saturating_sub(1).max(1),
                    ..w
                }),
                |index| Value::Fixed(self.tuple_sources[index]),
            ),
            Value::Mutable(i) if self.nodes[i].len == 2 => {
                // A class plus one mutable list. Snapshot it at REDUCE, so
                // appends through a memo alias before the call are included.
                if let [(child, 1)] = self.nodes[i].children.as_slice() {
                    Value::Fixed(self.nodes[*child].content)
                } else {
                    args
                }
            }
            _ => args,
        }
    }

    fn node(&mut self) -> Option<usize> {
        let id = self.nodes.len();
        if id == MAX_TRACKED_MEMO_VALUES {
            self.incomplete = true;
            return None;
        }
        self.nodes.push(Node::default());
        Some(id)
    }

    // Evaluate late mutations at a stream or budget boundary. Iterative
    // postorder visits each node and edge once. A back edge to the active
    // path counts as one opaque leaf, avoiding recursive expansion of cycles.
    fn growth_steps(&self) -> (usize, u8) {
        let mut levels = vec![0; self.nodes.len()];
        let mut depth = self.levels;
        let mut growth = self.growth;
        let mut largest = self.largest;
        let mut leaves = vec![0; self.nodes.len()];
        let mut path = Vec::new();
        for start in 0..self.nodes.len() {
            if leaves[start] != 0 {
                continue;
            }
            leaves[start] = 1;
            path.push((start, 0));
            while let Some((index, next)) = path.last_mut() {
                let node = &self.nodes[*index];
                if let Some(&(child, _)) = node.children.get(*next) {
                    *next += 1;
                    if leaves[child] == 0 {
                        leaves[child] = 1;
                        path.push((child, 0));
                    }
                } else {
                    let mut children = node.fixed;
                    for &(child, times) in &node.children {
                        children.levels = children.levels.max(levels[child]);
                        children.add(leaves[child]);
                        children.leaves = children
                            .leaves
                            .saturating_add(leaves[child].saturating_mul((times - 1) as u128));
                    }
                    levels[*index] = children.levels();
                    depth = depth.max(levels[*index]);
                    leaves[*index] = children.finish(&mut growth);
                    largest = largest.max(leaves[*index]);
                    path.pop();
                }
            }
        }
        // For n binary doublings, the sum of all levels is 2^(n+1)-2.
        // Its integer log is n. Higher multiplicity grows faster.
        (largest.max(growth).max(1).ilog2() as usize, depth)
    }
}

#[derive(Default)]
pub(crate) struct ExpansionHeuristicState {
    import_lookup: ImportLookup,
    stream_id: usize,
    opcode_count: usize,
    memo_reads: usize,
    memo_writes: usize,
    dup_count: usize,
    graph: Graph,
    last_position: usize,
    // After STOP, simulate a continuing Unpickler independently of fresh
    // loads. Never combine slots from incompatible numbering schemes.
    continuing: Option<Box<Self>>,
    mutable_slots: std::collections::HashSet<i64>,
    stack: Vec<Value>,
    memo: HashMap<i64, Value>,
}

#[derive(Clone)]
pub(crate) struct ExpansionHeuristicFinding {
    pub(crate) stream_id: usize,
    pub(crate) position: usize,
    pub(crate) opcode_count: usize,
    pub(crate) memo_reads: usize,
    pub(crate) memo_writes: usize,
    pub(crate) get_put_ratio: f64,
    pub(crate) dup_count: usize,
    pub(crate) dup_density: f64,
    pub(crate) memo_growth_steps: usize,
    pub(crate) memo_slots_used: usize,
    pub(crate) triggers: Vec<&'static str>,
}

impl ExpansionHeuristicState {
    pub(crate) fn new(stream_id: usize) -> Self {
        Self {
            stream_id,
            ..Self::default()
        }
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.graph.incomplete
    }

    // The expansion mirror has a separate budget from retained literal
    // copies. Charge reserved slots in both continuing and fresh readers.
    fn reserved_bytes(&self) -> usize {
        use std::mem::size_of;
        self.stack.capacity() * size_of::<Value>()
            + self.memo.capacity() * (size_of::<(i64, Value)>() + 1)
            + self.mutable_slots.capacity() * 9
            + self.graph.nodes.capacity() * size_of::<Node>()
            + self.graph.tuple_sources.capacity() * size_of::<Weight>()
            + self.graph.link_capacity * size_of::<(usize, usize)>()
    }

    fn push(&mut self, value: Value) {
        if self.stack.len() == MAX_TRACKED_STACK_VALUES {
            // The main scanner marks this limit inconclusive.
            self.stack.clear();
        }
        self.stack.push(value);
    }

    fn discard(&mut self, count: usize) {
        self.stack.truncate(self.stack.len().saturating_sub(count));
    }

    fn mark(&self) -> usize {
        self.stack
            .iter()
            .rposition(|v| matches!(v, Value::Mark))
            .unwrap_or(0)
    }

    // Hashing and comparing equal tuple keys can walk shared children
    // repeatedly during the load itself. Inspect keys, never their values.
    fn observe_hashed_items(&mut self, start: usize, stride: usize) {
        for item in self.stack[start..].iter().step_by(stride) {
            if let Value::Fixed(weight) = item {
                self.graph.charge_key(weight.key_work());
            }
        }
    }

    fn build_sequence(&mut self, name: &str) {
        let start = match name {
            "TUPLE1" | "APPEND" => self.stack.len().saturating_sub(1),
            "TUPLE2" => self.stack.len().saturating_sub(2),
            "TUPLE3" => self.stack.len().saturating_sub(3),
            _ => self.mark(),
        };
        let (prefix, operands) = self.stack.split_at(start);
        let appending = matches!(name, "APPEND" | "APPENDS");
        let id = if appending {
            let Some(Value::Mutable(id)) = prefix.last() else {
                self.stack.truncate(start);
                return;
            };
            Some(*id)
        } else if name == "LIST" || operands.iter().any(|v| matches!(v, Value::Mutable(_))) {
            self.graph.node()
        } else {
            None
        };
        let mut fixed = id.map(|i| self.graph.nodes[i].fixed).unwrap_or_default();
        let mut content = id.map_or(Weight::default(), |i| self.graph.nodes[i].content);
        let items = if matches!(operands.first(), Some(Value::Mark)) {
            &operands[1..]
        } else {
            operands
        };
        content.scalar_tuple =
            name.starts_with("TUPLE") && items.iter().all(|v| matches!(v, Value::Scalar));
        content.selected = match items {
            [Value::Constructor(Constructor::Dict), Value::Text {
                symbol: Symbol::Method | Symbol::OperatorName,
                dotted: false,
            }, ..] => Some(KeyCall::Second),
            [Value::Mapping, Value::Text {
                symbol: Symbol::Method | Symbol::OperatorName,
                dotted: false,
            }, ..] => Some(KeyCall::First),
            _ => None,
        };
        let previous = id.map_or(0, |i| self.graph.nodes[i].len);
        let len = previous.saturating_add(items.len());
        if previous == 0 {
            content.visits = 1;
            content.leaf_start = self.graph.leaf_edges;
        }
        // Preserve the argument even when the constructor pair is memoized.
        // Ordinary tuples need no storage. Never copy the represented graph.
        let source = match items {
            [Value::Constructor(Constructor::Tuple), Value::Fixed(w)]
            | [Value::EmptyTuple, Value::Fixed(w)]
            | [Value::Fixed(w), Value::EmptyTuple]
                if w.leaves > 1 =>
            {
                Some(w)
            }
            [Value::Fixed(w)]
                if w.leaves > 1
                    && matches!(
                        prefix.last(),
                        Some(Value::IdentityCopy | Value::Constructor(Constructor::Tuple))
                    ) =>
            {
                Some(w)
            }
            _ => None,
        };
        if let Some(source) = source {
            if id.is_none() && name != "FROZENSET" {
                if self.graph.tuple_sources.len() == MAX_TRACKED_MEMO_VALUES {
                    self.graph.incomplete = true;
                } else {
                    content.tuple_source = Some(self.graph.tuple_sources.len());
                    self.graph.tuple_sources.push(*source);
                }
            }
        }
        // One GET after POP is a move. Require repeated subtree identity.
        let mut origins = std::collections::HashSet::new();
        content.origin = self.last_position;
        content.anchor = self.last_position;
        let mut largest = 1;
        let mut members = std::collections::HashSet::new();
        for (offset, operand) in items.iter().enumerate() {
            if let Some(i) = id {
                self.graph.nodes[i].non_scalar |= !matches!(operand, Value::Scalar);
            }
            let child = match *operand {
                Value::Fixed(w) => w,
                Value::Mutable(n) => {
                    let node = &self.graph.nodes[n];
                    Weight {
                        pair_work: if node.len == 2 {
                            node.content.pair_work
                        } else {
                            0
                        },
                        ..node.content
                    }
                }
                _ => Weight::UNIT,
            };
            // Duplicate objects are hashed on input but only retained once
            // by frozenset. Identity differs from the descendant anchor.
            if name == "FROZENSET" && child.origin != 0 && !members.insert(child.origin) {
                continue;
            }
            // Equal-sized parents can contain the same children in
            // opposite orders. Choose a stable descendant for both.
            if child.leaves > largest
                || (child.leaves == largest && largest > 1 && child.anchor < content.anchor)
            {
                largest = child.leaves;
                content.anchor = child.anchor;
            }
            if child.leaves <= 1 {
                self.graph.leaf_edges = self.graph.leaf_edges.saturating_add(1);
                content.leaf_end = self.graph.leaf_edges;
            } else {
                content.leaf_start = content.leaf_start.min(child.leaf_start);
                content.leaf_end = content.leaf_end.max(child.leaf_end);
                content.last_anchor = content.last_anchor.max(child.last_anchor);
            }
            fixed.levels = fixed.levels.max(child.levels);
            content.visits = content.visits.saturating_add(child.visits);
            content.shared |= child.shared;
            if child.leaves > 1 && !content.shared {
                // Follow the dominant subtree through distinct parents
                // such as (x, None) and ((x, None), x).
                content.shared = !origins.insert((false, child.anchor));
                if child.last_anchor != child.anchor {
                    content.shared |= !origins.insert((false, child.last_anchor));
                }
                // Endpoints are concrete contributing edges. Equality proves
                // overlap even if unrelated operands inflate the interval.
                if child.leaf_end > child.leaf_start {
                    content.shared |= !origins.insert((true, child.leaf_start));
                    if child.leaf_end - 1 != child.leaf_start {
                        content.shared |= !origins.insert((true, child.leaf_end - 1));
                    }
                }
            }
            // dict(iterable) hashes the first element of each pair, never
            // the value. Retain the distinction through its argument tuple.
            if previous == 0 && offset == 0 {
                content.pair_work = child.key_work();
                content.dict_arg_work = child.pairs_work;
            }
            content.argument(
                previous + offset,
                child,
                self.graph.simple_sequence(*operand),
            );
            content.member_work = content.member_work.saturating_add(child.key_work());
            content.pairs_work = content.pairs_work.saturating_add(child.pair_work);
            match *operand {
                Value::Mark => {}
                Value::Fixed(weight) => fixed.add(weight.leaves),
                Value::Mutable(child) => {
                    if let Some(i) = id {
                        if let Some((_, times)) = self.graph.nodes[i]
                            .children
                            .last_mut()
                            .filter(|(id, _)| *id == child)
                        {
                            *times += 1;
                        } else if self.graph.links == MAX_TRACKED_MEMO_VALUES {
                            self.graph.incomplete = true;
                        } else {
                            let children = &mut self.graph.nodes[i].children;
                            let before = children.capacity();
                            children.push((child, 1));
                            self.graph.link_capacity += children.capacity() - before;
                            self.graph.links += 1;
                        }
                    }
                }
                _ => fixed.add(1),
            }
        }
        content.leaves = fixed.leaves.max(1);
        // A second concrete branch identity catches neighboring parents
        // that overlap only at the newer end of the first parent's span.
        content.last_anchor = content.last_anchor.max(content.anchor);
        // Two parents can overlap without sharing their largest descendant.
        // Every leaf of an unshared tree needs its own physical edge. Even
        // counting unrelated edges since the oldest descendant was built
        // gives an upper bound. Exceeding it proves reuse, with no DAG walk.
        let distinct_bound = content.leaf_end.saturating_sub(content.leaf_start);
        content.shared |= content.leaves > 1 && content.leaves > distinct_bound as u128;
        if len > 2 || (id.is_none() && len != 2) {
            content.pair_work = 0;
        }
        if len != 1 {
            content.dict_arg_work = 0;
        }
        content.levels = fixed.levels();
        self.stack.truncate(start);
        if let Some(i) = id {
            self.graph.nodes[i].literal_list |= name == "LIST";
            self.graph.nodes[i].len = len;
            self.graph.nodes[i].fixed = fixed;
            self.graph.nodes[i].content = content;
            if !appending {
                self.push(Value::Mutable(i));
            }
        } else {
            let leaves = fixed.finish(&mut self.graph.growth);
            self.graph.largest = self.graph.largest.max(leaves);
            self.graph.levels = self.graph.levels.max(content.levels);
            self.push(Value::Fixed(Weight { leaves, ..content }));
        }
    }
}

pub(crate) fn record_expansion_state_opcode(
    state: &mut ExpansionHeuristicState,
    opcode: &ParsedOpcode,
    payload: &[u8],
    position: usize,
) -> bool {
    // Keep a headroom factor for hash buckets and capacity doubling on
    // this opcode. No further graph allocation after crossing the limit.
    const MAX_EXPANSION_RESERVED: usize = 32 * 1024 * 1024;
    let reserved = state.reserved_bytes()
        + state
            .continuing
            .as_deref()
            .map_or(0, ExpansionHeuristicState::reserved_bytes);
    if reserved >= MAX_EXPANSION_RESERVED {
        state.graph.incomplete = true;
        return opcode.name == "STOP";
    }
    if let Some(cont) = state.continuing.as_mut() {
        record_expansion_state_opcode(cont, opcode, payload, position);
        state.graph.expensive_key |= cont.graph.expensive_key;
        state.graph.incomplete |= cont.graph.incomplete;
    }
    state.opcode_count += 1;
    state.last_position = position;

    if matches!(opcode.name, "GET" | "PUT") && opcode.arg.as_i64().is_none() {
        state.graph.incomplete = true;
    }
    match opcode.name {
        "GET" | "BINGET" | "LONG_BINGET" => {
            state.memo_reads += 1;
            let value = opcode
                .arg
                .as_i64()
                .and_then(|i| state.memo.get(&i))
                .copied();
            state.push(value.unwrap_or(Value::Fixed(Weight::UNIT)));
        }
        "PUT" | "BINPUT" | "LONG_BINPUT" | "MEMOIZE" => {
            state.memo_writes += 1;
            let index = if opcode.name == "MEMOIZE" {
                Some(state.memo.len() as i64)
            } else {
                opcode.arg.as_i64().filter(|&i| i >= 0)
            };
            if let (Some(index), Some(value)) = (index, state.stack.last()) {
                if state.memo.len() < MAX_TRACKED_MEMO_VALUES || state.memo.contains_key(&index) {
                    if let Value::Mutable(i) = value {
                        state.graph.nodes[*i].escaped = true;
                        state.mutable_slots.insert(index);
                    }
                    state.memo.insert(index, *value);
                } else {
                    state.graph.incomplete = true;
                }
            }
        }
        "DUP" => {
            state.dup_count += 1;
            if let Some(value) = state.stack.last().copied() {
                if let Value::Mutable(i) = value {
                    state.graph.nodes[i].escaped = true;
                }
                state.push(value);
            }
        }
        "MARK" => state.push(Value::Mark),
        "EMPTY_LIST" => {
            let value = state
                .graph
                .node()
                .map(Value::Mutable)
                .unwrap_or(Value::Fixed(Weight::UNIT));
            if let Value::Mutable(i) = value {
                state.graph.nodes[i].literal_list = true;
            }
            state.push(value);
        }
        "EMPTY_TUPLE" => state.push(Value::EmptyTuple),
        "EMPTY_DICT" => state.push(Value::Mapping),
        "GLOBAL" => state.push(Value::global(&opcode.arg, state.import_lookup)),
        "STACK_GLOBAL" => {
            let value = match state.stack.as_slice() {
                [.., module, name] => Value::resolve(*module, *name, state.import_lookup),
                _ => Value::Fixed(Weight::UNIT),
            };
            state.discard(2);
            state.push(value);
        }
        "REDUCE" | "NEWOBJ" | "NEWOBJ_EX" => {
            if opcode.name == "NEWOBJ_EX" {
                state.discard(1);
            }
            let value = match state.stack.as_slice() {
                [.., Value::IdentityCopy | Value::Concat | Value::Constructor(Constructor::Tuple), Value::Fixed(w)]
                    if w.tuple_source.is_some() =>
                {
                    state.graph.tuple_new(Value::Fixed(*w))
                }
                // A unary argument wrapper preserves traversal cost even
                // when it was constructed before the callable was resolved.
                [.., Value::IdentityCopy, arg] => *arg,
                [.., Value::ListClear, Value::Mutable(i)] if opcode.name == "REDUCE" => {
                    let args = &state.graph.nodes[*i];
                    if args.len == 1 {
                        if let [(child, 1)] = args.children.as_slice() {
                            state.graph.clear_list(*child);
                        }
                    }
                    Value::Fixed(Weight::UNIT)
                }
                [.., Value::KeyFunction(kind), args] if opcode.name == "REDUCE" => {
                    let args = match *args {
                        Value::Fixed(w) => w,
                        Value::Mutable(i) => state.graph.nodes[i].content,
                        _ => Weight::UNIT,
                    };
                    state.graph.charge_key(args.key_argument_work(*kind));
                    match (kind, args.selected) {
                        (KeyCall::Getattr, Some(k)) => Value::KeyFunction(k),
                        _ => Value::Fixed(Weight::UNIT),
                    }
                }
                [.., Value::Constructor(Constructor::Dict), args] if opcode.name == "REDUCE" => {
                    state.graph.charge_key(match *args {
                        Value::Fixed(w) => w.dict_arg_work,
                        Value::Mutable(i) => state.graph.nodes[i].content.dict_arg_work,
                        _ => 0,
                    });
                    Value::Mapping
                }
                [.., Value::Constructor(Constructor::List), _] => state
                    .graph
                    .node()
                    .map(Value::Mutable)
                    .unwrap_or(Value::Fixed(Weight::UNIT)),
                [.., Value::Constructor(Constructor::TupleNew), args] => {
                    state.graph.tuple_new(*args)
                }
                // Immutable constructors preserve their descendants through
                // the unary argument wrapper, including keyword construction.
                [.., Value::Constructor(kind @ (Constructor::Tuple | Constructor::FrozenSet)), args] =>
                {
                    if matches!(kind, Constructor::FrozenSet) {
                        state.graph.charge_key(match *args {
                            Value::Fixed(w) => w.first_member_work,
                            Value::Mutable(i) => state.graph.nodes[i].content.first_member_work,
                            _ => 0,
                        });
                    }
                    // If the single argument is a list, snapshot its immutable
                    // elements at construction time, before later appends.
                    match *args {
                        Value::Mutable(i) if state.graph.nodes[i].len == 1 => {
                            if let [(child, 1)] = state.graph.nodes[i].children.as_slice() {
                                Value::Fixed(state.graph.nodes[*child].content)
                            } else {
                                *args
                            }
                        }
                        _ => *args,
                    }
                }
                _ => Value::Fixed(Weight::UNIT),
            };
            state.discard(2);
            state.push(value);
        }
        "APPEND" | "APPENDS" | "LIST" | "TUPLE" | "TUPLE1" | "TUPLE2" | "TUPLE3" => {
            state.build_sequence(opcode.name);
        }
        "POP" | "POP_MARK" => {
            let keep = if opcode.name == "POP" {
                state.stack.len().saturating_sub(1)
            } else {
                state.mark()
            };
            while state.stack.len() > keep {
                let Some(Value::Mutable(id)) = state.stack.pop() else {
                    continue;
                };
                if id + 1 == state.graph.nodes.len() && !state.graph.nodes[id].escaped {
                    state.graph.link_capacity -= state.graph.nodes[id].children.capacity();
                    state.graph.links -= state.graph.nodes[id].children.len();
                    state.graph.nodes.pop();
                }
            }
        }
        "BUILD" => state.discard(1),
        "SETITEM" => {
            if state.stack.len() >= 2 {
                state.observe_hashed_items(state.stack.len() - 2, 2);
            }
            state.discard(2);
        }
        "SETITEMS" | "DICT" | "ADDITEMS" | "FROZENSET" => {
            let mark = state.mark();
            if mark < state.stack.len() {
                let stride = if matches!(opcode.name, "SETITEMS" | "DICT") {
                    2
                } else {
                    1
                };
                state.observe_hashed_items(mark + 1, stride);
            }
            // A cached hash does not avoid recursive equality comparisons
            // when two distinct but equal frozensets are dictionary keys.
            if opcode.name == "FROZENSET" {
                state.build_sequence("FROZENSET");
            } else {
                state.stack.truncate(mark);
                if opcode.name == "DICT" {
                    state.push(Value::Mapping);
                }
            }
        }
        "OBJ" | "INST" => {
            let mark = state.mark();
            let operands = &state.stack[mark..];
            // Legacy instantiation opcodes accept callable functions as well.
            // Their arguments are the marked operands, not a tuple wrapper.
            let keyed = match operands {
                [Value::Mark, target, args @ ..] if opcode.name == "OBJ" => Some((*target, args)),
                [Value::Mark, args @ ..] if opcode.name == "INST" => {
                    Some((Value::global(&opcode.arg, state.import_lookup), args))
                }
                _ => None,
            };
            if let Some((Value::ListClear, [Value::Mutable(i)])) = keyed {
                state.graph.clear_list(*i);
            }
            if let Some((Value::KeyFunction(kind), args)) = keyed {
                let mut roles = Weight::default();
                for (index, arg) in args.iter().enumerate() {
                    let child = match *arg {
                        Value::Fixed(w) => w,
                        Value::Mutable(i) => state.graph.nodes[i].content,
                        _ => Weight::UNIT,
                    };
                    roles.argument(index, child, state.graph.simple_sequence(*arg));
                }
                state.graph.charge_key(roles.key_argument_work(kind));
            }
            let mut result = Weight::UNIT;
            if let Some((Value::Constructor(kind), [arg])) = keyed {
                let weight = match *arg {
                    Value::Fixed(w) => w,
                    Value::Mutable(i) => state.graph.nodes[i].content,
                    _ => Weight::UNIT,
                };
                match kind {
                    Constructor::Dict => state.graph.charge_key(weight.pairs_work),
                    Constructor::FrozenSet => {
                        state.graph.charge_key(weight.member_work);
                        result = weight;
                    }
                    Constructor::Tuple => result = weight,
                    Constructor::List | Constructor::TupleNew => {}
                }
            }
            state.stack.truncate(mark);
            state.push(Value::Fixed(result));
        }

        "PROTO" => state.import_lookup = ImportLookup::for_protocol(opcode.arg.as_i64()),
        "NONE" | "NEWTRUE" | "NEWFALSE" | "BININT" | "BININT1" | "BININT2" => {
            state.push(Value::Scalar)
        }
        "FRAME" | "STOP" | "READONLY_BUFFER" => {}
        name => {
            if name == "BINPERSID" {
                state.discard(1);
            }
            let value = match &opcode.arg {
                ArgValue::TextSpan { start, end } => Value::symbol(&payload[*start..*end]),
                ArgValue::Text(text) | ArgValue::DecodedString { text, .. } => {
                    Value::symbol(text.as_bytes())
                }
                _ => Value::Fixed(Weight::UNIT),
            };
            state.push(value);
        }
    }

    if state.reserved_bytes()
        + state
            .continuing
            .as_deref()
            .map_or(0, ExpansionHeuristicState::reserved_bytes)
        >= MAX_EXPANSION_RESERVED
    {
        state.graph.incomplete = true;
    }
    opcode.name == "STOP"
}

pub(crate) fn flush_expansion_state(
    state: &mut ExpansionHeuristicState,
    findings: &mut Vec<ExpansionHeuristicFinding>,
) {
    let next_stream_id = state.stream_id.saturating_add(1);
    if let Some(finding) = build_expansion_heuristic_finding(state) {
        findings.push(finding);
    }
    let mut prev = std::mem::replace(state, ExpansionHeuristicState::new(next_stream_id));
    // Keep occupied slots for MEMOIZE, but not stale graph node indices.
    // Visit only mutable writes from this stream, never the whole old memo.
    let mut cont = prev.continuing.take().unwrap_or_else(|| Box::new(prev));
    if !cont.memo.is_empty() {
        for i in cont.mutable_slots.drain() {
            if let Some(v @ Value::Mutable(_)) = cont.memo.get_mut(&i) {
                *v = Value::Fixed(Weight::UNIT);
            }
        }
        let memo = std::mem::take(&mut cont.memo);
        // Fixed memo values retain indices in these bounded summaries.
        let tuple_sources = std::mem::take(&mut cont.graph.tuple_sources);
        let leaf_edges = cont.graph.leaf_edges;
        *cont = ExpansionHeuristicState::new(next_stream_id);
        cont.graph.tuple_sources = tuple_sources;
        cont.graph.leaf_edges = leaf_edges;
        cont.memo = memo;
        state.continuing = Some(cont);
    }
}

pub(crate) fn detect_expansion_findings_in_tail(
    mut prefix: ExpansionHeuristicState,
    prefix_findings: &mut Vec<ExpansionHeuristicFinding>,
    tail: &[u8],
    read_offset: usize,
    position_offset: usize,
) -> Vec<ExpansionHeuristicFinding> {
    let mut findings = Vec::new();
    let prefix_finding = build_expansion_heuristic_finding(&prefix);
    let mut state = ExpansionHeuristicState::new(prefix.stream_id);
    state.import_lookup = prefix.import_lookup;
    state.stack = std::mem::take(&mut prefix.stack);
    state.memo = std::mem::take(&mut prefix.memo);
    state.continuing = prefix.continuing.take();
    state.mutable_slots = std::mem::take(&mut prefix.mutable_slots);
    state.graph = std::mem::take(&mut prefix.graph);

    // Keep segment-local density and ratio warnings even if the other
    // side of the budget boundary dilutes them. Also check thresholds
    // that are reached only when the two segments are combined.
    let mut finish = |state: &mut ExpansionHeuristicState| {
        if state.stream_id == prefix.stream_id && prefix.opcode_count != 0 {
            let suffix = build_expansion_heuristic_finding(state);
            state.opcode_count += prefix.opcode_count;
            state.memo_reads += prefix.memo_reads;
            state.memo_writes += prefix.memo_writes;
            state.dup_count += prefix.dup_count;
            if let Some(mut finding) = build_expansion_heuristic_finding(state) {
                finding.triggers.retain(|trigger| {
                    !prefix_finding
                        .iter()
                        .chain(suffix.iter())
                        .any(|f| f.triggers.contains(trigger))
                });
                if !finding.triggers.is_empty() {
                    findings.push(finding);
                }
            }
            findings.extend(suffix);
            *state = ExpansionHeuristicState::new(state.stream_id.saturating_add(1));
        } else {
            flush_expansion_state(state, &mut findings);
        }
    };
    let mut index = 0usize;
    while index < tail.len() {
        let parsed = match parse_opcode(tail, index, tail.len()) {
            Ok(opcode) => opcode,
            Err(_) => break,
        };
        let local_position = read_offset.saturating_add(parsed.pos);
        let should_finish_stream = record_expansion_state_opcode(
            &mut state,
            &parsed,
            tail,
            position_offset.saturating_add(local_position),
        );
        index = parsed.next;
        if should_finish_stream {
            finish(&mut state);
        }
    }
    finish(&mut state);
    prefix_findings.extend(prefix_finding);
    findings
}

pub(crate) fn expansion_finding_to_detail(finding: &ExpansionHeuristicFinding) -> DetailValue {
    DetailValue::Dict(vec![
        ("stream_id", DetailValue::UInt(finding.stream_id)),
        ("position", DetailValue::UInt(finding.position)),
        ("opcode_count", DetailValue::UInt(finding.opcode_count)),
        ("memo_reads", DetailValue::UInt(finding.memo_reads)),
        ("memo_writes", DetailValue::UInt(finding.memo_writes)),
        ("get_put_ratio", DetailValue::Float(finding.get_put_ratio)),
        ("dup_count", DetailValue::UInt(finding.dup_count)),
        ("dup_density", DetailValue::Float(finding.dup_density)),
        (
            "memo_growth_steps",
            DetailValue::UInt(finding.memo_growth_steps),
        ),
        (
            "memo_slots_used",
            DetailValue::UInt(finding.memo_slots_used),
        ),
        (
            "triggers",
            DetailValue::List(
                finding
                    .triggers
                    .iter()
                    .map(|trigger| DetailValue::String((*trigger).to_string()))
                    .collect(),
            ),
        ),
    ])
}

pub(crate) fn expansion_trigger_label(trigger: &str) -> &str {
    match trigger {
        "suspicious_get_put_ratio" => "high memo GET/PUT ratio",
        "excessive_dup_usage" => "dense DUP usage",
        "memo_growth_chain" => "iterative growth through shared references",
        "expanded_hash_key" => "excessive expanded key hashing or comparison work",
        _ => trigger,
    }
}

fn build_expansion_heuristic_finding(
    state: &ExpansionHeuristicState,
) -> Option<ExpansionHeuristicFinding> {
    if state.opcode_count == 0 {
        return None;
    }

    let get_put_ratio = if state.memo_writes == 0 {
        0.0
    } else {
        state.memo_reads as f64 / state.memo_writes as f64
    };
    let dup_density = state.dup_count as f64 / state.opcode_count as f64;

    let (memo_growth_steps, branch_levels) = state.graph.growth_steps();
    let mut triggers = Vec::new();
    // DUP can supply the same alias as a write followed by a read.
    if state.memo_writes.saturating_add(state.dup_count) >= EXPANSION_GROWTH_MIN_ALIASES
        && memo_growth_steps >= EXPANSION_MEMO_GROWTH_STEPS_THRESHOLD
    {
        triggers.push("memo_growth_chain");
    }
    // Reuse the lower supporting-growth threshold when an opcode
    // actually inserts a key. The general graph threshold still governs
    // passive containers. A large flat stream alone is not alias evidence.
    if state.graph.expensive_key {
        triggers.push("expanded_hash_key");
    }
    if state.dup_count >= EXPANSION_DUP_COUNT_THRESHOLD
        && dup_density >= EXPANSION_DUP_DENSITY_THRESHOLD
    {
        triggers.push("excessive_dup_usage");
    }
    if state.memo_reads >= EXPANSION_GET_PUT_MIN_READS
        && get_put_ratio >= EXPANSION_GET_PUT_RATIO_THRESHOLD
        && (state.dup_count >= EXPANSION_RATIO_SUPPORTING_DUP_THRESHOLD
            // Wide but shallow shared tuples inflate the virtual leaf count.
            // Require actual nested branching to support the read ratio.
            || usize::from(branch_levels) >= EXPANSION_RATIO_SUPPORTING_GROWTH_THRESHOLD)
    {
        triggers.push("suspicious_get_put_ratio");
    }
    if triggers.is_empty() {
        return None;
    }

    Some(ExpansionHeuristicFinding {
        stream_id: state.stream_id,
        position: state.last_position,
        opcode_count: state.opcode_count,
        memo_reads: state.memo_reads,
        memo_writes: state.memo_writes,
        get_put_ratio: round_float(get_put_ratio, 100.0),
        dup_count: state.dup_count,
        dup_density: round_float(dup_density, 10_000.0),
        memo_growth_steps,
        memo_slots_used: state.memo.len(),
        triggers,
    })
}

fn round_float(value: f64, factor: f64) -> f64 {
    (value * factor).round() / factor
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_comparisons_charge_unary_and_shared_edges() {
        // Identity short-circuits equality, but tuple hashes on older
        // loaders still traverse the entire key for each insertion.
        for (wrappers, second, count, expected) in [
            (100, 1, 60, true),
            (100, 0, 60, true),
            (100, 1, 1, false),
            (100, 0, 1, false),
            (0, 1, 60, false),
        ] {
            let mut payload = Vec::new();
            for slot in [0, 1] {
                payload.extend(b"K\x01");
                payload.resize(payload.len() + wrappers, 0x85);
                for _ in 0..15 {
                    payload.extend(b"2\x86");
                }
                payload.extend([b'q', slot, b'0']);
            }
            for _ in 0..count {
                payload.extend([b'(', b'h', 0, b'N', b'h', second, b'N', b'd', b'0']);
            }
            *payload.last_mut().unwrap() = b'.';
            let findings = detect_expansion_findings_in_tail(
                ExpansionHeuristicState::new(0),
                &mut Vec::new(),
                &payload,
                0,
                0,
            );
            assert_eq!(
                findings
                    .iter()
                    .any(|f| f.triggers.contains(&"expanded_hash_key")),
                expected
            );
        }
    }

    #[test]
    fn growth_follows_operands_across_padding() {
        for (padding, expected) in [(b"N0N0N0N0".as_slice(), 2), (b"0N".as_slice(), 1)] {
            let mut payload = b")q\x00h\x00\x86q\x01h\x01".to_vec();
            payload.extend(padding);
            payload.extend(b"\x86q\x02");
            let mut state = ExpansionHeuristicState::new(0);
            let mut index = 0;
            while index < payload.len() {
                let op = parse_opcode(&payload, index, payload.len()).unwrap();
                record_expansion_state_opcode(&mut state, &op, &payload, index);
                index = op.next;
            }
            assert_eq!(state.graph.growth_steps().0, expected);
        }
    }
}
