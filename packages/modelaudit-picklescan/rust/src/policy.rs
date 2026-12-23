const MAX_DOTTED_GLOBAL_BYTES: usize = 4096;
const MAX_DOTTED_GLOBAL_SEGMENTS: usize = 64;

// Earlier protocols look up one literal name. Select this mode at import
// so subsequent protocol changes do not change an already bound value.
#[derive(Clone, Copy, Default)]
pub(crate) enum ImportLookup {
    #[default]
    Literal,
    Dotted,
}

impl ImportLookup {
    pub(crate) fn for_protocol(protocol: Option<i64>) -> Self {
        if protocol.is_some_and(|version| version >= 4) {
            Self::Dotted
        } else {
            Self::Literal
        }
    }

    pub(crate) fn permits(self, dotted: bool) -> bool {
        !dotted || matches!(self, Self::Dotted)
    }
}

pub(crate) fn module_reexport<'a>(module: &str, name: &'a str) -> Option<(&'static str, &'a str)> {
    if name.len() > MAX_DOTTED_GLOBAL_BYTES {
        return None;
    }
    let (attr, member) = name.split_once('.')?;
    let owner = match (module, attr) {
        ("fractions", "operator") => "operator",
        ("random" | "threading", "_os") => "os",
        _ => return None,
    };
    (!member.is_empty() && bounded_dotted_name(name) == name).then_some((owner, member))
}

// Resolve bounded symbolic paths without importing modules or running descriptors.
pub(crate) fn canonical_global<'a>(mut module: &'a str, name: &str) -> Option<(&'a str, String)> {
    // Resolve known CPython module exports before descriptor normalization.
    // The scanner retains the original import for provenance checks; dispatch,
    // receiver updates and call policy must use the same underlying symbol.
    if let Some((owner, member)) = module_reexport(module, name) {
        return canonical_global(owner, member).or_else(|| Some((owner, member.to_owned())));
    }
    if module == "logging" && matches!(name, "weakref.ref" | "weakref.proxy" | "weakref.WeakMethod")
    {
        return Some(("weakref", name["weakref.".len()..].into()));
    }
    if module == "__main__" {
        return None;
    }
    if name.len() <= MAX_DOTTED_GLOBAL_BYTES
        && matches!(
            (module, name.trim_end_matches(".__call__")),
            (
                "decimal" | "_decimal",
                "DecimalTuple.__getitem__" | "DecimalTuple.__base__.__getitem__"
            ) | (
                "functools",
                "_CacheInfo.__getitem__" | "_CacheInfo.__base__.__getitem__"
            )
        )
    {
        return Some(("builtins", "tuple.__getitem__".into()));
    }
    if matches!(
        module,
        "collections" | "_collections" | "collections.abc" | "_collections_abc"
    ) && name.len() <= MAX_DOTTED_GLOBAL_BYTES
    {
        let path = name.trim_end_matches(".__call__");
        if let Some((class, member)) = path.split_once('.') {
            let dict_base = matches!(class, "Counter" | "OrderedDict" | "defaultdict");
            if dict_base {
                let (head, tail) = member.split_once('.').unwrap_or((member, ""));
                // Only normalize descriptors inherited from dict. Do not
                // erase overrides such as Counter.update or OrderedDict.popitem.
                let inherited = head == "__base__"
                    || (class == "OrderedDict" && matches!(head, "get" | "__getitem__"))
                    || (class != "OrderedDict"
                        && matches!(
                            head,
                            "get"
                                | "items"
                                | "keys"
                                | "values"
                                | "clear"
                                | "pop"
                                | "popitem"
                                | "setdefault"
                                | "__iter__"
                                | "__len__"
                                | "__contains__"
                                | "__setitem__"
                        ))
                    || (class == "defaultdict"
                        && matches!(head, "update" | "__ior__" | "__delitem__"));
                if inherited || (head == "__getitem__" && tail.starts_with("__objclass__")) {
                    let method = if head == "__base__" { tail } else { member };
                    let descriptor = format!("dict.{method}");
                    return canonical_global("builtins", &descriptor)
                        .or(Some(("builtins", descriptor)));
                }
            }
            if let Some(method) = [
                "ChainMap.__base__.",
                "UserDict.__base__.",
                "_collections_abc.MutableMapping.",
                "abc.MutableMapping.",
                "MutableMapping.",
            ]
            .iter()
            .find_map(|p| path.strip_prefix(p))
            {
                return Some(("collections.abc", format!("MutableMapping.{method}")));
            }
            if let Some(method) = [
                "_collections_abc.MutableSequence.",
                "abc.MutableSequence.",
                "MutableSequence.",
            ]
            .iter()
            .find_map(|p| path.strip_prefix(p))
            {
                return Some(("collections.abc", format!("MutableSequence.{method}")));
            }
            if class == "ChainMap" && path != name {
                return Some((module, path.into()));
            }
        }
    }
    if matches!(module, "operator" | "_operator") {
        if let Some(method) = name
            .trim_end_matches(".__call__")
            .strip_prefix("__")
            .and_then(|s| s.strip_suffix("__"))
        {
            if matches!(
                method,
                "call" | "getitem" | "setitem" | "delitem" | "iadd" | "iconcat" | "imul" | "ior"
            ) {
                return Some((module, method.into()));
            }
        }
    }
    if !name.contains('.')
        || name.len() > MAX_DOTTED_GLOBAL_BYTES
        || !(name.contains(".__") || name.starts_with("_sys."))
        || bounded_dotted_name(name) != name
    {
        return None;
    }
    let original_module = module;
    let mut path: Vec<&str> = Vec::new();
    for part in name.split('.') {
        let builtin = BUILTIN_MODULES.contains(&module);
        match (path.as_slice(), part) {
            ([], "_sys") if module == "collections" => module = "sys",
            (["PosixPath" | "WindowsPath"], "__base__") if PATHLIB_MODULES.contains(&module) => {
                path[0] = "Path"
            }
            (
                [.., "__call__" | "__repr__" | "__str__" | "__get__" | "__eq__" | "__ne__" | "__hash__"],
                "__self__",
            ) => {
                path.pop();
            }
            ([_], "__self__") if builtin => path.clear(),
            ([class, _], "__objclass__") if builtin && builtin_class(class) => {
                path.pop();
            }
            ([_, _], "__self__") if builtin => {
                path.pop();
            }
            ([class], "__class__") if builtin && builtin_class(class) => {
                path.clear();
                path.push("type");
            }
            ([.., "__code__"], "__class__") => {
                module = "types";
                path.clear();
                path.push("CodeType");
            }
            _ => path.push(part),
        }
    }
    while path.len() > 1 && path.last() == Some(&"__call__") {
        let owner = path[path.len() - 2];
        // Preserve unbound descriptors and arbitrary classes' own __call__
        // methods. Strip explicit dispatch on the functions modeled below.
        if owner == "__class__"
            || (path.len() == 2 && owner == "type")
            || (owner != "__call__"
                && !BUILTIN_MODULES.contains(&module)
                && !matches!(
                    module,
                    "heapq" | "operator" | "_operator" | "re" | "weakref" | "tokenize"
                ))
        {
            break;
        }
        path.pop();
    }
    let resolved = path.join(".");
    (module != original_module || resolved != name).then_some((module, resolved))
}

fn builtin_class(name: &str) -> bool {
    matches!(
        name,
        "type"
            | "object"
            | "int"
            | "bool"
            | "float"
            | "complex"
            | "str"
            | "bytes"
            | "bytearray"
            | "dict"
            | "list"
            | "tuple"
            | "set"
            | "frozenset"
            | "range"
            | "enumerate"
            | "reversed"
            | "zip"
            | "filter"
            | "map"
            | "slice"
            | "memoryview"
            | "property"
            | "classmethod"
            | "staticmethod"
            | "super"
    ) || LEGACY_BUILTIN_EXCEPTION_NAMES.contains(&name)
}

pub(crate) fn global_severity(module: &str, name: &str) -> Option<&'static str> {
    let mut severity = direct_global_severity(module, name);
    if severity == Some("critical") {
        return severity;
    }

    if let Some((owner, target)) = canonical_global(module, name) {
        if let Some(level) = direct_global_severity(owner, &target) {
            if level == "critical" {
                return Some(level);
            }
            severity = Some(level);
        }
    }

    // Only complete segments are eligible for dotted tail lookup. Truncation
    // requires a warning, but a dangerous reference in the prefix takes priority.
    let mut tail = bounded_dotted_name(name);
    if tail.len() < name.len() {
        severity = Some("warning");
    }
    while let Some((_, rest)) = tail.split_once('.') {
        for (split, _) in tail.match_indices('.') {
            if let Some(level) = direct_global_severity(&tail[..split], &tail[split + 1..]) {
                if level == "critical" {
                    return Some(level);
                }
                severity = Some(level);
            }
        }
        tail = rest;
    }
    severity
}

fn bounded_dotted_name(name: &str) -> &str {
    let end = name
        .match_indices('.')
        .map(|(index, _)| index)
        .chain(std::iter::once(name.len()))
        .take(MAX_DOTTED_GLOBAL_SEGMENTS)
        .take_while(|&index| index <= MAX_DOTTED_GLOBAL_BYTES)
        .last()
        .unwrap_or(0);
    &name[..end]
}

pub(crate) fn callable_severity(module: &str, name: &str) -> Option<&'static str> {
    global_severity(module, name).or_else(|| {
        wrapper_targets(name)
            .any(|target| pathlib_concrete_path_alias_is_dangerous(module, target))
            .then_some("critical")
    })
}

pub(crate) fn global_import_is_allowlisted(module: &str, name: &str) -> bool {
    IMPORT_ONLY_GLOBAL_ALLOWLIST_MODULES.contains(&module)
        || legacy_pickle_compat_reference_is_allowlisted(module, name)
}

fn legacy_pickle_compat_reference_is_allowlisted(module: &str, name: &str) -> bool {
    (module == "copy_reg" && name == "_reconstructor")
        || (module == "exceptions" && LEGACY_BUILTIN_EXCEPTION_NAMES.contains(&name))
}

fn wrapper_targets(name: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(name), |candidate| {
        [".__call__", ".__get__", ".__self__"]
            .into_iter()
            .find_map(|suffix| candidate.strip_suffix(suffix))
    })
}

fn direct_global_severity(module: &str, name: &str) -> Option<&'static str> {
    // Component and module rules cover every shorter prefix and wrapper target too.
    if module == "os.path" || (module == "os" && name == "path") {
        return None;
    }
    if name.split('.').any(|part| match part {
        "__getattribute__" | "__subclasses__" => true,
        "__builtins__" | "__dict__" | "__globals__" => module != "glob",
        _ => false,
    }) {
        return Some("critical");
    }
    if module == "glob" {
        return Some("warning");
    }
    // Container mutations are checked against their target in the interpreter.
    if matches!(module, "operator" | "_operator")
        && matches!(name, "delitem" | "iadd" | "imul" | "ior" | "setitem")
    {
        return None;
    }
    if DANGEROUS_WILDCARD_MODULES.contains(&module)
        || module
            .split_once('.')
            .is_some_and(|(base, _)| DANGEROUS_WILDCARD_MODULES.contains(&base))
    {
        return Some("critical");
    }

    // Stripping a wrapper from a prefix only yields an earlier prefix. Its
    // remaining tail begins with a wrapper, so the metadata filter kept it.
    let prefixes = name
        .match_indices('.')
        .take(MAX_DOTTED_GLOBAL_SEGMENTS)
        .take_while(|&(split, _)| split <= MAX_DOTTED_GLOBAL_BYTES)
        .filter(|&(split, _)| {
            !matches!(
                &name[split + 1..],
                "__doc__" | "__name__" | "__module__" | "__qualname__"
            )
        })
        .map(|(split, _)| &name[..split]);
    let builtin = BUILTIN_MODULES.contains(&module);
    wrapper_targets(name)
        .chain(prefixes)
        .find_map(|target| match (module, target) {
            ("functools", "partial" | "partialmethod")
            | ("linecache", "getline")
            | ("tempfile", "mktemp") => Some("warning"),
            _ if builtin => BUILTIN_DANGEROUS_NAMES
                .contains(&target)
                .then_some("critical"),
            _ => dangerous_global_is_listed(module, target).then_some("critical"),
        })
}

fn pathlib_concrete_path_alias_is_dangerous(module: &str, name: &str) -> bool {
    if !PATHLIB_MODULES.contains(&module) {
        return false;
    }
    let Some((class_name, method_name)) = name.rsplit_once('.') else {
        return false;
    };
    PATHLIB_CONCRETE_PATH_CLASSES.contains(&class_name)
        && PATHLIB_FILESYSTEM_ACCESS_METHODS.contains(&method_name)
}

const BUILTIN_MODULES: &[&str] = &["builtins", "__builtin__", "__builtins__"];
const IMPORT_ONLY_GLOBAL_ALLOWLIST_MODULES: &[&str] = &[
    "__builtin__",
    "__builtins__",
    "_operator",
    "_pytest",
    "_pytest._py.path",
    "_tkinter",
    "array",
    "builtins",
    "click",
    "collections",
    "collections.abc",
    "copyreg",
    "datetime",
    "decimal",
    "enum",
    "fractions",
    "functools",
    "heapq",
    "itertools",
    "joblib",
    "joblib.numpy_pickle",
    "logging",
    "mailbox",
    "math",
    "numpy",
    "numpy._core.multiarray",
    "numpy.core.multiarray",
    "operator",
    "pathlib",
    "pathlib._local",
    "random",
    "re",
    "torch",
    "torch._utils",
    "types",
    "uuid",
];
const LEGACY_BUILTIN_EXCEPTION_NAMES: &[&str] = &[
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BufferError",
    "BytesWarning",
    "DeprecationWarning",
    "EOFError",
    "EnvironmentError",
    "Exception",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "NameError",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "ReferenceError",
    "RuntimeError",
    "RuntimeWarning",
    "StandardError",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "VMSError",
    "Warning",
    "WindowsError",
    "ZeroDivisionError",
];
const BUILTIN_DANGEROUS_NAMES: &[&str] = &[
    "__import__",
    "__lazy_import__",
    "breakpoint",
    "classmethod.__get__",
    "compile",
    "delattr",
    "dir",
    "eval",
    "exec",
    "execfile",
    "exit",
    "filter",
    "getattr",
    "globals",
    "hasattr",
    "input",
    "locals",
    "map",
    "open",
    "property.__get__",
    "quit",
    "raw_input",
    "reload",
    "setattr",
    "staticmethod",
    "vars",
];
const PATHLIB_MODULES: &[&str] = &["pathlib", "pathlib._local"];
const PATHLIB_CONCRETE_PATH_CLASSES: &[&str] = &["Path", "PosixPath", "WindowsPath"];
const PATHLIB_FILESYSTEM_ACCESS_METHODS: &[&str] = &[
    "chmod",
    "exists",
    "glob",
    "hardlink_to",
    "is_dir",
    "is_file",
    "iterdir",
    "lchmod",
    "lstat",
    "mkdir",
    "open",
    "read_bytes",
    "read_text",
    "readlink",
    "rename",
    "replace",
    "rglob",
    "rmdir",
    "stat",
    "symlink_to",
    "touch",
    "unlink",
    "write_bytes",
    "write_text",
];
const DANGEROUS_WILDCARD_MODULES: &[&str] = &[
    "_ctypes",
    "_operator",
    "_pickle",
    "_posixsubprocess",
    "_signal",
    "_sqlite3",
    "_thread",
    "aiohttp",
    "asyncio",
    "bdb",
    "cloudpickle",
    "code",
    "codeop",
    "commands",
    "compileall",
    "cProfile",
    "ctypes",
    "dill._dill",
    "distutils",
    "doctest",
    "ensurepip",
    "filecmp",
    "fileinput",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "idlelib",
    "imaplib",
    "importlib",
    "lib2to3",
    "marshal",
    "mmap",
    "multiprocessing",
    "nntplib",
    "nt",
    "ntpath",
    "os",
    "pdb",
    "pexpect",
    "pickle",
    "pip",
    "poplib",
    "posix",
    "posixpath",
    "profile",
    "pty",
    "py_compile",
    "pydoc",
    "requests",
    "runpy",
    "select",
    "selectors",
    "shelve",
    "shutil",
    "signal",
    "smtplib",
    "socket",
    "socketserver",
    "sqlite3",
    "ssl",
    "subprocess",
    "sys",
    "syslog",
    "telnetlib",
    "threading",
    "timeit",
    "trace",
    "urllib",
    "urllib2",
    "venv",
    "webbrowser",
    "xmlrpc",
    "xmlrpc.client",
    "xmlrpc.server",
    "zipimport",
];

fn dangerous_global_is_listed(module: &str, name: &str) -> bool {
    match module {
        "_aix_support" => name == "_read_cmd_output",
        "_functools" => matches!(name, "partial" | "reduce"),
        "_io" | "io" => matches!(
            name,
            "FileIO" | "FileIO.write" | "TextIOWrapper.write" | "open"
        ),
        "_operator" => matches!(name, "attrgetter" | "itemgetter" | "methodcaller"),
        "_osx_support" => name == "_read_output",
        "_posixsubprocess" => name == "fork_exec",
        "_pyrepl.pager" => name == "pipe_pager",
        "_tkinter" => matches!(name, "TkappType.call" | "TkappType.eval"),
        "_xxsubinterpreters" => name == "run_string",
        "aifc" | "bz2" | "dbm" | "gzip" | "lzma" | "sunau" | "tarfile" | "wave" => name == "open",
        "argparse" => name == "FileType",
        "atexit" => name == "register",
        "base64" => matches!(name, "b64decode" | "b64encode" | "decode"),
        "codecs" => matches!(
            name,
            "StreamReaderWriter.write" | "decode" | "encode" | "open"
        ),
        "collections" => name == "eval",
        "concurrent.futures" => matches!(
            name,
            "ProcessPoolExecutor.map"
                | "ProcessPoolExecutor.shutdown"
                | "ProcessPoolExecutor.submit"
                | "ThreadPoolExecutor.map"
                | "ThreadPoolExecutor.shutdown"
                | "ThreadPoolExecutor.submit"
        ),
        "configparser" => matches!(name, "ConfigParser.read" | "RawConfigParser.read"),
        "contextlib" => matches!(
            name,
            "ExitStack.__exit__"
                | "ExitStack.callback"
                | "ExitStack.close"
                | "ExitStack.enter_context"
        ),
        "contextvars" => name == "Context.run",
        "copyreg" => matches!(name, "add_extension" | "pickle" | "remove_extension"),
        "csv" => matches!(name, "DictWriter.writerow" | "DictWriter.writerows"),
        "dataclasses" => name == "_create_fn",
        "decimal" => name == "setcontext",
        "dill" => matches!(
            name,
            "load" | "load_module" | "load_module_asdict" | "load_session" | "loads"
        ),
        "dotenv" | "dotenv.cli" | "dotenv.main" => name == "set_key",
        "faulthandler" => matches!(
            name,
            "_fatal_error_c_thread"
                | "_read_null"
                | "_sigabrt"
                | "_sigfpe"
                | "_sigsegv"
                | "_stack_overflow"
                | "disable"
        ),
        "functools" => matches!(
            name,
            "cache"
                | "cached_property.__get__"
                | "cmp_to_key"
                | "lru_cache"
                | "reduce"
                | "singledispatch"
        ),
        "gc" => matches!(
            name,
            "disable" | "get_objects" | "get_referents" | "get_referrers"
        ),
        "inspect" => matches!(name, "currentframe" | "getmembers"),
        "itertools" => matches!(
            name,
            "accumulate" | "dropwhile" | "filterfalse" | "groupby" | "starmap" | "takewhile"
        ),
        "joblib" => matches!(name, "_pickle_load" | "load"),
        "logging" => matches!(
            name,
            "FileHandler"
                | "FileHandler.emit"
                | "Filterer.filter"
                | "Handler.handle"
                | "Logger._log"
                | "Logger.addHandler"
                | "Logger.callHandlers"
                | "Logger.critical"
                | "Logger.debug"
                | "Logger.error"
                | "Logger.exception"
                | "Logger.handle"
                | "Logger.info"
                | "Logger.log"
                | "Logger.warn"
                | "Logger.warning"
                | "StreamHandler"
                | "StreamHandler.emit"
                | "captureWarnings"
                | "critical"
                | "debug"
                | "disable"
                | "error"
                | "exception"
                | "info"
                | "log"
                | "warn"
                | "warning"
        ),
        "logging.config" => matches!(name, "dictConfig" | "fileConfig" | "listen"),
        "logging.handlers" => matches!(
            name,
            "RotatingFileHandler" | "TimedRotatingFileHandler" | "WatchedFileHandler"
        ),
        "mailbox" => matches!(
            name,
            "Babyl.add" | "MMDF.add" | "Maildir" | "_singlefileMailbox.add" | "mbox.add"
        ),
        "mailcap" => name == "findmatch",
        "numpy" => matches!(name, "load" | "savetxt"),
        "numpy.f2py.crackfortran" => name == "getlincoef",
        "numpy.lib._npyio_impl" => name == "savetxt",
        "numpy.testing._private.utils" => name == "runstring",
        "operator" => matches!(name, "attrgetter" | "call" | "itemgetter" | "methodcaller"),
        "pip" | "pip._internal" | "pip._internal.cli.main" => name == "main",
        "pip._vendor.distlib.scripts" => name == "ScriptMaker",
        "pipes" => matches!(
            name,
            "Template.copy" | "Template.open" | "Template.open_r" | "Template.open_w"
        ),
        "pkgutil" => matches!(name, "get_importer" | "resolve_name" | "walk_packages"),
        "resource" => name == "setrlimit",
        "sched" => matches!(
            name,
            "scheduler.enter" | "scheduler.enterabs" | "scheduler.run"
        ),
        "setuptools._distutils.spawn" => name == "spawn",
        "site" => matches!(name, "addpackage" | "addsitedir" | "main"),
        "string" => name == "Formatter.get_field",
        "tempfile" => matches!(
            name,
            "NamedTemporaryFile" | "TemporaryDirectory" | "mkdtemp" | "mkstemp"
        ),
        "test.support.script_helper" => name == "assert_python_ok",
        "torch" => matches!(name, "compile" | "load"),
        "torch._dynamo.guards.GuardBuilder" => name == "get",
        "torch._inductor.codecache" => name == "compile_file",
        "torch.fx.experimental.symbolic_shapes.ShapeEnv" => name == "evaluate_guards_expression",
        "torch.hub" => matches!(
            name,
            "download_url_to_file" | "load" | "load_state_dict_from_url"
        ),
        "torch.serialization" => name == "load",
        "torch.storage" => name == "_load_from_bytes",
        "torch.utils._config_module.ConfigModule" => name == "load_config",
        "torch.utils.bottleneck.__main__" => matches!(name, "run_autograd_prof" | "run_cprofile"),
        "torch.utils.collect_env" => name == "run",
        "torch.utils.data.datapipes.utils.decoder" => name == "basichandlers",
        "types" => matches!(
            name,
            "ClassMethodDescriptorType.__get__"
                | "CodeType"
                | "DynamicClassAttribute.__get__"
                | "FrameType.f_builtins.__get__"
                | "FrameType.f_globals.__get__"
                | "FrameType.f_locals.__get__"
                | "FunctionType"
                | "LambdaType"
                | "GetSetDescriptorType.__get__"
                | "LazyImportType.resolve"
                | "MemberDescriptorType.__get__"
                | "MethodDescriptorType.__get__"
                | "MethodType"
                | "WrapperDescriptorType.__get__"
        ),
        "typing" => matches!(name, "_eval_type" | "get_type_hints"),
        "unittest" | "unittest.loader" => matches!(
            name,
            "TestLoader.discover"
                | "TestLoader.loadTestsFromName"
                | "TestLoader.loadTestsFromNames"
                | "defaultTestLoader.discover"
                | "defaultTestLoader.loadTestsFromName"
                | "defaultTestLoader.loadTestsFromNames"
        ),
        "unittest.mock" => matches!(
            name,
            "MagicMock"
                | "Mock"
                | "_get_target"
                | "_patch.__enter__"
                | "_patch.start"
                | "patch"
                | "patch.dict"
                | "patch.multiple"
        ),
        "uuid" => matches!(
            name,
            "_arp_getnode"
                | "_get_command_stdout"
                | "_ifconfig_getnode"
                | "_ip_getnode"
                | "_lanscan_getnode"
                | "_netstat_getnode"
                | "_popen"
                | "getnode"
        ),
        "warnings" => matches!(name, "filterwarnings" | "resetwarnings" | "simplefilter"),
        "weakref" => name == "finalize",
        "yaml" => matches!(
            name,
            "CLoader"
                | "CUnsafeLoader"
                | "Loader"
                | "UnsafeLoader"
                | "load"
                | "load_all"
                | "unsafe_load"
                | "unsafe_load_all"
        ),
        "yaml.cyaml" => matches!(name, "CLoader" | "CUnsafeLoader"),
        "yaml.loader" => matches!(name, "Loader" | "UnsafeLoader"),
        "zipfile" => matches!(name, "PyZipFile" | "ZipFile"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[track_caller]
    fn assert_critical_globals(cases: &[(&str, &str)]) {
        for (module, name) in cases {
            assert_eq!(
                global_severity(module, name),
                Some("critical"),
                "{module}.{name}"
            );
        }
    }

    #[test]
    fn dangerous_global_aliases_preserve_exact_module_and_name_boundaries() {
        for module in ["io", "_io"] {
            assert!(dangerous_global_is_listed(module, "FileIO.write"));
            assert!(!dangerous_global_is_listed(module, "FileIO.read"));
        }
        assert!(dangerous_global_is_listed("operator", "call"));
        assert!(!dangerous_global_is_listed("_operator", "call"));
        assert!(dangerous_global_is_listed("yaml.loader", "UnsafeLoader"));
        assert!(!dangerous_global_is_listed("yaml.cyaml", "UnsafeLoader"));
    }

    #[test]
    fn builtin_aliases_share_the_same_rules() {
        for module in BUILTIN_MODULES {
            for name in BUILTIN_DANGEROUS_NAMES {
                assert_eq!(global_severity(module, name), Some("critical"));
            }
            assert_eq!(global_severity(module, "list"), None);
        }
    }

    #[test]
    fn dangerous_globals_are_recognized_directly_and_in_dotted_names() {
        assert_critical_globals(&[
            ("joblib", "load"),
            ("mailcap", "findmatch"),
            ("atexit", "register"),
            ("setuptools._distutils.spawn", "spawn"),
            ("pipes", "Template.copy"),
            ("pipes", "Template.open"),
            ("operator", "call"),
        ]);
        assert_eq!(global_severity("operator", "setitem"), None);
        assert_critical_globals(&[
            ("site", "os.system"),
            ("sysconfig", "prefix.os.system"),
            ("site", "logging.config.dictConfig"),
            ("site", "logging.config.dictConfig.__call__"),
            ("site", "logging.config.dictConfig.__get__.__self__"),
            ("site", "logging.config.dictConfig.__repr__.__self__"),
        ]);
        for module in BUILTIN_MODULES {
            for name in [
                "__dict__",
                "__dict__.get",
                "__dict__.__getitem__",
                "__builtins__",
                "__builtins__.get",
                "__globals__",
                "__globals__.get",
                "object.__getattribute__",
                "object.__subclasses__",
            ] {
                assert_eq!(global_severity(module, name), Some("critical"));
            }
        }
        assert_critical_globals(&[
            ("statistics", "__getattribute__"),
            ("statistics", "mean.__getattribute__"),
            ("statistics", "mean.__globals__"),
            ("collections", "Counter.__subclasses__"),
        ]);
        for name in ["__getattribute__", "__subclasses__"] {
            assert_eq!(global_severity("glob", name), Some("critical"));
            assert_eq!(global_severity("os.path", name), None);
            assert_eq!(global_severity("safe", &format!("x{name}")), None);
            assert_eq!(global_severity("safe", &format!("{name}x")), None);
        }
        for (module, name) in [
            ("statistics", "mean.__name__"),
            ("statistics", "mean.__name__.__call__"),
            ("statistics", "mean.__get__"),
            ("statistics", "mean.__get__.__self__"),
            ("statistics", "mean.__repr__.__self__"),
            ("statistics", "mean.__self__"),
            ("statistics", "mean.subclasses"),
        ] {
            assert_eq!(global_severity(module, name), None, "{module}.{name}");
        }
        for name in [
            "eval.__doc__",
            "eval.__name__",
            "eval.__module__",
            "eval.__qualname__",
        ] {
            assert_eq!(global_severity("builtins", name), None);
        }
        assert_eq!(
            global_severity("builtins", "eval.__repr__.__self__"),
            Some("critical")
        );
        assert_eq!(global_severity("os.path", "__call__"), None);
        assert_eq!(global_severity("os.path", "__get__"), None);
        assert_eq!(global_severity("os.path", "__get__.__self__"), None);
        assert_eq!(global_severity("os.path", "__repr__.__self__"), None);
        assert_critical_globals(&[
            ("builtins", "filter"),
            ("builtins", "hasattr"),
            ("builtins", "map"),
            ("builtins", "staticmethod"),
            ("builtins", "property.__get__"),
            ("builtins", "classmethod.__get__"),
            ("codecs", "StreamReaderWriter.write"),
            ("codecs", "open"),
            ("_functools", "partial"),
            ("_functools", "reduce"),
        ]);
        for name in ["FileIO", "FileIO.write", "TextIOWrapper.write", "open"] {
            assert_eq!(global_severity("_io", name), Some("critical"));
        }
        for name in ["TkappType.call", "TkappType.eval"] {
            assert_eq!(global_severity("_tkinter", name), Some("critical"));
        }
        assert_critical_globals(&[
            ("_xxsubinterpreters", "run_string"),
            ("argparse", "FileType"),
            ("functools", "cache"),
            ("functools", "cached_property.__get__"),
            ("functools", "cmp_to_key"),
            ("functools", "lru_cache"),
            ("functools", "singledispatch"),
        ]);
        for name in ["get_objects", "get_referents", "get_referrers"] {
            assert_eq!(global_severity("gc", name), Some("critical"));
        }
        assert_critical_globals(&[
            ("inspect", "currentframe"),
            ("inspect", "currentframe.__call__"),
            ("inspect", "currentframe.__call__.__call__"),
            ("inspect", "currentframe.__get__"),
            ("inspect", "currentframe.__get__.__self__"),
            ("inspect", "currentframe.__get__.__self__.__call__"),
            ("inspect", "currentframe.__repr__"),
            ("inspect", "currentframe.__repr__.__self__"),
            ("inspect", "currentframe.__str__.__self__"),
            ("inspect", "currentframe.__reduce__.__self__"),
            ("inspect", "getmembers"),
            ("itertools", "accumulate"),
            ("itertools", "dropwhile"),
            ("itertools", "filterfalse"),
            ("itertools", "groupby"),
            ("itertools", "starmap"),
            ("itertools", "takewhile"),
            ("typing", "_eval_type"),
            ("typing", "get_type_hints"),
            ("logging", "Filterer.filter"),
        ]);
        for name in [
            "FileHandler",
            "FileHandler.emit",
            "Handler.handle",
            "Logger._log",
            "Logger.addHandler",
            "Logger.callHandlers",
            "Logger.critical",
            "Logger.debug",
            "Logger.error",
            "Logger.exception",
            "Logger.handle",
            "Logger.info",
            "Logger.log",
            "Logger.warn",
            "Logger.warning",
            "StreamHandler",
            "StreamHandler.emit",
            "critical",
            "debug",
            "error",
            "exception",
            "info",
            "log",
            "warn",
            "warning",
        ] {
            assert_eq!(global_severity("logging", name), Some("critical"));
        }
        for name in [
            "RotatingFileHandler",
            "TimedRotatingFileHandler",
            "WatchedFileHandler",
        ] {
            assert_eq!(global_severity("logging.handlers", name), Some("critical"));
        }
        for name in [
            "Babyl.add",
            "MMDF.add",
            "_singlefileMailbox.add",
            "mbox.add",
        ] {
            assert_eq!(global_severity("mailbox", name), Some("critical"));
        }
        for name in ["FileIO", "FileIO.write", "TextIOWrapper.write", "open"] {
            assert_eq!(global_severity("io", name), Some("critical"));
        }
        assert_critical_globals(&[("numpy", "savetxt"), ("numpy.lib._npyio_impl", "savetxt")]);
        for name in ["Path.open", "Path.write_bytes", "Path.write_text"] {
            assert_eq!(global_severity("pathlib", name), None);
            assert_eq!(callable_severity("pathlib", name), Some("critical"));
        }
        for class_name in ["PosixPath", "WindowsPath"] {
            for method_name in ["open", "write_bytes", "write_text"] {
                assert_eq!(
                    global_severity("pathlib", &format!("{class_name}.{method_name}")),
                    None
                );
                assert_eq!(
                    callable_severity("pathlib", &format!("{class_name}.{method_name}")),
                    Some("critical")
                );
            }
        }
        for name in [
            "__dict__",
            "__dict__.get",
            "__dict__.__getitem__",
            "__builtins__",
            "__builtins__.get",
        ] {
            assert_eq!(global_severity("site", name), Some("critical"));
            assert_eq!(global_severity("pathlib", name), Some("critical"));
            assert_eq!(global_severity("sysconfig", name), Some("critical"));
        }
        assert_eq!(global_severity("os.path", "__dict__"), None);
        assert_critical_globals(&[
            ("unittest", "TestLoader.discover"),
            ("unittest", "defaultTestLoader.discover"),
            ("unittest.loader", "TestLoader.discover"),
            ("unittest.loader", "defaultTestLoader.discover"),
            ("unittest.loader", "TestLoader.loadTestsFromName"),
            ("unittest.loader", "TestLoader.loadTestsFromNames"),
            ("unittest.mock", "Mock"),
            ("unittest.mock", "MagicMock"),
            ("unittest.mock", "_get_target"),
        ]);
        for name in [
            "_patch.__enter__",
            "_patch.start",
            "patch",
            "patch.dict",
            "patch.multiple",
        ] {
            assert_eq!(global_severity("unittest.mock", name), Some("critical"));
        }
        assert_critical_globals(&[("copyreg", "add_extension"), ("copyreg", "pickle")]);
        assert_eq!(global_severity("builtins", "dict.__setitem__"), None);
        assert_eq!(global_severity("builtins", "dict.update"), None);
        assert_eq!(global_severity("builtins", "list.append"), None);
        assert_eq!(global_severity("builtins", "list.clear"), None);
        assert_eq!(global_severity("operator", "setitem"), None);
        assert_eq!(global_severity("operator", "imul"), None);
        assert_eq!(global_severity("_operator", "setitem"), None);
        assert_eq!(global_severity("_operator", "imul"), None);
        assert_critical_globals(&[
            ("operator", "call"),
            ("io", "open"),
            ("logging", "FileHandler"),
            ("logging.handlers", "RotatingFileHandler"),
            ("dbm", "open"),
            ("mailbox", "Maildir"),
            ("argparse", "FileType"),
            ("codecs", "open"),
            ("gzip", "open"),
            ("bz2", "open"),
            ("lzma", "open"),
            ("wave", "open"),
            ("aifc", "open"),
            ("sunau", "open"),
            ("decimal", "setcontext"),
            ("gc", "disable"),
            ("logging", "disable"),
            ("logging", "captureWarnings"),
            ("warnings", "simplefilter"),
            ("warnings", "filterwarnings"),
            ("warnings", "resetwarnings"),
            ("faulthandler", "disable"),
            ("configparser", "ConfigParser.read"),
            ("configparser", "RawConfigParser.read"),
            ("site", "addpackage"),
            ("site", "addsitedir"),
            ("site", "main"),
            ("csv", "DictWriter.writerow"),
            ("csv", "DictWriter.writerows"),
            ("concurrent.futures", "ProcessPoolExecutor.submit"),
            ("concurrent.futures", "ProcessPoolExecutor.map"),
            ("concurrent.futures", "ProcessPoolExecutor.shutdown"),
            ("concurrent.futures", "ThreadPoolExecutor.submit"),
            ("concurrent.futures", "ThreadPoolExecutor.map"),
            ("concurrent.futures", "ThreadPoolExecutor.shutdown"),
            ("contextlib", "ExitStack.callback"),
            ("contextlib", "ExitStack.close"),
            ("contextlib", "ExitStack.__exit__"),
            ("contextlib", "ExitStack.enter_context"),
            ("contextvars", "Context.run"),
            ("weakref", "finalize"),
        ]);
        for name in [
            "CLoader",
            "CUnsafeLoader",
            "Loader",
            "UnsafeLoader",
            "load",
            "load_all",
            "unsafe_load",
            "unsafe_load_all",
        ] {
            assert_eq!(global_severity("yaml", name), Some("critical"));
        }
        assert_critical_globals(&[
            ("yaml.cyaml", "CLoader"),
            ("yaml.cyaml", "CUnsafeLoader"),
            ("yaml.loader", "Loader"),
            ("yaml.loader", "UnsafeLoader"),
        ]);
        for name in ["CFullLoader", "CSafeLoader", "FullLoader", "SafeLoader"] {
            assert_eq!(global_severity("yaml", name), None);
        }
        assert_critical_globals(&[
            ("sched", "scheduler.enter"),
            ("sched", "scheduler.enterabs"),
            ("sched", "scheduler.run"),
            ("dataclasses", "_create_fn"),
        ]);
        for module in ["dotenv", "dotenv.cli", "dotenv.main"] {
            assert_eq!(global_severity(module, "set_key"), Some("critical"));
            assert_eq!(global_severity(module, "unset_key"), None);
        }
        assert_critical_globals(&[
            ("tempfile", "NamedTemporaryFile"),
            ("types", "MethodType"),
            ("types", "ClassMethodDescriptorType.__get__"),
            ("types", "DynamicClassAttribute.__get__"),
        ]);
        for name in [
            "FrameType.f_builtins.__get__",
            "FrameType.f_globals.__get__",
            "FrameType.f_locals.__get__",
        ] {
            for suffix in [
                "",
                ".__call__",
                ".__call__.__call__",
                ".__self__",
                ".__self__.__get__",
                ".__self__.__get__.__call__",
                ".__repr__",
                ".__repr__.__self__",
                ".__str__.__self__",
            ] {
                assert_eq!(
                    global_severity("types", &format!("{name}{suffix}")),
                    Some("critical"),
                    "{name}{suffix}"
                );
            }
        }
        assert_critical_globals(&[
            ("types", "GetSetDescriptorType.__get__"),
            ("types", "MemberDescriptorType.__get__"),
            ("types", "MethodDescriptorType.__get__"),
            ("types", "WrapperDescriptorType.__get__"),
            ("site", "addsitedir"),
            ("site", "addpackage"),
            ("string", "Formatter.get_field"),
        ]);
        assert_eq!(global_severity("custom", "load"), None);
        assert_eq!(global_severity("configparser", "ConfigParser"), None);
        assert_eq!(global_severity("configparser", "ConfigParser.get"), None);
        assert_eq!(global_severity("logging", "getLogger"), None);
        assert_eq!(global_severity("tempfile", "gettempdir"), None);
    }

    #[test]
    fn import_only_global_review_policy_preserves_allowlisted_modules() {
        for module in [
            "builtins",
            "click",
            "collections",
            "collections.abc",
            "numpy._core.multiarray",
            "numpy.core.multiarray",
            "pathlib._local",
            "joblib.numpy_pickle",
            "torch._utils",
            "logging",
            "mailbox",
            "_pytest._py.path",
            "_tkinter",
            "random",
        ] {
            assert!(global_import_is_allowlisted(module, "KnownSafe"));
        }
        assert_eq!(global_severity("commands", "getoutput"), Some("critical"));
        assert_eq!(global_severity("urllib2", "urlopen"), Some("critical"));
    }

    #[test]
    fn dotted_global_policy_retains_module_and_wrapper_precedence() {
        for (module, name, expected) in [
            ("os.path", "__getattribute__", None),
            ("os", "path", None),
            ("glob", "__dict__", Some("warning")),
            ("glob", "__subclasses__", Some("critical")),
            ("_operator", "setitem", None),
            ("_operator", "setitem.__call__", Some("critical")),
            ("builtins", "eval.__doc__", None),
            (
                "builtins",
                "eval.__get__.__self__.__doc__",
                Some("critical"),
            ),
            (
                "functools",
                "partial.__get__.__self__.__doc__",
                Some("warning"),
            ),
        ] {
            assert_eq!(global_severity(module, name), expected, "{module}.{name}");
        }
    }

    #[test]
    fn warning_global_matching_uses_explicit_any_name_policy() {
        assert_eq!(global_severity("glob", "anything"), Some("warning"));
        assert_eq!(global_severity("functools", "partial"), Some("warning"));
        assert_eq!(global_severity("functools", "reduce"), Some("critical"));
        assert_eq!(global_severity("linecache", "clearcache"), None);
        assert_eq!(
            global_severity("functools", "partialmethod"),
            Some("warning")
        );
        assert_eq!(global_severity("linecache", "getline"), Some("warning"));
        assert_eq!(global_severity("tempfile", "mktemp"), Some("warning"));
        assert_eq!(global_severity("FUNCTOOLS", "partial"), None);
        assert_eq!(global_severity("functools", "Partial"), None);
        assert_eq!(global_severity("linecache", "getline_extra"), None);
        assert_eq!(global_severity("glob", ""), Some("warning"));
        assert_eq!(global_severity("glob", "__dict__"), Some("warning"));
        assert_eq!(global_severity("glob", "__globals__"), Some("warning"));
    }

    #[test]
    fn dotted_global_lookup_is_segment_bounded() {
        let long_dotted_name = (0..(MAX_DOTTED_GLOBAL_SEGMENTS + 4))
            .map(|index| format!("part{index}"))
            .collect::<Vec<_>>()
            .join(".");

        assert_eq!(global_severity("safe", &long_dotted_name), Some("warning"));
        assert_eq!(
            global_severity("os", &format!("system.{long_dotted_name}")),
            Some("critical")
        );
        let long_dotted_tail = format!("pkg.os.system.{long_dotted_name}");
        let bounded_tail: Vec<_> = bounded_dotted_name(&long_dotted_tail).split('.').collect();
        assert_eq!(&bounded_tail[..3], &["pkg", "os", "system"]);
        assert_eq!(
            direct_global_severity("os", &bounded_tail[2..].join(".")),
            Some("critical")
        );
        assert_eq!(
            global_severity("safe", &format!("pkg.os.system.{long_dotted_name}")),
            Some("critical")
        );
        assert_eq!(
            global_severity("safe", "wrapper.os.system"),
            Some("critical")
        );
        assert_eq!(global_severity("safe", "wrapper.custom.loader"), None);
    }

    #[test]
    fn dotted_byte_limit_keeps_complete_segments_and_respects_unicode_boundaries() {
        let prefix = format!(
            "{}.os.system",
            "é".repeat((MAX_DOTTED_GLOBAL_BYTES - 10) / 2)
        );
        assert_eq!(prefix.len(), MAX_DOTTED_GLOBAL_BYTES);
        let name = format!("{prefix}.more");
        assert_eq!(bounded_dotted_name(&name), prefix);
        assert_eq!(global_severity("safe", &name), Some("critical"));

        let oversized = format!("{}.é.os.system", "x".repeat(MAX_DOTTED_GLOBAL_BYTES - 2));
        assert_eq!(
            bounded_dotted_name(&oversized),
            "x".repeat(MAX_DOTTED_GLOBAL_BYTES - 2)
        );
        assert_eq!(global_severity("safe", &oversized), Some("warning"));
    }

    #[test]
    fn pathlib_filesystem_access_methods_are_dangerous_without_wildcarding_pathlib() {
        for (module, name) in [
            ("pathlib", "PosixPath.touch"),
            ("pathlib", "PosixPath.read_text"),
            ("pathlib", "WindowsPath.read_bytes"),
            ("pathlib", "PosixPath.iterdir"),
            ("pathlib._local", "PosixPath.iterdir"),
            ("pathlib._local", "PosixPath.read_text"),
            ("pathlib", "Path.glob"),
            ("pathlib", "Path.rglob"),
            ("pathlib", "Path.stat"),
            ("pathlib", "Path.readlink"),
            ("pathlib", "Path.exists"),
            ("pathlib", "Path.is_file"),
            ("pathlib", "Path.is_dir"),
            ("pathlib", "WindowsPath.write_text"),
            ("pathlib", "Path.open"),
        ] {
            assert_eq!(
                callable_severity(module, name),
                Some("critical"),
                "{module}.{name}"
            );
        }
        assert_eq!(global_severity("pathlib", "Path.touch"), None);
        assert_eq!(
            global_severity("pathlib._local", "PosixPath.read_text"),
            None
        );
        assert_eq!(global_severity("pathlib", "PosixPath"), None);
        assert_eq!(callable_severity("pathlib", "PurePosixPath.touch"), None);
        assert_eq!(callable_severity("pathlib", "PosixPath.as_posix"), None);
        assert_eq!(
            callable_severity("pathlib._local", "PosixPath.as_posix"),
            None
        );
        assert_eq!(callable_severity("pathlib.extra", "PosixPath.touch"), None);
    }
}
