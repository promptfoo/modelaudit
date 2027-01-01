"""
Security issue explanations for ModelAudit.

This module provides centralized, security-team-friendly explanations
for common security issues found in ML model files.
"""

# Common explanations for dangerous imports and modules
DANGEROUS_IMPORTS: dict[str, str] = {
    "os": (
        "The 'os' module provides direct access to operating system functions, allowing execution of arbitrary system "
        "commands, file system manipulation, and environment variable access. Malicious models can use this to "
        "compromise the host system, steal data, or install malware."
    ),
    "posix": (
        "The 'posix' module provides direct access to POSIX system calls on Unix-like systems. Like the 'os' module, "
        "it can execute arbitrary system commands and manipulate the file system. The 'posix.system' function is "
        "equivalent to 'os.system' and poses the same security risks."
    ),
    "nt": (
        "The 'nt' module is a Windows-specific alias for 'os', exposing the same system command and file operations. "
        "Attackers can invoke functions like 'nt.system' to execute arbitrary commands."
    ),
    "ntpath": (
        "The 'ntpath' module provides Windows path manipulation utilities. These can be abused to access or modify "
        "restricted system paths, facilitating privilege escalation or data exfiltration."
    ),
    "posixpath": (
        "The 'posixpath' module provides POSIX path manipulation utilities. Attackers can leverage it to traverse or "
        "access restricted paths on Unix-like systems."
    ),
    "sys": (
        "The 'sys' module provides access to interpreter internals and system-specific parameters. It can be used to "
        "modify the Python runtime, access command-line arguments, or manipulate the module import system to load "
        "malicious code."
    ),
    "subprocess": (
        "The 'subprocess' module allows spawning new processes and executing system commands. This is a critical "
        "security risk as it enables arbitrary command execution on the host system."
    ),
    "eval": (
        "The 'eval' function executes arbitrary Python code from strings. This is extremely dangerous as it allows "
        "dynamic code execution, potentially running any malicious code embedded in the model."
    ),
    "exec": (
        "The 'exec' function executes arbitrary Python statements from strings. Like eval, this enables unrestricted "
        "code execution and is a severe security risk."
    ),
    "__import__": (
        "The '__import__' function dynamically imports modules at runtime. Attackers can use this to load malicious "
        "modules or bypass import restrictions."
    ),
    "importlib": (
        "The 'importlib' module provides programmatic module importing capabilities. It can be used to dynamically "
        "load malicious code or bypass security controls."
    ),
    "pickle": (
        "Nested pickle operations (pickle.load/loads within a pickle) can indicate attempts to obfuscate malicious "
        "payloads or create multi-stage attacks."
    ),
    "base64": (
        "Base64 encoding/decoding functions are often used to obfuscate malicious payloads, making them harder to "
        "detect through static analysis."
    ),
    "socket": (
        "The 'socket' module enables network communication. Malicious models can use this to exfiltrate data, download "
        "additional payloads, or establish command & control channels."
    ),
    "ctypes": (
        "The 'ctypes' module provides low-level system access through foreign function interfaces. It can bypass "
        "Python's safety features and directly manipulate memory or call system libraries."
    ),
    "pty": (
        "The 'pty' module provides pseudo-terminal utilities. The 'spawn' function can be used to create interactive "
        "shells, potentially giving attackers remote access."
    ),
    "platform": (
        "Functions like 'platform.system' or 'platform.popen' can be used for system reconnaissance or command "
        "execution."
    ),
    "shutil": (
        "The 'shutil' module provides high-level file operations. Functions like 'rmtree' can recursively delete "
        "directories, potentially causing data loss."
    ),
    "tempfile": ("Unsafe temp file creation (like 'mktemp') can lead to race conditions and security vulnerabilities."),
    "runpy": (
        "The 'runpy' module executes Python modules as scripts, potentially running malicious code embedded in the "
        "model."
    ),
    "operator.attrgetter": (
        "The 'attrgetter' function can be used to access object attributes dynamically, potentially bypassing "
        "access controls or reaching sensitive data."
    ),
    "builtins": (
        "Direct access to builtin functions can be used to bypass restrictions or access dangerous functionality "
        "like eval/exec."
    ),
    "dill": (
        "The 'dill' module extends pickle's capabilities to serialize almost any Python object, including lambda "
        "functions and code objects. This significantly increases the attack surface for code execution."
    ),
    "torch.jit": (
        "The 'torch.jit' module can load and execute serialized TorchScript artifacts. In untrusted model files, "
        "this can introduce unsafe runtime behavior and should be treated as a high-risk import surface."
    ),
    "torch._dynamo": (
        "The 'torch._dynamo' internals drive dynamic graph capture and compilation. Importing these internals from "
        "untrusted pickle payloads is suspicious because they enable advanced runtime execution pathways."
    ),
    "torch._inductor": (
        "The 'torch._inductor' compiler backend can generate and execute optimized kernels at runtime. In model "
        "artifacts, this is a risky import surface that should be reviewed as potentially unsafe."
    ),
    "torch.compile": (
        "The 'torch.compile' API triggers runtime compilation and execution pipelines. In untrusted serialized "
        "payloads, this can be used to reach risky execution paths and should be flagged."
    ),
    "torch.storage._load_from_bytes": (
        "The 'torch.storage._load_from_bytes' function reconstructs storages from raw bytes and can be abused in "
        "malicious pickle chains. References from untrusted payloads should be treated as dangerous."
    ),
    "numpy.f2py": (
        "The 'numpy.f2py' toolchain bridges Python and compiled Fortran extensions. References in untrusted "
        "pickles are risky because they can touch native-code compilation/loading paths."
    ),
    "numpy.distutils": (
        "The 'numpy.distutils' build utilities are tied to extension module compilation and setup workflows. "
        "Importing them from serialized model payloads is suspicious and may indicate unsafe behavior."
    ),
    "numpy.load": (
        "The 'numpy.load' function can recursively deserialize object arrays via pickle support, enabling "
        "second-stage payload loading from attacker-controlled files."
    ),
    "site.main": (
        "The 'site.main' function executes Python startup path initialization and can trigger module-level "
        "execution side effects in attacker-influenced environments."
    ),
    "_io.FileIO": (
        "The '_io.FileIO' constructor performs direct file reads and writes, enabling arbitrary local file access "
        "without using higher-level safety wrappers."
    ),
    "test.support.script_helper.assert_python_ok": (
        "The 'assert_python_ok' helper launches a Python subprocess. In untrusted pickle payloads this is command "
        "execution behavior, not benign test plumbing."
    ),
    "_osx_support._read_output": (
        "The '_osx_support._read_output' helper executes shell commands to capture output, enabling command "
        "execution from deserialization payloads."
    ),
    "_aix_support._read_cmd_output": (
        "The '_aix_support._read_cmd_output' helper executes commands and captures process output, creating direct "
        "command-execution risk."
    ),
    "_pyrepl.pager.pipe_pager": (
        "The '_pyrepl.pager.pipe_pager' helper invokes pager subprocess flows and can be abused for process "
        "execution during model loading."
    ),
    "torch.serialization.load": (
        "The 'torch.serialization.load' loader performs nested PyTorch and pickle deserialization, which can invoke "
        "attacker-controlled reconstruction callables."
    ),
    "torch._inductor.codecache.compile_file": (
        "The 'torch._inductor.codecache.compile_file' path compiles and loads generated code artifacts, enabling "
        "arbitrary code execution when attacker-controlled."
    ),
    "numpy.f2py.crackfortran.getlincoef": (
        "The 'numpy.f2py.crackfortran.getlincoef' helper belongs to NumPy's f2py Fortran parsing and code-"
        "generation pipeline. It is tooling code, not benign tensor reconstruction logic, so invoking it from a "
        "pickle indicates a path into attacker-controlled parser behavior."
    ),
    "torch._dynamo.guards.GuardBuilder.get": (
        "The 'torch._dynamo.guards.GuardBuilder.get' helper resolves TorchDynamo guard logic over live runtime "
        "objects. In an untrusted pickle this is execution-oriented helper code, not safe model reconstruction."
    ),
    "torch.fx.experimental.symbolic_shapes.ShapeEnv.evaluate_guards_expression": (
        "The 'ShapeEnv.evaluate_guards_expression' helper evaluates symbolic-shape guard expressions, turning "
        "deserialization into runtime expression evaluation."
    ),
    "torch.utils.collect_env.run": (
        "The 'torch.utils.collect_env.run' helper launches subprocesses to collect environment details. In a "
        "pickle payload this is process-execution behavior, not benign model loading."
    ),
    "torch.utils._config_module.ConfigModule.load_config": (
        "The 'ConfigModule.load_config' helper loads Python-driven runtime configuration into a live module. "
        "Triggering it from deserialization opens an attacker-controlled configuration path."
    ),
    "torch.utils.bottleneck.__main__.run_cprofile": (
        "The 'run_cprofile' bottleneck entrypoint executes target code under the profiler, so using it during "
        "unpickling is an execution path rather than safe tensor reconstruction."
    ),
    "torch.utils.bottleneck.__main__.run_autograd_prof": (
        "The 'run_autograd_prof' bottleneck entrypoint runs target code under autograd profiling, which is "
        "execution-oriented helper behavior rather than benign model loading."
    ),
    "torch.utils.data.datapipes.utils.decoder.basichandlers": (
        "The 'basichandlers' helper dispatches DataPipes decode handlers for external content types. In an "
        "untrusted pickle it opens a non-reconstruction processing path that should be treated as dangerous."
    ),
}

# Explanations for dangerous pickle opcodes
DANGEROUS_OPCODES = {
    "REDUCE": (
        "The REDUCE opcode calls a callable with arguments, effectively executing arbitrary Python functions. This is "
        "the primary mechanism for pickle-based code execution attacks through __reduce__ methods."
    ),
    "INST": (
        "The INST opcode instantiates objects by calling their class constructor. Malicious classes can execute code "
        "in __init__ methods during unpickling."
    ),
    "OBJ": (
        "The OBJ opcode creates class instances. Like INST, this can trigger code execution through object "
        "initialization."
    ),
    "NEWOBJ": (
        "The NEWOBJ opcode creates new-style class instances. It can execute initialization code and is commonly "
        "used in pickle exploits."
    ),
    "NEWOBJ_EX": (
        "The NEWOBJ_EX opcode is an extended version of NEWOBJ with additional capabilities for creating objects, "
        "potentially executing initialization code."
    ),
    "BUILD": (
        "The BUILD opcode updates object state and can trigger code execution through __setstate__ or __setattr__ "
        "methods."
    ),
    "PERSID": (
        "The PERSID opcode resolves an object through the unpickler's persistent_load callback. Model framework "
        "loaders can use this callback for external storage resolution, so untrusted persistent IDs should be "
        "reviewed instead of treated as ordinary scalar data."
    ),
    "BINPERSID": (
        "The BINPERSID opcode resolves an object through the unpickler's persistent_load callback using a stack "
        "operand as the persistent ID. Model framework loaders can use this callback for external storage "
        "resolution, so untrusted persistent IDs should be reviewed instead of treated as ordinary scalar data."
    ),
    "STACK_GLOBAL": (
        "The STACK_GLOBAL opcode imports modules and retrieves attributes dynamically. Outside ML contexts, this "
        "often indicates attempts to access dangerous functionality."
    ),
    "GLOBAL": (
        "The GLOBAL opcode imports and accesses module attributes. When referencing dangerous modules, this "
        "indicates potential security risks."
    ),
    # Memo-based attack opcodes - can reference previously stored dangerous objects
    "BINGET": (
        "The BINGET opcode retrieves an object from the pickle memo by index. Attackers can use this to "
        "reference dangerous objects that were stored earlier in the pickle stream, enabling indirect attacks."
    ),
    "LONG_BINGET": (
        "The LONG_BINGET opcode retrieves an object from the pickle memo using a 4-byte index. Like BINGET, "
        "it can be used in memo-based attacks to reference dangerous objects stored earlier."
    ),
    "BINPUT": (
        "The BINPUT opcode stores an object in the pickle memo. In attack chains, this allows storing dangerous "
        "callable objects for later retrieval via BINGET, enabling multi-stage attacks."
    ),
    "LONG_BINPUT": (
        "The LONG_BINPUT opcode stores an object in the pickle memo using a 4-byte index. Used in conjunction "
        "with LONG_BINGET for memo-based attacks with larger indexes."
    ),
    # Extension registry opcodes - can reference external dangerous modules
    "EXT1": (
        "The EXT1 opcode references a registered extension by 1-byte code. Extension registry entries can "
        "map to dangerous callables, enabling code execution via pre-registered malicious extensions."
    ),
    "EXT2": (
        "The EXT2 opcode references a registered extension by 2-byte code. Like EXT1, it can invoke dangerous "
        "functionality through the pickle extension registry."
    ),
    "EXT4": (
        "The EXT4 opcode references a registered extension by 4-byte code. Extension registry attacks can "
        "bypass module-based detection by using numeric codes instead of module names."
    ),
    # Protocol 4+ framing opcode
    "FRAME": (
        "The FRAME opcode (Protocol 4+) introduces a frame boundary for chunked data. While not directly "
        "dangerous, it can be used to obfuscate payload structure and evade pattern-based detection."
    ),
}

# Explanations for specific patterns and behaviors
PATTERN_EXPLANATIONS = {
    "base64_payload": (
        "Base64-encoded data in models often conceals malicious payloads. Legitimate ML models rarely need encoded "
        "strings unless handling specific data formats."
    ),
    "hex_encoded": (
        "Hexadecimal-encoded strings (\\x00 format) can hide malicious code or data. This obfuscation technique is "
        "commonly used to evade detection."
    ),
    "lambda_layer": (
        "Lambda layers in Keras/TensorFlow can contain arbitrary Python code that executes during model inference. "
        "Unlike standard layers, these can perform system operations beyond tensor computations."
    ),
    "executable_in_zip": (
        "Executable files (.exe, .sh, .bat, etc.) within model archives are highly suspicious. ML models should "
        "only contain weights and configuration, not executables."
    ),
    "dissimilar_weights": (
        "Weight vectors that are completely dissimilar to others in the same layer may indicate injected malicious "
        "data masquerading as model parameters."
    ),
    "outlier_neurons": (
        "Neurons with weight distributions far outside the normal range might encode hidden functionality or "
        "backdoors rather than learned features."
    ),
    "blacklisted_name": (
        "This model name appears on security blacklists, indicating known malicious models or naming patterns "
        "associated with attacks."
    ),
    "manifest_name_mismatch": (
        "Model names in manifests that don't match expected patterns may indicate tampered or malicious models "
        "trying to impersonate legitimate ones."
    ),
    "encoded_strings": (
        "Encoded or obfuscated strings in model files often hide malicious payloads or commands from security scanners."
    ),
    "pickle_size_limit": (
        "Extremely large pickle files may indicate embedded malicious data or attempts to cause resource exhaustion."
    ),
    "pickle_expansion_attack": (
        "Repeated memo expansion, dense DUP usage, and extreme memo read/write imbalance can indicate a pickle "
        "bomb designed to consume excessive CPU or memory during unpickling."
    ),
    "nested_pickle": (
        "Pickle operations within pickled data (nested pickling) is often used to create multi-stage exploits or "
        "hide malicious payloads."
    ),
    "torch_legacy": (
        "Legacy PyTorch formats may have unpatched vulnerabilities. The _use_new_zipfile_serialization=False flag "
        "indicates use of the older, less secure format."
    ),
}

# Explanations for suspicious TensorFlow operations
#
# Risk Categories:
# - CRITICAL: Code execution (PyFunc, PyCall, ExecuteOp, ShellExecute), native library loading
#   (LoadLibrary/LoadLibraryV2), & System access (SystemConfig)
# - HIGH: File system operations (ReadFile, WriteFile, Save, SaveV2, MergeV2Checkpoints)
# - MEDIUM: Data processing with potential exploits (DecodeRaw, DecodeJpeg, DecodePng)
#
# Threat Context: Malicious ML models embed these operations to execute during model loading/inference,
# bypassing security tools that typically trust ML models. Used for RCE, data exfiltration, backdoors,
# and supply chain attacks.
TF_OP_EXPLANATIONS = {
    # Code execution operations - CRITICAL RISK
    "PyFunc": (
        "The PyFunc operation executes arbitrary Python code in the TensorFlow graph, which attackers can "
        "abuse to run system commands or other malicious code."
    ),
    "PyFuncStateless": (
        "The PyFuncStateless operation executes arbitrary Python code without maintaining state between calls, "
        "which attackers can abuse to run system commands or other malicious code."
    ),
    "EagerPyFunc": (
        "The EagerPyFunc operation executes arbitrary Python code in eager execution mode, which attackers can "
        "abuse to run system commands or other malicious code during model loading or inference."
    ),
    "PyCall": (
        "The PyCall operation invokes Python callbacks during graph execution, creating dangerous security risks "
        "by allowing arbitrary code execution that could compromise the system."
    ),
    "ExecuteOp": (
        "ExecuteOp allows running arbitrary operations and poses severe security risks by enabling "
        "malicious code execution that could compromise the host system."
    ),
    # System operations - CRITICAL RISK
    "ShellExecute": (
        "ShellExecute runs shell commands from the TensorFlow graph, posing severe security risks by enabling "
        "arbitrary command execution, potentially compromising the host system."
    ),
    "LoadLibrary": (
        "LoadLibrary loads native TensorFlow op libraries from the graph, creating dangerous security risks "
        "because an untrusted model can point runtime execution at attacker-controlled native code."
    ),
    "LoadLibraryV2": (
        "LoadLibraryV2 loads native TensorFlow op libraries from the graph, creating dangerous security risks "
        "because an untrusted model can point runtime execution at attacker-controlled native code."
    ),
    "SystemConfig": (
        "SystemConfig operations access or modify system configuration, creating dangerous security risks "
        "by enabling reconnaissance or privilege escalation attacks."
    ),
    # File system operations - HIGH RISK
    "ReadFile": (
        "ReadFile retrieves data from arbitrary files; malicious models could exfiltrate secrets or read "
        "sensitive files."
    ),
    "WriteFile": (
        "WriteFile writes data to arbitrary locations, which could overwrite files or drop malicious payloads."
    ),
    "Save": (
        "Save operations write checkpoint data. Attackers might use them to persist malicious data or "
        "overwrite existing files."
    ),
    "SaveV2": ("SaveV2 is a variant of Save with similar risks of writing arbitrary files during graph execution."),
    "MergeV2Checkpoints": (
        "MergeV2Checkpoints manipulates TensorFlow checkpoints by reading and writing checkpoint files, "
        "which could be used to overwrite existing files or inject malicious parameters."
    ),
    # Data processing operations - MEDIUM RISK
    "DecodeRaw": ("DecodeRaw processes raw binary data that may be malicious or cause resource exhaustion."),
    "DecodeJpeg": (
        "DecodeJpeg decodes JPEG images; crafted images may exploit vulnerabilities or consume excessive resources."
    ),
    "DecodePng": ("DecodePng decodes PNG data, which could be abused with malformed inputs."),
    # Checkpoint and table operations - HIGH RISK
    "LoadAndRemapMatrix": (
        "LoadAndRemapMatrix loads matrix data from arbitrary file paths, which could be used to read "
        "sensitive files or load malicious data into the model."
    ),
    "RestoreV2": (
        "RestoreV2 restores checkpoint data from files, enabling file system access that could be used "
        "to read sensitive data or load malicious parameters."
    ),
    "ParseTensor": (
        "ParseTensor deserializes serialized tensor payloads from strings, which attackers could abuse to "
        "feed malicious data into downstream graph logic or unsafe parsing paths."
    ),
    "LookupTableImport": (
        "LookupTableImport imports data from external files into lookup tables, which could be used to "
        "read sensitive files or inject malicious data."
    ),
    "InitializeTable": (
        "InitializeTable initializes lookup tables from external files, which could be used to read "
        "sensitive files or inject malicious data during model initialization."
    ),
    "LookupTableImportV2": (
        "LookupTableImportV2 imports data from external files into lookup tables (V2 variant), which could "
        "be used to read sensitive files or inject malicious data."
    ),
    "InitializeTableV2": (
        "InitializeTableV2 initializes lookup tables from external files (V2 variant), which could be used "
        "to read sensitive files or inject malicious data during model initialization."
    ),
    # Queue operations - MEDIUM RISK (data exfiltration)
    "QueueEnqueue": (
        "QueueEnqueue enqueues data to TensorFlow queues, which could be used as a data exfiltration "
        "vector to send sensitive information to external systems."
    ),
    "QueueEnqueueV2": (
        "QueueEnqueueV2 enqueues data to TensorFlow queues (V2 variant), which attackers could abuse as a "
        "data exfiltration vector to send sensitive information to external systems."
    ),
    "QueueDequeue": (
        "QueueDequeue dequeues data from TensorFlow queues, which could be used as a data exfiltration "
        "vector or to inject malicious data into the inference pipeline."
    ),
    "QueueDequeueV2": (
        "QueueDequeueV2 dequeues data from TensorFlow queues (V2 variant), which could be used as a data "
        "exfiltration vector or to inject malicious data into the inference pipeline."
    ),
    "QueueEnqueueMany": (
        "QueueEnqueueMany batch enqueues data to TensorFlow queues, which attackers could abuse as a "
        "high-throughput data exfiltration vector to send large amounts of sensitive information."
    ),
    "QueueDequeueMany": (
        "QueueDequeueMany batch dequeues data from TensorFlow queues, which attackers could abuse as a "
        "high-throughput data exfiltration vector or to inject large amounts of malicious data."
    ),
    # Side-channel operations - MEDIUM RISK
    "Print": (
        "Print outputs data to stdout, which attackers could abuse as a side-channel to leak sensitive "
        "information such as model parameters, input data, or system information."
    ),
    "PrintV2": (
        "PrintV2 outputs data to stdout (V2 variant), which attackers could abuse as a side-channel to leak "
        "sensitive information such as model parameters, input data, or system information."
    ),
    # Denial of service operations - MEDIUM RISK
    "Assert": (
        "Assert can crash inference pipelines if assertions fail, which could be used for denial of service "
        "attacks or to cause unexpected behavior in production systems."
    ),
    "Abort": (
        "Abort immediately terminates execution, which could be used for denial of service attacks "
        "to crash inference pipelines or disrupt production systems."
    ),
}


_EXPLANATIONS = {
    "import": DANGEROUS_IMPORTS,
    "opcode": DANGEROUS_OPCODES,
    "pattern": PATTERN_EXPLANATIONS,
    "tf_op": TF_OP_EXPLANATIONS,
}


def get_explanation(category: str, specific_item: str | None = None) -> str | None:
    """Look up an exact import, opcode, pattern or TensorFlow operation."""
    if specific_item is None:
        return None
    return _EXPLANATIONS.get(category, {}).get(specific_item)


def get_import_explanation(module_name: str) -> str | None:
    """Get explanation for a dangerous import/module."""
    while module_name not in DANGEROUS_IMPORTS and "." in module_name:
        module_name = module_name.rpartition(".")[0]
    return get_explanation("import", module_name)


def get_opcode_explanation(opcode_name: str) -> str | None:
    """Get explanation for a dangerous pickle opcode."""
    return get_explanation("opcode", opcode_name)


def get_pattern_explanation(pattern_name: str) -> str | None:
    """Get explanation for a suspicious pattern."""
    return get_explanation("pattern", pattern_name)


def get_tf_op_explanation(op_name: str) -> str | None:
    """Get explanation for a suspicious TensorFlow operation."""
    return get_explanation("tf_op", op_name)


# Default explanations for common issue messages when no explicit "why"
# is provided at the call site.
COMMON_MESSAGE_EXPLANATIONS = {
    # Archive and compression security issues
    "Maximum ZIP nesting depth": (
        "Deeply nested archives can be used to hide malicious content or create"
        " zip bombs that exhaust system resources during extraction."
    ),
    "ZIP file contains too many entries": (
        "Large numbers of archive entries may indicate a malicious zip bomb designed to"
        " overwhelm the scanner or extraction process."
    ),
    "Archive entry": (
        "Archive paths should never resolve outside the extraction directory as"
        " this enables path traversal attacks where attackers can overwrite arbitrary files."
    ),
    "Symlink": (
        "Symlinks inside archives can point to sensitive locations and enable path traversal attacks when extracted."
    ),
    "Decompressed size too large": (
        "Maliciously crafted compressed data can expand to enormous sizes"
        " (compression bombs) to exhaust system memory and crash the application."
    ),
    "Not a valid zip file": (
        "Corrupted or malformed archives could be used to crash tools or hide malicious payloads."
    ),
    # File integrity and validation issues
    "File too small": (
        "Files smaller than expected may be truncated or corrupted, which is"
        " often a sign of tampering or incomplete downloads."
    ),
    "File too large": (
        "Extremely large files may be used for denial-of-service attacks by"
        " exhausting system resources during processing."
    ),
    "File type validation failed": (
        "Mismatched file headers and extensions may indicate file spoofing attacks"
        " where malicious content is disguised as a legitimate model format."
    ),
    # ML-specific security patterns
    "Custom objects found": (
        "Custom objects in ML models can contain arbitrary Python code that executes"
        " during model loading, potentially compromising the system."
    ),
    "External reference": (
        "External file references in models can be used to access sensitive data"
        " or load malicious content from outside the model file."
    ),
    "Lambda layer": (
        "Lambda layers in neural networks can execute arbitrary Python code during"
        " model inference, bypassing normal security controls."
    ),
    "Custom layer": (
        "Custom layers may contain untrusted code that executes during model"
        " operations, potentially performing malicious actions."
    ),
    "Unusual layer configuration": (
        "Non-standard layer configurations may indicate model tampering or"
        " hidden functionality designed to bypass security measures."
    ),
    "Custom metric": (
        "Custom metrics can execute arbitrary code during training or evaluation,"
        " potentially compromising the ML pipeline."
    ),
    "Custom loss function": (
        "Custom loss functions may contain malicious code that executes during model training or inference."
    ),
    # Dependency and module issues
    "Module not installed": (
        "Missing required modules may indicate supply chain attacks where"
        " attackers rely on users installing malicious packages."
    ),
    "Import error": (
        "Import failures may indicate tampered dependencies or attempts to"
        " load malicious modules not present in the environment."
    ),
    "Deprecated module": ("Deprecated modules may have unpatched security vulnerabilities that attackers can exploit."),
    # General security and scanning issues
    "Too many": (
        "Excessive quantities of data structures may indicate a malicious attempt"
        " to overwhelm the system or hide malicious content."
    ),
    "Error scanning": (
        "Scanning errors may indicate corrupted files, unsupported formats, or"
        " malicious content designed to crash security tools."
    ),
    "Timeout": (
        "Processing timeouts may indicate maliciously crafted content designed"
        " to cause denial-of-service by consuming excessive computational resources."
    ),
    "Memory limit exceeded": (
        "Excessive memory usage may indicate malicious content designed to"
        " crash the system or hide attacks within resource exhaustion."
    ),
    # Metadata and configuration issues
    "Missing metadata": (
        "Missing or incomplete metadata may indicate tampered models or attempts to hide malicious modifications."
    ),
    "Invalid metadata": (
        "Corrupted metadata may indicate file tampering or malicious modifications to model configurations."
    ),
    "Unexpected metadata": (
        "Unusual metadata fields may contain hidden payloads or indicate model tampering by malicious actors."
    ),
}


def get_message_explanation(message: str, context: str | None = None) -> str | None:
    """Match the first known prefix, preferring scanner-specific guidance."""
    for prefix, explanation in COMMON_MESSAGE_EXPLANATIONS.items():
        if message.startswith(prefix):
            if context:
                return _enhance_explanation_with_context(message, explanation, context)
            return explanation
    return None


def _enhance_explanation_with_context(message: str, base_explanation: str, context: str) -> str:
    """Enhance explanations based on context information."""
    context_lower = context.lower()

    # ML model-specific context enhancements
    if any(scanner in context_lower for scanner in ["pickle", "pytorch", "keras", "tensorflow"]):
        if message.startswith("Custom objects found"):
            return (
                "Custom objects in ML models can execute arbitrary Python code during model loading. "
                "This is particularly dangerous in pickle-based formats where object deserialization "
                "can trigger immediate code execution without user consent."
            )
        if message.startswith("File too large"):
            return (
                "Extremely large model files may indicate embedded malicious data or denial-of-service "
                "attacks. ML models with unexpectedly large sizes should be verified for legitimate "
                "architectural reasons before deployment."
            )

    # Archive-specific context enhancements
    elif any(scanner in context_lower for scanner in ["zip", "tar", "archive"]):
        if message.startswith("Archive entry"):
            return (
                "Archive path traversal is especially dangerous in ML model deployments where "
                "automated systems may extract models to predictable locations, enabling "
                "attackers to overwrite critical system files or model configurations."
            )

    # ONNX/compiled model context
    elif any(scanner in context_lower for scanner in ["onnx", "tflite", "compiled"]) and message.startswith("Custom"):
        return (
            base_explanation + " In compiled models, custom components may bypass "
            "the sandboxing that interpreted models provide, making them particularly risky."
        )

    return base_explanation


# CVE-2025-32434 Specific Explanations
def get_cve_2025_32434_explanation(vulnerability_type: str) -> str:
    """Explain the scope of the legacy TAR loader vulnerability."""
    if vulnerability_type in {"dangerous_opcodes", "opcode_sequences"}:
        return (
            "Pickle instructions such as REDUCE can invoke a callable during unpickling. "
            "Their presence in a ZIP checkpoint does not establish CVE-2025-32434, "
            "which affects the legacy TAR loader."
        )
    return (
        "CVE-2025-32434 affects torch.load(weights_only=True) when loading a legacy PyTorch TAR "
        "checkpoint with PyTorch before 2.6.0. Upgrade to PyTorch 2.6.0 or later."
    )


def get_cve_2024_5480_explanation(vulnerability_type: str) -> str:
    """Get specific explanation for CVE-2024-5480 vulnerability types."""

    explanations = {
        "rpc_function_injection": (
            "CVE-2024-5480 exploits the torch.distributed.rpc framework's lack of function "
            "call validation. The RPC framework accepts arbitrary callable references, including "
            "builtins.eval and builtins.exec, allowing a remote attacker to execute arbitrary "
            "code on any node in the distributed training cluster."
        ),
        "python_udf_exploit": (
            "The PythonUDF mechanism in torch.distributed.rpc allows sending arbitrary Python "
            "functions to remote workers. Without validation, an attacker can send eval() or "
            "exec() calls as PythonUDF payloads, achieving remote code execution on the target "
            "node. This is especially dangerous in distributed training setups."
        ),
        "pytorch_version": (
            "CVE-2024-5480 (CVSS 10.0) affects all PyTorch versions before 2.2.3. The fix adds "
            "validation to restrict which functions can be called via RPC. Upgrade to "
            "PyTorch 2.2.3+ immediately and restrict RPC access to trusted nodes only."
        ),
    }

    return explanations.get(
        vulnerability_type,
        "This issue is related to CVE-2024-5480, a maximum-severity PyTorch vulnerability "
        "in the RPC framework. Update to PyTorch 2.2.3+ and restrict RPC access.",
    )


def get_cve_2025_9906_explanation(issue_type: str) -> str:
    if issue_type == "config_bypass":
        return (
            "CVE-2025-9906: The config.json inside this .keras archive references "
            "enable_unsafe_deserialization, which can disable safe_mode from within the "
            "deserialization process itself. This allows an attacker to bypass safe_mode=True "
            "and then load malicious Lambda layers or other unsafe components. "
            "Upgrade to Keras >= 3.11.0 and only load models from trusted sources."
        )
    return (
        "CVE-2025-9906: config.json can disable safe_mode via enable_unsafe_deserialization. "
        "Upgrade to Keras >= 3.11.0."
    )


def get_cve_2025_49655_explanation(issue_type: str) -> str:
    if issue_type == "torch_module_wrapper":
        return (
            "CVE-2025-49655: The TorchModuleWrapper layer in Keras >= 3.11.0 and < 3.11.3 calls "
            "torch.load(weights_only=False) during from_config() deserialization, which allows "
            "arbitrary code execution via crafted pickle payloads in the model weights. "
            "Any .keras model containing a TorchModuleWrapper layer is potentially exploitable. "
            "Upgrade to Keras >= 3.11.3 where weights_only=True is enforced."
        )
    return "CVE-2025-49655: TorchModuleWrapper uses unsafe torch.load deserialization. Upgrade to Keras >= 3.11.3."


def get_cve_2025_12058_explanation(issue_type: str) -> str:
    if issue_type == "stringlookup_external_vocabulary":
        return (
            "CVE-2025-12058: This .keras archive configures a StringLookup layer with a "
            "vocabulary value that points to an external path or URL. In affected Keras "
            "versions, Model.load_model may read arbitrary local files or make server-side "
            "requests while loading the model, even when safe_mode=True is enabled. "
            "Upgrade to Keras >= 3.12.0 and avoid models that rely on external vocabulary paths."
        )
    return (
        "CVE-2025-12058: StringLookup vocabulary paths can load local files or remote URLs. Upgrade to Keras >= 3.12.0."
    )


def get_cve_2025_12060_explanation(issue_type: str) -> str:
    if issue_type == "get_file_extract_tar":
        return (
            "CVE-2025-12060: The config.json references keras.utils.get_file with "
            "a truthy untar argument, or a truthy extract argument with a tar-capable archive format. "
            "In affected Keras versions, loading the model may download and extract attacker-controlled "
            "archive entries "
            "that traverse outside the intended destination. Upgrade to Keras >= 3.12.0 "
            "and reject untrusted models that fetch and extract remote archives."
        )
    return (
        "CVE-2025-12060: Truthy keras.utils.get_file untar or extract arguments can enable "
        "remote tar extraction with traversal entries. Upgrade to Keras >= 3.12.0."
    )


def get_cve_2025_1550_explanation(issue_type: str) -> str:
    """Get explanation for CVE-2025-1550: Keras safe_mode bypass via module references.

    CVE-2025-1550 (CVSS 7.3 HIGH): Keras Model.load_model allows arbitrary code execution
    even with safe_mode=True by specifying arbitrary Python modules/functions in serialized model
    configuration. Fixed in Keras 3.9.0.
    """
    explanations = {
        "dangerous_module": (
            "CVE-2025-1550: This Keras model artifact references a dangerous "
            "Python module (e.g., os, subprocess, builtins) in a layer's module or fn_module field. "
            "Keras versions < 3.9.0 import and execute these modules during Model.load_model even "
            "with safe_mode=True, enabling arbitrary code execution. "
            "Upgrade to Keras >= 3.9.0 and re-save models from trusted sources only."
        ),
        "untrusted_module": (
            "CVE-2025-1550: This Keras model artifact references a Python module "
            "outside the standard Keras/TensorFlow ecosystem in a layer's module or fn_module field. "
            "Keras versions < 3.9.0 do not restrict which modules can be referenced in serialized model configuration, "
            "allowing safe_mode bypass. While this module may be benign, verify it is not being used "
            "to execute arbitrary code. Upgrade to Keras >= 3.9.0."
        ),
    }

    return explanations.get(
        issue_type,
        "CVE-2025-1550: Keras model configuration module references may bypass safe_mode. Upgrade to Keras >= 3.9.0.",
    )


def get_cve_2025_8747_explanation(issue_type: str) -> str:
    if issue_type == "get_file_gadget":
        return (
            "CVE-2025-8747: The config.json references keras.utils.get_file along with "
            "a URL, indicating a potential safe_mode bypass. This gadget can download "
            "arbitrary files from remote URLs during model loading, even with safe_mode=True. "
            "This bypasses the CVE-2025-1550 module allowlist fix. "
            "Upgrade to Keras >= 3.11.0 and only load models from trusted sources."
        )
    return (
        "CVE-2025-8747: keras.utils.get_file can be abused as a gadget to bypass safe_mode. Upgrade to Keras >= 3.11.0."
    )


def get_cve_2025_9905_explanation(issue_type: str) -> str:
    if issue_type == "h5_safe_mode_bypass":
        return (
            "CVE-2025-9905: Keras Model.load_model silently ignores safe_mode=True when "
            "loading H5/HDF5 files. Lambda layers in H5 models can execute arbitrary Python "
            "code during deserialization with no safe mode protection. This means passing "
            "safe_mode=True provides a false sense of security for H5 format models. "
            "Upgrade to Keras >= 3.11.3 or convert models to .keras format which supports safe_mode."
        )
    return "CVE-2025-9905: H5 format ignores safe_mode=True for Lambda layers. Upgrade to Keras >= 3.11.3."


def get_cve_2024_3660_explanation(issue_type: str) -> str:
    if issue_type == "lambda_code_injection":
        return (
            "CVE-2024-3660: Keras Lambda layers contain arbitrary Python code that executes "
            "during model loading/deserialization. An attacker can craft a malicious model "
            "with Lambda layers that run arbitrary code when the model is loaded. "
            "Remove Lambda layers from untrusted models or upgrade Keras to >= 2.13 "
            "which adds safe_mode protections (though note H5 format safe_mode has its own "
            "issues per CVE-2025-9905)."
        )
    return (
        "CVE-2024-3660: Lambda layers enable arbitrary code injection during model loading. Upgrade to Keras >= 2.13."
    )


def get_cve_2026_126974_explanation() -> str:
    """Explain the llama.cpp GGUF control-vector integer overflow."""
    return (
        "Affected llama.cpp control-vector loaders multiply the embedding width by a layer index parsed "
        "from a GGUF tensor name using signed 32-bit arithmetic. Overflow can cause an out-of-bounds "
        "write and code execution when the file is loaded as a control vector."
    )


CVE_2026_1669_DETAILS = {
    "cve_id": "CVE-2026-1669",
    "cvss": 7.1,  # Google CNA, CVSS 4.0
    "cwe": "CWE-200, CWE-73",
    "description": (
        "HDF5 external storage, virtual datasets, or ExternalLink entries can cause Keras weight loading "
        "to read arbitrary host files into model tensors."
    ),
    "remediation": "Upgrade to Keras >= 3.12.1 or >= 3.13.2 and reject weights using HDF5 external references.",
    "affected_versions": "Keras >= 3.0.0, < 3.12.1 and >= 3.13.0, < 3.13.2",
}


def get_cve_2026_1669_explanation(vulnerability_type: str) -> str:
    """Get specific explanation for CVE-2026-1669 (Keras HDF5 external reference disclosure)."""
    explanations = {
        "hdf5_external_reference": (
            f"CVE-2026-1669 (CVSS {CVE_2026_1669_DETAILS['cvss']}): Keras weight loading can follow HDF5 "
            "ExternalLink entries or external storage segments embedded in an "
            "HDF5 weight file, causing bytes from attacker-chosen host paths "
            "to be read into model tensors during deserialization. A crafted "
            ".h5 or .keras model can therefore disclose local files to the "
            "loaded model. Upgrade to Keras >= 3.12.1 or >= 3.13.2 and reject "
            "weights that use HDF5 external references."
        ),
        "keras_version": (
            "CVE-2026-1669 affects Keras versions >= 3.0.0, < 3.12.1 and >= "
            "3.13.0, < 3.13.2. Fixed releases harden loading against HDF5 "
            "external references in model weights. Update to Keras >= 3.12.1 "
            "or >= 3.13.2 and avoid loading untrusted HDF5 weights."
        ),
    }

    return explanations.get(
        vulnerability_type,
        "CVE-2026-1669: Keras HDF5 weight loading can follow external references "
        "and disclose host file contents. Upgrade to Keras >= 3.12.1 or >= 3.13.2.",
    )
