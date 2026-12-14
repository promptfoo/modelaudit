"""Shell command patterns used when assessing links in documentation."""

import re

PRIVILEGE_OPTION_WITH_ARGUMENT = (
    rb"(?:-(?:C|D|g|h|p|R|T|u)|--(?:chdir|chroot|close-from|command-timeout|group|host|other-user|"
    rb"prompt|role|type|user))"
)
PRIVILEGE_OPTION = (
    rb"(?:" + PRIVILEGE_OPTION_WITH_ARGUMENT + rb"(?:=[^\s]+|\s+[^\s]+)|--?[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?)"
)
ENV_OPTION_ARGUMENT = rb"(?:[^\s\"']+|\"[^\"\r\n]{0,4096}\"|'[^'\r\n]{0,4096}')"
ENV_OPTION_WITH_ARGUMENT = rb"(?:-(?:C|u)|--(?:chdir|unset))"
ENV_OPTION_WITHOUT_ARGUMENT = (
    rb"(?:-[0iv]{1,3}|--(?:debug|ignore-environment|list-signal-handling|null)"
    rb"|--(?:block-signal|default-signal|ignore-signal)(?:=[^\s]+)?)"
)
ENV_OPTION = (
    rb"(?:"
    + ENV_OPTION_WITH_ARGUMENT
    + rb"(?:="
    + ENV_OPTION_ARGUMENT
    + rb"|\s+"
    + ENV_OPTION_ARGUMENT
    + rb")|"
    + ENV_OPTION_WITHOUT_ARGUMENT
    + rb")"
)
ENV_ASSIGNMENT = rb"[A-Za-z_][A-Za-z0-9_]{0,127}=(?:[^\s\"']+|\"[^\"\r\n]{0,4096}\"|'[^'\r\n]{0,4096}')"
ENV_SPLIT_STRING_WRAPPER = rb"env(?:\s+" + ENV_OPTION + rb"){0,8}\s+(?:-S|--split-string)(?:=|\s+)[\"']?\s*"
ENV_WRAPPER = (
    rb"(?:(?:" + ENV_SPLIT_STRING_WRAPPER + rb")|(?:env(?:\s+" + ENV_OPTION + rb"){0,8}\s+"
    rb"(?:--\s+)?(?:" + ENV_ASSIGNMENT + rb"\s+){0,16})"
    rb"|(?:(?:" + ENV_ASSIGNMENT + rb"\s+){1,16}))?"
)
PRIVILEGE_WRAPPER = rb"(?:(?:sudo|doas)(?:\s+" + PRIVILEGE_OPTION + rb"){0,8}\s+(?:--\s+)?" + ENV_WRAPPER + rb")?"
SHELL_WRAPPERS = ENV_WRAPPER + PRIVILEGE_WRAPPER
TIMEOUT_OPTION = (
    rb"(?:-(?:k|s)|--(?:kill-after|signal))(?:=[^\s]+|\s+[^\s]+)"
    rb"|--(?:foreground|preserve-status|verbose)"
)
POSIX_LAUNCHER_WRAPPER = (
    rb"(?:(?:"
    rb"(?:command|exec|nohup)(?:\s+--)?\s+"
    rb"|time(?:\s+-[pv]+){0,2}\s+"
    rb"|timeout(?:\s+(?:" + TIMEOUT_OPTION + rb")){0,4}\s+"
    rb"[0-9]+(?:\.[0-9]+)?[smhd]?\s+"
    rb"|nice(?:\s+(?:-n\s+[-+]?[0-9]+|--adjustment(?:=|\s+)[-+]?[0-9]+|[-+][0-9]+))?\s+"
    rb"|setsid(?:\s+--?[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?){0,4}\s+"
    rb")){0,2}"
)
SHELL_OPTION = rb"--?[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?"
SHELL_COMMAND_OPTION = rb"-[A-Za-z]*c[A-Za-z]*"
COMMAND_ARRAY_SEPARATOR = rb"[\"']?\s*,\s*[\"']?"
CMD_OPTION = rb"/[A-Za-z](?::[^\s]+)?"
SHELL_INTERPRETER_WRAPPER = (
    rb"(?:(?:(?:bash|sh|zsh)(?:\s+"
    + SHELL_OPTION
    + rb"){0,8}\s+"
    + SHELL_COMMAND_OPTION
    + rb"|cmd(?:\.exe)?(?:\s+"
    + CMD_OPTION
    + rb"){0,8}\s+/(?:c|k)|eval)\s+[\"']?\s*)?"
)
SHELL_WRAPPED_COMMAND = (
    SHELL_WRAPPERS + POSIX_LAUNCHER_WRAPPER + SHELL_INTERPRETER_WRAPPER + SHELL_WRAPPERS + POSIX_LAUNCHER_WRAPPER
)
SHELL_PROMPT = rb"(?:(?:[$>#]|[A-Za-z0-9._-]+[$#>])\s*)?"
ROOT_PROMPT_NON_SHELL_PREFIX_PATTERN = re.compile(
    rb"^(?:[A-Za-z][A-Za-z0-9 _-]{0,31}\s*:\s+|(?:ADD|CMD|ENTRYPOINT|RUN)\b)"
)
INLINE_CODE_OPEN = rb"(?:`{1,3}\s*)?"
COMMAND_LABEL = rb"(?:[A-Za-z][A-Za-z0-9 _-]{0,31}\s*:\s*)?"
DOCKER_RUN_OPTION = rb"--[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?"
DOCKER_RUN = rb"(?:RUN(?:\s+" + DOCKER_RUN_OPTION + rb"){0,8}\s+)?"
COMMAND_CONTEXT = COMMAND_LABEL + DOCKER_RUN
SHELL_LINE_PREFIX = rb"^\s*(?:(?:[-*+>]|[0-9]{1,9}[.)])\s+){0,8}" + INLINE_CODE_OPEN + SHELL_PROMPT + COMMAND_CONTEXT
COMMAND_PATH_PREFIX = rb"(?:/(?:usr/)?bin/)?(?:(?:busybox|toybox)(?:\.exe)?\s+)?"
DOWNLOADER_COMMAND = COMMAND_PATH_PREFIX + rb"(?:curl|fetch|invoke-restmethod|invoke-webrequest|irm|iwr|wget)(?:\.exe)?"
COMMAND_ARRAY_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + rb"(?:RUN|CMD|ENTRYPOINT|command)\s*(?::|=)?\s*\[\s*[\"']?"
    + DOWNLOADER_COMMAND
    + rb"\b[\"']?\s*,\s*[\"']?"
    + rb"(?:$|--?[A-Za-z]|[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[$\\])",
    re.IGNORECASE,
)
SHELL_COMMAND_ARRAY_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + rb"(?:RUN|CMD|ENTRYPOINT|command)\s*(?::|=)?\s*\[\s*[\"']?"
    + COMMAND_PATH_PREFIX
    + rb"(?:bash|sh|zsh)"
    + COMMAND_ARRAY_SEPARATOR
    + rb"(?:"
    + SHELL_OPTION
    + COMMAND_ARRAY_SEPARATOR
    + rb"){0,8}"
    + SHELL_COMMAND_OPTION
    + COMMAND_ARRAY_SEPARATOR
    + POSIX_LAUNCHER_WRAPPER
    + DOWNLOADER_COMMAND
    + rb"\b\s+",
    re.IGNORECASE,
)
XARGS_DOWNLOADER_PATTERN = re.compile(
    rb"(?:" + SHELL_LINE_PREFIX + rb"|[;&|]\s*)xargs"
    rb"(?:\s+--?[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?){0,8}\s+" + DOWNLOADER_COMMAND + rb"\b",
    re.IGNORECASE,
)
FIND_EXEC_DOWNLOADER_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + SHELL_WRAPPED_COMMAND
    + rb"find\b[^\r\n]{0,4096}?\s+-(?:exec|execdir)\s+"
    + SHELL_WRAPPED_COMMAND
    + DOWNLOADER_COMMAND
    + rb"\b\s+(?:--?[A-Za-z]|[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[$\"'\\])",
    re.IGNORECASE,
)
DOCKER_ADD_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + rb"ADD(?:\s+--[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?){0,8}\s+"
    + rb"(?:$|[A-Za-z][A-Za-z0-9+.-]*://)",
)
DOCKER_ADD_CONTINUATION_PATTERN = re.compile(
    SHELL_LINE_PREFIX + rb"ADD(?:\s+--[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?){0,8}\s+\\$"
)
CERTUTIL_OPTION = rb"-[A-Za-z][A-Za-z0-9_-]*"
CERTUTIL_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + SHELL_WRAPPED_COMMAND
    + COMMAND_PATH_PREFIX
    + rb"certutil(?:\.exe)?"
    + rb"(?:\s+"
    + CERTUTIL_OPTION
    + rb"){0,8}\s+-urlcache"
    + rb"(?:\s+"
    + CERTUTIL_OPTION
    + rb"){0,8}\s+"
    + rb"[\"']?(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})",
    re.IGNORECASE,
)
NETCAT_OPTION_WITH_ARGUMENT = (
    rb"(?:-(?:e|i|p|q|s|w)|--(?:exec|interval|proxy|proxy-type|source|source-port|wait))"
    rb"(?:=[^\s]+|\s+[^\s]+)"
)
NETCAT_OPTION_WITHOUT_ARGUMENT = (
    rb"(?:-[46bCdDhklNnrStUuvz]+|--(?:close|listen|no-shutdown|recv-only|send-only|telnet|udp|verbose|zero))"
)
NETCAT_OPTION = rb"(?:" + NETCAT_OPTION_WITH_ARGUMENT + rb"|" + NETCAT_OPTION_WITHOUT_ARGUMENT + rb")"
NETCAT_ENDPOINT = rb"(?:\[[0-9A-Fa-f:]+\]|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|(?:[0-9]{1,3}\.){3}[0-9]{1,3}|localhost)"
NETWORK_PORT = rb"(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
NETCAT_COMMAND = (
    COMMAND_PATH_PREFIX
    + rb"(?:nc|ncat|netcat)(?:\.exe)?"
    + rb"(?:\s+"
    + NETCAT_OPTION
    + rb"){0,8}\s+"
    + NETCAT_ENDPOINT
    + rb"\s+"
    + NETWORK_PORT
    + rb"\b"
)
NETCAT_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX + SHELL_WRAPPED_COMMAND + NETCAT_COMMAND,
    re.IGNORECASE,
)
GIT_CLONE_OPTION_WITH_ARGUMENT = (
    rb"(?:-(?:b|c|j|o|u)|--(?:branch|config|depth|filter|jobs|origin|reference|reference-if-able|"
    rb"separate-git-dir|shallow-exclude|shallow-since|template|upload-pack))(?:=|\s+)[^\s]{1,4096}"
)
GIT_CLONE_OPTION = (
    rb"(?:" + GIT_CLONE_OPTION_WITH_ARGUMENT + rb"|-[lnqsv]+|--[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]{1,4096})?)"
)
GIT_CLONE_DESTINATION = (
    rb"(?:[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]{1,4096}|(?:[A-Za-z0-9._-]+@)?"
    + NETCAT_ENDPOINT
    + rb":[^\s\"'<>]{1,4096})"
)
NETWORK_COMMAND_LINE_LIMIT = rb"(?=[^\r\n]{1,8192}(?:\r?\n)?$)"
GIT_CLONE_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + NETWORK_COMMAND_LINE_LIMIT
    + SHELL_WRAPPED_COMMAND
    + COMMAND_PATH_PREFIX
    + rb"git(?:\.exe)?\s+clone"
    rb"(?:\s+"
    + GIT_CLONE_OPTION
    + rb"){0,8}\s+(?:--\s+)?"
    + GIT_CLONE_DESTINATION
    + rb"(?:\s+[^\s;&|#]{1,4096})?(?=\s*(?:$|[;&|#]))",
    re.IGNORECASE,
)
SSH_OPTION_WITH_ARGUMENT = rb"-(?:B|b|c|D|E|F|I|i|J|L|l|m|O|o|p|Q|R|S|W|w)(?:=|\s+)?[^\s]{1,4096}"
SSH_OPTION_WITHOUT_ARGUMENT = rb"-[46AaCfGgKkMNnqsTtVvXxYy]+"
SSH_OPTION = rb"(?:" + SSH_OPTION_WITH_ARGUMENT + rb"|" + SSH_OPTION_WITHOUT_ARGUMENT + rb")"
SSH_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX
    + SHELL_WRAPPED_COMMAND
    + COMMAND_PATH_PREFIX
    + rb"ssh(?:\.exe)?(?:\s+"
    + SSH_OPTION
    + rb"){0,8}\s+(?:[A-Za-z0-9._-]+@)?"
    + NETCAT_ENDPOINT
    + rb"(?=\s*(?:$|[;&|<>#]))",
    re.IGNORECASE,
)
DOCKER_PULL_OPTION_WITH_ARGUMENT = rb"--(?:disable-content-trust|platform)(?:=|\s+)[^\s]{1,4096}"
DOCKER_PULL_OPTION = (
    rb"(?:" + DOCKER_PULL_OPTION_WITH_ARGUMENT + rb"|-[aq]+|--[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]{1,4096})?)"
)
DOCKER_PULL_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX + SHELL_WRAPPED_COMMAND + rb"docker(?:\.exe)?\s+(?:image\s+)?pull"
    rb"(?:\s+" + DOCKER_PULL_OPTION + rb"){0,8}\s+"
    rb"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?::" + NETWORK_PORT + rb")?/[^\s\"'<>]{1,4096}"
    rb"(?=\s*(?:$|[;&|#]))",
    re.IGNORECASE,
)
INLINE_NETCAT_COMMAND_PATTERN = re.compile(
    rb"(?:^|[;&|]\s*)" + INLINE_CODE_OPEN + SHELL_PROMPT + COMMAND_CONTEXT + SHELL_WRAPPED_COMMAND + NETCAT_COMMAND,
    re.IGNORECASE,
)
POWERSHELL_OPTION_WITH_ARGUMENT = (
    rb"-(?:configurationname|executionpolicy|inputformat|outputformat|settingsfile|windowstyle|workingdirectory)"
    rb"(?:=[^\s]+|\s+[^\s]+)"
)
POWERSHELL_OPTION_WITHOUT_ARGUMENT = rb"-(?:login|mta|nologo|noexit|noninteractive|noprofile|sta)"
POWERSHELL_COMMAND = (
    rb"(?:powershell(?:\.exe)?|pwsh)\b"
    + rb"(?:\s+(?:"
    + POWERSHELL_OPTION_WITH_ARGUMENT
    + rb"|"
    + POWERSHELL_OPTION_WITHOUT_ARGUMENT
    + rb")){0,8}(?:\s+-(?:c|command|e|enc|encodedcommand)\b|\s+"
    + DOWNLOADER_COMMAND
    + rb"\b\s+)"
)
POWERSHELL_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX + SHELL_WRAPPED_COMMAND + POWERSHELL_COMMAND,
    re.IGNORECASE,
)
INLINE_POWERSHELL_COMMAND_PATTERN = re.compile(
    rb"(?:^|[;&|]\s*)" + INLINE_CODE_OPEN + SHELL_PROMPT + COMMAND_CONTEXT + SHELL_WRAPPED_COMMAND + POWERSHELL_COMMAND,
    re.IGNORECASE,
)
SHELL_COMMAND_PATTERN = re.compile(
    SHELL_LINE_PREFIX + SHELL_WRAPPED_COMMAND + rb"(?:(?:\$\(|`)\s*)?"
    rb"(?:" + DOWNLOADER_COMMAND + rb"\b\s+"
    rb"(?:--?[A-Za-z]|[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[$\"'\\])"
    rb")",
    re.IGNORECASE,
)
INLINE_SHELL_COMMAND_PATTERN = re.compile(
    rb"(?:^|[;&|]\s*)"
    + INLINE_CODE_OPEN
    + SHELL_PROMPT
    + COMMAND_CONTEXT
    + SHELL_WRAPPED_COMMAND
    + rb"(?:(?:\$\(|`)\s*)?(?:"
    + DOWNLOADER_COMMAND
    + rb"\b\s+"
    rb"(?:--?[A-Za-z]|[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[$\"'\\]|$)"
    rb")",
    re.IGNORECASE,
)
SHELL_SUBSTITUTION_PATTERN = re.compile(
    rb"(?:\$\(|`)\s*" + SHELL_WRAPPED_COMMAND + DOWNLOADER_COMMAND + rb"\b\s+"
    rb"(?:--?[A-Za-z]|[A-Za-z][A-Za-z0-9+.-]*://|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}|[$\"'\\]|$)",
    re.IGNORECASE,
)
PIP_OPTION_WITH_ARGUMENT = (
    rb"--(?:cache-dir|cert|client-cert|exists-action|keyring-provider|log|proxy|python|retries|"
    rb"resume-retries|root-user-action|timeout|trusted-host|use-deprecated|use-feature)"
)
PIP_OPTION_WITHOUT_ARGUMENT = (
    rb"(?:-[vq]{1,3}|--(?:debug|disable-pip-version-check|isolated|no-cache-dir|no-color|no-input|"
    rb"no-python-version-warning|quiet|require-virtualenv|verbose))"
)
PIP_OPTION = (
    rb"(?:"
    + PIP_OPTION_WITH_ARGUMENT
    + rb"(?:="
    + ENV_OPTION_ARGUMENT
    + rb"|\s+"
    + ENV_OPTION_ARGUMENT
    + rb")|"
    + PIP_OPTION_WITHOUT_ARGUMENT
    + rb")"
)
PYTHON_OPTION_WITH_ARGUMENT = rb"(?:-[WX](?:=|\s+)?|--check-hash-based-pycs(?:=|\s+))" + ENV_OPTION_ARGUMENT
PYTHON_OPTION_WITHOUT_ARGUMENT = rb"(?:-[BbEhiIOPqRsSuvVx]+|--(?:help|version))"
PYTHON_OPTION = rb"(?:" + PYTHON_OPTION_WITH_ARGUMENT + rb"|" + PYTHON_OPTION_WITHOUT_ARGUMENT + rb")"
PYTHON_LAUNCHER = rb"(?:python(?:[0-9.]+)?|py(?:\s+-[0-9.]+)?)"
JS_OPTION_WITH_ARGUMENT = rb"--(?:cache|cafile|https-proxy|prefix|proxy|registry|userconfig)"
JS_OPTION = (
    rb"(?:"
    + JS_OPTION_WITH_ARGUMENT
    + rb"(?:="
    + ENV_OPTION_ARGUMENT
    + rb"|\s+"
    + ENV_OPTION_ARGUMENT
    + rb")|--?[A-Za-z][A-Za-z0-9_-]*(?:=[^\s]+)?)"
)
PIP_INSTALL_COMMAND = (
    rb"(?:" + PYTHON_LAUNCHER + rb"(?:\s+" + PYTHON_OPTION + rb"){0,8}\s+-m\s+)?pip(?:[0-9.]+)?"
    rb"(?:\s+" + PIP_OPTION + rb"){0,8}\s+install"
)
PACKAGE_INSTALL_COMMAND = (
    rb"(?:" + PIP_INSTALL_COMMAND + rb"|pipx\s+install"
    rb"|uv\s+(?:pip\s+install|add)"
    rb"|(?:conda|mamba|micromamba)\s+install"
    rb"|poetry\s+add"
    rb"|(?:npm|pnpm|bun)(?:\s+" + JS_OPTION + rb"){0,8}\s+"
    rb"(?:install|add|i|in|ins|inst|insta|instal|isnt|isnta|isntal|isntall)"
    rb"|yarn\s+add"
    rb"|cargo\s+install"
    rb"|gem\s+install"
    rb"|go\s+install"
    rb")\b"
)
PACKAGE_INSTALL_PATTERN = re.compile(
    SHELL_LINE_PREFIX + SHELL_WRAPPED_COMMAND + PACKAGE_INSTALL_COMMAND,
    re.IGNORECASE,
)
DIRECT_PACKAGE_INSTALL_PATTERN = re.compile(
    SHELL_LINE_PREFIX + PIP_INSTALL_COMMAND + rb"\b",
    re.IGNORECASE,
)
PACKAGE_VERSION_ARGUMENT_PATTERN = re.compile(
    rb"\s+[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[A-Za-z0-9._,-]+\])?"
    rb"==(?P<version>[0-9]{1,3}(?:\.[0-9]{1,3}){3})\s*$"
)
PACKAGE_INSTALL_PROSE_TAIL_PATTERN = re.compile(
    rb"(?:\b(?:is|are|was|were)\s+(?:covered|described|documented|explained)\s+(?:at|in|on)"
    rb"|\b(?:docs?|documentation|guide|reference)\s+(?:at|in|on))\s*$",
    re.IGNORECASE,
)
