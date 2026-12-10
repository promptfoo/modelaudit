"""Dispatch the full image's CLI and Python commands without a shell."""

import os
import sys


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] in ("python", "-c", "-m"):
        executable = "/usr/local/bin/python"
        if args[0] == "python":
            args = args[1:]
    else:
        executable = "/usr/local/bin/modelaudit"

    os.execv(executable, [executable, *args])


if __name__ == "__main__":
    main()
