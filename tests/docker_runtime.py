"""Run inside the final images via stdin. No test runner or shell is required."""

import bz2
import curses
import importlib.util
import lzma
import os
import pwd
import readline
import shutil
import sqlite3
import ssl
import sys
import tempfile
import uuid
from pathlib import Path
from zoneinfo import ZoneInfo

import filelock


def check_runtime(variant: str) -> None:
    assert os.getuid() == 10001
    assert pwd.getpwuid(os.getuid()).pw_name == "appuser"
    assert Path.cwd() == Path("/app")
    assert all(Path(path).is_symlink() for path in ("/bin", "/lib", "/sbin"))
    assert not os.path.lexists("/bin/sh")
    assert not os.path.lexists("/bin/bash")
    if variant == "full":
        assert Path("/data").stat().st_uid == os.getuid()

    for name in ("pip", "ensurepip"):
        assert importlib.util.find_spec(name) is None
    for command in ("bash", "sh", "apt", "apt-get", "dpkg", "perl", "login", "passwd", "mount", "nsenter", "infocmp"):
        assert shutil.which(command) is None, command

    # Keep the OS inventory usable by scanners even without dpkg itself.
    records = Path("/var/lib/dpkg/status").read_text().strip().split("\n\n")
    packages = {record.splitlines()[0].removeprefix("Package: ") for record in records}
    assert {"base-files", "libc6", "libsqlite3-0", "ca-certificates", "libuuid1"} <= packages
    assert packages.isdisjoint({"bash", "apt", "dpkg", "perl-base", "login", "mount", "libmount1", "util-linux"})
    assert Path("/etc/os-release").is_file()
    assert ssl.create_default_context().get_ca_certs()
    assert ZoneInfo("Europe/Paris").key == "Europe/Paris"
    assert uuid.uuid4().version == 4
    assert readline.get_current_history_length() >= 0
    curses.setupterm("xterm", 1)
    for codec in (bz2, lzma):
        assert codec.decompress(codec.compress(b"model")) == b"model"

    with tempfile.TemporaryDirectory(dir="/tmp") as directory:
        # The host's Python 3.10 type-check job uses filelock 3. All images require the SQLite lock API.
        assert hasattr(filelock, "ReadWriteLock")
        lock = filelock.ReadWriteLock(os.path.join(directory, "model.lock"))
        with lock.write_lock(timeout=5), sqlite3.connect(":memory:") as db:
            db.execute("CREATE VIRTUAL TABLE models USING fts5(name)")


if __name__ == "__main__":
    check_runtime(sys.argv[1])
