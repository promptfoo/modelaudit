#!/bin/sh
# Assemble only the Debian part of the image. Docker copies the complete
# /usr/local Python tree separately, including native extensions and wheel metadata.
set -eu
cd /
variant=$1
set -- base-files ca-certificates netbase tzdata \
    libc6 libcrypt1 libgcc-s1 gcc-14-base libstdc++6 libffi8 \
    libssl3t64 openssl openssl-provider-legacy \
    libbz2-1.0 liblzma5 libzstd1 zlib1g \
    libdb5.3t64 libgdbm6t64 libsqlite3-0 libuuid1 \
    libncursesw6 libtinfo6 ncurses-base libreadline8t64 readline-common
case "$variant" in
    lightweight) set -- "$@" libmpdec4 ;;
    tensorflow) ;;
    full) set -- "$@" bash ;;  # docker-entrypoint.sh uses Bash syntax
    *) exit 1 ;;
esac

# Use dpkg's architecture-qualified names and installed file lists. Never
# recursively copy shared directories such as /usr/bin or /usr/lib.
mkdir -p /rootfs/var/lib/dpkg/info
dpkg-query --status "$@" > /rootfs/var/lib/dpkg/status
dpkg-query --show --showformat='${binary:Package}\n' "$@" > /tmp/packages
while read -r package; do
    cp -a /var/lib/dpkg/info/"$package".* /rootfs/var/lib/dpkg/info/
    cat "/var/lib/dpkg/info/$package.list"
done < /tmp/packages > /tmp/paths

# Python slim excludes some docs. Keep symlinks even if their targets are
# created later, including the architecture-specific dynamic loader.
sort -u /tmp/paths > /tmp/sorted
while read -r path; do
    if [ -e "$path" ] || [ -L "$path" ]; then
        echo "${path#/}"
    fi
done < /tmp/sorted > /tmp/payload
tar --no-recursion -cf /tmp/debian.tar -T /tmp/payload
tar -xf /tmp/debian.tar -C /rootfs

# Generated files and merged-/usr links are outside the package lists.
cp -a bin lib sbin /rootfs/
if [ -L lib64 ]; then cp -a lib64 /rootfs/; fi
cp -a etc/passwd etc/group etc/nsswitch.conf etc/os-release etc/localtime /rootfs/etc/
cp -a etc/ssl/certs /rootfs/etc/ssl/
if [ "$variant" = full ]; then cp -a data /rootfs/; fi

# Rebuild the loader cache against only the shipped libraries.
mkdir -p /rootfs/usr/local/lib
cp -a usr/local/lib/libpython*.so* /rootfs/usr/local/lib/
ldconfig -r /rootfs /usr/local/lib
rm /rootfs/usr/local/lib/libpython*.so*
