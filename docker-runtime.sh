#!/bin/sh
# Assemble only the Debian part of the image. Docker copies the complete
# /usr/local Python tree separately, including native extensions and wheel metadata.
set -eu
cd /
variant=$1
set -- base-files ca-certificates netbase tzdata \
    libc-bin libc6 libcrypt1 libgcc-s1 gcc-14-base libstdc++6 libffi8 \
    libssl3t64 openssl openssl-provider-legacy \
    libbz2-1.0 liblzma5 libzstd1 zlib1g \
    libdb5.3t64 libgdbm6t64 libsqlite3-0 libuuid1 \
    libncursesw6 libtinfo6 ncurses-base libreadline8t64 readline-common
case "$variant" in
    lightweight) set -- "$@" libmpdec4 ;;
    tensorflow|full) ;;
    *) exit 1 ;;
esac

# Use dpkg's architecture-qualified names and installed file lists. Never
# recursively copy shared directories such as /usr/bin or /usr/lib.
mkdir -p /rootfs/var/lib/dpkg/info
dpkg-query --status "$@" > /rootfs/var/lib/dpkg/status
dpkg-query --show --showformat='${binary:Package}\n' "$@" > /tmp/packages
while read -r package; do
    if [ "$package" = libc-bin ]; then
        # LANG=C.UTF-8 needs locale data from libc-bin, but none of its tools.
        grep -E '^(/usr/lib/locale/C[.]utf8(/|$)|/usr/share/doc/libc-bin/copyright$)' \
            /var/lib/dpkg/info/libc-bin.list > /rootfs/var/lib/dpkg/info/libc-bin.list
    else
        cp -a /var/lib/dpkg/info/"$package".* /rootfs/var/lib/dpkg/info/
    fi
    cat "/rootfs/var/lib/dpkg/info/$package.list"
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
for link in bin lib sbin; do
    test -L "$link"
    cp -P "$link" /rootfs/
done
if [ -L lib64 ]; then cp -P lib64 /rootfs/; fi
cp -P etc/passwd etc/group etc/nsswitch.conf etc/os-release etc/localtime /rootfs/etc/
# Only generated CA links and the trust bundle belong outside the dpkg lists.
mkdir -p /rootfs/etc/ssl/certs
cp etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/
find etc/ssl/certs -type l -printf '%p\n' > /tmp/ca-links
find etc/ssl/certs -type l -exec cp -P -t /rootfs/etc/ssl/certs/ {} +
if [ "$variant" = full ]; then
    mkdir /rootfs/data
    chown --reference=data /rootfs/data
fi

# Rebuild the loader cache against only the shipped libraries.
mkdir -p /rootfs/usr/local/lib
cp -a usr/local/lib/libpython*.so* /rootfs/usr/local/lib/
ldconfig -r /rootfs /usr/local/lib
rm /rootfs/usr/local/lib/libpython*.so*

# Verify both the package database and the files that will actually ship.
printf '%s\n' "$@" | sort > /tmp/expected
dpkg-query --admindir=/rootfs/var/lib/dpkg -W -f='${Package}\n' > /tmp/installed
sort /tmp/installed > /tmp/actual
diff -u /tmp/expected /tmp/actual
cat /tmp/payload /tmp/ca-links > /tmp/allowed
printf '%s\n' bin lib lib64 sbin etc/passwd etc/group etc/nsswitch.conf etc/os-release \
    etc/localtime etc/ssl/certs/ca-certificates.crt etc/ld.so.cache var/cache/ldconfig/aux-cache >> /tmp/allowed
sort -u /tmp/allowed -o /tmp/allowed
find /rootfs -path /rootfs/var/lib/dpkg -prune -o ! -type d -printf '%P\n' > /tmp/files
sort /tmp/files -o /tmp/files
comm -23 /tmp/files /tmp/allowed > /tmp/unexpected
if [ -s /tmp/unexpected ]; then
    echo "Unexpected Debian files" >&2
    cat /tmp/unexpected >&2
    exit 1
fi
