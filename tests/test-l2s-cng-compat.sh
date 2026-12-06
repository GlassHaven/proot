#!/bin/sh
set -e
# Interoperability between chroot-ng's 1-hop store scheme (<rootfs>/.l2s/.l2s.<ino>
# + .l2s.<ino>.<CCCC> marker) and PRoot's --link2symlink with PROOT_L2S_DIR=/.l2s,
# including Android's /data/user/0 -> /data/data symlinked rootfs prefix (#929).
#
# Reproduces both Ubuntu 26.04 (Resolute) post-`apt upgrade` failure modes:
#  1. Host-absolute /.l2s/ symlink targets written via an un-canonicalized rootfs
#     prefix (/data/user/0/... vs realpath /data/data/...) failing with ENOENT.
#  2. Executing a 2-hop symlink (/usr/bin/readlink -> ../lib/cargo/bin/coreutils/readlink
#     -> <rootfs>/.l2s/.l2s.<ino>) reporting /.l2s/.l2s.<ino> in /proc/self/exe instead
#     of /usr/lib/cargo/bin/coreutils/readlink (which trips rust-coreutils 0.10.0's
#     utility-name security check).

BB=$(command -v busybox) || exit 125
[ -n "$PROOT" ] || exit 125
command -v mktemp > /dev/null || exit 125
$BB --help > /dev/null 2>&1 || exit 125
if command -v ldd > /dev/null 2>&1; then
    if ldd "$BB" > /dev/null 2>&1; then
        exit 125
    fi
fi

TMP=$(mktemp -d) || exit 125
trap 'rm -rf "$TMP"' EXIT

# Mirror Android's /data/user/0 -> /data/data symlinked app-data layout.
mkdir -p "$TMP/data_data/rootfs/bin" \
         "$TMP/data_data/rootfs/usr/bin" \
         "$TMP/data_data/rootfs/usr/lib/cargo/bin/coreutils" \
         "$TMP/data_data/rootfs/root" \
         "$TMP/data_data/rootfs/.l2s"
ln -s "$TMP/data_data" "$TMP/data_user_0"

ROOT_REAL="$TMP/data_data/rootfs"
ROOT_ALIAS="$TMP/data_user_0/rootfs"

cp "$BB" "$ROOT_REAL/bin/busybox"
ln -s busybox "$ROOT_REAL/bin/sh"

# Seed a chroot-ng 1-hop hardlink group (.l2s.99999 + .l2s.99999.0002 marker)
# whose member symlinks use the un-canonicalized alias prefix ($ROOT_ALIAS/...).
cp "$BB" "$ROOT_REAL/.l2s/.l2s.99999"
chmod 0755 "$ROOT_REAL/.l2s/.l2s.99999"
: > "$ROOT_REAL/.l2s/.l2s.99999.0002"

ln -s "$ROOT_ALIAS/.l2s/.l2s.99999" "$ROOT_REAL/usr/bin/coreutils"
ln -s "$ROOT_ALIAS/.l2s/.l2s.99999" "$ROOT_REAL/usr/lib/cargo/bin/coreutils/readlink"
ln -s "../lib/cargo/bin/coreutils/readlink" "$ROOT_REAL/usr/bin/readlink"

# Also seed a PRoot 2-hop chain whose member was healed to $ROOT_ALIAS/.l2s/...
echo "proot-healed-payload" > "$ROOT_REAL/.l2s/.l2s.status0001.0002"
ln -s "$ROOT_ALIAS/.l2s/.l2s.status0001.0002" "$ROOT_REAL/.l2s/.l2s.status0001"
ln -s "$ROOT_ALIAS/.l2s/.l2s.status0001" "$ROOT_REAL/root/status"
ln -s "$ROOT_ALIAS/.l2s/.l2s.status0001" "$ROOT_REAL/root/status-old"

run() {
    env PROOT_L2S_FORCE=1 PROOT_L2S_DIR=/.l2s \
        ${PROOT} --link2symlink -b /proc -r "$ROOT_ALIAS" -w /root /bin/sh -e -c "$1"
}

# 1. Host-alias PRoot 2-hop chain opens and stats cleanly under $ROOT_ALIAS.
run 'test "$(/bin/busybox cat /root/status)" = "proot-healed-payload"
     test "$(/bin/busybox stat -c %h /root/status)" = 2'

# 2. Executing 2-hop /usr/bin/readlink reports the faked hardlink path
#    (/usr/lib/cargo/bin/coreutils/readlink) in /proc/self/exe, not /.l2s/.l2s.99999.
EXE=$(run '/usr/bin/readlink /proc/self/exe')
if [ "$EXE" != "/usr/lib/cargo/bin/coreutils/readlink" ]; then
    echo "unexpected /proc/self/exe: got '$EXE', want '/usr/lib/cargo/bin/coreutils/readlink'"
    exit 1
fi

# 3. stat / lstat report regular file and st_nlink = 2 on chroot-ng group members.
run 'test "$(/bin/busybox stat -c %F:%h /usr/lib/cargo/bin/coreutils/readlink)" = "regular file:2"
     test "$(/bin/busybox stat -c %F:%h /usr/bin/coreutils)" = "regular file:2"'

# 4. Adding a third hardlink under PRoot increments the chroot-ng marker to .0003.
run '/bin/busybox ln /usr/lib/cargo/bin/coreutils/readlink /usr/lib/cargo/bin/coreutils/ls
     test "$(/bin/busybox stat -c %h /usr/bin/coreutils)" = 3'
[ -f "$ROOT_REAL/.l2s/.l2s.99999.0003" ] || { echo "expected .0003 marker"; ls -la "$ROOT_REAL/.l2s"; exit 1; }

# 5. Unlinking members decrements the marker and removes data + marker on last drop.
run '/bin/busybox rm /usr/lib/cargo/bin/coreutils/ls /usr/lib/cargo/bin/coreutils/readlink
     test "$(/bin/busybox stat -c %h /usr/bin/coreutils)" = 1'
[ -f "$ROOT_REAL/.l2s/.l2s.99999.0001" ] || { echo "expected .0001 marker"; ls -la "$ROOT_REAL/.l2s"; exit 1; }

run '/bin/busybox rm /usr/bin/coreutils'
if [ -e "$ROOT_REAL/.l2s/.l2s.99999" ] || [ -e "$ROOT_REAL/.l2s/.l2s.99999.0001" ]; then
    echo "chroot-ng backing/marker leaked after last unlink:"
    ls -la "$ROOT_REAL/.l2s"
    exit 1
fi

exit 0
