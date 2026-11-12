if [ -z "$(which mcookie)" ] || [ -z "$(which readlink)" ] || [ -z "$(which ln)" ]; then
    exit 125;
fi

# This test asserts link2symlink's /proc/<PID>/fd/<FD> rewrite, which only
# runs when link2symlink emulates hard links.  The fork serves hard links
# natively where the host allows it, so force the emulation to exercise the
# path under test (same convention as test-l2s-*.sh).
export PROOT_L2S_FORCE=1

# link2symlink remembers the name a tracee used at open(2) time, keyed by
# the descriptor number open(2) returned.  Shells open a redirected file
# on a high descriptor then dup2(2) it onto the requested one, and other
# processes read "/proc/<PID>/fd/<FD>" under the final number, so the
# lookup used to miss and the real "/.l2s/.l2s.<name>0001.0002" path was
# reported instead of the name the file was opened through.

DIR=${TMPDIR:?}/$(mcookie).l2s
mkdir "${DIR}"
echo content > "${DIR}/original"

# Descriptor 9 was opened by the shell on another number, and is read by
# a child process (same pid as opener, different fd -> rank 1).
RESULT=$(${PROOT} -l -b /proc sh -c "ln ${DIR}/original ${DIR}/link && exec 9< ${DIR}/link && sh -c 'readlink /proc/\$PPID/fd/9'")

# The redirection of a background process, read by its parent.
RESULT2=$(${PROOT} -l -b /proc sh -c "sleep 3 < ${DIR}/link & sleep 1; readlink /proc/\$!/fd/0; kill \$!")

# Descriptor 9 was opened by the parent shell on another number and
# inherited across fork into a child reading its own /proc/self/fd/9
# (different pid and different fd from opener -> rank 3).
RESULT3=$(${PROOT} -l -b /proc sh -c "exec 9< ${DIR}/link && sh -c 'readlink /proc/self/fd/9'")

rm -rf "${DIR}"

if [ "${RESULT}" != "${DIR}/link" ] || [ "${RESULT2}" != "${DIR}/link" ] || [ "${RESULT3}" != "${DIR}/link" ]; then
    exit 1
fi

exit 0
