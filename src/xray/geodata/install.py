"""Install the two GeoData files from stdin on Linux."""
import contextlib
import errno
import fcntl
import os
import secrets
import stat
import sys

NAMES = ("geoip.dat", "geosite.dat")
PREV = ".feldjaeger.prev"
DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


def regular(name):
    try:
        attrs = os.lstat(name)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(attrs.st_mode) or attrs.st_nlink != 1 or attrs.st_mode & 0o7000:
        sys.exit(22)
    return attrs


def copy_exact(source, output, size):
    while size:
        block = source.read(min(size, 1024 * 1024))
        if not block:
            sys.exit(21)
        output.write(block)
        size -= len(block)


def prepare(stage, name, source, size, original):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=stage)
    with os.fdopen(fd, "wb") as output:
        copy_exact(source, output, size)
        output.flush()
        if original is None:
            os.fchmod(fd, 0o644)
        else:
            attrs = os.fstat(original)
            os.fchown(fd, attrs.st_uid, attrs.st_gid)
            os.fchmod(fd, stat.S_IMODE(attrs.st_mode))
            # Preserve the access ACL, including absence of an inherited ACL.
            acl = "system.posix_acl_access"
            try:
                value = os.getxattr(original, acl)
            except OSError as error:
                if error.errno not in (errno.ENODATA, errno.ENOTSUP):
                    raise
                if acl in os.listxattr(fd):
                    os.removexattr(fd, acl)
            else:
                os.setxattr(fd, acl, value)
        os.fsync(fd)


def install(stage, sizes):
    phase = 24
    originals = {}
    changed = []
    try:
        for name, size in zip(NAMES, sizes):
            attrs = originals[name] = regular(name)
            if attrs is None:
                prepare(stage, name, sys.stdin.buffer, size, None)
                continue
            regular(name + PREV)
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as old:
                if not os.path.samestat(attrs, os.fstat(fd)):
                    sys.exit(22)
                prepare(stage, name + PREV, old, attrs.st_size, fd)
                prepare(stage, name, sys.stdin.buffer, size, fd)

        # Both rollback copies must be published before either live file changes.
        for name, attrs in originals.items():
            if attrs:
                # Roll back via the private directory, never by reopening a
                # public backup pathname that the service could have swapped.
                os.link(name + PREV, name + ".rollback", src_dir_fd=stage, dst_dir_fd=stage)
                os.replace(name + PREV, name + PREV, src_dir_fd=stage)
        phase = 25
        for name, attrs in originals.items():
            current = regular(name)
            if (current is None) != (attrs is None) or (attrs and (
                not os.path.samestat(attrs, current) or attrs.st_ctime_ns != current.st_ctime_ns
            )):
                raise OSError("GeoData changed during update")
            os.replace(name, name, src_dir_fd=stage)
            changed.append(name)
    except (OSError, SystemExit) as error:
        try:
            for name in reversed(changed):
                if originals[name]:
                    os.replace(name + ".rollback", name, src_dir_fd=stage)
                else:
                    os.unlink(name)
        except OSError:
            sys.exit(26)
        if isinstance(error, SystemExit):
            raise
        sys.exit(23 if isinstance(error, PermissionError) else phase)


def main(directory, sizes):
    if directory not in ("/usr/local/share/xray", "/usr/share/xray"):
        sys.exit(22)
    if len(sizes) != 2 or min(sizes) <= 0 or max(sizes) > 128 * 1024 * 1024:
        sys.exit(21)
    # Pin every component without following symlinks. The service account
    # may own the final directory, so keep staging anchored to a private fd.
    os.chdir("/")
    for part in directory.split("/")[1:]:
        fd = os.open(part, DIR)
        os.fchdir(fd)
        os.close(fd)
    with contextlib.ExitStack() as cleanup:
        lock = os.open(".", DIR)
        cleanup.callback(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        work = ".feldjaeger-" + secrets.token_hex(16)
        os.mkdir(work, 0o700)
        cleanup.callback(os.rmdir, work)
        stage = os.open(work, DIR)
        cleanup.callback(os.close, stage)
        attrs = os.fstat(stage)
        if attrs.st_uid != os.geteuid() or stat.S_IMODE(attrs.st_mode) != 0o700:
            sys.exit(22)
        try:
            install(stage, sizes)
        finally:
            for name in NAMES:
                for suffix in ("", PREV, ".rollback"):
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(name + suffix, dir_fd=stage)


if __name__ == "__main__":
    try:
        sizes = sys.argv[2:]
        if sizes == ["stream"]:
            print("FELDJAEGER_INSTALL_READY", file=sys.stderr, flush=True)
            sizes = sys.stdin.buffer.readline(64).split()
        main(sys.argv[1], list(map(int, sizes)))
    except PermissionError:
        sys.exit(23)
    except OSError:
        sys.exit(27)
