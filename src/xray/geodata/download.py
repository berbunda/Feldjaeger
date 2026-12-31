"""Run as the SSH user. Only the installer may need elevated permissions."""
import shutil
import subprocess
import sys
import tempfile

installer, directory, mode, *urls = sys.argv[1:]
command = ["/usr/bin/python3", "-I", "-c", installer, directory]


def download(data):
    if not shutil.which("curl"):
        return None
    sizes = []
    for url in urls:
        start = data.tell()
        result = subprocess.run(
            ["curl", "-q", "--proto", "=https", "-fsSL", "--max-filesize", "134217728", "--", url],
            stdout=data, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
        )
        if result.returncode:
            return None
        size = data.tell() - start
        if not 0 < size <= 128 * 1024 * 1024:
            return []
        sizes.append(str(size))

    # Pass an open, anonymous file, never a user-controlled pathname to root.
    data.seek(0)
    return sizes


def elevated():
    # A cached credential or NOPASSWD skips the prompt. Never put a password
    # in the data stream unless sudo itself has requested it.
    prompt = b"FELDJAEGER_SUDO_PASSWORD"
    args = ["/usr/bin/sudo", "-S", "-p", prompt.decode() + "\n", "--", *command, "stream"]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        supplied = False
        for line in child.stderr:
            if line.rstrip().endswith(prompt):
                if mode != "password" or supplied:
                    child.stdin.close()
                    return 29 if supplied else 28
                password = sys.stdin.buffer.readline(4097)
                if not password.endswith(b"\n") or len(password) > 4096:
                    child.stdin.close()
                    return 29
                child.stdin.write(password)
                child.stdin.flush()
                del password
                supplied = True
            elif line.rstrip().endswith(b"FELDJAEGER_INSTALL_READY"):
                # Only the authenticated installer can signal readiness.
                with tempfile.TemporaryFile(dir="/tmp") as data:
                    sizes = download(data)
                    if not sizes:
                        child.stdin.close()
                        return 20 if sizes is None else 21
                    try:
                        child.stdin.write((" ".join(sizes) + "\n").encode())
                        shutil.copyfileobj(data, child.stdin)
                        child.stdin.close()
                    except BrokenPipeError:
                        # The installer can reject the directory before it
                        # reads all data. Keep its precise failure status.
                        return child.wait() or 21
                break
        return child.wait()


if mode == "direct":
    with tempfile.TemporaryFile(dir="/tmp") as data:
        sizes = download(data)
        if not sizes:
            sys.exit(20 if sizes is None else 21)
        sys.exit(subprocess.run(command + sizes, stdin=data, stderr=subprocess.DEVNULL).returncode)
try:
    sys.exit(elevated())
except FileNotFoundError:
    sys.exit(30)
