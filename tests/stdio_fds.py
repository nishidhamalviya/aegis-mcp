"""Only pipes, terminals and /dev/null are accepted as stdout/stderr."""
import os, pty, socket, subprocess, sys, tempfile

app = sys.argv[1]
PIPE = subprocess.PIPE

def run(mode, stdout=PIPE, stderr=PIPE, **kw):
    return subprocess.run([app, *mode], stdout=stdout, stderr=stderr, timeout=10, **kw)

def rejected(done, what):
    assert done.returncode == 3, (what, done.returncode)
    assert b"ALLOWED getpid" not in (done.stdout or b""), (what, "workload ran")

def tcp_pair():
    server = socket.create_server(("127.0.0.1", 0))
    ours = socket.create_connection(server.getsockname())
    peer = server.accept()[0]
    server.close()
    return ours, peer

def received(peer):
    peer.settimeout(5)
    data = b""
    while chunk := peer.recv(4096):
        data += chunk
    return data

for mode in ([], ["--best-effort"]):
    for stream in ("stdout", "stderr"):
        # Regular files, including one opened for append: nothing may be written.
        for how in ("wb", "ab"):
            with tempfile.NamedTemporaryFile() as tmp, open(tmp.name, how) as f:
                rejected(run(mode, **{stream: f}), (mode, stream, "file", how))
                assert os.path.getsize(tmp.name) == 0, "wrote to a regular file"
        for name, pair in (("tcp", tcp_pair), ("unix", socket.socketpair)):
            ours, peer = pair()
            rejected(run(mode, **{stream: ours}), (mode, stream, name))
            ours.close()
            assert received(peer) == b"", (mode, stream, name, "bytes sent")
            peer.close()
        for device in ("/dev/zero", "/dev/full"):
            with open(device, "wb") as f:
                rejected(run(mode, **{stream: f}), (mode, stream, device))
        # A pseudo-terminal master is a terminal device but not an allowed one.
        master, slave = pty.openpty()
        rejected(run(mode, **{stream: master}), (mode, stream, "pty master"))
        os.close(master)
        os.close(slave)
        directory = os.open("/tmp", os.O_RDONLY)
        rejected(run(mode, **{stream: directory}), (mode, stream, "directory"))
        os.close(directory)
        number = 1 if stream == "stdout" else 2
        rejected(run(mode, preexec_fn=lambda: os.close(number)), (mode, stream, "closed"))

# A socket on stdin is replaced with /dev/null: nothing is read from or sent to it.
for mode in ([], ["--best-effort"]):
    ours, peer = tcp_pair()
    peer.sendall(b"from-peer")
    done = run(mode, stdin=ours)
    assert done.returncode in (0, 3), done  # 3: strict mode on a host missing a layer
    if mode:
        assert done.returncode == 0 and b"stdin is /dev/null" in done.stdout, done
    assert ours.recv(64) == b"from-peer", "stdin socket was read"
    ours.close()
    assert received(peer) == b"", "bytes sent through stdin"
    peer.close()

# Accepted: pipes and /dev/null.
done = run(["--best-effort"])
assert done.returncode == 0 and b"ALLOWED getpid" in done.stdout, done
done = run(["--best-effort"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
assert done.returncode == 0, done.returncode

# Accepted: a real terminal on both streams.
master, slave = pty.openpty()
child = subprocess.Popen([app, "--best-effort"], stdout=slave, stderr=slave)
os.close(slave)
output = b""
try:
    while chunk := os.read(master, 4096):
        output += chunk
except OSError:  # EIO once the last terminal descriptor closes
    pass
os.close(master)
assert child.wait(timeout=10) == 0 and b"ALLOWED getpid" in output, output

# Inherited descriptors above stderr are closed, including a high number.
ours, peer = tcp_pair()
os.dup2(ours.fileno(), 700)
done = run(["--best-effort"], pass_fds=(ours.fileno(), 700))
ours.close()
os.close(700)
assert done.returncode == 0 and b"[fd] ACTIVE" in done.stdout, done.stdout
assert received(peer) == b""
print("PASS")
