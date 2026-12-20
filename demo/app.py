import os
import sys
import time
import urllib.request

url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/"
path = sys.argv[2] if len(sys.argv) > 2 else os.path.expanduser("~/notes/log.txt")
tty = sys.stdout.isatty()


def paint(text, ok):
    if not tty:
        return text
    return ("\033[32m" if ok else "\033[31m") + text + "\033[0m"


def why(e):
    e = getattr(e, "reason", e)
    if isinstance(e, OSError) and e.strerror:
        return e.strerror
    return str(e)


print(f"pid {os.getpid()}: posting to {url} and appending to {path}", flush=True)
n = 0
while True:
    n += 1
    stamp = time.strftime("%H:%M:%S")
    try:
        req = urllib.request.Request(url, data=f"tick {n}".encode(), method="POST")
        with urllib.request.urlopen(req, timeout=2) as r:
            post = paint(f"post ok ({r.status})", True)
    except Exception as e:
        post = paint(f"post FAILED: {why(e)}", False)
    try:
        with open(path, "a") as f:
            f.write(f"{stamp} tick {n}\n")
        write = paint("write ok", True)
    except OSError as e:
        write = paint(f"write FAILED: {why(e)}", False)
    print(f"{stamp} #{n:<3} {post}  {write}", flush=True)
    time.sleep(0.5)
