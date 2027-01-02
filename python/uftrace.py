import os
import sys
import threading

sys.argv = sys.argv[1:len(sys.argv)]

filename = sys.argv[0]
if os.path.exists(filename) or filename[0] == '/':
    os.environ["UFTRACE_PYMAIN"] = filename
    if filename[0] == '/':
        pathname = filename
    else:
        pathname = os.getcwd() + '/' + filename
else:
    for dir in os.environ["PATH"].split(":"):
        pathname = dir + '/' + filename
        try:
            f = open(pathname)
            sys.argv[0] = pathname
            os.environ["UFTRACE_PYMAIN"] = pathname
            f.close()
            break
        except OSError:
            continue

# UFTRACE_PYMAIN must be set before importing uftrace_python
import uftrace_python

new_globals = {
    "__name__": "__main__",
    "__file__": pathname,
    "__package__": None,
    "__cached__": None,
    "__builtins__": __builtins__,
}
sys.path.insert(0, os.path.dirname(pathname))

with open(sys.argv[0], "rb") as f:
    code = compile(f.read(), pathname, "exec")

threading.setprofile(uftrace_python.thread_init)
uftrace_python.hook_thread()
try:
    uftrace_python.run(code, new_globals)
finally:
    uftrace_python.unhook_thread()
    threading.setprofile(None)
