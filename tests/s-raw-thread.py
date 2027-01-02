#!/usr/bin/env python3
import _thread
import os

def bar():
    return os.getpid()

def foo():
    return bar()

def worker(done):
    foo()
    done.release()

locks = []
for _ in range(2):
    lk = _thread.allocate_lock()
    lk.acquire()
    locks.append(lk)
    _thread.start_new_thread(worker, (lk,))

for lk in locks:
    lk.acquire()
