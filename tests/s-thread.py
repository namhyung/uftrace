#!/usr/bin/env python3
import os
import threading

def bar():
    return os.getpid()

def foo():
    return bar()

def worker():
    foo()

t1 = threading.Thread(target=worker)
t2 = threading.Thread(target=worker)
t1.start()
t2.start()
t1.join()
t2.join()
