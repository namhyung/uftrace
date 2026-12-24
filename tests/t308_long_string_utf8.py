#!/usr/bin/env python3

import subprocess as sp

from runtest import TestBase

FILE='script.py'

script = """
def uftrace_entry(ctx):
  if "args" in ctx:
    print(ctx["args"][0].encode("utf-8"))

def uftrace_exit(ctx):
  pass
"""

# 3-byte UTF-8 characters, the length limit is inside of the 32nd one
class TestCase(TestBase):
    def __init__(self):
        TestBase.__init__(self, 'hello', "b'" + "\\xe2\\x82\\xac" * 31 + "...'")

    def prerun(self, timeout):
        script_cmd = '%s script' % (TestBase.uftrace_cmd)
        p = sp.Popen(script_cmd.split(), stdout=sp.PIPE, stderr=sp.PIPE)
        if p.communicate()[1].decode(errors='ignore').startswith('WARN:'):
            return TestBase.TEST_SKIP

        f = open(FILE, 'w')
        f.write(script)
        f.close()

        self.subcmd = 'record'
        self.option = '-A printf@arg2/s'
        self.exearg += ' ' + b'\xe2\x82\xac'.decode('utf-8') * 40
        record_cmd = self.runcmd()

        self.pr_debug("prerun command: " + record_cmd)
        sp.call(record_cmd.split(), stdout=sp.PIPE)
        return TestBase.TEST_SUCCESS

    def setup(self):
        self.subcmd = 'script'
        self.option = '-S ' + FILE
        self.exearg = ''

    def sort(self, output):
        return output.strip()
