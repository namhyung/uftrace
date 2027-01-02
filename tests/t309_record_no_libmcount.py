#!/usr/bin/env python3

import os
import signal
import subprocess as sp

from runtest import TestBase

class TestCase(TestBase):
    def __init__(self):
        TestBase.__init__(self, 'hello', 'Hello world')

    def record(self, option, timeout):
        # --force is needed for binaries built with -fpatchable-function-entry
        cmd = '%s record --no-pager --no-event --force --libmcount-path=broken %s t-%s' % \
              (TestBase.uftrace_cmd, option, self.name)
        self.pr_debug('test command: ' + cmd)

        # uftrace has the output open, so it waits for uftrace to finish even if
        # it runs as a child of the target with --keep-pid.
        p = sp.Popen(cmd.split(), stdout=sp.PIPE, stderr=sp.STDOUT, start_new_session=True)
        try:
            out = p.communicate(timeout=timeout)[0].decode(errors='ignore')
        except sp.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL)
            p.communicate()
            return TestBase.TEST_TIME_OUT
        self.pr_debug(out)

        # the target should run normally without libmcount
        if self.result not in out:
            return TestBase.TEST_DIFF_RESULT
        return TestBase.TEST_SUCCESS

    def run(self, name, cflags, diff, timeout):
        # the dynamic linker ignores invalid libraries in LD_PRELOAD
        os.makedirs('broken', exist_ok=True)
        for suffix in ['', '-fast', '-single', '-fast-single']:
            open('broken/libmcount%s.so' % suffix, 'w').close()

        # uftrace should stop when the target is gone without loading libmcount
        for option in ['', '--keep-pid']:
            ret = self.record(option, timeout)
            if ret != TestBase.TEST_SUCCESS:
                return ret, '%s: failed with "%s"\n' % (name, option)
        return TestBase.TEST_SUCCESS, ''
