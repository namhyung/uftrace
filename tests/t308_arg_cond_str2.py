#!/usr/bin/env python3

from runtest import TestBase

class TestCase(TestBase):
    def __init__(self):
        TestBase.__init__(self, 'exp-str', """
# DURATION     TID      FUNCTION
   0.518 us [  88830] | str_cat("hello", " world") = "hello world";
   0.251 us [  88830] | str_cpy("hello world", "goodbye") = "goodbye";
""", sort='simple')

    def build(self, name, cflags='', ldflags=''):
        # cygprof doesn't support arguments now
        if cflags.find('-finstrument-functions') >= 0:
            return TestBase.TEST_SKIP

        return TestBase.build(self, name, cflags, ldflags)

    def prepare(self):
        self.subcmd = 'record'
        self.option = '-A ^str_@arg1/s,arg2/s -R ^str_@retval/s'
        return self.runcmd()

    def setup(self):
        self.subcmd = 'replay'
        self.option = '-F "str_.*@if:arg1/s==^hello"'
