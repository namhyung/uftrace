#!/usr/bin/env python3

from runtest import TestBase

class TestCase(TestBase):
    def __init__(self):
        TestBase.__init__(self, 'str-cond', """
# DURATION     TID      FUNCTION
   0.518 us [  88830] | foo("hello", 3.140000) = 418;
   0.251 us [  88830] | foo("NULL", 1.250000) = 125;
""", sort='simple')

    def build(self, name, cflags='', ldflags=''):
        # cygprof doesn't support arguments now
        if cflags.find('-finstrument-functions') >= 0:
            return TestBase.TEST_SKIP

        return TestBase.build(self, name, cflags, ldflags)

    def setup(self):
        self.option  = '-A "foo@arg1/s,fparg1/64" -R "foo@retval" '
        self.option += '-F "foo@if:arg1/s==^(hello|NULL)$"'
