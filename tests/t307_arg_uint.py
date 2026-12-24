#!/usr/bin/env python3

from runtest import TestBase

class TestCase(TestBase):
    def __init__(self):
        TestBase.__init__(self, 'pltarg', result="""
# DURATION     TID     FUNCTION
            [  3479] | main() {
   2.139 us [  3479] |   malloc(200000);
  12.233 us [  3479] | } /* main */
""")

    def setup(self):
        self.option = '-C malloc -A malloc@arg1/u'
        self.exearg = 't-' + self.name + ' 200000'
