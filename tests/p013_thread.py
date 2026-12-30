#!/usr/bin/env python3

from runtest import PyTestBase

class TestCase(PyTestBase):
    def __init__(self):
        PyTestBase.__init__(self, 'thread', """
# DURATION     TID     FUNCTION
            [ 28141] | __main__.<module>() {
            [ 28141] |   threading.Thread.__init__() {
  20.000 us [ 28141] |   } /* threading.Thread.__init__ */
            [ 28141] |   threading.Thread.__init__() {
  20.000 us [ 28141] |   } /* threading.Thread.__init__ */
            [ 28141] |   threading.Thread.start() {
  50.000 us [ 28141] |   } /* threading.Thread.start */
            [ 28141] |   threading.Thread.start() {
  50.000 us [ 28141] |   } /* threading.Thread.start */
            [ 28141] |   threading.Thread.join() {
  50.000 us [ 28141] |   } /* threading.Thread.join */
            [ 28141] |   threading.Thread.join() {
  50.000 us [ 28141] |   } /* threading.Thread.join */
 200.000 us [ 28141] | } /* __main__.<module> */
            [ 28142] | worker() {
            [ 28142] |   foo() {
            [ 28142] |     bar() {
            [ 28142] |       posix.getpid() {
   0.753 us [ 28142] |       } /* posix.getpid */
   1.430 us [ 28142] |     } /* bar */
   1.915 us [ 28142] |   } /* foo */
   2.500 us [ 28142] | } /* worker */
            [ 28143] | worker() {
            [ 28143] |   foo() {
            [ 28143] |     bar() {
            [ 28143] |       posix.getpid() {
   0.753 us [ 28143] |       } /* posix.getpid */
   1.430 us [ 28143] |     } /* bar */
   1.915 us [ 28143] |   } /* foo */
   2.500 us [ 28143] | } /* worker */
""", sort='task')

    def setup(self):
        self.option = '--no-merge'

    def fixup(self, cflags, result):
        return result.replace(".Thread.", ".")
