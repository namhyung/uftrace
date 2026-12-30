#!/usr/bin/env python3

from runtest import PyTestBase

class TestCase(PyTestBase):
    def __init__(self):
        PyTestBase.__init__(self, 'raw-thread', """
# DURATION     TID     FUNCTION
            [ 28141] | __main__.<module>() {
            [ 28141] |   _thread.allocate_lock() {
   0.500 us [ 28141] |   } /* _thread.allocate_lock */
            [ 28141] |   lock.acquire() {
   0.500 us [ 28141] |   } /* lock.acquire */
            [ 28141] |   list.append() {
   0.500 us [ 28141] |   } /* list.append */
            [ 28141] |   _thread.start_new_thread() {
  50.000 us [ 28141] |   } /* _thread.start_new_thread */
            [ 28141] |   _thread.allocate_lock() {
   0.500 us [ 28141] |   } /* _thread.allocate_lock */
            [ 28141] |   lock.acquire() {
   0.500 us [ 28141] |   } /* lock.acquire */
            [ 28141] |   list.append() {
   0.500 us [ 28141] |   } /* list.append */
            [ 28141] |   _thread.start_new_thread() {
  50.000 us [ 28141] |   } /* _thread.start_new_thread */
            [ 28141] |   lock.acquire() {
  50.000 us [ 28141] |   } /* lock.acquire */
            [ 28141] |   lock.acquire() {
  50.000 us [ 28141] |   } /* lock.acquire */
 200.000 us [ 28141] | } /* __main__.<module> */
            [ 28142] | worker() {
            [ 28142] |   foo() {
            [ 28142] |     bar() {
            [ 28142] |       posix.getpid() {
   0.753 us [ 28142] |       } /* posix.getpid */
   1.430 us [ 28142] |     } /* bar */
   1.915 us [ 28142] |   } /* foo */
            [ 28142] |   lock.release() {
   0.500 us [ 28142] |   } /* lock.release */
   2.500 us [ 28142] | } /* worker */
            [ 28143] | worker() {
            [ 28143] |   foo() {
            [ 28143] |     bar() {
            [ 28143] |       posix.getpid() {
   0.753 us [ 28143] |       } /* posix.getpid */
   1.430 us [ 28143] |     } /* bar */
   1.915 us [ 28143] |   } /* foo */
            [ 28143] |   lock.release() {
   0.500 us [ 28143] |   } /* lock.release */
   2.500 us [ 28143] | } /* worker */
""", sort='task')

    def setup(self):
        self.option = '--no-merge'
