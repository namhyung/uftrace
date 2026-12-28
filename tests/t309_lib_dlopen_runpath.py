#!/usr/bin/env python3

import os

from runtest import TestBase

class TestCase(TestBase):
    """Test dlopen() with caller DT_RUNPATH and $ORIGIN in filename."""
    def __init__(self):
        TestBase.__init__(self, 'dlopen-runpath', """
# DURATION     TID     FUNCTION
            [ 22207] | main() {
  70.963 us [ 22207] |   dlopen();
   0.500 us [ 22207] |   dlerror();
   1.546 us [ 22207] |   dlsym();
            [ 22207] |   load_nested() {
            [ 22207] |     lib_a() {
            [ 22207] |       lib_b() {
   0.678 us [ 22207] |         lib_c();
   1.301 us [ 22207] |       } /* lib_b */
   2.104 us [ 22207] |     } /* lib_a */
  20.000 us [ 22207] |   } /* load_nested */
  14.446 us [ 22207] |   dlclose();
  70.963 us [ 22207] |   dlopen();
   0.500 us [ 22207] |   dlerror();
   1.546 us [ 22207] |   dlsym();
            [ 22207] |   lib_a() {
            [ 22207] |     lib_b() {
   0.678 us [ 22207] |       lib_c();
   1.301 us [ 22207] |     } /* lib_b */
   2.104 us [ 22207] |   } /* lib_a */
  14.446 us [ 22207] |   dlclose();
 274.723 us [ 22207] | } /* main */
""")

    def build(self, name, cflags='', ldflags=''):
        lang = TestBase.supported_lang['C']
        build_cflags = ' '.join(TestBase.default_cflags +
                                [self.cflags, cflags,
                                 os.getenv(lang['flags'], '')])
        build_ldflags = ' '.join([self.ldflags, ldflags,
                                  os.getenv('LDFLAGS', '')])
        lib_cflags = build_cflags + ' -shared -fPIC'

        os.makedirs('sublib/nested', exist_ok=True)

        if '-fpatchable-function-entry' in cflags:
            self.p_libs.extend(['t-' + name, 'liborigin_test_lib.so',
                                'libdlopen_runpath.so',
                                'libnested_test_lib.so'])

        cmd = ('%s -o sublib/liborigin_test_lib.so %s s-lib.c %s' %
               (lang['cc'], lib_cflags, build_ldflags))
        if self.build_it(cmd) != 0:
            return TestBase.TEST_BUILD_FAIL

        cmd = ('%s -o sublib/nested/libnested_test_lib.so %s s-lib.c %s' %
               (lang['cc'], lib_cflags, build_ldflags))
        if self.build_it(cmd) != 0:
            return TestBase.TEST_BUILD_FAIL

        dso_ldflags = (build_ldflags +
                       ' -Wl,--enable-new-dtags,-rpath,$ORIGIN/nested -ldl')
        cmd = ('%s -o sublib/libdlopen_runpath.so %s s-libdlopen-runpath.c %s'
               % (lang['cc'], lib_cflags, dso_ldflags))
        if self.build_it(cmd) != 0:
            return TestBase.TEST_BUILD_FAIL

        exe_ldflags = (build_ldflags +
                       ' -Wl,--enable-new-dtags,-rpath,$ORIGIN/sublib -ldl')
        cmd = ('%s -o t-%s %s s-dlopen-runpath.c %s' %
               (lang['cc'], name, build_cflags, exe_ldflags))
        return self.build_it(cmd)
