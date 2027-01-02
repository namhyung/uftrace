#!/usr/bin/env python3

import os

from runtest import TestBase

class TestCase(TestBase):
    """Test DT_RPATH inheritance from main executable under --nest-libcall."""
    def __init__(self):
        TestBase.__init__(self, 'dlopen-rpath', """
# DURATION     TID     FUNCTION
            [ 22207] | main() {
            [ 22207] |   load_rpath_lib() {
  70.963 us [ 22207] |     dlopen();
   0.500 us [ 22207] |     dlerror();
   1.546 us [ 22207] |     dlsym();
            [ 22207] |     lib_a() {
            [ 22207] |       lib_b() {
   0.678 us [ 22207] |         lib_c();
   1.301 us [ 22207] |       } /* lib_b */
   2.104 us [ 22207] |     } /* lib_a */
  14.446 us [ 22207] |     dlclose();
  90.000 us [ 22207] |   } /* load_rpath_lib */
 100.000 us [ 22207] | } /* main */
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
            self.p_libs.extend(['t-' + name, 'libnested_rpath_lib.so'])

        cmd = ('%s -o sublib/nested/libnested_rpath_lib.so %s s-lib.c %s' %
               (lang['cc'], lib_cflags, build_ldflags))
        if self.build_it(cmd) != 0:
            return TestBase.TEST_BUILD_FAIL

        # Shared library intentionally has no RPATH/RUNPATH of its own
        notrace_cflags = self.strip_tracing_flags(lib_cflags)
        cmd = ('%s -o sublib/libdlopen_rpath.so %s s-libdlopen-rpath.c %s -ldl'
               % (lang['cc'], notrace_cflags, build_ldflags))
        if self.build_it(cmd) != 0:
            return TestBase.TEST_BUILD_FAIL

        rpath = '$ORIGIN/sublib:$ORIGIN/sublib/nested'
        exe_ldflags = (build_ldflags +
                       ' -Lsublib -ldlopen_rpath' +
                       ' -Wl,--disable-new-dtags,-rpath,' + rpath)
        cmd = ('%s -o t-%s %s s-dlopen-rpath.c %s' %
               (lang['cc'], name, build_cflags, exe_ldflags))
        return self.build_it(cmd)

    def setup(self):
        self.option = '--nest-libcall -F main'
