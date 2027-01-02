#!/bin/sh
#
# Print compiler options to build a python extension module on macOS, and the
# path of the python library to load for scripting.
#
# The pkg-config is usually not available for python on macOS, and the python
# from Apple reports a wrong header path.  So find the headers from the actual
# install location of the interpreter.
#
# Usage: darwin-python.sh [--cflags | --modversion | --library]

PYTHON=${PYTHON:-python3}

exec ${PYTHON} - "$1" <<'EOF'
import os, sys, sysconfig

if sys.version_info[0] != 3:
    sys.exit(1)

if sys.argv[1] == '--modversion':
    print(sysconfig.get_python_version())
    sys.exit(0)

if sys.argv[1] == '--library':
    # framework builds have the library at the top, others have .dylib in lib
    names = [
        sysconfig.get_config_var('PYTHONFRAMEWORK'),
        'lib/libpython%s.dylib' % sysconfig.get_config_var('LDVERSION'),
        'lib/libpython%s.dylib' % sysconfig.get_python_version(),
    ]
    for name in names:
        if name and os.path.isfile(os.path.join(sys.base_prefix, name)):
            print(os.path.join(sys.base_prefix, name))
            sys.exit(0)
    sys.exit(1)

candidates = [
    sysconfig.get_path('include'),
    os.path.join(sys.base_prefix, 'Headers'),
    sysconfig.get_config_var('INCLUDEPY'),
]

for path in candidates:
    if path and os.path.exists(os.path.join(path, 'Python.h')):
        print('-I' + path)
        sys.exit(0)

sys.exit(1)
EOF
