set default-list
set positional-arguments
set working-directory := '../..'

[doc('Fetch a pinned checkout; pass --submodules for daemon builds')]
checkout +args:
    @exec python3 -B tools/reference/checkout.py "$@"

[doc('Build the private dependencies with --output PATH')]
deps +args:
    @exec python3 -B tools/reference/bootstrap_dependencies.py "$@"

[doc('Build official programs and write a reference receipt')]
build +args:
    @exec python3 -B tools/reference/build_reference.py "$@"

[doc('Select reference-options, build or compare daemon profiles')]
suite +args:
    @exec python3 -B tools/ci/reference/daemon_suite.py "$@"

[doc('Compare native macOS or FreeBSD daemons')]
native +args:
    @exec python3 -B tools/ci/reference/native_daemons.py "$@"
