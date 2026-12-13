set default-list
set positional-arguments
set working-directory := '../..'

[doc('Check the native Apple DNS proxy fixtures')]
apple-dns:
    @exec sh tests/native-fixtures/apple-dns/check.sh

[doc('Assemble the unsigned macOS DNS app')]
dns-app +args:
    @exec python3 -I -B tools/ci/desktop/macos_dns_app.py "$@"

[doc('Build the C baseline and run a performance suite inside a FreeBSD guest')]
freebsd-perf workload suite:
    @exec python3 -B tools/ci/performance/freebsd.py "$@"
