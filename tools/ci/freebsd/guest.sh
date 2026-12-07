#!/bin/sh
# Run a guest workload from the synced checkout and stage results for the host.
set -eu
duration=${GNUNET_FREEBSD_WORKLOAD_TIMEOUT:-}
case "$duration" in
  ''|0*|????*|*[!0-9]*) printf 'Invalid FreeBSD workload deadline: %s\n' "$duration" >&2; exit 2 ;;
esac
python3 -I -B tools/ci/desktop check-host "$GNUNET_FREEBSD_HOST-$GNUNET_FREEBSD_RELEASE"
archive_name=${GNUNET_FREEBSD_ARCHIVE:-}
performance=${GNUNET_FREEBSD_PERFORMANCE:-}
suite=${GNUNET_FREEBSD_PERFORMANCE_SUITE:-}
case "$GNUNET_FREEBSD_WORKLOAD:$archive_name:$performance:$suite" in
  native:::) argument='' ;;
  native-reference:::)
    case "$GNUNET_FREEBSD_COMPARE_PUBLISHED" in true|false) argument=$GNUNET_FREEBSD_COMPARE_PUBLISHED ;; *) exit 2 ;; esac
    ;;
  performance::*:*)
    case "$performance" in ''|*[!a-z0-9-]*) exit 2 ;; esac
    case "$suite" in ''|*[!a-z0-9-]*) exit 2 ;; esac
    argument=$performance
    ;;
  package:gnunet-node-*.tar.gz::)
    case "$archive_name" in *[!a-zA-Z0-9_.-]*) exit 2 ;; esac
    argument="target/ci/desktop/$archive_name"
    ;;
  *) exit 2 ;;
esac
case "$GNUNET_FREEBSD_HOST" in
  ''|*[!a-z0-9_-]*) exit 2 ;;
esac
source_directory=$PWD
if [ "$GNUNET_FREEBSD_WORKLOAD" = package ]; then
  # The privileged probe checks the synced source, independently of the build user's copy.
  chown -RP root:wheel "$source_directory"
fi
build_directory=$(mktemp -d /tmp/gnunet-ci.XXXXXX)
cp -R "$source_directory/." "$build_directory"
chown -R ci:ci "$build_directory"
status=0
# Base FreeBSD timeout also tracks descendants that create their own sessions.
/usr/bin/timeout -k 10s "${duration}m" su -l ci -c \
  "cd '$build_directory' && sh tools/ci/freebsd/workload.sh '$GNUNET_FREEBSD_WORKLOAD' '$GNUNET_FREEBSD_HOST' '$argument' '$suite'" || status=$?
if [ "$status" -eq 124 ]; then
  printf 'FreeBSD %s workload exceeded %s minutes\n' "$GNUNET_FREEBSD_WORKLOAD" "$duration" >&2
fi
if [ "$status" -eq 0 ] && [ "$GNUNET_FREEBSD_WORKLOAD" = package ]; then
  /usr/bin/timeout -k 10s 5m \
    python3 -I -B "$source_directory/tools/ci/desktop" qualify-service "$build_directory/$argument" || status=$?
  if [ "$status" -eq 124 ]; then
    printf 'FreeBSD package service check timed out\n' >&2
  fi
fi
results="$source_directory/target/ci/freebsd"
mkdir -p "$results"
guest_results="$build_directory/target/ci"
if [ "$status" -eq 0 ]; then
  case "$GNUNET_FREEBSD_WORKLOAD" in
    package)
      { mkdir -p "$results/desktop" &&
        cp "$build_directory/$argument.profile.json" "$results/desktop/" &&
        cp "$build_directory/$argument" "$results/desktop/"; } || status=$?
      ;;
    performance) cp -R "$guest_results/performance" "$results" || status=$? ;;
    native-reference)
      if [ "$GNUNET_FREEBSD_COMPARE_PUBLISHED" = true ]; then
        report=native-reference/result.json
        if [ -s "$guest_results/$report" ]; then
          { mkdir -p "$results/native-reference" && cp "$guest_results/$report" "$results/$report"; } || status=$?
        else
          echo "Missing strict native comparison report: $report" >&2
          status=1
        fi
      fi
      ;;
  esac
fi
if [ "$status" -ne 0 ]; then
  if [ "$GNUNET_FREEBSD_WORKLOAD" = package ]; then
    logs="$build_directory/$argument.logs"
    if [ -d "$logs" ]; then
      { mkdir -p "$results/desktop" && cp -R "$logs" "$results/desktop/"; } || echo 'Could not copy package diagnostics' >&2
    fi
  elif [ -d "$guest_results" ]; then
    cp -R "$guest_results/." "$results" || echo 'Could not copy all workload diagnostics' >&2
  fi
  if [ -d "$build_directory/target/tool-controls" ]; then
    cp -R "$build_directory/target/tool-controls" "$results/tool-controls" || echo 'Could not copy all tool diagnostics' >&2
  fi
  {
    freebsd-version -kru
    df -T "$build_directory" "$source_directory"
    sysctl hw.physmem vfs.timestamp_precision
    swapinfo -h
    dmesg | tail -n 100
  } > "$results/resources.log" 2>&1 || true
fi
# Keep the gate outside the transferred build user's diagnostics.
printf '%s\n' "$status" > "$source_directory/target/ci/freebsd-exit-code"
# Finish the transport step so the action copies back results on failure.
