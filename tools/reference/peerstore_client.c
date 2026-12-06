/* SPDX-License-Identifier: MPL-2.0 */
/* Exercise one PEERSTORE operation against a private, configured Unix socket. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <gnunet_util_lib.h>
#include <gnunet_peerstore_service.h>

static const char subsystem[] = "interop-peerstore";
static const char key[] = "opaque";
static const uint8_t first[] = { 0x00, 0xa5, 0xff, 0x0a };
static const uint8_t replacement[] = { 0xff, 0x00, 0x32 };

enum Phase
{
  SETUP,
  STORE_RESULT,
  READ_ROW,
  READ_END,
  MONITOR_INITIAL,
  MONITOR_SYNC,
  MONITOR_LIVE,
  STORE_COMPLETE,
  READ_COMPLETE,
  MONITOR_COMPLETE,
  FAILED
};

struct Probe
{
  struct GNUNET_PEERSTORE_Handle *service;
  struct GNUNET_PEERSTORE_IterateContext *iteration;
  struct GNUNET_PEERSTORE_Monitor *monitor;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_PeerIdentity peer;
  const uint8_t *value;
  size_t size;
  enum Phase phase;
  bool replacement_stored;
  bool replacement_seen;
  int status;
};

static void
reject (struct Probe *probe, const char *reason)
{
  if (FAILED != probe->phase)
    fprintf (stderr, "peerstore-client: %s\n", reason);
  probe->phase = FAILED;
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  const char *output = NULL;

  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->monitor)
    GNUNET_PEERSTORE_monitor_stop (probe->monitor);
  /* The public disconnect releases any pending store or iterator silently. */
  if (NULL != probe->service)
    GNUNET_PEERSTORE_disconnect (probe->service);
  if (STORE_COMPLETE == probe->phase)
    output = "STORE result=1\n";
  if (READ_COMPLETE == probe->phase)
    output = "READ records=1 matched=yes end=yes\n";
  if (MONITOR_COMPLETE == probe->phase)
    output = "MONITOR initial=1 sync=yes store=1 live=1 closed=yes\n";
  if (NULL != output && EOF != fputs (output, stdout) && 0 == fflush (stdout))
    probe->status = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "operation deadline expired");
}

static void
stored (void *cls, int result)
{
  struct Probe *probe = cls;
  if (STORE_RESULT != probe->phase || GNUNET_OK != result)
  {
    reject (probe, "expected a successful STORE result");
    return;
  }
  probe->phase = STORE_COMPLETE;
  GNUNET_SCHEDULER_shutdown ();
}

static bool
matches_record (const struct Probe *probe, const struct GNUNET_PEERSTORE_Record *record,
                const uint8_t *value, size_t size)
{
  return NULL != record && NULL != record->sub_system && 0 == strcmp (subsystem, record->sub_system)
         && NULL != record->key && 0 == strcmp (key, record->key)
         && 0 == GNUNET_memcmp (&record->peer, &probe->peer)
         && GNUNET_TIME_UNIT_FOREVER_ABS.abs_value_us == record->expiry.abs_value_us
         && NULL != record->value && size == record->value_size
         && 0 == memcmp (value, record->value, size);
}

static void
read_record (void *cls, const struct GNUNET_PEERSTORE_Record *record, const char *error)
{
  struct Probe *probe = cls;
  if (NULL == record)
    probe->iteration = NULL; /* The owner is retired when this callback returns. */
  if (NULL != error)
  {
    reject (probe, error);
    return;
  }
  if (READ_END == probe->phase && NULL == record)
  {
    probe->phase = READ_COMPLETE;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  if (READ_ROW != probe->phase || NULL == probe->iteration
      || ! matches_record (probe, record, probe->value, probe->size))
  {
    reject (probe, "expected one matching record before iterator completion");
    return;
  }
  probe->phase = READ_END;
  GNUNET_PEERSTORE_iteration_next (probe->iteration, 1);
}

static void
monitor_complete (struct Probe *probe)
{
  if (probe->replacement_seen && probe->replacement_stored)
  {
    probe->phase = MONITOR_COMPLETE;
    GNUNET_SCHEDULER_shutdown ();
  }
}

static void
replacement_stored (void *cls, int result)
{
  struct Probe *probe = cls;
  if (MONITOR_LIVE != probe->phase || probe->replacement_stored || GNUNET_OK != result)
  {
    reject (probe, "expected a successful replacement STORE result");
    return;
  }
  probe->replacement_stored = true;
  monitor_complete (probe);
}

static void
monitor_synced (void *cls)
{
  struct Probe *probe = cls;
  if (MONITOR_SYNC != probe->phase)
  {
    reject (probe, "monitor SYNC must follow the initial record and NEXT");
    return;
  }
  probe->phase = MONITOR_LIVE;
  if (NULL == GNUNET_PEERSTORE_store (probe->service, subsystem, &probe->peer, key,
                                     replacement, sizeof(replacement), GNUNET_TIME_UNIT_FOREVER_ABS,
                                     GNUNET_PEERSTORE_STOREOPTION_REPLACE, &replacement_stored, probe))
    reject (probe, "cannot submit replacement STORE");
}

static void
monitor_lost (void *cls)
{
  reject (cls, "original monitor connection lost");
}

static void
monitor_record (void *cls, const struct GNUNET_PEERSTORE_Record *record, const char *error)
{
  struct Probe *probe = cls;
  if (NULL != error)
  {
    reject (probe, error);
    return;
  }
  if (MONITOR_INITIAL == probe->phase && matches_record (probe, record, first, sizeof(first)))
  {
    probe->phase = MONITOR_SYNC;
    GNUNET_PEERSTORE_monitor_next (probe->monitor, 1);
    return;
  }
  if (MONITOR_LIVE == probe->phase && ! probe->replacement_seen
      && matches_record (probe, record, replacement, sizeof(replacement)))
  {
    probe->replacement_seen = true;
    monitor_complete (probe);
    return;
  }
  reject (probe, "unexpected PEERSTORE monitor record");
}

static bool
unix_endpoint (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  bool valid;

  if (GNUNET_YES == GNUNET_CONFIGURATION_have_value (cfg, "peerstore", "PORT")
      && (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, "peerstore", "PORT", &port)
          || 0 != port))
    return false;
  valid = GNUNET_OK == GNUNET_CONFIGURATION_get_value_filename (cfg, "peerstore", "UNIXPATH", &path)
          && NULL != path && '/' == path[0]
          && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
          && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return valid;
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Probe *probe = cls;
  bool monitor = NULL != args[0] && 0 == strcmp ("monitor", args[0]);
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  if (NULL == args[0] || (monitor && NULL != args[1])
      || (! monitor && (NULL == args[1] || NULL != args[2]
                       || (0 != strcmp ("store", args[0]) && 0 != strcmp ("read", args[0])))))
  {
    reject (probe, "expected store|read first|replacement or monitor");
    return;
  }
  if (! monitor && 0 == strcmp ("first", args[1]))
  {
    probe->value = first;
    probe->size = sizeof(first);
  }
  else if (! monitor && 0 == strcmp ("replacement", args[1]))
  {
    probe->value = replacement;
    probe->size = sizeof(replacement);
  }
  else if (! monitor)
  {
    reject (probe, "expected fixture first or replacement");
    return;
  }
  if (! unix_endpoint (cfg))
  {
    reject (probe, "PEERSTORE must select an existing Unix socket with TCP disabled");
    return;
  }
  memset (&probe->peer, 0x17, sizeof(probe->peer));
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 8), &expire, probe);
  probe->service = GNUNET_PEERSTORE_connect (cfg);
  if (NULL == probe->service)
  {
    reject (probe, "cannot open PEERSTORE client");
    return;
  }
  if (monitor)
  {
    probe->phase = MONITOR_INITIAL;
    probe->monitor = GNUNET_PEERSTORE_monitor_start (cfg, GNUNET_YES, subsystem, &probe->peer,
                                                    key, &monitor_lost, probe, &monitor_synced, probe,
                                                    &monitor_record, probe);
    if (NULL == probe->monitor)
      reject (probe, "cannot start monitor");
  }
  else if (0 == strcmp ("store", args[0]))
  {
    probe->phase = STORE_RESULT;
    if (NULL == GNUNET_PEERSTORE_store (probe->service, subsystem, &probe->peer, key,
                                       probe->value, probe->size, GNUNET_TIME_UNIT_FOREVER_ABS,
                                       GNUNET_PEERSTORE_STOREOPTION_REPLACE, &stored, probe))
      reject (probe, "cannot submit STORE");
  }
  else
  {
    probe->phase = READ_ROW;
    probe->iteration = GNUNET_PEERSTORE_iteration_start (probe->service, subsystem, &probe->peer,
                                                        key, &read_record, probe);
    if (NULL == probe->iteration)
      reject (probe, "cannot start iterator");
  }
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .phase = SETUP, .status = EXIT_FAILURE };

  if (argc < 4 || 0 != strcmp ("-c", argv[1]) || '\0' == argv[2][0])
  {
    fprintf (stderr, "usage: %s -c CONFIG [-L LEVEL] store|read first|replacement | monitor\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "peerstore-client", "PEERSTORE public API probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.status;
}
