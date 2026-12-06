/* SPDX-License-Identifier: MPL-2.0 */
/* Observe CORE self delivery and a completed empty snapshot through the public API. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <gnunet_util_lib.h>
#include <gnunet_core_service.h>
#include <gnunet_protocols.h>

static const uint8_t payload[] = { 0x43, 0x4f, 0x52, 0x45, 0x00, 0x7f, 0x80, 0xff };
static const struct GNUNET_PeerIdentity zero_peer;
static const struct GNUNET_CORE_ServiceInfo service = {
  .service = GNUNET_CORE_SERVICE_TEST,
  .version = { 1, 0 },
  .version_min = { 1, 0 },
  .version_max = { 1, 0 }
};

struct Message
{
  struct GNUNET_MessageHeader header;
  uint8_t payload[sizeof(payload)];
};

_Static_assert (sizeof(struct Message) == sizeof(struct GNUNET_MessageHeader) + sizeof(payload),
                "CORE probe message must not have padding");

enum Phase
{
  EXPECT_INIT,
  EXPECT_SELF,
  EXPECT_MESSAGE,
  EXPECT_SNAPSHOT,
  COMPLETE,
  FAILED,
  CLEANING
};

struct Probe
{
  const struct GNUNET_CONFIGURATION_Handle *cfg;
  struct GNUNET_CORE_Handle *core;
  struct GNUNET_CORE_MonitorHandle *monitor;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_PeerIdentity expected;
  FILE *gate;
  enum Phase phase;
  int result;
};

static bool
observe_result (const struct Probe *probe)
{
  return 0 <= printf ("SELF %s\nSNAPSHOT_END\n", GNUNET_i2s_full (&probe->expected))
         && 0 == fflush (stdout);
}

static bool
checkpoint (const struct Probe *probe, int release)
{
  /* Only the test supervisor owns the write end. Its EOF aborts the actor. */
  return 0 == fflush (stdout) && release == fgetc (probe->gate);
}

static void
reject (struct Probe *probe, const char *reason)
{
  if (FAILED == probe->phase || CLEANING == probe->phase)
    return;
  probe->phase = FAILED;
  fprintf (stderr, "core-self-client: %s\n", reason);
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  const bool complete = COMPLETE == probe->phase;
  probe->phase = CLEANING;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->monitor)
    GNUNET_CORE_monitor_stop (probe->monitor);
  if (NULL != probe->core)
    GNUNET_CORE_disconnect (probe->core);
  const bool output_ok = NULL == probe->gate ? complete && observe_result (probe)
                                             : 0 == fclose (probe->gate);
  if (complete && output_ok)
    probe->result = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "callback deadline expired");
}

static void
monitor_result (void *cls, const struct GNUNET_PeerIdentity *peer,
                enum GNUNET_CORE_KxState state, struct GNUNET_TIME_Absolute timeout)
{
  struct Probe *probe = cls;
  /* A NULL peer means reconnect here, not the service's iteration marker. */
  if (EXPECT_SNAPSHOT != probe->phase || NULL == peer
      || 0 != GNUNET_memcmp (peer, &zero_peer) || GNUNET_CORE_KX_ITERATION_FINISHED != state
      || GNUNET_TIME_UNIT_FOREVER_ABS.abs_value_us != timeout.abs_value_us)
  {
    reject (probe, "expected the empty CORE snapshot terminator");
    return;
  }
  if (NULL != probe->gate && (! observe_result (probe) || ! checkpoint (probe, 'Q')))
  {
    reject (probe, "result checkpoint was not released");
    return;
  }
  probe->phase = COMPLETE;
  GNUNET_SCHEDULER_shutdown ();
}

static void
handle_message (void *cls, const struct Message *message)
{
  struct Probe *probe = cls;
  /* Only the peer identity checked by connected() can supply this closure. */
  if (NULL == probe)
    return;
  if (EXPECT_MESSAGE != probe->phase || 0 != memcmp (payload, message->payload, sizeof(payload)))
  {
    reject (probe, "unexpected self message");
    return;
  }
  probe->phase = EXPECT_SNAPSHOT;
  probe->monitor = GNUNET_CORE_monitor_start (probe->cfg, &monitor_result, probe);
  if (NULL == probe->monitor)
    reject (probe, "cannot open CORE monitor");
}

static void
initialized (void *cls, const struct GNUNET_PeerIdentity *peer)
{
  struct Probe *probe = cls;
  if (EXPECT_INIT != probe->phase || NULL == peer || 0 != GNUNET_memcmp (peer, &probe->expected))
  {
    reject (probe, "unexpected CORE identity");
    return;
  }
  probe->phase = EXPECT_SELF;
}

static void *
connected (void *cls, const struct GNUNET_PeerIdentity *peer, struct GNUNET_MQ_Handle *mq,
           enum GNUNET_CORE_PeerClass peer_class)
{
  struct Probe *probe = cls;
  struct Message *message;
  struct GNUNET_MQ_Envelope *envelope;
  (void) peer_class;
  if (EXPECT_SELF != probe->phase || NULL == peer || NULL == mq
      || 0 != GNUNET_memcmp (peer, &probe->expected))
  {
    reject (probe, "unexpected CORE connection");
    return NULL;
  }
  if (NULL != probe->gate
      && (0 > printf ("READY %s\n", GNUNET_i2s_full (&probe->expected))
          || ! checkpoint (probe, 'S')))
  {
    reject (probe, "send checkpoint was not released");
    return NULL;
  }
  probe->phase = EXPECT_MESSAGE;
  envelope = GNUNET_MQ_msg (message, GNUNET_MESSAGE_TYPE_DUMMY);
  memcpy (message->payload, payload, sizeof(payload));
  GNUNET_MQ_send (mq, envelope);
  return probe;
}

static void
disconnected (void *cls, const struct GNUNET_PeerIdentity *peer, void *peer_cls)
{
  (void) peer;
  (void) peer_cls;
  reject (cls, "CORE disconnected before cleanup");
}

static bool
unix_endpoint (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  bool valid;

  if (GNUNET_YES == GNUNET_CONFIGURATION_have_value (cfg, "core", "PORT")
      && (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, "core", "PORT", &port)
          || 0 != port))
    return false;
  valid = GNUNET_OK == GNUNET_CONFIGURATION_get_value_filename (cfg, "core", "UNIXPATH", &path)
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
  const struct GNUNET_MQ_MessageHandler handlers[] = {
    GNUNET_MQ_hd_fixed_size (message, GNUNET_MESSAGE_TYPE_DUMMY, struct Message, NULL),
    GNUNET_MQ_handler_end ()
  };
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  if (NULL == args[0] || (NULL != args[1] && NULL != args[2]) || 52 != strlen (args[0])
      || GNUNET_OK != GNUNET_CRYPTO_eddsa_public_key_from_string (args[0], strlen (args[0]),
                                                               &probe->expected.public_key)
      || 0 == GNUNET_memcmp (&probe->expected, &zero_peer))
  {
    reject (probe, "expected one nonzero CORE peer identity in GNUnet base32");
    return;
  }
  if (! unix_endpoint (cfg))
  {
    reject (probe, "CORE must select an existing Unix socket with TCP disabled");
    return;
  }
  if (NULL != args[1] && NULL == (probe->gate = fopen (args[1], "rb")))
  {
    reject (probe, "cannot open capture gate");
    return;
  }
  probe->cfg = cfg;
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 8), &expire, probe);
  probe->core = GNUNET_CORE_connect (cfg, probe, &initialized, &connected, &disconnected,
                                    handlers, &service);
  if (NULL == probe->core)
    reject (probe, "cannot open CORE client");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .phase = EXPECT_INIT, .result = EXIT_FAILURE };

  if (argc < 4 || 0 != strcmp ("-c", argv[1]) || '\0' == argv[2][0])
  {
    fprintf (stderr, "usage: %s -c CONFIG [-L LEVEL] PEER [CAPTURE_PIPE]\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "core-self-client", "CORE local delivery probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.result;
}
