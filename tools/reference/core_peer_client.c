/* SPDX-License-Identifier: MPL-2.0 */
/* Exchange one exact DUMMY frame through the public CORE API on each node. */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <gnunet_util_lib.h>
#include <gnunet_core_service.h>
#include <gnunet_protocols.h>
#include <gnunet_transport_application_service.h>

static const uint8_t payloads[][16] = {
  { 0x43, 0x4f, 0x52, 0x45, 0x2d, 0x41, 0x00, 0x7f, 0x80, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 },
  { 0x43, 0x4f, 0x52, 0x45, 0x2d, 0x42, 0x00, 0x7f, 0x81, 0xfe, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01 }
};

struct Message
{
  struct GNUNET_MessageHeader header;
  uint8_t payload[sizeof(payloads[0])];
};

_Static_assert (sizeof(struct Message) == sizeof(struct GNUNET_MessageHeader) + sizeof(payloads[0]),
                "CORE probe message must not have padding");

static const struct GNUNET_CORE_ServiceInfo service = {
  .service = GNUNET_CORE_SERVICE_TEST,
  .version = { 1, 0 },
  .version_min = { 1, 0 },
  .version_max = { 1, 0 }
};

enum Phase
{
  STARTING,
  WAIT_START,
  EXCHANGING,
  WAIT_EXIT,
  COMPLETE,
  FAILED,
  CLEANING
};

struct Probe
{
  const struct GNUNET_CONFIGURATION_Handle *cfg;
  struct GNUNET_CORE_Handle *core;
  struct GNUNET_CORE_MonitorHandle *monitor;
  struct GNUNET_TRANSPORT_ApplicationHandle *transport;
  struct GNUNET_TRANSPORT_ApplicationSuggestHandle *interest;
  struct GNUNET_MQ_Handle *peer_mq;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_SCHEDULER_Task *gate_read;
  struct GNUNET_DISK_FileHandle *gate;
  struct GNUNET_PeerIdentity local;
  struct GNUNET_PeerIdentity remote;
  enum Phase phase;
  enum GNUNET_CORE_KxState kx_state;
  unsigned int role;
  bool dial;
  bool kx_seen;
  bool submitted;
  bool send_reported;
  bool receive_matched;
  int result;
};

static void
report_failure (const struct Probe *probe, const char *reason)
{
  fprintf (stderr,
           "core-peer-client: %s (phase=%d, kx=%d, connected=%d, submitted=%d, sent=%d, received=%d)\n",
           reason, (int) probe->phase, probe->kx_seen ? (int) probe->kx_state : -1,
           NULL != probe->peer_mq, probe->submitted, probe->send_reported, probe->receive_matched);
}

static void
reject (struct Probe *probe, const char *reason)
{
  if (COMPLETE == probe->phase || FAILED == probe->phase || CLEANING == probe->phase)
    return;
  report_failure (probe, reason);
  probe->phase = FAILED;
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  const bool complete = COMPLETE == probe->phase;
  if (! complete && FAILED != probe->phase)
    report_failure (probe, "stopped before completing the exchange");
  probe->phase = CLEANING;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->gate_read)
    GNUNET_SCHEDULER_cancel (probe->gate_read);
  if (NULL != probe->monitor)
    GNUNET_CORE_monitor_stop (probe->monitor);
  if (NULL != probe->core)
    GNUNET_CORE_disconnect (probe->core);
  if (NULL != probe->interest)
    GNUNET_TRANSPORT_application_suggest_cancel (probe->interest);
  if (NULL != probe->transport)
    GNUNET_TRANSPORT_application_done (probe->transport);
  const bool gate_closed = NULL == probe->gate || GNUNET_OK == GNUNET_DISK_file_close (probe->gate);
  if (complete && gate_closed)
    probe->result = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "peer exchange deadline expired");
}

static bool
observe (const char *event, const struct GNUNET_PeerIdentity *peer, const char *detail)
{
  return 0 <= printf ("%s %s%s\n", event, GNUNET_i2s_full (peer), detail)
         && 0 == fflush (stdout);
}

static void
observe_exchange (struct Probe *probe)
{
  if (EXCHANGING != probe->phase || ! probe->send_reported || ! probe->receive_matched)
    return;
  if (! observe ("PEER", &probe->remote, " SEND_REPORTED RECEIVE_MATCHED"))
  {
    reject (probe, "cannot report peer exchange");
    return;
  }
  probe->phase = WAIT_EXIT;
}

static void
sent (void *cls)
{
  struct Probe *probe = cls;
  if (CLEANING == probe->phase || FAILED == probe->phase)
    return;
  if (EXCHANGING != probe->phase || ! probe->submitted || probe->send_reported)
  {
    reject (probe, "unexpected CORE send notification");
    return;
  }
  /* The callback reports local peer-MQ handoff, not remote delivery. */
  probe->send_reported = true;
  observe_exchange (probe);
}

static void
send_when_ready (struct Probe *probe)
{
  struct Message *message;
  struct GNUNET_MQ_Envelope *envelope;
  if (EXCHANGING != probe->phase || NULL == probe->peer_mq || probe->submitted)
    return;
  probe->submitted = true;
  envelope = GNUNET_MQ_msg (message, GNUNET_MESSAGE_TYPE_DUMMY);
  memcpy (message->payload, payloads[probe->role], sizeof(message->payload));
  GNUNET_MQ_notify_sent (envelope, &sent, probe);
  GNUNET_MQ_send (probe->peer_mq, envelope);
}

static void
handle_message (void *cls, const struct Message *message)
{
  struct Probe *probe = cls;
  /* The connected callback installs this closure only on the exact remote MQ. */
  if (NULL == probe || CLEANING == probe->phase || FAILED == probe->phase)
    return;
  if ((WAIT_START != probe->phase && EXCHANGING != probe->phase)
      || NULL == probe->peer_mq || probe->receive_matched
      || 0 != memcmp (message->payload, payloads[1U - probe->role], sizeof(message->payload)))
  {
    reject (probe, "unexpected peer message");
    return;
  }
  probe->receive_matched = true;
  observe_exchange (probe);
}

static bool
start_interest (struct Probe *probe)
{
  const struct GNUNET_BANDWIDTH_Value32NBO bandwidth = { 0 };
  probe->transport = GNUNET_TRANSPORT_application_init (probe->cfg);
  if (NULL == probe->transport)
    return false;
  /* Keep this original demand alive through both observations. Cancelling it
     as soon as CORE connects could remove the route before the peer receives. */
  probe->interest = GNUNET_TRANSPORT_application_suggest (
    probe->transport, &probe->remote, GNUNET_MQ_PRIO_BACKGROUND, bandwidth);
  return NULL != probe->interest;
}

static void
read_gate (void *cls)
{
  struct Probe *probe = cls;
  char command;
  probe->gate_read = NULL;
  const ssize_t size = GNUNET_DISK_file_read (probe->gate, &command, sizeof(command));
  if (size < 0 && (EINTR == errno || EAGAIN == errno || EWOULDBLOCK == errno))
    goto rearm;
  if (1 != size)
  {
    reject (probe, "supervisor gate closed");
    return;
  }
  if (WAIT_START == probe->phase && 'S' == command)
  {
    if (probe->dial && ! start_interest (probe))
    {
      reject (probe, "cannot suggest the remote peer to TRANSPORT");
      return;
    }
    probe->phase = EXCHANGING;
    send_when_ready (probe);
  }
  else if (WAIT_EXIT == probe->phase && 'Q' == command)
  {
    probe->phase = COMPLETE;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  else
  {
    reject (probe, "unexpected supervisor command");
    return;
  }

rearm:
  if (FAILED != probe->phase)
    probe->gate_read = GNUNET_SCHEDULER_add_read_file (
      GNUNET_TIME_UNIT_FOREVER_REL, probe->gate, &read_gate, probe);
}

static void
monitor_peer (void *cls, const struct GNUNET_PeerIdentity *peer,
              enum GNUNET_CORE_KxState state, struct GNUNET_TIME_Absolute timeout)
{
  struct Probe *probe = cls;
  (void) timeout;
  if (NULL != peer && 0 == GNUNET_memcmp (peer, &probe->remote))
  {
    probe->kx_seen = true;
    probe->kx_state = state;
  }
}

static void
initialized (void *cls, const struct GNUNET_PeerIdentity *peer)
{
  struct Probe *probe = cls;
  if (STARTING != probe->phase || NULL == peer || 0 != GNUNET_memcmp (peer, &probe->local))
  {
    reject (probe, "unexpected CORE identity");
    return;
  }
  if (! observe ("READY", peer, ""))
  {
    reject (probe, "cannot report local identity");
    return;
  }
  probe->phase = WAIT_START;
  probe->gate_read = GNUNET_SCHEDULER_add_read_file (
    GNUNET_TIME_UNIT_FOREVER_REL, probe->gate, &read_gate, probe);
}

static void *
connected (void *cls, const struct GNUNET_PeerIdentity *peer, struct GNUNET_MQ_Handle *mq,
           enum GNUNET_CORE_PeerClass peer_class)
{
  struct Probe *probe = cls;
  (void) peer_class;
  if (FAILED == probe->phase || CLEANING == probe->phase)
    return NULL;
  if (STARTING == probe->phase || NULL == peer || NULL == mq)
  {
    reject (probe, "unexpected CORE connection");
    return NULL;
  }
  if (0 == GNUNET_memcmp (peer, &probe->local))
    return NULL; /* CORE's synthetic self connection is not peer evidence. */
  if (0 != GNUNET_memcmp (peer, &probe->remote) || NULL != probe->peer_mq)
  {
    reject (probe, "unexpected remote CORE identity or repeated connection");
    return NULL;
  }
  probe->peer_mq = mq;
  send_when_ready (probe);
  return probe;
}

static void
disconnected (void *cls, const struct GNUNET_PeerIdentity *peer, void *peer_cls)
{
  struct Probe *probe = cls;
  (void) peer;
  if (probe == peer_cls)
    probe->peer_mq = NULL;
  reject (probe, "CORE disconnected before cleanup");
}

static bool
unix_endpoint (const struct GNUNET_CONFIGURATION_Handle *cfg, const char *section)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  if (GNUNET_YES == GNUNET_CONFIGURATION_have_value (cfg, section, "PORT")
      && (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, section, "PORT", &port)
          || 0 != port))
    return false;
  const bool valid = GNUNET_OK == GNUNET_CONFIGURATION_get_value_filename (cfg, section, "UNIXPATH", &path)
                     && NULL != path && '/' == path[0]
                     && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
                     && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return valid;
}

static struct GNUNET_DISK_FileHandle *
open_gate (const char *path)
{
  struct stat metadata;
  struct GNUNET_DISK_FileHandle *gate = NULL;
  const int fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (0 > fd)
    return NULL;
  if (0 == fstat (fd, &metadata) && S_ISFIFO (metadata.st_mode))
    gate = GNUNET_DISK_get_handle_from_int_fd (fd);
  if (NULL == gate)
    close (fd);
  return gate;
}

static bool
parse_peer (const char *text, struct GNUNET_PeerIdentity *peer)
{
  static const struct GNUNET_PeerIdentity zero_peer;
  return 52 == strlen (text)
         && GNUNET_OK == GNUNET_CRYPTO_eddsa_public_key_from_string (text, strlen (text), &peer->public_key)
         && 0 != GNUNET_memcmp (peer, &zero_peer);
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
  if (NULL == args[0] || NULL == args[1] || NULL == args[2] || NULL == args[3]
      || (NULL != args[4] && (0 != strcmp (args[4], "dial") || NULL != args[5]))
      || ! parse_peer (args[0], &probe->local) || ! parse_peer (args[1], &probe->remote)
      || 0 == GNUNET_memcmp (&probe->local, &probe->remote)
      || (0 != strcmp (args[2], "a") && 0 != strcmp (args[2], "b")))
  {
    reject (probe, "expected distinct LOCAL_PID52 REMOTE_PID52 a|b GATE [dial]");
    return;
  }
  probe->role = (unsigned int) ('b' == args[2][0]);
  probe->dial = NULL != args[4];
  if (! unix_endpoint (cfg, "core") || (probe->dial && ! unix_endpoint (cfg, "transport")))
  {
    reject (probe, "CORE and dialer TRANSPORT must select existing Unix sockets with TCP disabled");
    return;
  }
  probe->gate = open_gate (args[3]);
  if (NULL == probe->gate)
  {
    reject (probe, "cannot open the supervisor FIFO");
    return;
  }
  probe->cfg = cfg;
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 60), &expire, probe);
  /* Keep the latest remote handshake state for a failed application exchange. */
  probe->monitor = GNUNET_CORE_monitor_start (cfg, &monitor_peer, probe);
  probe->core = GNUNET_CORE_connect (cfg, probe, &initialized, &connected, &disconnected,
                                    handlers, &service);
  if (NULL == probe->core)
    reject (probe, "cannot open CORE client");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .phase = STARTING, .result = EXIT_FAILURE };
  if (argc < 7 || 0 != strcmp ("-c", argv[1]) || '\0' == argv[2][0])
  {
    fprintf (stderr, "usage: %s -c CONFIG [-L LEVEL] LOCAL_PID52 REMOTE_PID52 a|b GATE [dial]\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "core-peer-client", "CORE peer exchange probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.result;
}
