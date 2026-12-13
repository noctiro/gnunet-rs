/* SPDX-License-Identifier: MPL-2.0 */
/* Windowed or paced DATA/ACK workload between two private CORE clients. */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <gnunet_util_lib.h>
#include <gnunet_core_service.h>
#include <gnunet_protocols.h>
#include <gnunet_transport_application_service.h>

enum
{
  MAX_PAYLOAD_BYTES = 8192,
  MAX_OPERATIONS = 200000,
  MAX_WINDOW = 32,
  MAX_TIMEOUT = 420,
  MAX_OFFER_RATE = 10000,
  MAX_PACE_MILLISECONDS = 30000
};

#define SECOND_NS UINT64_C (1000000000)
#define MILLISECOND_NS UINT64_C (1000000)

struct Message
{
  struct GNUNET_MessageHeader header;
  uint8_t sequence[sizeof(uint64_t)];
};

_Static_assert (sizeof(struct Message) == sizeof(struct GNUNET_MessageHeader) + sizeof(uint64_t),
                "CORE traffic sequence prefix must not have padding");
_Static_assert (MAX_PAYLOAD_BYTES + sizeof(struct GNUNET_MessageHeader) <= UINT16_MAX,
                "CORE traffic must fit the message size field");
_Static_assert (MAX_WINDOW <= 32, "echo receive mask must cover the maximum window");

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
  CONNECTING,
  WAIT_WARMUP,
  WARMING,
  WAIT_MEASURE,
  MEASURING,
  ECHOING_WARMUP,
  ECHOING_MEASURED,
  ECHOING_FINAL_ACK,
  WAIT_EXIT,
  COMPLETE,
  FAILED,
  CLEANING
};

struct Flight
{
  uint64_t started_ns;
  bool pending;
};

enum Marker
{
  NO_MARKER,
  MARKER_SENT,
  MARKER_RECEIVED,
  MARKER_ACKED
};

struct Pace
{
  struct GNUNET_SCHEDULER_Task *task;
  uint64_t offer_window_ns;
  uint64_t ack_deadline_ns;
  uint64_t drain_ns;
  uint32_t rate;
  uint32_t offered;
  uint32_t backpressured;
  uint32_t missed;
  uint32_t late;
  enum Marker marker;
  uint32_t expected;
};

struct Probe
{
  const struct GNUNET_CONFIGURATION_Handle *cfg;
  struct GNUNET_CORE_Handle *core;
  struct GNUNET_TRANSPORT_ApplicationHandle *transport;
  struct GNUNET_TRANSPORT_ApplicationSuggestHandle *interest;
  struct GNUNET_MQ_Handle *peer_mq;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_SCHEDULER_Task *gate_read;
  struct GNUNET_DISK_FileHandle *gate;
  struct GNUNET_PeerIdentity local;
  struct GNUNET_PeerIdentity remote;
  struct Flight flight[MAX_WINDOW];
  uint32_t batch;
  struct Pace pace;
  uint8_t data[MAX_PAYLOAD_BYTES - sizeof(uint64_t)];
  uint64_t *samples;
  uint64_t started_ns;
  uint64_t cpu_started_ns;
  uint32_t warmup;
  uint32_t operations;
  uint32_t window;
  uint32_t payload_bytes;
  uint32_t floor;
  uint32_t next;
  uint32_t seen;
  uint32_t submitted;
  uint32_t handed_off;
  bool diagnose;
  enum Phase phase;
  bool initiator;
  int result;
};

static void
diagnose (const struct Probe *probe, const char *reason)
{
  uint32_t pending = 0;
  uint32_t verified = probe->initiator ? probe->next : probe->floor;
  for (uint32_t index = 0; index < MAX_WINDOW; ++index)
  {
    if (probe->flight[index].pending)
    {
      pending |= UINT32_C (1) << index;
      --verified;
    }
    if (probe->seen & (UINT32_C (1) << index))
      ++verified;
  }
  fprintf (stderr, "core-traffic: %s; role=%s phase=%d floor=%" PRIu32 " next=%" PRIu32
                   " pending_slots=%08" PRIx32 " receive_mask=%08" PRIx32 " window=%" PRIu32 "\n",
           reason, probe->initiator ? "sender" : "receiver", (int) probe->phase,
           probe->floor, probe->next, pending, probe->seen, probe->window);
  if (probe->diagnose)
    fprintf (stderr, "core-traffic: submitted=%" PRIu32 " mq_handed_off=%" PRIu32
                     " verified_%s=%" PRIu32 " marker_submitted=%d\n",
             probe->submitted, probe->handed_off, probe->initiator ? "ack" : "data", verified,
             MARKER_SENT == probe->pace.marker || MARKER_ACKED == probe->pace.marker);
}

static void
reject (struct Probe *probe, const char *reason)
{
  if (COMPLETE == probe->phase || FAILED == probe->phase || CLEANING == probe->phase)
    return;
  diagnose (probe, reason);
  probe->phase = FAILED;
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  const bool complete = COMPLETE == probe->phase;
  if (FAILED != probe->phase && (! complete || probe->diagnose))
    diagnose (probe, complete ? "complete" : "shutdown before supervisor completion");
  probe->phase = CLEANING;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->gate_read)
    GNUNET_SCHEDULER_cancel (probe->gate_read);
  if (NULL != probe->pace.task)
    GNUNET_SCHEDULER_cancel (probe->pace.task);
  if (NULL != probe->core)
    GNUNET_CORE_disconnect (probe->core);
  if (NULL != probe->interest)
    GNUNET_TRANSPORT_application_suggest_cancel (probe->interest);
  if (NULL != probe->transport)
    GNUNET_TRANSPORT_application_done (probe->transport);
  free (probe->samples);
  if ((NULL == probe->gate || GNUNET_OK == GNUNET_DISK_file_close (probe->gate)) && complete)
    probe->result = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "deadline expired before supervisor completion");
}

static bool
observe (const char *event, const struct GNUNET_PeerIdentity *peer)
{
  return 0 <= printf ("%s %s\n", event, GNUNET_i2s_full (peer)) && 0 == fflush (stdout);
}

static bool
clock_ns (struct Probe *probe, clockid_t clock, uint64_t *result)
{
  struct timespec now;
  if (0 != clock_gettime (clock, &now))
  {
    reject (probe, "cannot read benchmark clock");
    return false;
  }
  *result = SECOND_NS * (uint64_t) now.tv_sec + (uint64_t) now.tv_nsec;
  return true;
}

static void
handed_off (void *cls)
{
  struct Probe *probe = cls;
  ++probe->handed_off;
}

static void
report_echoed (void *cls)
{
  struct Probe *probe = cls;
  if (probe->diagnose)
    handed_off (probe);
  uint64_t cpu_finished;
  if (ECHOING_FINAL_ACK != probe->phase || ! clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &cpu_finished))
    return;
  if (0 > printf ("ECHOED %" PRIu32 " receiver_cpu_ns=%" PRIu64 "\n",
                  probe->floor, cpu_finished - probe->cpu_started_ns) || 0 != fflush (stdout))
    reject (probe, "cannot report completed DATA receipt");
  else
    probe->phase = WAIT_EXIT;
}

static void
submit (struct Probe *probe, uint32_t sequence)
{
  struct Message *message;
  const size_t extra = probe->initiator ? probe->payload_bytes - sizeof(message->sequence) : 0;
  struct GNUNET_MQ_Envelope *envelope = GNUNET_MQ_msg_extra (message, extra, GNUNET_MESSAGE_TYPE_DUMMY);
  const uint64_t wire_sequence = GNUNET_htonll (sequence);
  memcpy (message->sequence, &wire_sequence, sizeof(wire_sequence));
  if (extra > 0)
    memcpy (&message[1], probe->data, extra);
  /* Benchmark ordinary application traffic, which is eligible even when the
     official CORE session has not reported excess bandwidth. */
  const uint32_t limit = sequence < probe->warmup ? probe->warmup : probe->warmup + probe->operations;
  const uint32_t offset = sequence < probe->warmup ? sequence : sequence - probe->warmup;
  const bool cork = NO_MARKER == probe->pace.marker && sequence + 1 < limit
                    && probe->floor < limit && (offset + 1) % probe->batch != 0;
  GNUNET_MQ_env_set_options (envelope, GNUNET_MQ_PRIO_BEST_EFFORT | (cork ? GNUNET_MQ_PREF_CORK_ALLOWED : 0));
  /* Close the receiver's CPU window at the local CORE handoff. The sender
     independently verifies delivery when it receives this ACK. */
  if (ECHOING_FINAL_ACK == probe->phase)
    GNUNET_MQ_notify_sent (envelope, &report_echoed, probe);
  else if (probe->diagnose)
    GNUNET_MQ_notify_sent (envelope, &handed_off, probe);
  if (probe->diagnose)
    ++probe->submitted;
  GNUNET_MQ_send (probe->peer_mq, envelope);
}

static void
fill_window (struct Probe *probe)
{
  const bool measured = MEASURING == probe->phase;
  const uint32_t limit = probe->warmup + (measured ? probe->operations : 0);
  /* The floor advances only when the entire earliest prefix is acknowledged.
     Hence neither MQ can hold more than the selected window, even if reordered. */
  while (probe->next < limit && probe->next - probe->floor < probe->window)
  {
    struct Flight *slot = &probe->flight[probe->next % probe->window];
    if (measured && ! clock_ns (probe, CLOCK_MONOTONIC, &slot->started_ns))
      return;
    slot->pending = true;
    submit (probe, probe->next++);
  }
}

static int
compare_ns (const void *a, const void *b)
{
  const uint64_t left = *(const uint64_t *) a;
  const uint64_t right = *(const uint64_t *) b;
  return (left > right) - (left < right);
}

static uint64_t
rank_ns (const struct Probe *probe, uint32_t completed, uint32_t percentile)
{
  return 0 == completed ? 0 : probe->samples[(percentile * completed + 99) / 100 - 1];
}

static void
report_warmed (struct Probe *probe)
{
  if (0 > printf ("WARMED %" PRIu32 "\n", probe->warmup) || 0 != fflush (stdout))
    reject (probe, "cannot report warmup");
  else
    probe->phase = WAIT_MEASURE;
}

static void
report_done (struct Probe *probe, uint64_t elapsed)
{
  uint64_t cpu_finished;
  const uint32_t completed = probe->floor - probe->warmup;
  if (0 == elapsed)
  {
    reject (probe, "measured traffic had no elapsed time");
    return;
  }
  if (! clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &cpu_finished))
    return;
  qsort (probe->samples, completed, sizeof(*probe->samples), &compare_ns);
  const uint64_t p50 = rank_ns (probe, completed, 50);
  const uint64_t p95 = rank_ns (probe, completed, 95);
  const uint64_t p99 = rank_ns (probe, completed, 99);
  const uint64_t cpu = cpu_finished - probe->cpu_started_ns;
  int wrote;
  if (0 == probe->pace.rate)
    wrote = printf ("DONE operations=%" PRIu32 " elapsed_ns=%" PRIu64
                    " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " p99_ns=%" PRIu64
                    " payload_bytes=%" PRIu32 " window=%" PRIu32 " driver_cpu_ns=%" PRIu64 "\n",
                    completed, elapsed, p50, p95, p99, probe->payload_bytes, probe->window, cpu);
  else
    wrote = printf ("PACED operations=%" PRIu32 " elapsed_ns=%" PRIu64
                    " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " p99_ns=%" PRIu64
                    " payload_bytes=%" PRIu32 " window=%" PRIu32 " driver_cpu_ns=%" PRIu64
                    " offered_operations=%" PRIu32 " offer_window_ns=%" PRIu64
                    " backpressured_operations=%" PRIu32 " scheduler_missed_operations=%" PRIu32
                    " late_operations=%" PRIu32 "\n",
                    completed, elapsed, p50, p95, p99, probe->payload_bytes, probe->window, cpu,
                    probe->operations, probe->pace.offer_window_ns, probe->pace.backpressured,
                    probe->pace.missed, probe->pace.late);
  if (0 > wrote || 0 != fflush (stdout))
    reject (probe, "cannot report measured traffic");
  else
    probe->phase = WAIT_EXIT;
}

static uint64_t
slot_offset (uint32_t index, uint32_t rate)
{
  /* The first integer nanosecond belonging to this slot. */
  return (index * SECOND_NS + rate - 1) / rate;
}

static uint32_t
data_limit (const struct Probe *probe)
{
  return probe->warmup + probe->operations;
}

static uint32_t
marker_sequence (const struct Probe *probe, uint32_t end)
{
  return data_limit (probe) + (1 == probe->batch ? 0 : end - probe->warmup);
}

enum PaceAction
{
  WAIT_FOR_TRAFFIC,
  SEND_MARKER,
  REPORT_DONE
};

static enum PaceAction
advance_sender (struct Probe *probe, uint64_t elapsed)
{
  if (MARKER_ACKED == probe->pace.marker && probe->floor == probe->next)
    return REPORT_DONE;
  if (NO_MARKER != probe->pace.marker || elapsed < probe->pace.offer_window_ns
      || probe->pace.offered != probe->operations
      || probe->next - probe->floor >= (1 == probe->batch ? 1 : probe->window))
    return WAIT_FOR_TRAFFIC;
  probe->pace.marker = MARKER_SENT;
  return SEND_MARKER;
}

static void
finish_offering (struct Probe *probe, uint64_t elapsed)
{
  switch (advance_sender (probe, elapsed))
  {
  case WAIT_FOR_TRAFFIC:
    return;
  case SEND_MARKER:
    submit (probe, marker_sequence (probe, probe->next));
    return;
  case REPORT_DONE:
    if (NULL != probe->pace.task)
      GNUNET_SCHEDULER_cancel (probe->pace.task);
    probe->pace.task = NULL;
    report_done (probe, elapsed);
  }
}

static bool
within_drain (struct Probe *probe, uint64_t elapsed)
{
  if (elapsed < probe->pace.offer_window_ns + probe->pace.drain_ns)
    return true;
  fprintf (stderr, "core-traffic: paced drain completed=%" PRIu32 " outstanding=%" PRIu32
                   " backpressured=%" PRIu32 " missed=%" PRIu32 "\n",
           probe->floor - probe->warmup, probe->next - probe->floor,
           probe->pace.backpressured, probe->pace.missed);
  reject (probe, "paced CORE drain expired before the final verified ACK");
  return false;
}

static void
pace_due (void *cls)
{
  struct Probe *probe = cls;
  struct Pace *pace = &probe->pace;
  uint64_t now;
  pace->task = NULL;
  if (! clock_ns (probe, CLOCK_MONOTONIC, &now))
    return;
  const uint64_t elapsed = now - probe->started_ns;
  uint64_t next_offset;
  if (elapsed >= pace->offer_window_ns)
  {
    pace->missed += probe->operations - pace->offered;
    pace->offered = probe->operations;
    if (! within_drain (probe, elapsed))
      return;
    finish_offering (probe, elapsed);
    next_offset = pace->offer_window_ns + pace->drain_ns;
  }
  else
  {
    const uint32_t slot = (uint32_t) (elapsed * pace->rate / SECOND_NS);
    if (slot >= pace->offered)
    {
      /* Never catch up with a burst: only the currently offered slot may
         submit. Older unserved slots expired at their next release. */
      pace->missed += slot - pace->offered;
      pace->offered = slot + 1;
      if (probe->next - probe->floor == probe->window)
        ++pace->backpressured;
      else
      {
        struct Flight *flight = &probe->flight[probe->next % probe->window];
        flight->started_ns = probe->started_ns + slot_offset (slot, pace->rate);
        flight->pending = true;
        submit (probe, probe->next++);
      }
    }
    next_offset = slot_offset (pace->offered, pace->rate);
  }
  const struct GNUNET_TIME_Relative delay = { .rel_value_us = (next_offset - elapsed + 999) / 1000 };
  pace->task = GNUNET_SCHEDULER_add_delayed (delay, &pace_due, probe);
}

static bool
receive_ack (struct Probe *probe, uint32_t sequence)
{
  if (sequence < probe->floor || sequence >= probe->next
      || ! probe->flight[sequence % probe->window].pending)
    return false;
  probe->flight[sequence % probe->window].pending = false;
  while (probe->floor < probe->next && ! probe->flight[probe->floor % probe->window].pending)
    ++probe->floor;
  return true;
}

static void
acknowledged (struct Probe *probe, uint32_t sequence)
{
  uint64_t finish = 0;
  if (MEASURING == probe->phase
      && (! clock_ns (probe, CLOCK_MONOTONIC, &finish)
          || (0 != probe->pace.rate && ! within_drain (probe, finish - probe->started_ns))))
    return;
  if (! receive_ack (probe, sequence))
  {
    reject (probe, "received an unexpected or duplicate ACK");
    return;
  }
  if (MEASURING == probe->phase)
  {
    const uint64_t latency = finish - probe->flight[sequence % probe->window].started_ns;
    if (0 != probe->pace.rate && latency > probe->pace.ack_deadline_ns)
      ++probe->pace.late;
    probe->samples[sequence - probe->warmup] = latency;
  }
  if (WARMING == probe->phase && probe->floor == probe->warmup)
    report_warmed (probe);
  else if (MEASURING == probe->phase && 0 != probe->pace.rate)
    finish_offering (probe, finish - probe->started_ns);
  else if (MEASURING == probe->phase && probe->floor == data_limit (probe))
    report_done (probe, finish - probe->started_ns);
  else
    fill_window (probe);
}

static bool
finish_receiver (struct Probe *probe)
{
  if (MARKER_RECEIVED != probe->pace.marker || probe->floor != probe->pace.expected)
    return false;
  probe->pace.marker = MARKER_ACKED;
  probe->phase = ECHOING_FINAL_ACK;
  return true;
}

static bool
receive_data (struct Probe *probe, uint32_t sequence)
{
  if (sequence < probe->floor || sequence - probe->floor >= probe->window
      || (MARKER_RECEIVED == probe->pace.marker && sequence >= probe->pace.expected))
    return false;
  const uint32_t mask = UINT32_C (1) << (sequence - probe->floor);
  if (0 != (probe->seen & mask))
    return false;
  probe->seen |= mask;
  while (0 != (probe->seen & 1))
  {
    probe->seen >>= 1;
    ++probe->floor;
  }
  return true;
}

static void
reflect (struct Probe *probe, const struct Message *message, uint32_t sequence)
{
  if (0 != memcmp (&message[1], probe->data, probe->payload_bytes - sizeof(message->sequence))
      || ! receive_data (probe, sequence))
  {
    reject (probe, "received invalid, duplicate or out-of-window DATA");
    return;
  }
  if (0 == probe->pace.rate && probe->floor == data_limit (probe))
    probe->phase = ECHOING_FINAL_ACK;
  submit (probe, sequence);
  if (finish_receiver (probe))
    submit (probe, marker_sequence (probe, probe->floor));
}

static bool
receive_marker (struct Probe *probe, uint64_t sequence)
{
  const uint64_t count = sequence - data_limit (probe);
  if (NO_MARKER != probe->pace.marker || count > probe->operations
      || (1 == probe->batch && 0 != count))
    return false;
  const uint32_t end = 1 == probe->batch ? probe->floor : probe->warmup + (uint32_t) count;
  if (end < probe->floor || end - probe->floor >= probe->window
      || 0 != (probe->seen >> (end - probe->floor)))
    return false;
  probe->pace.expected = end;
  probe->pace.marker = MARKER_RECEIVED;
  return true;
}

static bool
receive_marker_ack (struct Probe *probe, uint64_t sequence)
{
  if (MARKER_SENT != probe->pace.marker || sequence != marker_sequence (probe, probe->next))
    return false;
  probe->pace.marker = MARKER_ACKED;
  return true;
}

static void
finish_paced (struct Probe *probe, const struct Message *message, uint64_t sequence)
{
  if (ECHOING_MEASURED == probe->phase
      && 0 == memcmp (&message[1], probe->data, probe->payload_bytes - sizeof(message->sequence))
      && receive_marker (probe, sequence))
  {
    if (finish_receiver (probe))
      submit (probe, sequence);
    return;
  }
  if (MEASURING == probe->phase && receive_marker_ack (probe, sequence))
  {
    uint64_t now;
    if (! clock_ns (probe, CLOCK_MONOTONIC, &now) || ! within_drain (probe, now - probe->started_ns))
      return;
    finish_offering (probe, now - probe->started_ns);
    return;
  }
  reject (probe, "received unexpected paced completion marker");
}

static bool
check_pacing (void)
{
  struct Probe sender = { .warmup = 3, .operations = 9, .window = 4, .batch = 2,
                          .floor = 3, .next = 7, .pace = { .offer_window_ns = 10, .offered = 9 } };
  struct Probe receiver = sender;
  for (uint32_t slot = 0; slot < sender.window; ++slot)
    sender.flight[slot].pending = true;
  if (WAIT_FOR_TRAFFIC != advance_sender (&sender, 10)
      || ! receive_data (&receiver, 3) || ! receive_ack (&sender, 3)
      || WAIT_FOR_TRAFFIC != advance_sender (&sender, 9)
      || SEND_MARKER != advance_sender (&sender, 10)
      || WAIT_FOR_TRAFFIC != advance_sender (&sender, 10))
    return false;
  const uint32_t marker = marker_sequence (&sender, sender.next);
  if (! receive_data (&receiver, 6) || receive_data (&receiver, 6)
      || receive_marker (&receiver, marker - 1) || receive_marker (&receiver, marker + 1)
      || receive_marker (&receiver, UINT64_MAX) || ! receive_marker (&receiver, marker)
      || receive_marker (&receiver, marker) || finish_receiver (&receiver)
      || receive_data (&receiver, 7) || ! receive_data (&receiver, 5) || finish_receiver (&receiver)
      || ! receive_data (&receiver, 4) || ! finish_receiver (&receiver) || finish_receiver (&receiver)
      || ECHOING_FINAL_ACK != receiver.phase || marker_sequence (&receiver, receiver.floor) != marker)
    return false;
  if (receive_marker_ack (&sender, marker - 1) || ! receive_marker_ack (&sender, marker)
      || receive_marker_ack (&sender, marker) || WAIT_FOR_TRAFFIC != advance_sender (&sender, 11)
      || ! receive_ack (&sender, 6) || receive_ack (&sender, 6) || ! receive_ack (&sender, 5)
      || WAIT_FOR_TRAFFIC != advance_sender (&sender, 12) || ! receive_ack (&sender, 4)
      || REPORT_DONE != advance_sender (&sender, 13))
    return false;
  for (uint32_t count = 0; count <= sender.operations; ++count)
  {
    sender.pace.marker = NO_MARKER;
    sender.floor = sender.next = sender.warmup + count;
    receiver = sender;
    const uint32_t end = marker_sequence (&sender, sender.next);
    if (SEND_MARKER != advance_sender (&sender, 10) || ! receive_marker (&receiver, end)
        || ! finish_receiver (&receiver) || WAIT_FOR_TRAFFIC != advance_sender (&sender, 11)
        || ! receive_marker_ack (&sender, end) || REPORT_DONE != advance_sender (&sender, 12))
      return false;
  }
  sender.batch = 1;
  sender.pace.marker = NO_MARKER;
  receiver = sender;
  --sender.floor;
  sender.flight[sender.floor % sender.window].pending = true;
  const uint32_t base = data_limit (&sender);
  return WAIT_FOR_TRAFFIC == advance_sender (&sender, 10) && receive_ack (&sender, sender.floor)
         && SEND_MARKER == advance_sender (&sender, 11) && marker_sequence (&sender, sender.next) == base
         && ! receive_marker (&receiver, base + 1) && receive_marker (&receiver, base);
}

static int
check_message (void *cls, const struct Message *message)
{
  struct Probe *probe = cls;
  if (NULL == probe)
    return GNUNET_SYSERR;
  const size_t payload = probe->initiator ? sizeof(message->sequence) : probe->payload_bytes;
  const size_t expected = sizeof(message->header) + payload;
  if (ntohs (message->header.size) == expected)
    return GNUNET_OK;
  reject (probe, "received a DATA or ACK with the wrong extent");
  return GNUNET_SYSERR;
}

static void
handle_message (void *cls, const struct Message *message)
{
  struct Probe *probe = cls;
  if (NULL == probe || FAILED == probe->phase || CLEANING == probe->phase)
    return;
  /* The sender releases no measured DATA until every warmup ACK returns. */
  if (ECHOING_WARMUP == probe->phase && probe->floor == probe->warmup)
  {
    if (! clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &probe->cpu_started_ns))
      return;
    probe->phase = ECHOING_MEASURED;
  }
  uint64_t wire_sequence;
  memcpy (&wire_sequence, message->sequence, sizeof(wire_sequence));
  const uint64_t sequence = GNUNET_ntohll (wire_sequence);
  if (0 != probe->pace.rate && sequence >= data_limit (probe))
  {
    finish_paced (probe, message, sequence);
    return;
  }
  if (sequence >= data_limit (probe))
  {
    reject (probe, "received a sequence outside the configured traffic run");
    return;
  }
  if (ECHOING_WARMUP == probe->phase || ECHOING_MEASURED == probe->phase)
    reflect (probe, message, (uint32_t) sequence);
  else if (WARMING == probe->phase || MEASURING == probe->phase)
    acknowledged (probe, (uint32_t) sequence);
  else
    reject (probe, "received traffic before or after its configured phase");
}

static bool
start_interest (struct Probe *probe)
{
  const struct GNUNET_BANDWIDTH_Value32NBO bandwidth = { 0 };
  probe->transport = GNUNET_TRANSPORT_application_init (probe->cfg);
  if (NULL == probe->transport)
    return false;
  probe->interest = GNUNET_TRANSPORT_application_suggest (
    probe->transport, &probe->remote, GNUNET_MQ_PRIO_BACKGROUND, bandwidth);
  return NULL != probe->interest;
}

static void
connected_checkpoint (struct Probe *probe)
{
  if (CONNECTING != probe->phase || NULL == probe->peer_mq)
    return;
  if (! observe ("CONNECTED", &probe->remote))
    reject (probe, "cannot report the connected CORE peer");
  else
    probe->phase = probe->initiator ? WAIT_WARMUP : ECHOING_WARMUP;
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
    probe->phase = CONNECTING;
    if (probe->initiator && ! start_interest (probe))
      reject (probe, "cannot suggest the remote peer to TRANSPORT");
    else
      connected_checkpoint (probe);
  }
  else if (WAIT_WARMUP == probe->phase && 'W' == command)
  {
    probe->phase = WARMING;
    if (0 == probe->warmup)
      report_warmed (probe);
    else
      fill_window (probe);
  }
  else if (WAIT_MEASURE == probe->phase && 'M' == command)
  {
    probe->phase = MEASURING;
    if (clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &probe->cpu_started_ns)
        && clock_ns (probe, CLOCK_MONOTONIC, &probe->started_ns))
    {
      if (0 == probe->pace.rate)
        fill_window (probe);
      else
        pace_due (probe);
    }
  }
  else if (WAIT_EXIT == probe->phase && 'Q' == command)
  {
    probe->phase = COMPLETE;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  else
    reject (probe, "unexpected supervisor command");

rearm:
  if (FAILED != probe->phase)
    probe->gate_read = GNUNET_SCHEDULER_add_read_file (
      GNUNET_TIME_UNIT_FOREVER_REL, probe->gate, &read_gate, probe);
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
  if (! observe ("READY", peer))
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
    return NULL; /* The synthetic self connection never carries workload traffic. */
  if (0 != GNUNET_memcmp (peer, &probe->remote) || NULL != probe->peer_mq)
  {
    reject (probe, "unexpected remote CORE identity or repeated connection");
    return NULL;
  }
  if (probe->initiator && WAIT_START == probe->phase)
  {
    reject (probe, "remote CORE connected before the timed connection request");
    return NULL;
  }
  probe->peer_mq = mq;
  connected_checkpoint (probe);
  return probe;
}

static void
disconnected (void *cls, const struct GNUNET_PeerIdentity *peer, void *peer_cls)
{
  struct Probe *probe = cls;
  if (probe == peer_cls)
    probe->peer_mq = NULL;
  if (WAIT_EXIT != probe->phase && (NULL == peer || 0 != GNUNET_memcmp (peer, &probe->local)))
    reject (probe, "remote CORE peer disconnected before cleanup");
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

static bool
parse_range (const char *text, uint32_t min, uint32_t max, uint32_t *value)
{
  uint32_t number = 0;
  if ('\0' == *text)
    return false;
  for (; '\0' != *text; ++text)
  {
    if (*text < '0' || *text > '9')
      return false;
    const uint32_t digit = (uint32_t) (*text - '0');
    if (number > max / 10 || (number == max / 10 && digit > max % 10))
      return false;
    number = number * 10 + digit;
  }
  if (number < min)
    return false;
  *value = number;
  return true;
}

static bool
parse_pace (struct Probe *probe, char *const *args, uint32_t timeout)
{
  uint32_t deadline_ms;
  uint32_t drain_ms;
  struct Pace *pace = &probe->pace;
  if (! parse_range (args[0], 1, MAX_OFFER_RATE, &pace->rate)
      || ! parse_range (args[1], 1, MAX_PACE_MILLISECONDS, &deadline_ms)
      || ! parse_range (args[2], 1, MAX_PACE_MILLISECONDS, &drain_ms))
    return false;
  pace->offer_window_ns = slot_offset (probe->operations, pace->rate);
  pace->ack_deadline_ns = deadline_ms * MILLISECOND_NS;
  pace->drain_ns = drain_ms * MILLISECOND_NS;
  return pace->offer_window_ns + pace->drain_ns < timeout * SECOND_NS;
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Probe *probe = cls;
  const struct GNUNET_MQ_MessageHandler handlers[] = {
    GNUNET_MQ_hd_var_size (message, GNUNET_MESSAGE_TYPE_DUMMY, struct Message, NULL),
    GNUNET_MQ_handler_end ()
  };
  uint32_t timeout;
  size_t count = 0;
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  while (NULL != args[count])
    ++count;
  if ((9 != count && 12 != count) || ! parse_peer (args[0], &probe->local) || ! parse_peer (args[1], &probe->remote)
      || 0 == GNUNET_memcmp (&probe->local, &probe->remote)
      || (0 != strcmp (args[2], "a") && 0 != strcmp (args[2], "b"))
      || ! parse_range (args[4], 0, MAX_OPERATIONS, &probe->warmup)
      || ! parse_range (args[5], 1, MAX_OPERATIONS, &probe->operations)
      || ! parse_range (args[6], 1, MAX_WINDOW, &probe->window)
      || ! parse_range (args[7], 1, MAX_TIMEOUT, &timeout)
      || ! parse_range (args[8], sizeof(uint64_t), MAX_PAYLOAD_BYTES, &probe->payload_bytes)
      || (12 == count && ! parse_pace (probe, &args[9], timeout)))
  {
    reject (probe, "expected distinct LOCAL_PID52 REMOTE_PID52 a|b GATE"
            " WARMUP OPERATIONS WINDOW TIMEOUT_SECONDS PAYLOAD_BYTES"
            " [OFFER_RATE ACK_DEADLINE_MS DRAIN_TIMEOUT_MS]");
    return;
  }
  probe->initiator = 'a' == args[2][0];
  probe->batch = 1;
  const char *batch = getenv ("GNUNET_CORE_TRAFFIC_BATCH");
  if (NULL != batch && ! parse_range (batch, 1, probe->window, &probe->batch))
  {
    reject (probe, "invalid CORE batch size");
    return;
  }
  probe->diagnose = NULL != getenv ("GNUNET_CORE_TRAFFIC_DIAGNOSE");
  if (! unix_endpoint (cfg, "core") || (probe->initiator && ! unix_endpoint (cfg, "transport")))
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
  if (probe->initiator)
  {
    probe->samples = calloc (probe->operations, sizeof(*probe->samples));
    if (NULL == probe->samples)
    {
      reject (probe, "cannot allocate bounded latency samples");
      return;
    }
  }
  for (size_t n = 0; n < sizeof(probe->data); ++n)
    probe->data[n] = (uint8_t) n;
  probe->cfg = cfg;
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, timeout), &expire, probe);
  probe->core = GNUNET_CORE_connect (cfg, probe, &initialized, &connected, &disconnected,
                                    handlers, &service);
  if (NULL == probe->core)
    reject (probe, "cannot open CORE client");
}

int
main (int argc, char **argv)
{
  if (2 == argc && 0 == strcmp (argv[1], "--check-pacing"))
    return check_pacing () ? EXIT_SUCCESS : EXIT_FAILURE;
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .phase = STARTING, .result = EXIT_FAILURE };
  if (argc < 12 || 0 != strcmp ("-c", argv[1]) || '\0' == argv[2][0])
  {
    fprintf (stderr, "usage: %s -c CONFIG [-L LEVEL] LOCAL_PID52 REMOTE_PID52 a|b GATE"
                     " WARMUP OPERATIONS WINDOW TIMEOUT_SECONDS PAYLOAD_BYTES"
                     " [OFFER_RATE ACK_DEADLINE_MS DRAIN_TIMEOUT_MS]\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "core-traffic", "Windowed CORE traffic probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.result;
}
