/* SPDX-License-Identifier: MPL-2.0 */
/* Verified local DHT cache traffic over one ordinary client connection. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>

#include <gnunet_util_lib.h>
#include <gnunet_dht_service.h>

enum
{
  PAYLOAD_BYTES = 32,
  MAX_OPERATIONS = 200000,
  /* Half of the offline pending PUT budget, leaving room for the other window. */
  MAX_PUT_GET_RECORDS = 512,
  MAX_WINDOW = 32,
  MAX_TIMEOUT = 300,
  REPLICATION = 2
};

static const char gate_command[] = "GO\n";

_Static_assert (sizeof(struct GNUNET_HashCode) == 64, "DHT keys must be 64 bytes");

enum Phase
{
  WARMING,
  WAIT_MEASURE,
  MEASURING,
  COMPLETE,
  FAILED
};

enum Workload
{
  GET_ONLY,
  PUT_GET
};

struct Record
{
  struct GNUNET_HashCode key;
  uint8_t payload[PAYLOAD_BYTES];
};

struct Probe;

struct Flight
{
  struct Probe *probe;
  struct GNUNET_DHT_GetHandle *request;
  const struct Record *record;
  uint64_t started_ns;
};

struct Probe
{
  const struct GNUNET_CONFIGURATION_Handle *cfg;
  struct GNUNET_DHT_Handle *dht;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_SCHEDULER_Task *gate_read;
  struct GNUNET_DISK_FileHandle *gate;
  struct Record seed;
  struct Record *corpus;
  struct Flight flight[MAX_WINDOW];
  char gate_input[sizeof(gate_command) - 1];
  size_t gate_used;
  uint64_t *samples;
  uint64_t started_ns;
  uint64_t cpu_started_ns;
  uint32_t operations;
  uint32_t warmup;
  uint32_t window;
  uint32_t timeout;
  uint32_t submitted;
  uint32_t completed;
  enum Workload workload;
  enum Phase phase;
  int result;
};

static void
reject (struct Probe *probe, const char *reason)
{
  if (FAILED == probe->phase || COMPLETE == probe->phase)
    return;
  probe->phase = FAILED;
  fprintf (stderr, "dht-cache-traffic: %s\n", reason);
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->gate_read)
    GNUNET_SCHEDULER_cancel (probe->gate_read);
  for (uint32_t i = 0; i < probe->window; ++i)
    if (NULL != probe->flight[i].request)
      GNUNET_DHT_get_stop (probe->flight[i].request);
  if (NULL != probe->dht)
    GNUNET_DHT_disconnect (probe->dht);
  if (NULL != probe->gate && GNUNET_OK != GNUNET_DISK_file_close (probe->gate))
    return;
  if (COMPLETE == probe->phase)
    probe->result = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "deadline expired before all DHT results were verified");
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
  *result = UINT64_C (1000000000) * (uint64_t) now.tv_sec + (uint64_t) now.tv_nsec;
  return true;
}

static int
compare_ns (const void *a, const void *b)
{
  const uint64_t left = *(const uint64_t *) a;
  const uint64_t right = *(const uint64_t *) b;
  return (left > right) - (left < right);
}

static uint64_t
rank_ns (const struct Probe *probe, uint32_t percentile)
{
  return probe->samples[(percentile * probe->operations + 99) / 100 - 1];
}

static void
report_done (struct Probe *probe, uint64_t finish)
{
  uint64_t cpu_finished;
  if (finish <= probe->started_ns)
  {
    reject (probe, "measured cache traffic had no elapsed time");
    return;
  }
  if (! clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &cpu_finished))
    return;
  qsort (probe->samples, probe->operations, sizeof(*probe->samples), &compare_ns);
  if (0 > printf ("DONE operations=%" PRIu32 " elapsed_ns=%" PRIu64
                  " p50_ns=%" PRIu64 " p95_ns=%" PRIu64 " p99_ns=%" PRIu64
                  " payload_bytes=%d window=%" PRIu32 " driver_cpu_ns=%" PRIu64 "\n",
                  probe->operations, finish - probe->started_ns, rank_ns (probe, 50),
                  rank_ns (probe, 95), rank_ns (probe, 99), PAYLOAD_BYTES, probe->window,
                  cpu_finished - probe->cpu_started_ns) || 0 != fflush (stdout))
  {
    reject (probe, "cannot report measured cache traffic");
    return;
  }
  probe->phase = COMPLETE;
  GNUNET_SCHEDULER_shutdown ();
}

static void submit (struct Flight *slot);
static void read_gate (void *cls);

static void
wait_for_measurement (struct Probe *probe)
{
  if (EOF == fputs ("WARM\n", stdout) || 0 != fflush (stdout))
  {
    reject (probe, "cannot report warmup");
    return;
  }
  probe->phase = WAIT_MEASURE;
  probe->gate_read = GNUNET_SCHEDULER_add_read_file (
    GNUNET_TIME_UNIT_FOREVER_REL, probe->gate, &read_gate, probe);
}

static void
received (void *cls,
          struct GNUNET_TIME_Absolute expiration,
          const struct GNUNET_HashCode *key,
          const struct GNUNET_PeerIdentity *trunc_peer,
          const struct GNUNET_DHT_PathElement *get_path,
          unsigned int get_path_length,
          const struct GNUNET_DHT_PathElement *put_path,
          unsigned int put_path_length,
          enum GNUNET_BLOCK_Type type,
          size_t size,
          const void *data)
{
  struct Flight *slot = cls;
  struct Probe *probe = slot->probe;
  (void) expiration;
  (void) trunc_peer;
  (void) get_path;
  (void) get_path_length;
  (void) put_path;
  (void) put_path_length;
  if (FAILED == probe->phase)
    return;
  if (NULL == slot->request || (WARMING != probe->phase && MEASURING != probe->phase)
      || GNUNET_BLOCK_TYPE_TEST != type || NULL == key || 0 != GNUNET_memcmp (key, &slot->record->key)
      || sizeof(slot->record->payload) != size || NULL == data || 0 != memcmp (data, slot->record->payload, size))
  {
    reject (probe, "received an unexpected cache result");
    return;
  }
  const bool measured = MEASURING == probe->phase;
  uint64_t finish = 0;
  if (measured)
  {
    if (! clock_ns (probe, CLOCK_MONOTONIC, &finish))
      return;
    probe->samples[probe->completed] = finish - slot->started_ns;
  }
  /* Each GET is a subscription. End it before reusing its window slot. */
  GNUNET_DHT_get_stop (slot->request);
  slot->request = NULL;
  ++probe->completed;

  if (probe->completed == (measured ? probe->operations : probe->warmup))
  {
    if (measured)
      report_done (probe, finish);
    else
      wait_for_measurement (probe);
  }
  else
    submit (slot);
}

static void
submit (struct Flight *slot)
{
  struct Probe *probe = slot->probe;
  const bool measured = MEASURING == probe->phase;
  if (probe->submitted == (measured ? probe->operations : probe->warmup))
    return;
  slot->record = PUT_GET == probe->workload
                 ? &probe->corpus[(measured ? probe->warmup : 0) + probe->submitted]
                 : &probe->seed;
  if (measured && ! clock_ns (probe, CLOCK_MONOTONIC, &slot->started_ns))
    return;
  /* PUT and GET are queued in order on the same connection. The PUT callback
     reports transmission only; only the subsequent exact GET counts as work. */
  if (PUT_GET == probe->workload && NULL == GNUNET_DHT_put (
        probe->dht, &slot->record->key, REPLICATION, GNUNET_DHT_RO_DEMULTIPLEX_EVERYWHERE,
        GNUNET_BLOCK_TYPE_TEST, sizeof(slot->record->payload), slot->record->payload,
        GNUNET_TIME_UNIT_FOREVER_ABS, NULL, NULL))
  {
    reject (probe, "cannot submit DHT PUT");
    return;
  }
  slot->request = GNUNET_DHT_get_start (probe->dht, GNUNET_BLOCK_TYPE_TEST, &slot->record->key,
                                      REPLICATION, GNUNET_DHT_RO_DEMULTIPLEX_EVERYWHERE,
                                      NULL, 0, &received, slot);
  if (NULL == slot->request)
    reject (probe, "cannot start DHT GET");
  else
    ++probe->submitted;
}

static void
fill_window (struct Probe *probe)
{
  for (uint32_t i = 0; i < probe->window && FAILED != probe->phase; ++i)
    submit (&probe->flight[i]);
}

static void
read_gate (void *cls)
{
  struct Probe *probe = cls;
  probe->gate_read = NULL;
  const ssize_t size = GNUNET_DISK_file_read (
    probe->gate, probe->gate_input + probe->gate_used, sizeof(probe->gate_input) - probe->gate_used);
  if (size > 0)
  {
    probe->gate_used += (size_t) size;
    if (0 != memcmp (probe->gate_input, gate_command, probe->gate_used))
    {
      reject (probe, "unexpected supervisor command");
      return;
    }
    if (sizeof(probe->gate_input) == probe->gate_used)
    {
      probe->phase = MEASURING;
      probe->submitted = probe->completed = 0;
      if (clock_ns (probe, CLOCK_PROCESS_CPUTIME_ID, &probe->cpu_started_ns)
          && clock_ns (probe, CLOCK_MONOTONIC, &probe->started_ns))
        fill_window (probe);
      return;
    }
  }
  else if (0 == size || (EINTR != errno && EAGAIN != errno && EWOULDBLOCK != errno))
  {
    reject (probe, "supervisor gate closed or unreadable");
    return;
  }
  probe->gate_read = GNUNET_SCHEDULER_add_read_file (
    GNUNET_TIME_UNIT_FOREVER_REL, probe->gate, &read_gate, probe);
}

static bool
unix_endpoint (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  const bool valid = GNUNET_OK == GNUNET_CONFIGURATION_get_value_number (cfg, "dht", "PORT", &port)
                     && 0 == port
                     && GNUNET_OK == GNUNET_CONFIGURATION_get_value_filename (cfg, "dht", "UNIXPATH", &path)
                     && NULL != path && '/' == path[0]
                     && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
                     && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return valid;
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

static int
hex_digit (char digit)
{
  if ('0' <= digit && digit <= '9')
    return digit - '0';
  if ('a' <= digit && digit <= 'f')
    return digit - 'a' + 10;
  if ('A' <= digit && digit <= 'F')
    return digit - 'A' + 10;
  return -1;
}

static bool
parse_hex (const char *text, void *output, size_t size)
{
  uint8_t *bytes = output;
  if (strlen (text) != 2 * size)
    return false;
  for (size_t i = 0; i < size; ++i)
  {
    const int high = hex_digit (text[2 * i]);
    const int low = hex_digit (text[2 * i + 1]);
    if (high < 0 || low < 0)
      return false;
    bytes[i] = (uint8_t) (16 * high + low);
  }
  return true;
}

static bool
prepare_corpus (struct Probe *probe)
{
  if (GET_ONLY == probe->workload)
    return true;
  const uint32_t count = probe->warmup + probe->operations;
  probe->corpus = calloc (count, sizeof(*probe->corpus));
  if (NULL == probe->corpus)
    return false;
  for (uint32_t i = 0; i < count; ++i)
  {
    /* Disjoint serial and concurrent runs, and no warmup or timed key reuse.
       Hash the sequence with the paired trial's seed to spread the keyspace. */
    const uint32_t sequence = htonl (probe->window * MAX_PUT_GET_RECORDS + i);
    struct Record *record = &probe->corpus[i];
    record->key = probe->seed.key;
    memcpy ((uint8_t *) &record->key + sizeof(record->key) - sizeof(sequence),
            &sequence, sizeof(sequence));
    struct GNUNET_HashCode key;
    GNUNET_CRYPTO_hash (&record->key, sizeof(record->key), &key);
    record->key = key;
    memcpy ((uint8_t *) &record->key + sizeof(record->key) - sizeof(sequence),
            &sequence, sizeof(sequence));
    memcpy (record->payload, probe->seed.payload, sizeof(record->payload));
    memcpy (record->payload + sizeof(record->payload) - sizeof(sequence), &sequence, sizeof(sequence));
  }
  return true;
}

static void
run (void *cls)
{
  struct Probe *probe = cls;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, probe->timeout), &expire, probe);
  probe->dht = GNUNET_DHT_connect (probe->cfg, probe->window);
  if (NULL == probe->dht)
  {
    reject (probe, "cannot connect to the DHT service");
    return;
  }
  for (uint32_t i = 0; i < probe->window; ++i)
    probe->flight[i].probe = probe;
  if (0 == probe->warmup)
    wait_for_measurement (probe);
  else
    fill_window (probe);
}

int
main (int argc, char **argv)
{
  struct Probe probe = { .phase = WARMING, .result = EXIT_FAILURE };
  uint32_t fd;
  if (10 != argc || '/' != argv[1][0]
      || ! parse_hex (argv[2], &probe.seed.key, sizeof(probe.seed.key))
      || ! parse_hex (argv[3], probe.seed.payload, sizeof(probe.seed.payload))
      || ! parse_range (argv[4], 1, MAX_OPERATIONS, &probe.operations)
      || ! parse_range (argv[5], 0, MAX_OPERATIONS, &probe.warmup)
      || ! parse_range (argv[6], 1, MAX_WINDOW, &probe.window)
      || ! parse_range (argv[7], 1, MAX_TIMEOUT, &probe.timeout)
      || ! parse_range (argv[8], 3, INT_MAX, &fd)
      || (0 != strcmp (argv[9], "get") && 0 != strcmp (argv[9], "put-get")))
  {
    fprintf (stderr, "usage: %s ABS_CONFIG KEY_HEX PAYLOAD_HEX OPERATIONS WARMUP"
                     " WINDOW TIMEOUT_SECONDS GATE_READ_FD get|put-get\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (0 == strcmp (argv[9], "put-get"))
  {
    if (probe.operations + probe.warmup > MAX_PUT_GET_RECORDS)
    {
      fputs ("dht-cache-traffic: too many distinct PUT/GET records\n", stderr);
      return EXIT_FAILURE;
    }
    probe.workload = PUT_GET;
  }
  struct stat metadata;
  const int flags = fcntl ((int) fd, F_GETFL);
  if (0 > flags || O_RDONLY != (flags & O_ACCMODE)
      || 0 != fstat ((int) fd, &metadata) || ! S_ISFIFO (metadata.st_mode))
  {
    fputs ("dht-cache-traffic: gate must be an inherited read-only pipe\n", stderr);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_log_setup ("dht-cache-traffic", "ERROR", NULL))
    return EXIT_FAILURE;

  struct GNUNET_CONFIGURATION_Handle *cfg = GNUNET_CONFIGURATION_create (GNUNET_OS_project_data_gnunet ());
  if (GNUNET_OK != GNUNET_CONFIGURATION_load (cfg, argv[1]) || ! unix_endpoint (cfg))
    fputs ("dht-cache-traffic: configuration must select an existing Unix DHT socket with TCP disabled\n",
           stderr);
  else
  {
    probe.cfg = cfg;
    probe.samples = calloc (probe.operations, sizeof(*probe.samples));
    if (NULL == probe.samples)
      fputs ("dht-cache-traffic: cannot allocate bounded latency samples\n", stderr);
    else if (! prepare_corpus (&probe))
      fputs ("dht-cache-traffic: cannot allocate bounded PUT/GET corpus\n", stderr);
    else if (NULL == (probe.gate = GNUNET_DISK_get_handle_from_int_fd ((int) fd)))
      fputs ("dht-cache-traffic: cannot adopt supervisor pipe\n", stderr);
    else
      GNUNET_SCHEDULER_run (&run, &probe);
    free (probe.corpus);
    free (probe.samples);
  }
  GNUNET_CONFIGURATION_destroy (cfg);
  return probe.result;
}
