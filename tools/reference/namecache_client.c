/* SPDX-License-Identifier: MPL-2.0 */
/* Exercise the public NAMECACHE client against a configured private Unix socket. */
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <gnunet_util_lib.h>
#include <gnunet_gnsrecord_lib.h>
#include <gnunet_namecache_service.h>

enum Mode
{
  FIXTURE,
  CYCLE_FIXTURE,
  SEED,
  HIT,
  DELETE,
  MISS
};

static const char *const mode_names[] = {
  [FIXTURE] = "fixture", [CYCLE_FIXTURE] = "cycle-fixture",
  [SEED] = "seed", [HIT] = "hit", [DELETE] = "delete", [MISS] = "miss"
};

/* The performance harness admits at most 32 concurrent IPC workers. */
enum { MAX_CYCLE_FIXTURES = 32 };

struct Probe
{
  struct GNUNET_NAMECACHE_Handle *service;
  struct GNUNET_NAMECACHE_QueueEntry *mutation;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_GNSRECORD_Block *expected;
  size_t size;
  enum Mode mode;
  bool complete;
  int status;
};

static bool
unix_endpoint (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  bool valid;

  if (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, "namecache", "PORT", &port)
      || 0 != port)
    return false;
  valid = GNUNET_OK == GNUNET_CONFIGURATION_get_value_filename (cfg, "namecache", "UNIXPATH", &path)
          && NULL != path && '/' == path[0]
          && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
          && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return valid;
}

static bool
load_expected (struct Probe *probe, const char *path)
{
  struct stat metadata;
  int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return false;
  if (0 != fstat (fd, &metadata) || ! S_ISREG (metadata.st_mode)
      || metadata.st_size < (off_t) sizeof(*probe->expected)
      || metadata.st_size > GNUNET_NAMECACHE_MAX_VALUE_SIZE)
  {
    close (fd);
    return false;
  }
  FILE *stream = fdopen (fd, "rb");
  if (NULL == stream)
  {
    close (fd);
    return false;
  }
  probe->size = (size_t) metadata.st_size;
  probe->expected = malloc (probe->size);
  bool valid = NULL != probe->expected
               && probe->size == fread (probe->expected, 1, probe->size, stream)
               && EOF == fgetc (stream) && ! ferror (stream)
               && probe->size == GNUNET_GNSRECORD_block_get_size (probe->expected)
               && GNUNET_OK == GNUNET_GNSRECORD_block_verify (probe->expected);
  return 0 == fclose (stream) && valid;
}

static bool
write_new (const char *path, const struct GNUNET_GNSRECORD_Block *block)
{
  int fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, S_IRUSR | S_IWUSR);
  if (fd < 0)
    return false;
  FILE *stream = fdopen (fd, "wb");
  if (NULL == stream)
  {
    close (fd);
    unlink (path);
    return false;
  }
  size_t size = GNUNET_GNSRECORD_block_get_size (block);
  bool written = size == fwrite (block, 1, size, stream);
  if (0 == fclose (stream) && written)
    return true;
  unlink (path);
  return false;
}

static struct GNUNET_GNSRECORD_Block *
seal (struct GNUNET_GNSRECORD_EncryptionContext *context,
      const char *label,
      struct GNUNET_TIME_Absolute expiry, const uint8_t value[4])
{
  const struct GNUNET_GNSRECORD_Data record = {
    .data = value,
    .expiration_time = expiry.abs_value_us,
    .data_size = 4,
    .record_type = GNUNET_DNSPARSER_TYPE_A
  };
  ssize_t size = GNUNET_GNSRECORD_records_get_size (1, &record);
  if (size <= 0 || size > GNUNET_NAMECACHE_MAX_VALUE_SIZE)
    return NULL;
  size_t length = (size_t) size;
  struct GNUNET_GNSRECORD_Block *block = NULL;
  unsigned char *rdata = GNUNET_malloc (length);
  if (GNUNET_OK != GNUNET_GNSRECORD_record_data_to_rdata (1, &record, rdata, length)
      || GNUNET_OK != context->seal (context->cls, label, expiry, rdata, length, &block))
    GNUNET_free (block);
  GNUNET_free (rdata);
  return block;
}

static bool
create_fixtures (const char *first_path, const char *replacement_path)
{
  static const char label[] = "namecache-interop";
  const uint8_t first_value[4] = {192, 0, 2, 31};
  const uint8_t replacement_value[4] = {192, 0, 2, 32};
  struct GNUNET_CRYPTO_BlindablePrivateKey key = {.type = htonl (GNUNET_GNSRECORD_TYPE_EDKEY)};
  GNUNET_CRYPTO_eddsa_key_create (&key.eddsa_key);
  struct GNUNET_GNSRECORD_EncryptionContext *context = GNUNET_GNSRECORD_encryption_context_setup_owner (&key);
  if (NULL == context)
  {
    GNUNET_CRYPTO_private_key_clear (&key);
    return false;
  }
  struct GNUNET_TIME_Absolute now = GNUNET_TIME_absolute_get ();
  struct GNUNET_TIME_Absolute first_expiry = GNUNET_TIME_absolute_add (now, GNUNET_TIME_UNIT_HOURS);
  struct GNUNET_TIME_Absolute replacement_expiry = GNUNET_TIME_absolute_add (
    first_expiry, GNUNET_TIME_UNIT_HOURS);
  struct GNUNET_GNSRECORD_Block *first = seal (context, label, first_expiry, first_value);
  struct GNUNET_GNSRECORD_Block *replacement = seal (context, label, replacement_expiry, replacement_value);
  GNUNET_GNSRECORD_encryption_context_destroy (context);
  GNUNET_CRYPTO_private_key_clear (&key);
  struct GNUNET_HashCode first_query;
  struct GNUNET_HashCode replacement_query;
  bool ready = NULL != first && NULL != replacement
               && GNUNET_OK == GNUNET_GNSRECORD_query_from_block (first, &first_query)
               && GNUNET_OK == GNUNET_GNSRECORD_query_from_block (replacement, &replacement_query)
               && 0 == GNUNET_memcmp (&first_query, &replacement_query)
               && write_new (first_path, first);
  bool written = ready && write_new (replacement_path, replacement);
  if (ready && ! written)
    unlink (first_path);
  GNUNET_free (first);
  GNUNET_free (replacement);
  return written;
}

static bool
create_cycle_fixtures (const char *directory, const char *count_text)
{
  struct stat metadata;
  const size_t digits = strspn (count_text, "0123456789");
  if ('/' != directory[0] || 0 != lstat (directory, &metadata) || ! S_ISDIR (metadata.st_mode)
      || 0 == digits || digits > 2 || '\0' != count_text[digits])
    return false;
  const unsigned long count = strtoul (count_text, NULL, 10);
  if (0 == count || count > MAX_CYCLE_FIXTURES)
    return false;

  const struct GNUNET_TIME_Absolute expiry = GNUNET_TIME_relative_to_absolute (GNUNET_TIME_UNIT_HOURS);
  const uint8_t value[4] = {192, 0, 2, 31};
  struct GNUNET_CRYPTO_BlindablePrivateKey key = {.type = htonl (GNUNET_GNSRECORD_TYPE_EDKEY)};
  GNUNET_CRYPTO_eddsa_key_create (&key.eddsa_key);
  struct GNUNET_GNSRECORD_EncryptionContext *context = GNUNET_GNSRECORD_encryption_context_setup_owner (&key);
  bool written = NULL != context;
  for (unsigned int i = 0; written && i < count; ++i)
  {
    char label[32];
    snprintf (label, sizeof(label), "cycle-%u", i);
    char *path;
    GNUNET_asprintf (&path, "%s/%s.block", directory, label);
    struct GNUNET_GNSRECORD_Block *block = seal (context, label, expiry, value);
    written = NULL != block && write_new (path, block);
    GNUNET_free (block);
    GNUNET_free (path);
  }
  if (NULL != context)
    GNUNET_GNSRECORD_encryption_context_destroy (context);
  GNUNET_CRYPTO_private_key_clear (&key);
  return written;
}

static void
reject (struct Probe *probe, const char *reason)
{
  probe->complete = false;
  fprintf (stderr, "namecache-client: %s\n", reason);
  GNUNET_SCHEDULER_shutdown ();
}

static void
complete (struct Probe *probe)
{
  probe->complete = true;
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->mutation)
    GNUNET_NAMECACHE_cancel (probe->mutation);
  /* A lost MQ can drop a lookup without calling its processor. Disconnect
     after callbacks return; there is no reliable lookup token to cancel. */
  if (NULL != probe->service)
    GNUNET_NAMECACHE_disconnect (probe->service);
  free (probe->expected);
  if (probe->complete
      && 0 < printf ("PASS c-namecache-client mode=%s\n", mode_names[probe->mode])
      && 0 == fflush (stdout))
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
mutated (void *cls, int32_t result, const char *error)
{
  struct Probe *probe = cls;
  probe->mutation = NULL;
  if (GNUNET_OK != result || NULL != error)
    reject (probe, "expected a successful mutation response");
  else
    complete (probe);
}

static void
looked_up (void *cls, const struct GNUNET_GNSRECORD_Block *block)
{
  struct Probe *probe = cls;
  if (MISS == probe->mode)
  {
    if (NULL == block)
      complete (probe);
    else
      reject (probe, "expected a lookup miss");
  }
  else if (NULL != block && probe->size == GNUNET_GNSRECORD_block_get_size (block)
           && 0 == memcmp (block, probe->expected, probe->size))
    complete (probe);
  else
    reject (probe, "lookup did not return the exact expected signed block");
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Probe *probe = cls;
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  if (NULL == args[0] || NULL == args[1])
  {
    reject (probe, "missing operation or block path");
    return;
  }
  size_t mode = 0;
  while (mode < sizeof(mode_names) / sizeof(mode_names[0])
         && 0 != strcmp (args[0], mode_names[mode]))
    mode++;
  if (mode == sizeof(mode_names) / sizeof(mode_names[0]))
  {
    reject (probe, "unknown operation");
    return;
  }
  probe->mode = (enum Mode) mode;
  if (FIXTURE == probe->mode || CYCLE_FIXTURE == probe->mode)
  {
    if (NULL == args[2] || NULL != args[3]
        || ! (FIXTURE == probe->mode ? create_fixtures (args[1], args[2])
                                    : create_cycle_fixtures (args[1], args[2])))
      reject (probe, "cannot create the signed fixtures");
    else
      complete (probe);
    return;
  }
  struct GNUNET_HashCode query;
  if (NULL != args[2] || ! unix_endpoint (cfg))
  {
    reject (probe, "NAMECACHE must select an existing Unix socket with TCP disabled");
    return;
  }
  if (! load_expected (probe, args[1])
      || GNUNET_OK != GNUNET_GNSRECORD_query_from_block (probe->expected, &query))
  {
    reject (probe, "expected one matching-size signed GNS block");
    return;
  }
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 8), &expire, probe);
  probe->service = GNUNET_NAMECACHE_connect (cfg);
  if (NULL == probe->service)
  {
    reject (probe, "cannot open NAMECACHE client");
    return;
  }
  if (SEED == probe->mode)
  {
    probe->mutation = GNUNET_NAMECACHE_block_cache (probe->service, probe->expected, &mutated, probe);
    if (NULL == probe->mutation)
      reject (probe, "cannot submit CACHE");
  }
  else if (DELETE == probe->mode)
  {
    probe->mutation = GNUNET_NAMECACHE_block_delete (probe->service, &query, &mutated, probe);
    if (NULL == probe->mutation)
      reject (probe, "cannot submit DELETE");
  }
  else if (NULL == GNUNET_NAMECACHE_lookup_block (probe->service, &query, &looked_up, probe))
    reject (probe, "cannot submit LOOKUP");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .status = EXIT_FAILURE };
  struct stat config;
  if ((6 != argc && 7 != argc) || 0 != strcmp ("-c", argv[1]) || '/' != argv[2][0]
      || 0 != strcmp ("--", argv[3]) || 0 != lstat (argv[2], &config) || ! S_ISREG (config.st_mode))
  {
    fprintf (stderr, "usage: %s -c CONFIG -- seed|hit|delete|miss BLOCK_FILE\n"
             "       %s -c CONFIG -- fixture FIRST_FILE REPLACEMENT_FILE\n"
             "       %s -c CONFIG -- cycle-fixture OUTPUT_DIR COUNT\n", argv[0], argv[0], argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "namecache-client", "NAMECACHE public API probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.status;
}
