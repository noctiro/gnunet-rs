/* SPDX-License-Identifier: MPL-2.0 */
/* Answer the private fixture question through the official DNS API. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <gnunet_util_lib.h>
#include <gnunet_dns_service.h>

/* Header after the DNS transaction ID, followed by interop.test. IN A. */
static const char question[] = "\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                               "\x07interop\x04test\x00\x00\x01\x00\x01";
/* Compressed owner at byte 12, IN A, TTL 60, address 192.0.2.44. */
static const char answer_record[] = "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c"
                                    "\x00\x04\xc0\x00\x02\x2c";

struct Probe
{
  struct GNUNET_DNS_Handle *service;
  struct GNUNET_SCHEDULER_Task *deadline;
  unsigned int answer_id;
  bool answered;
  bool failed;
  int status;
};

static void
reject (struct Probe *probe, const char *reason)
{
  probe->failed = true;
  fprintf (stderr, "dns-client: %s\n", reason);
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->service)
    GNUNET_DNS_disconnect (probe->service);
  if (probe->answered && ! probe->failed
      && 0 < printf ("ANSWERED pre-resolution id=%04x\n", probe->answer_id)
      && 0 == fflush (stdout))
    probe->status = EXIT_SUCCESS;
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  reject (probe, "timed out waiting for the runner to observe the DNS answer");
}

static void
resolve (void *cls, struct GNUNET_DNS_RequestHandle *request, size_t size, const char *dns)
{
  struct Probe *probe = cls;
  char answer[2 + sizeof(question) - 1 + sizeof(answer_record) - 1];

  if (size != 2 + sizeof(question) - 1 || 0 != memcmp (dns + 2, question, sizeof(question) - 1))
  {
    GNUNET_DNS_request_drop (request);
    reject (probe, "unexpected DNS question");
    return;
  }
  if (probe->answered)
  {
    // Registration is asynchronous; the runner may already have sent another probe.
    GNUNET_DNS_request_drop (request);
    return;
  }
  memcpy (answer, dns, size);
  answer[2] = '\x81'; /* Reply with recursion desired. */
  answer[3] = '\x80'; /* Recursion available, no error. */
  answer[7] = '\x01'; /* One answer record. */
  memcpy (answer + size, answer_record, sizeof(answer_record) - 1);
  probe->answer_id = ((unsigned int) (unsigned char) dns[0] << 8) | (unsigned char) dns[1];
  GNUNET_DNS_request_answer (request, sizeof(answer), answer);
  probe->answered = true;
  // The answer is queued in the MQ; keep it alive until the runner observes output.
}

static bool
configured_unix_listener (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  if (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, "dns", "PORT", &port) || 0 != port
      || GNUNET_OK != GNUNET_CONFIGURATION_get_value_filename (cfg, "dns", "UNIXPATH", &path))
    return false;
  bool valid = NULL != path && '/' == path[0] && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
               && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return valid;
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Probe *probe = cls;
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  if (NULL != args[0] || ! configured_unix_listener (cfg))
  {
    reject (probe, "expected a configured Unix DNS listener with TCP disabled");
    return;
  }
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 12), &expire, probe);
  probe->service = GNUNET_DNS_connect (cfg, GNUNET_DNS_FLAG_PRE_RESOLUTION, &resolve, probe);
  if (NULL == probe->service)
    reject (probe, "could not connect to the DNS service");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .status = EXIT_FAILURE };

  if (argc < 3 || 0 != strcmp ("-c", argv[1]) || '/' != argv[2][0])
  {
    fprintf (stderr, "usage: %s -c CONFIG [-L LEVEL]\n", argv[0]);
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "dns-client", "DNS pre-resolution public API probe",
                                      options, &run, &probe))
    return EXIT_FAILURE;
  return probe.status;
}
