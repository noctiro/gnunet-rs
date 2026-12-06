/* SPDX-License-Identifier: MPL-2.0 */
/* Report the configuration delivered to the official NAT-AUTO API callback. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gnunet_nat_auto_service.h>

struct Request
{
  struct GNUNET_NAT_AUTO_AutoHandle *handle;
  int status;
};

static void
cancel (void *cls)
{
  struct Request *request = cls;
  if (NULL != request->handle)
    GNUNET_NAT_AUTO_autoconfig_cancel (request->handle);
}

static void
result (void *cls, const struct GNUNET_CONFIGURATION_Handle *diff,
        enum GNUNET_NAT_StatusCode status, enum GNUNET_NAT_Type type)
{
  struct Request *request = cls;
  /* The library retires the request after this callback returns. */
  request->handle = NULL;
  if (NULL != diff)
  {
    size_t size;
    char *bytes = GNUNET_CONFIGURATION_serialize (diff, &size);

    if (printf ("status=%d type=%d\n", (int) status, (int) type) >= 0
        && fwrite (bytes, 1, size, stdout) == size && 0 == fflush (stdout))
      request->status = EXIT_SUCCESS;
    GNUNET_free (bytes);
  }
  GNUNET_SCHEDULER_shutdown ();
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Request *request = cls;

  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cancel, request);
  if (NULL == args[0])
    request->handle = GNUNET_NAT_AUTO_autoconfig_start (cfg, &result, request);
  if (NULL == request->handle)
    GNUNET_SCHEDULER_shutdown ();
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Request request = { .status = EXIT_FAILURE };

  if (argc < 3 || 0 != strcmp (argv[1], "-c") || '\0' == argv[2][0])
    return EXIT_FAILURE;
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc,
                                      argv, "nat-auto-client", "Read the NAT proposal.",
                                      options, &run, &request))
    return EXIT_FAILURE;
  return request.status;
}
