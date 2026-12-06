/* SPDX-License-Identifier: MPL-2.0 */
/* Exercise the official PILS public API against one configured service. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gnunet_pils_service.h>
#include <gnunet_signatures.h>

enum Stage { WAIT_PEER, SIGN, ECDH, DECAPS, FEED, DONE };
enum Mode { EXERCISE, OBSERVE_EMPTY, OBSERVE_FED };
static const char *const addresses[] = {
  "tcp://127.0.0.1:1234",
  "tcp://[::1]:1234",
  "udp://127.0.0.1:1235",
  "udp://[::1]:1235",
};
enum { ADDRESS_COUNT = sizeof(addresses) / sizeof(addresses[0]), ALL_ADDRESSES = (1U << ADDRESS_COUNT) - 1 };
static struct
{
  struct GNUNET_PILS_Handle *pils;
  struct GNUNET_PILS_Operation *operation;
  struct GNUNET_SCHEDULER_Task *advance;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_PeerIdentity peer;
  struct GNUNET_HashCode empty_hash;
  struct GNUNET_HashCode ecdh;
  struct GNUNET_ShortHashCode kem;
  enum Stage stage;
  enum Mode mode;
  bool failed;
  int status;
} app = { .status = 1 };

static void advance (void *cls);

static bool
evidence_checkpoint (FILE *gate)
{
  return NULL == gate || 'G' == fgetc (gate);
}

static struct
{
  struct GNUNET_CRYPTO_SignaturePurpose purpose;
  unsigned char payload[16];
} signature_input = {
  .payload = "PILS public API"
};

static void
fail (const char *reason)
{
  if (! app.failed)
    fprintf (stderr, "PILS comparison failed: %s\n", reason);
  app.failed = true;
  GNUNET_SCHEDULER_shutdown ();
}

static void
next (enum Stage stage)
{
  if (app.failed || NULL != app.advance)
    return;
  app.stage = stage;
  /* The official API retires the operation after callback return. */
  app.advance = GNUNET_SCHEDULER_add_now (&advance, NULL);
}

static bool
write_observation (void)
{
  if (printf ("PILS peer=%s", GNUNET_i2s_full (&app.peer)) < 0 ||
      (EXERCISE == app.mode &&
       EOF == fputs (" signature=verified ecdh=matched kem=matched feed=matched", stdout)) ||
      EOF == fputs (" addresses=", stdout))
    return false;
  if (OBSERVE_EMPTY == app.mode)
  {
    if (EOF == fputs ("empty", stdout))
      return false;
  }
  else
  {
    for (unsigned int i = 0; i < ADDRESS_COUNT; i++)
      if (printf ("%s%s", 0 == i ? "" : ",", addresses[i]) < 0)
        return false;
  }
  return EOF != putchar ('\n') && 0 == fflush (stdout);
}

static void
cleanup (void *cls)
{
  (void) cls;
  if (app.deadline)
    GNUNET_SCHEDULER_cancel (app.deadline);
  if (app.advance)
    GNUNET_SCHEDULER_cancel (app.advance);
  if (app.operation)
    GNUNET_PILS_cancel (app.operation);
  if (app.pils)
    GNUNET_PILS_disconnect (app.pils);
  GNUNET_CRYPTO_zero_keys (&app.ecdh, sizeof(app.ecdh));
  GNUNET_CRYPTO_zero_keys (&app.kem, sizeof(app.kem));
  if (! app.failed && DONE == app.stage && write_observation ())
    app.status = 0;
}

static void
expired (void *cls)
{
  (void) cls;
  app.deadline = NULL;
  fail ("operation deadline");
}

static void
signed_result (void *cls, const struct GNUNET_PeerIdentity *peer,
               const struct GNUNET_CRYPTO_EddsaSignature *signature)
{
  (void) cls;
  app.operation = NULL;
  if (SIGN != app.stage || NULL == peer || NULL == signature ||
      0 != GNUNET_memcmp (peer, &app.peer) ||
      GNUNET_OK != GNUNET_CRYPTO_eddsa_verify_ (GNUNET_SIGNATURE_PURPOSE_TEST,
                                               &signature_input.purpose, signature, &peer->public_key))
  {
    fail ("signature did not verify for the announced peer");
    return;
  }
  next (ECDH);
}

static void
ecdh_result (void *cls, const struct GNUNET_HashCode *key)
{
  (void) cls;
  app.operation = NULL;
  if (ECDH != app.stage || NULL == key || 0 != GNUNET_memcmp (key, &app.ecdh))
  {
    fail ("ECDH key did not match");
    return;
  }
  next (DECAPS);
}

static void
decaps_result (void *cls, const struct GNUNET_ShortHashCode *key)
{
  (void) cls;
  app.operation = NULL;
  if (DECAPS != app.stage || NULL == key || 0 != GNUNET_memcmp (key, &app.kem))
  {
    fail ("DHKEM key did not match");
    return;
  }
  next (FEED);
}

struct AddressSet { unsigned int seen; bool invalid; };

static void
observe_address (void *cls, const struct GNUNET_PeerIdentity *peer, const char *uri)
{
  struct AddressSet *set = cls;
  (void) peer;
  for (unsigned int i = 0; i < ADDRESS_COUNT; i++)
  {
    if (0 == strcmp (uri, addresses[i]) && 0 == (set->seen & (1U << i)))
    {
      set->seen |= 1U << i;
      return;
    }
  }
  set->invalid = true;
}

static void
identity (void *cls, const struct GNUNET_HELLO_Parser *parser,
          const struct GNUNET_HashCode *hash)
{
  const struct GNUNET_PeerIdentity *peer = GNUNET_HELLO_parser_get_id (parser);
  struct AddressSet set = {0};
  (void) cls;
  if (NULL == peer || 0 != GNUNET_memcmp (peer, &app.peer) || NULL == hash ||
      0 != GNUNET_memcmp (hash, &app.empty_hash))
  {
    fail ("unexpected identity or address hash");
    return;
  }
  GNUNET_HELLO_parser_iterate (parser, &observe_address, &set);
  if (WAIT_PEER == app.stage && ! set.invalid &&
      (OBSERVE_FED == app.mode ? ALL_ADDRESSES : 0U) == set.seen)
    next (EXERCISE == app.mode ? SIGN : DONE);
  else if (FEED == app.stage && ! set.invalid && ALL_ADDRESSES == set.seen)
    next (DONE);
  else
    fail ("unexpected announcement or address set");
}

static void
advance (void *cls)
{
  (void) cls;
  app.advance = NULL;
  switch (app.stage)
  {
    case SIGN:
      app.operation = GNUNET_PILS_sign_by_peer_identity (app.pils, &signature_input.purpose,
                                                       &signed_result, NULL);
      break;
    case ECDH:
    {
      struct GNUNET_CRYPTO_EcdhePrivateKey secret;
      struct GNUNET_CRYPTO_EcdhePublicKey public;
      enum GNUNET_GenericReturnValue result;
      GNUNET_CRYPTO_ecdhe_key_create (&secret);
      GNUNET_CRYPTO_ecdhe_key_get_public (&secret, &public);
      result = GNUNET_CRYPTO_ecdh_eddsa (&secret, &app.peer.public_key, &app.ecdh);
      GNUNET_CRYPTO_zero_keys (&secret, sizeof(secret));
      if (GNUNET_OK == result)
        app.operation = GNUNET_PILS_ecdh (app.pils, &public, &ecdh_result, NULL);
      break;
    }
    case DECAPS:
    {
      struct GNUNET_CRYPTO_HpkeEncapsulation encapsulated;
      if (GNUNET_OK == GNUNET_CRYPTO_eddsa_kem_encaps (&app.peer.public_key, &encapsulated, &app.kem))
        app.operation = GNUNET_PILS_kem_decaps (app.pils, &encapsulated, &decaps_result, NULL);
      break;
    }
    case FEED:
    {
      struct GNUNET_HELLO_Builder *builder = GNUNET_HELLO_builder_new ();
      bool complete = NULL != builder;
      for (unsigned int i = 0; complete && i < ADDRESS_COUNT; i++)
        complete = GNUNET_OK == GNUNET_HELLO_builder_add_address (builder, addresses[i]);
      if (complete)
        GNUNET_PILS_feed_addresses (app.pils, builder);
      if (builder)
        GNUNET_HELLO_builder_free (builder);
      if (! complete)
        fail ("could not build address feed");
      return;
    }
    case DONE:
      GNUNET_SCHEDULER_shutdown ();
      return;
    case WAIT_PEER:
      break;
  }
  if (NULL == app.operation)
    fail ("operation could not start");
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *config)
{
  (void) cls;
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, NULL);
  if (NULL == args[0] || 52 != strlen (args[0]) ||
      GNUNET_OK != GNUNET_CRYPTO_eddsa_public_key_from_string (args[0], 52, &app.peer.public_key))
  {
    fail ("expected one valid peer identity");
    return;
  }
  if (NULL != args[1])
  {
    if (NULL != args[2])
    {
      fail ("unexpected arguments after observation mode");
      return;
    }
    if (0 == strcmp (args[1], "observe-empty"))
      app.mode = OBSERVE_EMPTY;
    else if (0 == strcmp (args[1], "observe-fed"))
      app.mode = OBSERVE_FED;
    else
    {
      fail ("expected observe-empty or observe-fed");
      return;
    }
  }
  GNUNET_CRYPTO_hash ("", 0, &app.empty_hash);
  signature_input.purpose.size = htonl (sizeof(signature_input));
  signature_input.purpose.purpose = htonl (GNUNET_SIGNATURE_PURPOSE_TEST);
  app.deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 10), &expired, NULL);
  app.pils = GNUNET_PILS_connect (config, &identity, NULL);
  if (NULL == app.pils)
    fail ("no PILS handle");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  const char *gate_path = getenv ("GNUNET_PILS_EVIDENCE_GATE");
  FILE *gate = NULL;
  if (NULL != gate_path)
  {
    gate = fopen (gate_path, "rb");
    if (NULL == gate)
      return 1;
    if (0 > fputs ("PILS evidence ready\n", stderr) || 0 != fflush (stderr) ||
        ! evidence_checkpoint (gate))
    {
      fclose (gate);
      return 1;
    }
  }
  enum GNUNET_GenericReturnValue result = GNUNET_PROGRAM_run (
    GNUNET_OS_project_data_gnunet (), argc, argv, "pils-client PEER [observe-empty|observe-fed]",
    "Compare positive PILS operations.",
    options, &run, NULL);
  bool success = GNUNET_OK == result && 0 == app.status && evidence_checkpoint (gate);
  if (NULL != gate)
    fclose (gate);
  return success ? 0 : 1;
}
