/* SPDX-License-Identifier: MPL-2.0 */
/* Read a stored UBLOCK through official DATASTORE, crypto and metadata APIs. */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <gnunet_util_lib.h>
#include <gnunet_datastore_service.h>
#include <gnunet_fs_service.h>
#include <gnunet_signatures.h>
#include <block_fs.h>

/* The FS metadata v2 header records version/compression, entries and body size. */
#define METADATA_V2_DEFLATE UINT32_C (0x80000002)

struct Probe
{
  struct GNUNET_DATASTORE_Handle *store;
  struct GNUNET_DATASTORE_QueueEntry *pending;
  struct GNUNET_SCHEDULER_Task *deadline;
  struct GNUNET_CRYPTO_EddsaPublicKey root;
  struct GNUNET_CRYPTO_EddsaPublicKey signer;
  struct GNUNET_HashCode query;
  const char *kind;
  const char *label;
  const char *target;
  const char *description;
  const char *artifact;
  unsigned int wire_items;
  int status;
};

struct Metadata
{
  const char *description;
  unsigned int seen;
  bool invalid;
};

static void
fail (const char *message)
{
  fprintf (stderr, "fs-metadata-reader: %s\n", message);
  GNUNET_SCHEDULER_shutdown ();
}

static int
visit_metadata (void *cls, const char *plugin, enum EXTRACTOR_MetaType type,
                enum EXTRACTOR_MetaFormat format, const char *mime, const char *data, size_t size)
{
  struct Metadata *metadata = cls;
  unsigned int flag;
  const char *value;
  switch (type)
  {
  case EXTRACTOR_METATYPE_TITLE:
    flag = 1;
    value = "Atlas";
    break;
  case EXTRACTOR_METATYPE_COMMENT:
    flag = 2;
    value = "North";
    break;
  case EXTRACTOR_METATYPE_DESCRIPTION:
    flag = 4;
    value = metadata->description;
    break;
  case EXTRACTOR_METATYPE_GNUNET_ORIGINAL_FILENAME:
    flag = 8;
    value = "folder/report.txt";
    break;
  default:
    metadata->invalid = true;
    return 1;
  }
  if (0 != (metadata->seen & flag) || EXTRACTOR_METAFORMAT_UTF8 != format
      || NULL == plugin || 0 != strcmp (plugin, "<gnunet>")
      || NULL == mime || 0 != strcmp (mime, "text/plain")
      || size != strlen (value) + 1 || 0 != memcmp (data, value, size))
  {
    metadata->invalid = true;
    return 1;
  }
  metadata->seen |= flag;
  return 0;
}

static bool
check_metadata (const struct Probe *probe, const char *wire, size_t size)
{
  uint32_t header[3];
  struct Metadata seen = { .description = probe->description };
  if (size < sizeof(header))
    return false;
  memcpy (header, wire, sizeof(header));
  if (METADATA_V2_DEFLATE != ntohl (header[0]) || probe->wire_items != ntohl (header[1])
      || ntohl (header[2]) > 4096)
    return false;
  struct GNUNET_FS_MetaData *metadata = GNUNET_FS_meta_data_deserialize (wire, size);
  if (NULL == metadata)
    return false;
  int count = GNUNET_FS_meta_data_iterate (metadata, &visit_metadata, &seen);
  GNUNET_FS_meta_data_destroy (metadata);
  return 4 == count && 15 == seen.seen && ! seen.invalid;
}

static bool
check_plain (const struct Probe *probe, const char *plain, size_t size)
{
  size_t target_size = strlen (probe->target) + 1;
  size_t prefix = 1 + target_size;
  return size > prefix && '\0' == plain[0] && 0 == memcmp (plain + 1, probe->target, target_size)
         && check_metadata (probe, plain + prefix, size - prefix);
}

static bool
check_block (const struct Probe *probe, const struct UBlock *block, size_t size)
{
  struct GNUNET_HashCode material;
  struct GNUNET_CRYPTO_AeadSecretKey key;
  struct GNUNET_CRYPTO_AeadNonce nonce;
  struct GNUNET_CRYPTO_AeadMac mac;
  if (size <= sizeof(*block) + sizeof(mac) || size > MAX_UBLOCK_SIZE + sizeof(mac)
      || ntohl (block->purpose.size) != size - sizeof(block->signature)
      || 0 != GNUNET_memcmp (&block->verification_key, &probe->signer)
      || GNUNET_OK != GNUNET_CRYPTO_eddsa_verify_ (GNUNET_SIGNATURE_PURPOSE_FS_UBLOCK, &block->purpose,
                                                   &block->signature, &probe->signer))
    return false;
  if (GNUNET_YES != GNUNET_CRYPTO_hkdf_gnunet (&material, sizeof(material), "UBLOCK-ENC", strlen ("UBLOCK-ENC"),
                                              probe->label, strlen (probe->label),
                                              GNUNET_CRYPTO_kdf_arg_auto (&probe->root)))
    return false;
  GNUNET_FS_hash_to_symmetric_key (&material, &key, &nonce);
  size_t text_size = size - sizeof(*block) - sizeof(mac);
  const unsigned char *encrypted = (const unsigned char *) &block[1];
  memcpy (&mac, encrypted + text_size, sizeof(mac));
  char *plain = GNUNET_malloc (text_size);
  bool ok = GNUNET_OK == GNUNET_CRYPTO_aead_decrypt (text_size, encrypted, 0, NULL, &key, &nonce, &mac, plain)
            && check_plain (probe, plain, text_size);
  GNUNET_free (plain);
  return ok;
}

static bool
retain_block (const char *path, const void *data, size_t size)
{
  FILE *output = fopen (path, "wbx");
  if (NULL == output)
    return false;
  bool complete = size == fwrite (data, 1, size, output);
  return 0 == fclose (output) && complete;
}

static void
got_block (void *cls, const struct GNUNET_HashCode *key, size_t size, const void *data,
           enum GNUNET_BLOCK_Type type, uint32_t priority, uint32_t anonymity, uint32_t replication,
           struct GNUNET_TIME_Absolute expiration, uint64_t uid)
{
  struct Probe *probe = cls;
  (void) priority;
  (void) anonymity;
  (void) replication;
  (void) expiration;
  (void) uid;
  probe->pending = NULL;
  if (NULL == key || NULL == data || GNUNET_BLOCK_TYPE_FS_UBLOCK != type
      || 0 != GNUNET_memcmp (key, &probe->query))
  {
    fail ("did not read the expected stored UBLOCK");
    return;
  }
  if (! check_block (probe, data, size))
  {
    fail ("UBLOCK authentication, target or metadata did not match");
    return;
  }
  if (! retain_block (probe->artifact, data, size)
      || 0 >= printf ("READ %s signature=valid aead=valid uri=matched compressed=v2 wire-items=%u decoded-items=4\n",
                     probe->kind, probe->wire_items) || 0 != fflush (stdout))
  {
    fail ("could not retain the observation");
    return;
  }
  probe->status = EXIT_SUCCESS;
  GNUNET_SCHEDULER_shutdown ();
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL != probe->pending)
    GNUNET_DATASTORE_cancel (probe->pending);
  if (NULL != probe->store)
    GNUNET_DATASTORE_disconnect (probe->store, GNUNET_NO);
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  fail ("DATASTORE read deadline elapsed");
}

static bool
unix_datastore (const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  unsigned long long port;
  struct stat metadata;
  char *path = NULL;
  if (GNUNET_OK != GNUNET_CONFIGURATION_get_value_number (cfg, "datastore", "PORT", &port) || 0 != port
      || GNUNET_OK != GNUNET_CONFIGURATION_get_value_filename (cfg, "datastore", "UNIXPATH", &path))
    return false;
  bool local = NULL != path && '/' == path[0] && strlen (path) < sizeof(((struct sockaddr_un *) 0)->sun_path)
               && 0 == lstat (path, &metadata) && S_ISSOCK (metadata.st_mode);
  GNUNET_free (path);
  return local;
}

static void
run (void *cls, char *const *args, const char *filename,
     const struct GNUNET_CONFIGURATION_Handle *cfg)
{
  struct Probe *probe = cls;
  (void) filename;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  for (unsigned int i = 0; i < 6; i++)
    if (NULL == args[i] || '\0' == args[i][0])
    {
      fail ("expected ksk|sks LABEL PUBLIC-KEY URI DESCRIPTION OUTPUT");
      return;
    }
  if (NULL != args[6] || ! unix_datastore (cfg))
  {
    fail ("expected only a private Unix DATASTORE endpoint");
    return;
  }
  probe->kind = args[0];
  probe->label = args[1];
  probe->target = args[3];
  probe->description = args[4];
  probe->artifact = args[5];
  if (0 == strcmp ("ksk", probe->kind) && 0 == strcmp ("anonymous", args[2]))
  {
    probe->wire_items = 4;
    GNUNET_CRYPTO_eddsa_key_get_public (GNUNET_CRYPTO_eddsa_key_get_anonymous (), &probe->root);
  }
  else if (0 == strcmp ("sks", probe->kind))
  {
    struct GNUNET_CRYPTO_BlindablePublicKey public;
    if (GNUNET_OK != GNUNET_CRYPTO_blindable_public_key_from_string (args[2], &public)
        || GNUNET_PUBLIC_KEY_TYPE_EDDSA != ntohl (public.type))
    {
      fail ("expected the selected ego's typed EdDSA public key");
      return;
    }
    probe->wire_items = 5;
    probe->root = public.eddsa_key;
  }
  else
  {
    fail ("expected ksk or sks selector");
    return;
  }
  GNUNET_CRYPTO_eddsa_public_key_derive (&probe->root, probe->label, "fs-ublock", &probe->signer);
  GNUNET_CRYPTO_hash (&probe->signer, sizeof(probe->signer), &probe->query);
  probe->store = GNUNET_DATASTORE_connect (cfg);
  if (NULL == probe->store)
  {
    fail ("could not connect to DATASTORE");
    return;
  }
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 8), &expire, probe);
  probe->pending = GNUNET_DATASTORE_get_key (probe->store, 0, false, &probe->query,
                                             GNUNET_BLOCK_TYPE_FS_UBLOCK, 1, 1, &got_block, probe);
  if (NULL == probe->pending)
    fail ("could not queue DATASTORE GET_KEY");
}

int
main (int argc, char **argv)
{
  const struct GNUNET_GETOPT_CommandLineOption options[] = { GNUNET_GETOPT_OPTION_END };
  struct Probe probe = { .status = EXIT_FAILURE };
  if (argc < 9 || 0 != strcmp ("-c", argv[1]) || '/' != argv[2][0])
    return EXIT_FAILURE;
  if (GNUNET_OK != GNUNET_PROGRAM_run (GNUNET_OS_project_data_gnunet (), argc, argv,
                                      "fs-metadata-reader", "Read metadata from a stored UBLOCK", options, &run, &probe))
    return EXIT_FAILURE;
  return probe.status;
}
