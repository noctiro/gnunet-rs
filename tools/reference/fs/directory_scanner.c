/* SPDX-License-Identifier: MPL-2.0 */
/* Exercise the official directory scanner against the installed Rust helper. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <gnunet_util_lib.h>
#include <gnunet_fs_service.h>

struct Entry
{
  const char *relative;
  int parent;
  int kind;
};

/* Paths relative to the fixture root; SYSERR denotes the dangling symlink. */
static const struct Entry tree[] = {
  { "", -1, GNUNET_YES },
  { "top.txt", 0, GNUNET_NO },
  { "nested", 0, GNUNET_YES },
  { "nested/one.txt", 2, GNUNET_NO },
  { "nested/two.txt", 2, GNUNET_NO },
  { "empty", 0, GNUNET_YES },
  { "skipped", 0, GNUNET_SYSERR },
};
static const struct Entry single[] = { { "", -1, GNUNET_NO } };
static const struct Entry empty[] = { { "", -1, GNUNET_YES } };
enum { MAX_ENTRIES = sizeof(tree) / sizeof(*tree) };

struct Probe
{
  struct GNUNET_FS_DirScanner *scanner;
  struct GNUNET_SCHEDULER_Task *deadline;
  const struct Entry *entries;
  size_t entry_count;
  char *paths[MAX_ENTRIES];
  unsigned int started[MAX_ENTRIES];
  bool skipped[MAX_ENTRIES];
  bool visited[MAX_ENTRIES];
  size_t order[MAX_ENTRIES];
  unsigned int files;
  unsigned int directories;
  unsigned int skips;
  unsigned int extracted;
  unsigned int traversed;
  unsigned int error_depth;
  bool counted;
  bool finished;
  bool internal_error;
  bool failed;
  bool success;
  const char *input;
  const char *title;
};

struct Metadata
{
  const char *basename;
  const char *title;
  bool has_basename;
  bool has_title;
  bool invalid;
};

static bool
matches_text (enum EXTRACTOR_MetaFormat format, const char *value, size_t size,
              const char *expected)
{
  return EXTRACTOR_METAFORMAT_UTF8 == format && NULL != value
         && size == strlen (expected) + 1 && 0 == memcmp (value, expected, size);
}

static int
visit_metadata (void *cls, const char *plugin, enum EXTRACTOR_MetaType type,
                enum EXTRACTOR_MetaFormat format, const char *mime, const char *data, size_t size)
{
  struct Metadata *metadata = cls;
  if (EXTRACTOR_METATYPE_GNUNET_ORIGINAL_FILENAME == type)
  {
    if (metadata->has_basename || NULL == plugin || 0 != strcmp (plugin, "<libgnunetfs>")
        || NULL == mime || 0 != strcmp (mime, "text/plain")
        || ! matches_text (format, data, size, metadata->basename))
      metadata->invalid = true;
    metadata->has_basename = true;
  }
  else if (NULL == metadata->title || EXTRACTOR_METATYPE_FILENAME == type)
    metadata->invalid = true;
  else if (EXTRACTOR_METATYPE_TITLE == type)
  {
    if (metadata->has_title || ! matches_text (format, data, size, metadata->title))
      metadata->invalid = true;
    metadata->has_title = true;
  }
  return metadata->invalid ? 1 : 0;
}

static int
find_entry (const struct Probe *probe, const char *filename)
{
  if (NULL != filename)
    for (size_t i = 0; i < probe->entry_count; i++)
      if (0 == strcmp (probe->paths[i], filename))
        return (int) i;
  return -1;
}

static bool
verify_item (struct Probe *probe, const struct GNUNET_FS_ShareTreeItem *item,
             const struct GNUNET_FS_ShareTreeItem *parent, int expected_parent)
{
  int index = find_entry (probe, item->filename);
  if (index < 0 || probe->visited[index] || 0 == probe->started[index]
      || probe->entries[index].parent != expected_parent
      || item->parent != parent || item->is_directory != probe->entries[index].kind)
    return false;
  probe->visited[index] = true;
  if (GNUNET_NO == item->is_directory)
  {
    struct Metadata metadata = {
      .basename = GNUNET_STRINGS_get_short_name (probe->paths[index]),
      .title = probe->title,
    };
    if (NULL != item->children_head || NULL != item->children_tail
        || NULL == item->meta || NULL == item->short_filename
        || 0 != strcmp (metadata.basename, item->short_filename)
        || probe->traversed == probe->extracted || probe->order[probe->traversed++] != (size_t) index)
      return false;
    (void) GNUNET_FS_meta_data_iterate (item->meta, &visit_metadata, &metadata);
    return metadata.has_basename && (NULL == metadata.title || metadata.has_title)
           && ! metadata.invalid;
  }

  const struct GNUNET_FS_ShareTreeItem *previous = NULL;
  unsigned int previous_order = probe->files + probe->directories + 1;
  for (const struct GNUNET_FS_ShareTreeItem *child = item->children_head;
       NULL != child; child = child->next)
  {
    int child_index = find_entry (probe, child->filename);
    if (child_index < 0 || previous_order <= probe->started[child_index]
        || child->prev != previous || ! verify_item (probe, child, item, index))
      return false;
    previous_order = probe->started[child_index];
    previous = child;
  }
  return previous == item->children_tail;
}

static void
fail (struct Probe *probe, const char *message)
{
  probe->failed = true;
  fprintf (stderr, "fs-directory-scanner: %s\n", message);
  GNUNET_SCHEDULER_shutdown ();
}

static void
error_progress (struct Probe *probe, const char *filename, int is_directory,
                enum GNUNET_FS_DirScannerProgressUpdateReason reason)
{
  if (! probe->internal_error && GNUNET_FS_DIRSCANNER_FILE_START == reason
      && GNUNET_YES == is_directory && NULL != filename && probe->directories < probe->error_depth)
  {
    size_t root_size = strlen (probe->paths[0]);
    if (0 == strncmp (filename, probe->paths[0], root_size))
    {
      const char *suffix = filename + root_size;
      unsigned int level = 0;
      while (level < probe->directories && '/' == suffix[0] && 'd' == suffix[1])
      {
        suffix += 2;
        level++;
      }
      if (level == probe->directories && '\0' == *suffix)
      {
        probe->directories++;
        return;
      }
    }
  }
  if (! probe->internal_error && GNUNET_FS_DIRSCANNER_INTERNAL_ERROR == reason
      && NULL == filename && GNUNET_SYSERR == is_directory && probe->directories == probe->error_depth)
  {
    probe->internal_error = true;
    GNUNET_SCHEDULER_shutdown ();
    return;
  }
  fail (probe, "expected directory progress followed by exactly one internal error");
}

static void
progress (void *cls, const char *filename, int is_directory,
          enum GNUNET_FS_DirScannerProgressUpdateReason reason)
{
  struct Probe *probe = cls;
  if (probe->failed)
    return;
  if (0 != probe->error_depth)
  {
    error_progress (probe, filename, is_directory, reason);
    return;
  }
  int index = find_entry (probe, filename);
  switch (reason)
  {
  case GNUNET_FS_DIRSCANNER_FILE_START:
    if (probe->counted || index < 0 || 0 != probe->started[index]
        || GNUNET_SYSERR == probe->entries[index].kind
        || is_directory != probe->entries[index].kind)
      break;
    int parent = probe->entries[index].parent;
    if (parent >= 0 && 0 == probe->started[parent])
      break;
    if (GNUNET_YES == is_directory)
      probe->directories++;
    else
      probe->files++;
    probe->started[index] = probe->files + probe->directories;
    return;

  case GNUNET_FS_DIRSCANNER_FILE_IGNORED:
    if (probe->counted || index < 0 || GNUNET_SYSERR != probe->entries[index].kind
        || probe->entries[index].parent < 0 || probe->skipped[index]
        || 0 == probe->started[probe->entries[index].parent])
      break;
    probe->skipped[index] = true;
    probe->skips++;
    return;

  case GNUNET_FS_DIRSCANNER_ALL_COUNTED:
    if (probe->counted || NULL != filename
        || probe->files + probe->directories + probe->skips != probe->entry_count)
      break;
    probe->counted = true;
    return;

  case GNUNET_FS_DIRSCANNER_EXTRACT_FINISHED:
    if (! probe->counted || index < 0 || GNUNET_NO != probe->entries[index].kind
        || probe->extracted >= probe->files)
      break;
    probe->order[probe->extracted++] = (size_t) index;
    return;

  case GNUNET_FS_DIRSCANNER_FINISHED:
    if (! probe->counted || probe->finished || NULL != filename
        || probe->extracted != probe->files)
      break;
    probe->finished = true;
    GNUNET_SCHEDULER_shutdown ();
    return;

  case GNUNET_FS_DIRSCANNER_INTERNAL_ERROR:
    fail (probe, "the official scanner reported an internal error");
    return;
  }
  fail (probe, "unexpected progress callback or phase order");
}

static void
cleanup (void *cls)
{
  struct Probe *probe = cls;
  if (NULL != probe->deadline)
    GNUNET_SCHEDULER_cancel (probe->deadline);
  if (NULL == probe->scanner)
    return;
  if (! probe->finished)
  {
    GNUNET_FS_directory_scan_abort (probe->scanner);
    probe->success = probe->internal_error && ! probe->failed;
    return;
  }
  struct GNUNET_FS_ShareTreeItem *result = GNUNET_FS_directory_scan_get_result (probe->scanner);
  if (NULL != result)
  {
    probe->success = ! probe->failed && NULL == result->prev && NULL == result->next
                     && verify_item (probe, result, NULL, -1);
    for (size_t i = 0; i < probe->entry_count; i++)
      probe->success &= probe->visited[i] != probe->skipped[i];
    GNUNET_FS_share_tree_free (result);
  }
  if (! probe->success)
    fprintf (stderr, "fs-directory-scanner: returned tree or metadata did not match the fixture\n");
}

static void
expire (void *cls)
{
  struct Probe *probe = cls;
  probe->deadline = NULL;
  fail (probe, "deadline expired before the terminal callback");
}

static void
start (void *cls)
{
  struct Probe *probe = cls;
  GNUNET_SCHEDULER_add_shutdown (&cleanup, probe);
  probe->deadline = GNUNET_SCHEDULER_add_delayed (
    GNUNET_TIME_relative_multiply (GNUNET_TIME_UNIT_SECONDS, 8), &expire, probe);
  probe->scanner = GNUNET_FS_directory_scan_start (
    probe->input, NULL == probe->title ? GNUNET_YES : GNUNET_NO, NULL, &progress, probe);
  if (NULL == probe->scanner)
    fail (probe, "could not start the official directory scanner");
}

int
main (int argc, char **argv)
{
  struct Probe probe = { 0 };
  if (3 == argc && 0 == strcmp (argv[1], "tree"))
  {
    probe.entries = tree;
    probe.entry_count = MAX_ENTRIES;
  }
  else if (3 == argc && 0 == strcmp (argv[1], "empty"))
  {
    probe.entries = empty;
    probe.entry_count = sizeof(empty) / sizeof(*empty);
  }
  else if ((3 == argc && 0 == strcmp (argv[1], "single"))
           || (4 == argc && 0 == strcmp (argv[1], "metadata") && '\0' != argv[3][0]))
  {
    probe.entries = single;
    probe.entry_count = sizeof(single) / sizeof(*single);
    probe.title = 4 == argc ? argv[3] : NULL;
  }
  else if (4 == argc && 0 == strcmp (argv[1], "depth-limit"))
  {
    char *end;
    unsigned long depth = strtoul (argv[3], &end, 10);
    if ('\0' != *end || depth == 0 || depth > 128)
      return EXIT_FAILURE;
    probe.error_depth = (unsigned int) depth;
  }
  else
  {
    fprintf (stderr, "usage: fs_directory_scanner {single|tree|empty} PATH | metadata PATH TITLE"
                     " | depth-limit PATH PROGRESS_COUNT\n");
    return EXIT_FAILURE;
  }
  if (GNUNET_OK != GNUNET_log_setup ("fs-directory-scanner", "ERROR", NULL))
    return EXIT_FAILURE;
  probe.input = argv[2];
  probe.paths[0] = GNUNET_STRINGS_filename_expand (probe.input);
  if (NULL == probe.paths[0])
    return EXIT_FAILURE;
  for (size_t i = 1; i < probe.entry_count; i++)
    GNUNET_asprintf (&probe.paths[i], "%s/%s", probe.paths[0], probe.entries[i].relative);
  GNUNET_SCHEDULER_run (&start, &probe);
  GNUNET_free (probe.paths[0]);
  for (size_t i = 1; i < probe.entry_count; i++)
    GNUNET_free (probe.paths[i]);
  if (! probe.success)
    return EXIT_FAILURE;
  if (probe.internal_error)
    return (0 > printf ("SCAN %s error=internal-error partial-tree=discarded directories=%u\n",
                        argv[1], probe.directories)
            || 0 != fflush (stdout)) ? EXIT_FAILURE : EXIT_SUCCESS;
  return (0 > printf ("SCAN %s finished=1 files=%u directories=%u skipped=%u metadata=%s\n",
                      argv[1], probe.files, probe.directories, probe.skips,
                      NULL == probe.title ? "disabled" : "native")
          || 0 != fflush (stdout)) ? EXIT_FAILURE : EXIT_SUCCESS;
}
