# FS publication helper

`gnunet-helper-fs-publish INPUT [EXTRACTORS|-]` scans a file or directory for
the GNUnet FS directory scanner. It writes binary GNUnet helper messages to
stdout: tree progress, the end of counting, file metadata, and completion.
File names are NUL terminated and use the original Unix bytes or UTF-8 on
Windows. The descriptor walk skips symlinks, name surrogates and special files.
Close the reader to stop the helper on its next write.

With one argument, the helper uses [Rust metadata extraction](../../adapters/fs-std/README.md).
Use `-` to scan without extracting metadata. An explicit GNU libextractor
plugin configuration also requires `GNUNET_FS_EXTRACTOR_LIBRARY` to name a
trusted library by absolute path. The helper does not search for a native
library. Its native plugin output is kept separate from the protocol stream.

The helper exits with status 1 for invalid arguments, 2 for counting failure,
3 if the counting-completion message cannot be sent, and 4 for extraction or
final output failure. Recoverable skipped inputs appear as `SKIP_FILE`
messages. Fatal scan failures send `ERROR` when the output stream can still
carry a complete frame.
