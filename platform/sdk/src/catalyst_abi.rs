//! Intel Catalyst must use the Mac SDK's 64-bit inode ABI.
#![expect(
    unsafe_code,
    reason = "Intel Catalyst SDK's private ABI redirects preserve the native calling convention"
)]

// Rust 1.100.1 and libc 0.2.191 select these symbols by target_os = "macos",
// but Catalyst has target_os = "ios". Their stat and dirent layouts already
// match the INODE64 entry points. Resolve the unsuffixed references from the
// Rust SDK archive locally, including those emitted by the prebuilt std.
// Private Mach-O symbols are not exported by the linked app or extension.
// Remove these redirects once both std and libc select the Catalyst symbols.
core::arch::global_asm!(include_str!("catalyst_inode64.s"));
