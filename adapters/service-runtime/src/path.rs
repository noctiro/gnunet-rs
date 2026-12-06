//! Native ownership guards and private service output parent directories.
#[cfg(unix)]
mod unix;
pub use gnunet_native::filesystem::private_parents;
#[cfg(windows)]
pub use gnunet_native::local_path::LocalPath as CreatedPath;
#[cfg(unix)]
pub use unix::CreatedPath;
