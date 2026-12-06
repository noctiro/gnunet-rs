use crate::Failure;
use gnunet_config::Configuration;
use gnunet_program_host::{
    getopt::Options,
    helpers::{self, Target},
};
use gnunet_qr_host::Limits;
use std::{path::PathBuf, time::Duration};

const CAMERA_DEVICE_BYTES: usize = 4_096;
const DEFAULT_CAMERA_DEVICE: Option<&[u8]> =
    if cfg!(all(target_os = "linux", not(target_env = "ohos"))) {
        Some(b"/dev/video0")
    } else {
        None
    };

pub(super) struct Arguments {
    file: Target<Option<Vec<u8>>>,
    device: Target<Option<Vec<u8>>>,
    silent: Target<i32>,
    verbose: Target<u32>,
    timeout: Target<u64>,
}
impl Arguments {
    pub fn new() -> Self {
        Self {
            file: Target::new(None),
            device: Target::new(None),
            silent: Target::new(0),
            verbose: Target::new(0),
            timeout: Target::new(0),
        }
    }
    pub fn options(&self) -> Options<'static> {
        let mut o = Options::new();
        o.add(helpers::string(
            b'f',
            b"file",
            b"FILE",
            b"Read one bounded PNG image instead of opening a camera",
            self.file.clone(),
        ));
        o.add(helpers::string(
            b'd',
            b"device",
            b"DEVICE",
            b"Select a camera device identifier understood by ZBar",
            self.device.clone(),
        ));
        o.add(helpers::flag(
            b's',
            b"silent",
            b"Do not request a native camera display window",
            self.silent.clone(),
        ));
        o.add(helpers::verbose(self.verbose.clone()));
        o.add(helpers::relative_time(
            0,
            b"timeout",
            b"DURATION",
            b"Finite original scan plus URI handler whole lifetime",
            self.timeout.clone(),
        ));
        o
    }
    pub fn select(&self, c: &Configuration, remaining: &[Vec<u8>]) -> Result<Settings, Failure> {
        if !remaining.is_empty() {
            return Err("QR accepts --file FILE or --device DEVICE, not a predecoded URI positional argument".into());
        }
        let section = b"qr-rust";
        let num = |k: &[u8], d: u64| -> Result<u64, Failure> {
            Ok(c.get_optional_number(section, k)?.unwrap_or(d))
        };
        let size = |k: &[u8], d: usize| -> Result<usize, Failure> {
            Ok(usize::try_from(
                c.get_optional_size(section, k)?
                    .unwrap_or(u64::try_from(d)?),
            )?)
        };
        let defaults = Limits::default();
        let limits = Limits {
            encoded_bytes: size(b"INPUT_BYTES", defaults.encoded_bytes)?,
            width: u32::try_from(num(b"MAX_WIDTH", u64::from(defaults.width))?)?,
            height: u32::try_from(num(b"MAX_HEIGHT", u64::from(defaults.height))?)?,
            pixels: size(b"MAX_PIXELS", defaults.pixels)?,
            symbol_bytes: size(b"SYMBOL_BYTES", defaults.symbol_bytes)?,
            camera_poll_ms: u32::try_from(num(
                b"CAMERA_POLL_MS",
                u64::from(defaults.camera_poll_ms),
            )?)?,
            camera_width: u32::try_from(num(b"CAMERA_WIDTH", u64::from(defaults.camera_width))?)?,
            camera_height: u32::try_from(num(
                b"CAMERA_HEIGHT",
                u64::from(defaults.camera_height),
            )?)?,
        };
        limits.validate()?;
        let png = self.file.with(|value| {
            value
                .as_deref()
                .map(gnunet_program_host::program::native_path)
                .transpose()
                .map(|path| path.map(std::borrow::Cow::into_owned))
        })??;
        let input = if let Some(path) = png {
            Input::Png(path)
        } else {
            let device = self.device.with(|value| {
                let device = value
                    .as_deref()
                    .or_else(|| c.get(section, b"DEVICE"))
                    .or(DEFAULT_CAMERA_DEVICE)
                    .ok_or("camera input on this platform requires --device or [qr-rust] DEVICE")?;
                owned(device, CAMERA_DEVICE_BYTES)
            })??;
            let display = self.silent.get()? == 0
                && c.get_optional_yesno(section, b"DISPLAY")?.unwrap_or(true);
            Input::Camera { device, display }
        };
        let library = |key: &[u8]| -> Result<Option<PathBuf>, Failure> {
            Ok(c.get(section, key)
                .map(|_| c.get_absolute_filename(section, key, &gnunet_config::ProcessEnvironment))
                .transpose()?)
        };
        let libraries = gnunet_qr_host::LibraryPaths {
            png: library(b"LIBPNG")?,
            zbar: library(b"LIBZBAR")?,
        };
        #[cfg(windows)]
        if libraries.zbar.is_none() || matches!(&input, Input::Png(_)) && libraries.png.is_none() {
            return Err(
                "Windows QR requires [qr-rust] LIBZBAR and, for PNG input, LIBPNG DLL paths".into(),
            );
        }
        let us = self.timeout.get()?;
        let us = if us == 0 {
            c.get_optional_time(section, b"TOTAL_TIMEOUT")?
                .unwrap_or(300_000_000)
        } else {
            us
        };
        if us == 0 || us > 86_400_000_000 {
            return Err("QR total timeout must be finite and at most one day".into());
        }
        let life = Duration::from_micros(us);
        if std::time::Instant::now().checked_add(life).is_none() {
            return Err("QR native whole target overflow".into());
        }
        let verbosity = match self.verbose.get()? {
            0 => Verbosity::Quiet,
            1 => Verbosity::Log,
            _ => Verbosity::LogAndStdout,
        };
        Ok(Settings {
            input,
            libraries,
            limits,
            life,
            verbosity,
        })
    }
}
fn owned(bytes: &[u8], max: usize) -> Result<Vec<u8>, Failure> {
    if bytes.is_empty() || bytes.len() > max || bytes.contains(&0) {
        return Err("invalid or over-budget native input name".into());
    }
    let mut out = Vec::new();
    out.try_reserve_exact(bytes.len())?;
    if out.capacity() > max {
        return Err("native name allocation exceeds profile".into());
    }
    out.extend_from_slice(bytes);
    Ok(out)
}
pub(super) enum Input {
    Png(PathBuf),
    Camera { device: Vec<u8>, display: bool },
}
#[derive(Clone, Copy)]
pub(super) enum Verbosity {
    Quiet,
    Log,
    LogAndStdout,
}
pub(super) struct Settings {
    pub input: Input,
    pub libraries: gnunet_qr_host::LibraryPaths,
    pub limits: Limits,
    pub life: Duration,
    pub verbosity: Verbosity,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn select(options: &[&str]) -> Result<Settings, Failure> {
        let config = Configuration::create(
            Arc::new(gnunet_config::ProjectData::default()),
            Default::default(),
        )?;
        #[cfg(windows)]
        let config = {
            let mut config = config;
            config.set_value(b"qr-rust", b"LIBPNG", Some(br"C:\providers\libpng16.dll"))?;
            config.set_value(b"qr-rust", b"LIBZBAR", Some(br"C:\providers\zbar.dll"))?;
            config
        };
        let args = Arguments::new();
        let parsed = args.options().run(
            b"gnunet-qr",
            std::iter::once("gnunet-qr")
                .chain(options.iter().copied())
                .map(Into::into),
            false,
        );
        args.select(
            &config,
            parsed.remaining().ok_or("QR option parsing failed")?,
        )
    }

    #[test]
    fn official_file_options_select_png_over_an_explicit_device() -> Result<(), Failure> {
        for options in [
            &["-d", "", "-f", "image with spaces.png"][..],
            &["--device=", "--file=image with spaces.png"],
        ] {
            let selected = select(options)?;
            if !matches!(selected.input, Input::Png(path) if path == std::path::Path::new("image with spaces.png"))
            {
                return Err(format!("{options:?} did not select the supplied PNG").into());
            }
        }
        Ok(())
    }

    #[test]
    fn silent_camera_keeps_progress_options_separate() -> Result<(), Failure> {
        let selected = select(&["--device=camera", "-s", "-V", "--verbose"])?;
        match (selected.input, selected.verbosity) {
            (
                Input::Camera {
                    device,
                    display: false,
                },
                Verbosity::LogAndStdout,
            ) if device == b"camera" => Ok(()),
            _ => Err("-s must disable the preview without changing verbose progress".into()),
        }
    }
}
