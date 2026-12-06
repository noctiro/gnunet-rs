//! Register only the selected command's options; resolve the endpoint for its operation.
use super::{Action, Failure, Filename, Options, PilsAction, Target, Tool, filename, helpers};
use std::path::PathBuf;

pub(super) enum Command {
    Identity(Target<i32>),
    #[cfg(feature = "hello")]
    Hello {
        export: Target<i32>,
        import: Target<i32>,
        dump: Target<i32>,
        binary: Target<i32>,
        expiry: Target<Option<Vec<u8>>>,
        peerstore_socket: Target<Filename>,
    },
}

impl Command {
    pub(super) fn register(tool: Tool, options: &mut Options<'_>) -> Self {
        match tool {
            Tool::Pils => {
                let once = Target::new(0);
                options.add(helpers::flag(
                    b'1',
                    b"once",
                    b"print the current peer identity and exit",
                    once.clone(),
                ));
                Self::Identity(once)
            }
            #[cfg(feature = "hello")]
            Tool::Hello => {
                let mut flag = |short, name, description| {
                    let target = Target::new(0);
                    options.add(helpers::flag(short, name, description, target.clone()));
                    target
                };
                let export = flag(b'e', b"export-hello", b"export current public PILS HELLO");
                let import = flag(
                    b'i',
                    b"import-hello",
                    b"import a HELLO URL or binary announcement from standard input",
                );
                let dump = flag(
                    b'D',
                    b"dump-hellos",
                    b"list known valid peer HELLOs and public addresses",
                );
                let binary = flag(
                    b'b',
                    b"binary",
                    b"export official binary HELLO instead of URL",
                );
                let expiry = Target::new(None);
                options.add(helpers::string(
                    b'E',
                    b"expiration",
                    b"TIME",
                    b"set the lifetime of the exported HELLO and re-sign it",
                    expiry.clone(),
                ));
                let peerstore_socket = Target::new(Filename {
                    path: None,
                    error: None,
                });
                options.add(helpers::filename(
                    0,
                    b"peerstore-socket",
                    b"PATH",
                    b"explicit PEERSTORE endpoint",
                    peerstore_socket.clone(),
                ));
                Self::Hello {
                    export,
                    import,
                    dump,
                    binary,
                    expiry,
                    peerstore_socket,
                }
            }
        }
    }

    pub(super) fn select(
        self,
        pils_socket: Target<Filename>,
    ) -> Result<(Action, Option<PathBuf>), Failure> {
        match self {
            Self::Identity(once) => Ok((
                Action::Pils(PilsAction::Identity {
                    once: once.get()? != 0,
                }),
                filename(pils_socket)?,
            )),
            #[cfg(feature = "hello")]
            Self::Hello {
                export,
                import,
                dump,
                binary,
                expiry,
                peerstore_socket,
            } => {
                let expiry = expiry
                    .get()?
                    .map(|value| gnunet_config::parse_relative_time(&value))
                    .transpose()?;
                let binary = binary.get()? != 0;
                match (export.get()? != 0, import.get()? != 0, dump.get()? != 0) {
                    (true, false, false) => Ok((
                        Action::Pils(PilsAction::Export { binary, expiry }),
                        filename(pils_socket)?,
                    )),
                    (false, _, _) if expiry.is_some() || binary => {
                        Err("--binary/--expiration require --export-hello".into())
                    }
                    (false, true, false) => Ok((Action::Import, filename(peerstore_socket)?)),
                    (false, false, true) => Ok((Action::Dump, filename(peerstore_socket)?)),
                    _ => Err("select exactly one HELLO action: -e, -i or -D".into()),
                }
            }
        }
    }
}

#[cfg(all(test, feature = "hello"))]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn identity_rejects_the_hello_store_option_when_both_commands_are_built() {
        let arguments =
            || ["gnunet", "--peerstore-socket", "/tmp/peerstore.sock"].map(OsString::from);
        let mut options = Options::new();
        Command::register(Tool::Pils, &mut options);
        assert!(options.run(b"", arguments(), false).code < 0);

        let mut options = Options::new();
        Command::register(Tool::Hello, &mut options);
        assert!(options.run(b"", arguments(), false).code > 0);
    }
}
