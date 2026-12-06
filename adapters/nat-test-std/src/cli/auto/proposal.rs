//! The command logs status and write outcomes; stdout contains only NAT options.
use super::{
    Failure, ProposalMode, Reporter,
    client::auto_ipc::{NatType, Response, Status},
    status,
};
use gnunet_config::Configuration;
use gnunet_program_host::{
    format::{self, Argument},
    locale::Translations,
    policy::Level,
};
use std::{
    borrow::Cow,
    io::{self, Write},
};

pub(super) fn show(
    config: &Configuration,
    mode: ProposalMode,
    response: Response<'_>,
    reports: &Reporter,
    out: &mut impl Write,
) -> Result<(), Failure> {
    reports.message_with_catalog(Level::MESSAGE, "nat.auto.status", |catalog| {
        status_line(catalog, response.status, response.nat_type)
    });
    if response.status != Status::SUCCESS {
        return Err(format!("service returned status {}", response.status.0).into());
    }
    let mut diff = config.fresh()?;
    diff.deserialize(response.configuration_diff, None)?;
    let mut proposed = diff.section_values(b"nat").peekable();
    if proposed.peek().is_none() {
        return Ok(());
    }
    reports.message_translated(
        Level::MESSAGE,
        "nat.auto.proposed",
        Some(b"gnunet"),
        b"Suggested configuration changes:\n",
        &[],
    );
    let destination_missing = matches!(mode, ProposalMode::Write(None));
    let mut needs_destination = false;
    for (section, key, value) in proposed {
        needs_destination |= destination_missing && config.get(section, key) != Some(value);
        out.write_all(key)?;
        out.write_all(b": ")?;
        out.write_all(value)?;
        out.write_all(b"\n")?;
    }
    out.flush()?;
    match mode {
        ProposalMode::Write(None) if needs_destination => {
            return Err("no selected configuration filename for --write".into());
        }
        ProposalMode::Write(Some(path)) => {
            let written = diff.update_section_in_file(b"nat", &path);
            let template: &[u8] = match written {
                Ok(false) => return Ok(()),
                Ok(true) => b"Wrote updated configuration to `%s'\n",
                Err(_) => b"Failed to write configuration to `%s'\n",
            };
            let filename = gnunet_native::os_bytes::encode(path.as_os_str());
            reports.message_translated(
                Level::MESSAGE,
                "nat.auto.write",
                Some(b"gnunet"),
                template,
                &[Argument::Bytes(&filename)],
            );
            written?;
        }
        _ => {}
    }
    Ok(())
}

// GNUNET_NAT_AUTO_status2string translates known statuses; the enum display
// in gnunet-nat-auto.c leaves the type and unknown-status fallback in English.
pub(super) fn status_line(
    catalog: &dyn Translations,
    status: Status,
    nat: NatType,
) -> io::Result<Vec<u8>> {
    let status = status::text(catalog, status)?;
    let nat: Cow<'_, [u8]> = match nat {
        NatType::NO_NAT => Cow::Borrowed(b"NO NAT"),
        NatType::UNREACHABLE_NAT => Cow::Borrowed(b"NAT but we can traverse"),
        NatType::STUN_PUNCHED_NAT => {
            Cow::Borrowed(b"NAT but STUN is able to identify the correct information")
        }
        NatType::UPNP_NAT => Cow::Borrowed(b"NAT but UPNP opened the ports"),
        NatType(other) => {
            Cow::Owned(format!("NAT unknown, type {}", other.cast_unsigned()).into_bytes())
        }
    };
    format::render(
        b"NAT status: %s/%s\n",
        &[Argument::Bytes(&status), Argument::Bytes(&nat)],
    )
}
