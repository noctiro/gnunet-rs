//! Output of the gnunet-nat registration callbacks.
use crate::Failure;
use gnunet_nat_client_host::End;
use gnunet_program_host::{diagnostics, policy::Level, reporting::Reporter};
use gnunet_wire::official::nat::{Address, AddressClass, RawAddress, Response};
use std::io::{self, Write};

pub(super) fn notify(reports: &Reporter, response: Response<'_>) -> Result<(), Failure> {
    match response {
        Response::AddressChange {
            add_remove,
            class,
            address,
        } => {
            address_change(io::stdout().lock(), add_remove != 0, class, address)?;
        }
        Response::Reverse { remote } => reports.message(
            Level::MESSAGE,
            "nat.monitor.reversal",
            format_args!(
                "Connection reversal requested by {}",
                callback_address(remote)?
            ),
        ),
    }
    Ok(())
}

pub(super) fn withdraw(end: &End<'_>) -> Result<(), Failure> {
    let mut output = io::stdout().lock();
    // The C reconnect callback withdraws each surviving allocation, newest first.
    for entry in end.addresses.iter().rev() {
        address_change(&mut output, false, entry.class(), entry.address()?)?;
    }
    Ok(())
}

fn callback_address(address: RawAddress<'_>) -> Result<String, Failure> {
    let view = match address.address() {
        Address::V4 { ip, port } => diagnostics::Address::V4 {
            ip: ip.into(),
            port,
            valid_size: true,
        },
        Address::V6 { ip, port, .. } => diagnostics::Address::V6 {
            ip: ip.into(),
            port,
            valid_size: true,
        },
        Address::Unix(_) => return Err(gnunet_types::Error::Unsupported.into()),
    };
    Ok(String::from_utf8(diagnostics::address(view)?)?)
}

fn address_change(
    mut output: impl Write,
    add: bool,
    class: AddressClass,
    address: RawAddress<'_>,
) -> Result<(), Failure> {
    writeln!(
        output,
        "{} {} ({})",
        if add { '+' } else { '-' },
        callback_address(address)?,
        class.0.cast_signed()
    )?;
    output.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn address_callback_stdout_matches_gnunet_nat() -> Result<(), Failure> {
        let profile = gnunet_nat_client_host::native_profile()?;
        let v4 = |port| Address::V4 {
            ip: Ipv4Addr::LOCALHOST.octets(),
            port,
        };
        let v6 = |port| Address::V6 {
            ip: Ipv6Addr::LOCALHOST.octets(),
            port,
            flow: 1,
            scope: 3,
        };
        let mut output = Vec::new();
        for (add, class, address) in [
            (true, AddressClass(260), v4(2086)),
            (false, AddressClass(u32::MAX), v4(0)),
            (true, AddressClass::LOOPBACK, v6(2086)),
            (false, AddressClass::NONE, v6(0)),
        ] {
            let mut bytes = [0; 28];
            let len = address.encode(profile, &mut bytes)?;
            address_change(
                &mut output,
                add,
                class,
                RawAddress::decode(&bytes[..len], profile)?,
            )?;
        }
        if output != b"+ 127.0.0.1:2086 (260)\n- 127.0.0.1 (-1)\n+ [::1]:2086 (64)\n- ::1 (0)\n" {
            return Err(format!(
                "unexpected callback output: {:?}",
                String::from_utf8(output)?
            )
            .into());
        }
        Ok(())
    }
}
