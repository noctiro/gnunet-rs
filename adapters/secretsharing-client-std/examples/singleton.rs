//! Generate, encrypt and decrypt with the configured singleton SECRETSHARING service.

use gnunet_secretsharing as math;
use gnunet_secretsharing_client_host::{Bounds, Client, EndpointSource, Limits, Progress, ipc};
use gnunet_types::Error as Fault;
use std::{error::Error, io::Write, time::Duration};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Entropy;

impl math::Entropy for Entropy {
    fn fill(&mut self, bytes: &mut [u8]) -> std::result::Result<(), Fault> {
        gnunet_native::entropy::fill(bytes).map_err(|_| Fault::EntropyUnavailable)
    }
}

async fn result(mut client: Client) -> Result<Progress> {
    loop {
        match client.drive().await? {
            done @ (Progress::Generated { .. } | Progress::Decrypted { .. }) => return Ok(done),
            Progress::Lost(loss) => return Err(loss.into()),
            Progress::Attached(_)
            | Progress::Retry(_)
            | Progress::Written { .. }
            | Progress::Activity { .. } => {}
        }
    }
}

async fn round_trip(source: EndpointSource) -> Result<()> {
    let clock = source.clock();
    let bounds = Bounds::after(clock.as_ref(), Duration::from_secs(30))?;
    let limits = Limits::default();
    let mut session = [0; 64];
    gnunet_native::entropy::fill(&mut session)?;
    let generate = ipc::Request::Generate(ipc::Generate {
        session: &session,
        start: bounds.check(clock.as_ref())?,
        deadline: bounds.expires(),
        threshold: 1,
        peers: &[],
    });
    let Progress::Generated { share, .. } =
        result(Client::new(source.duplicate()?, &generate, limits, bounds)?).await?
    else {
        return Err("expected a generated share".into());
    };
    let view = share.view()?;
    if view.len() != 1 || view.my_peer() != 0 || view.threshold() != 1 {
        return Err("service did not return a singleton share".into());
    }

    let group = math::Group::new()?;
    let math_limits = math::Limits::default();
    let units = math_limits.units_per_turn;
    let element = math::Element::from_bytes(view.public_key()?)?;
    let mut membership = math::MembershipJob::new(element, &group, math_limits)?;
    while membership.advance(units)? != math::Progress::Ready {
        bounds.check(clock.as_ref())?;
        tokio::task::yield_now().await;
    }
    let key = membership.take_result()?;

    let mut input = Zeroizing::new([0; ipc::FIELD_BYTES]);
    gnunet_native::entropy::fill(input.as_mut())?;
    let plaintext = math::Plaintext::from_bytes(&input);
    let expected = plaintext.to_bytes();
    let mut encrypt = math::EncryptJob::new(key, plaintext, &group, math_limits)?;
    while encrypt.advance(&mut Entropy, units)? != math::Progress::Ready {
        bounds.check(clock.as_ref())?;
        tokio::task::yield_now().await;
    }
    let ciphertext = encrypt.take_result()?.to_bytes();
    let decrypt = ipc::Request::Decrypt {
        start: bounds.check(clock.as_ref())?,
        deadline: bounds.expires(),
        ciphertext: &ciphertext,
        share: view,
    };
    let Progress::Decrypted {
        result: decrypted, ..
    } = result(Client::new(source, &decrypt, limits, bounds)?).await?
    else {
        return Err("expected a decryption result".into());
    };
    if decrypted.plaintext() != Some(&*expected) {
        return Err("singleton plaintext did not match".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or("usage: singleton UNIXPATH")?;
    if args.next().is_some() {
        return Err("usage: singleton UNIXPATH".into());
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(round_trip(EndpointSource::unix(path.into())))?;
    writeln!(
        std::io::stdout().lock(),
        "SECRETSHARING singleton round trip passed"
    )?;
    Ok(())
}
