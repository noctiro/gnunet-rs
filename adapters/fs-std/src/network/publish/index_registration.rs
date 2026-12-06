//! One actual INDEX_START owner, shared by immediate and durable publication.
use super::{Error, IndexRegistration, RegistrationFailure, TimeLimit, registration_failure};
use crate::ipc;
use crate::time_limit::control::{Observation, Priority, observe};
use gnunet_client_host::{ConnectError, EndpointSource};
use gnunet_fs::client::Event;
use gnunet_types::{AbsoluteTime, Error as ProtocolError};
use std::path::Path;

/// Original actual INDEX_STARTED receipt and independent retirement trouble.
pub(crate) struct IndexAnswer {
    pub(crate) response: ipc::Received,
    pub(crate) retirement_error: Option<ConnectError>,
}
fn before_submit(cause: Error) -> Box<RegistrationFailure> {
    Box::new(RegistrationFailure {
        registration: IndexRegistration::NotSubmitted,
        cause: Some(cause),
        preceding: None,
        failure: None,
        response: None,
        retirement_error: None,
    })
}
/// Plain immediate operation has no periodic control-observation wakeups.
pub(super) async fn immediate(
    source: EndpointSource,
    file_id: [u8; 64],
    filename: &Path,
    time: &mut TimeLimit,
    deadline: AbsoluteTime,
) -> Result<IndexAnswer, Box<RegistrationFailure>> {
    execute(source, file_id, filename, time, deadline, || true, false).await
}
/// Drive one original operation; false cancels and physically retires that owner.
/// Partial writes retain native OutcomeUnknown, never a safe replay permission.
pub(crate) async fn controlled(
    source: EndpointSource,
    file_id: [u8; 64],
    filename: &Path,
    time: &mut TimeLimit,
    deadline: AbsoluteTime,
    control: impl FnMut() -> bool,
) -> Result<IndexAnswer, Box<RegistrationFailure>> {
    execute(source, file_id, filename, time, deadline, control, true).await
}
async fn execute(
    source: EndpointSource,
    file_id: [u8; 64],
    filename: &Path,
    time: &mut TimeLimit,
    deadline: AbsoluteTime,
    mut control: impl FnMut() -> bool,
    controlled: bool,
) -> Result<IndexAnswer, Box<RegistrationFailure>> {
    time.during(std::future::ready(()))
        .await
        .map_err(before_submit)?;
    if controlled && !control() {
        return Err(before_submit(ProtocolError::Cancelled.into()));
    }
    let mut identity = ipc::Instance::new();
    let filename =
        crate::input::protocol_filename(filename).map_err(|error| before_submit(error.into()))?;
    let request = gnunet_wire::official::fs::Request::IndexStart {
        device: 0,
        inode: 0,
        file_id,
        filename: &filename,
    };
    let mut client = ipc::Client::<0>::new(
        &mut identity,
        request,
        source,
        Default::default(),
        Default::default(),
        deadline,
    )
    .map_err(|error| before_submit(error.into()))?;
    let mut preceding = None;
    loop {
        // An observation tick retains this exact pending future. It never
        // restarts deadline, submits another request or discards partial I/O.
        let observation = observe(
            time.during(client.drive(None)),
            controlled.then_some(Priority::Operation),
            || !control(),
        )
        .await;
        let cause = match observation {
            Observation::Cancelled => ProtocolError::Cancelled.into(),
            Observation::Completed(step) => match step {
                Ok(Ok(ipc::Step::Event(response))) => match response.event() {
                    Event::IndexStarted => {
                        let retirement_error =
                            client.abort_with_cause(ProtocolError::Cancelled).err();
                        return Ok(IndexAnswer {
                            response,
                            retirement_error,
                        });
                    }
                    Event::IndexFailed(_) => {
                        return Err(Box::new(RegistrationFailure {
                            registration: IndexRegistration::Refused,
                            cause: None,
                            preceding,
                            failure: client.failure(),
                            response: Some(response),
                            retirement_error: client
                                .abort_with_cause(ProtocolError::Cancelled)
                                .err(),
                        }));
                    }
                    _ => ProtocolError::Malformed.into(),
                },
                Ok(Ok(ipc::Step::Progress(progress))) => match progress {
                    ipc::Progress::Connected => {
                        preceding = None;
                        continue;
                    }
                    ipc::Progress::Retry { cause, .. } => {
                        if client.failure().is_some() {
                            Error::Client(cause)
                        } else {
                            if preceding.is_none() {
                                preceding = Some(cause.into());
                            }
                            continue;
                        }
                    }
                    ipc::Progress::Unavailable(cause) => cause.into(),
                    ipc::Progress::Finished => ProtocolError::NotReady.into(),
                    ipc::Progress::Read { .. }
                    | ipc::Progress::Written { .. }
                    | ipc::Progress::Ignored
                    | ipc::Progress::WaitDeadline => continue,
                },
                Ok(Err(cause)) => cause.into(),
                Err(cause) => cause,
            },
        };
        return Err(Box::new(registration_failure(
            &mut client,
            cause,
            preceding,
        )));
    }
}
