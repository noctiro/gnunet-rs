//! Cancellable native DNS lookups under the operating system's name-service policy.
use gnunet_client::resolver::Family;
use gnunet_dns::{Idna, MAX_NAME_LENGTH};
use gnunet_resolver_service_core::owner::{SystemAnswer, SystemQuestion};
use gnunet_types::Error;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, LazyLock},
    task::{Context, Poll},
};
use tokio::sync::Semaphore;

#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
mod nss;
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
use nss as native;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as native;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

#[cfg(not(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd",
    target_os = "macos",
    windows
)))]
mod native {
    use super::{Answer, Context, Poll, Question, io};
    use tokio::sync::OwnedSemaphorePermit;

    pub(crate) enum Request {}

    pub(super) fn start(_: Question<'_>, _: usize, _: OwnedSemaphorePermit) -> io::Result<Request> {
        Err(io::ErrorKind::Unsupported.into())
    }

    impl Request {
        pub(super) fn poll(&mut self, _: &mut Context<'_>) -> Poll<io::Result<Vec<Answer>>> {
            match *self {}
        }
    }
}

/// Original operating-system resolver policy for an ordinary node.
pub struct SystemDns {
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    ))]
    worker: native::Worker,
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    )))]
    _private: (),
}

impl SystemDns {
    /// Whether this target has a native system-policy backend.
    pub const SUPPORTED: bool = cfg!(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd",
        target_os = "macos",
        windows
    ));

    /// Select the system resolver on macOS or Windows.
    #[cfg(not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    )))]
    pub fn new() -> io::Result<Self> {
        if Self::SUPPORTED {
            Ok(Self { _private: () })
        } else {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native Resolver DNS policy is unavailable on this target",
            ))
        }
    }

    /// Select the Unix name service through a trusted absolute worker executable.
    /// The executable dispatches [`SYSTEM_DNS_WORKER_ARGUMENT`] before starting
    /// its application runtime. The worker supervisor exclusively waits for
    /// its children. The caller keeps SIGCHLD wait semantics enabled.
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    ))]
    pub fn for_worker(executable: std::path::PathBuf) -> io::Result<Self> {
        Ok(Self {
            worker: native::Worker::new(executable)?,
        })
    }

    fn start_native(
        &self,
        question: Question<'_>,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> io::Result<native::Request> {
        #[cfg(any(
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "freebsd"
        ))]
        {
            self.worker.start(question, permit)
        }
        #[cfg(not(any(
            all(target_os = "linux", not(target_env = "ohos")),
            target_os = "freebsd"
        )))]
        {
            native::start(question, ANSWERS_PER_QUESTION, permit)
        }
    }
}

/// Early process argument for the original system resolver worker.
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
pub const SYSTEM_DNS_WORKER_ARGUMENT: &str = nss::WORKER_ARGUMENT;

/// Perform one blocking name-service operation in the selected worker process.
/// The program passes arguments after [`SYSTEM_DNS_WORKER_ARGUMENT`] and
/// exits when this function returns. The worker checks its original parent.
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
pub fn serve_system_dns_worker(
    args: impl Iterator<Item = std::ffi::OsString>,
    input: impl io::Read,
    output: impl io::Write,
) -> io::Result<()> {
    nss::serve_worker(args, input, output)
}

#[derive(Clone, Copy)]
#[cfg_attr(
    not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd",
        target_os = "macos",
        windows
    )),
    expect(dead_code, reason = "This target has no native query implementation")
)]
enum Question<'a> {
    A(&'a str),
    Aaaa(&'a str),
    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    ))]
    Any(&'a str),
    Ptr(IpAddr),
}

#[cfg(any(target_os = "macos", windows))]
impl Question<'_> {
    fn name<'a>(&'a self, reverse: &'a mut [u8; 80]) -> io::Result<&'a str> {
        match *self {
            Self::A(hostname) | Self::Aaaa(hostname) => Ok(hostname),
            Self::Ptr(address) => {
                let length = gnunet_resolver_service_core::lookup::reverse_name(address, reverse)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                std::str::from_utf8(&reverse[..length]).map_err(io::Error::other)
            }
        }
    }
}

#[derive(PartialEq, Eq)]
#[cfg_attr(
    not(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd",
        target_os = "macos",
        windows
    )),
    expect(dead_code, reason = "This target has no native answer source")
)]
enum Answer {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    Name(String),
}

impl Answer {
    fn as_core(&self) -> SystemAnswer<'_> {
        match self {
            Self::V4(address) => SystemAnswer::V4(*address),
            Self::V6(address) => SystemAnswer::V6(*address),
            Self::Name(name) => SystemAnswer::Name(name.as_bytes()),
        }
    }
}

#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd",
    target_os = "macos",
    windows
))]
impl Answer {
    fn ptr(mut name: String) -> io::Result<Self> {
        // A maximal textual DNS name fits the IPC answer bound without its
        // optional root dot. Preserve the system's spelling whenever it fits.
        if name.len() == MAX_NAME_LENGTH + 1 && name.ends_with('.') {
            name.truncate(MAX_NAME_LENGTH);
        }
        if name.is_empty() || name.len() > MAX_NAME_LENGTH || name.as_bytes().contains(&0) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self::Name(name))
    }

    fn unscoped_ipv6(octets: [u8; 16]) -> Option<Self> {
        let address = Ipv6Addr::from(octets);
        // RESOLVER can carry only the address, without its interface.
        let scoped =
            address.is_unicast_link_local() || address.is_multicast() && octets[1] & 0x0f != 0x0e;
        (!scoped).then_some(Self::V6(address))
    }
}

// Canceled operations may still have native callback loans. Keep the native
// admission bound across service stop/restart until the native owners retire.
#[cfg(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
))]
const MAX_OPERATIONS: usize = nss::MAX_OPERATIONS;
#[cfg(not(any(
    all(target_os = "linux", not(target_env = "ohos")),
    target_os = "freebsd"
)))]
const MAX_OPERATIONS: usize = 128;
static NATIVE_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_OPERATIONS)));
const ANSWERS_PER_QUESTION: usize = 32;

type Outcome = io::Result<Vec<Answer>>;

struct Flight<R> {
    requests: [Option<R>; 2],
    answers: [Vec<Answer>; 2],
    failed: bool,
}

/// A logical system query, including both address families when requested.
pub struct Lookup(Flight<native::Request>);

/// Native results in address-family order, including partial successes.
pub struct Answers {
    rows: [Vec<Answer>; 2],
    failed: bool,
}

impl Answers {
    /// Whether at least one native operation failed.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// All answers that can be encoded by the Resolver.
    pub fn iter(&self) -> impl Iterator<Item = SystemAnswer<'_>> {
        self.rows.iter().flatten().map(Answer::as_core)
    }

    /// Number of reply frames before the terminal END.
    pub fn answer_count(&self) -> usize {
        self.rows.iter().map(Vec::len).sum()
    }
}

impl Future for Lookup {
    type Output = Answers;

    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Answers> {
        let flight = &mut self.0;
        std::task::ready!(flight.poll(cx, &mut native::Request::poll));
        Poll::Ready(Answers {
            rows: std::mem::take(&mut flight.answers),
            failed: flight.failed,
        })
    }
}

impl SystemDns {
    /// Start one bounded lookup. Dropping the future cancels its outstanding operations.
    pub fn lookup(&self, question: SystemQuestion<'_>, idna: &impl Idna) -> io::Result<Lookup> {
        let mut text = [0; MAX_NAME_LENGTH + 1];
        let questions = match question {
            SystemQuestion::Forward { family, hostname } => {
                let hostname = ascii_question(hostname, idna, &mut text)?;
                match family {
                    Family::V4 => [Some(Question::A(hostname)), None],
                    Family::V6 => [Some(Question::Aaaa(hostname)), None],
                    #[cfg(any(
                        all(target_os = "linux", not(target_env = "ohos")),
                        target_os = "freebsd"
                    ))]
                    Family::Any => [Some(Question::Any(hostname)), None],
                    #[cfg(not(any(
                        all(target_os = "linux", not(target_env = "ohos")),
                        target_os = "freebsd"
                    )))]
                    Family::Any => [Some(Question::A(hostname)), Some(Question::Aaaa(hostname))],
                }
            }
            SystemQuestion::Reverse(address) => [Some(Question::Ptr(address)), None],
        };
        let mut permits = Arc::clone(&NATIVE_SLOTS)
            .try_acquire_many_owned(if questions[1].is_some() { 2 } else { 1 })
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let mut requests = [None, None];
        let mut failed = false;
        for (slot, question) in requests.iter_mut().zip(questions) {
            if let Some(question) = question {
                let permit = permits.split(1).ok_or(io::ErrorKind::WouldBlock)?;
                match self.start_native(question, permit) {
                    Ok(request) => *slot = Some(request),
                    Err(_) => failed = true,
                }
            }
        }
        Ok(Lookup(Flight {
            requests,
            answers: [Vec::new(), Vec::new()],
            failed,
        }))
    }
}

impl<R> Flight<R> {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        poll_request: &mut impl FnMut(&mut R, &mut Context<'_>) -> Poll<Outcome>,
    ) -> Poll<()> {
        let mut pending = false;
        for (slot, answers) in self.requests.iter_mut().zip(&mut self.answers) {
            if let Some(request) = slot {
                match poll_request(request, cx) {
                    Poll::Pending => pending = true,
                    Poll::Ready(result) => {
                        *slot = None;
                        match result {
                            Ok(result) => *answers = result,
                            Err(_) => self.failed = true,
                        }
                    }
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

fn ascii_question<'a>(name: &str, idna: &impl Idna, output: &'a mut [u8]) -> io::Result<&'a str> {
    let length = idna.to_ascii(name.as_bytes(), output).map_err(|error| {
        let kind = match error {
            Error::Malformed | Error::InvalidInput | Error::TooLarge | Error::Capacity => {
                io::ErrorKind::InvalidInput
            }
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, error)
    })?;
    let bytes = output.get(..length).ok_or(io::ErrorKind::InvalidData)?;
    if bytes.is_empty() || !bytes.is_ascii() || bytes.contains(&0) || bytes.contains(&b'\\') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    std::str::from_utf8(bytes).map_err(io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_idna::{Backend, NativeProfile, Workspace};

    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd",
        target_os = "macos",
        windows
    ))]
    #[test]
    fn partial_family_failure_preserves_completed_answers() {
        let mut flight = Flight {
            requests: [
                Some(None),
                Some(Some(Ok(vec![Answer::V6(Ipv6Addr::LOCALHOST)]))),
            ],
            answers: [Vec::new(), Vec::new()],
            failed: false,
        };
        let cx = &mut Context::from_waker(std::task::Waker::noop());
        let mut poll = |operation: &mut Option<Outcome>, _: &mut Context<'_>| {
            operation.take().map_or(Poll::Pending, Poll::Ready)
        };
        assert!(flight.poll(cx, &mut poll).is_pending());
        assert!(flight.requests[1].is_none());
        flight.requests[0] = Some(Some(Err(io::ErrorKind::TimedOut.into())));
        assert!(flight.poll(cx, &mut poll).is_ready());
        assert!(flight.failed);
        assert!(flight.answers[0].is_empty());
        assert!(matches!(flight.answers[1].as_slice(), [Answer::V6(a)] if a.is_loopback()));
    }

    #[cfg(any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd",
        target_os = "macos",
        windows
    ))]
    #[test]
    fn ptr_answer_preserves_names_within_the_ipc_byte_limit() {
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(longest.len(), MAX_NAME_LENGTH);
        assert!(
            matches!(Answer::ptr(format!("{longest}.")), Ok(Answer::Name(name)) if name == longest)
        );
        assert!(matches!(Answer::ptr("host.".into()), Ok(Answer::Name(name)) if name == "host."));
        assert!(Answer::ptr(format!("{longest}a")).is_err());
    }

    #[test]
    fn normalizes_names_without_changing_search_qualification() -> io::Result<()> {
        let mut workspace = Workspace::new();
        let idna = Backend::new(
            &mut workspace,
            gnunet_idna::Limits::GNUNET,
            NativeProfile::Libunistring1_5Unicode18_0,
        );
        let mut output = [0; MAX_NAME_LENGTH + 1];
        assert_eq!(ascii_question("faß", &idna, &mut output)?, "xn--fa-hia");
        assert_eq!(
            ascii_question("faß.de.", &idna, &mut output)?,
            "xn--fa-hia.de."
        );
        Ok(())
    }
}
