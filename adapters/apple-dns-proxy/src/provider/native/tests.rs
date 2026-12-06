use super::{IncomingFlow, IncomingTransport, contain};
use crate::{
    error::flow_error_domain,
    native_class::NativeClass,
    provider::{Session, lease::Counter},
};
use objc2::{
    ClassType, msg_send,
    rc::Retained,
    runtime::{AnyObject, ClassBuilder, NSObject, Sel},
    sel,
};
use objc2_foundation::NSError;
use std::{
    cell::RefCell,
    io,
    task::{Context, Waker},
};

static CLASS: NativeClass = NativeClass::new();
type Observation = (bool, Option<isize>);

struct Recording {
    object: *const AnyObject,
    observations: Vec<Observation>,
}

thread_local! {
    static RECORDING: RefCell<Option<Recording>> = const { RefCell::new(None) };
}

extern "C-unwind" fn close_read(this: &AnyObject, _cmd: Sel, error: Option<&NSError>) {
    record(this, true, error);
}

extern "C-unwind" fn close_write(this: &AnyObject, _cmd: Sel, error: Option<&NSError>) {
    record(this, false, error);
}

fn record(this: &AnyObject, read: bool, error: Option<&NSError>) {
    contain(|| {
        let domain = flow_error_domain();
        let code = error.filter(|e| &*e.domain() == domain).map(NSError::code);
        RECORDING.with_borrow_mut(|state| {
            if let Some(state) = state
                .as_mut()
                .filter(|state| std::ptr::eq(state.object, this))
            {
                state.observations.push((read, code));
            }
        });
    });
}

struct Recorder(Retained<AnyObject>);
impl Recorder {
    fn new() -> io::Result<Self> {
        let class = CLASS.get_or_register(|| {
            let mut class = ClassBuilder::new(c"GNUnetTestUnopenedFlow", NSObject::class())
                .ok_or_else(|| io::Error::other("flow recorder class could not be allocated"))?;
            // SAFETY: Both recorder callbacks use the documented SDK argument
            // shapes for these exact selectors. The class adds no instance state.
            unsafe {
                class.add_method(
                    sel!(closeReadWithError:),
                    close_read as extern "C-unwind" fn(_, _, _),
                );
                class.add_method(
                    sel!(closeWriteWithError:),
                    close_write as extern "C-unwind" fn(_, _, _),
                );
            }
            Ok(class)
        })?;
        // SAFETY: The stateless recorder inherits NSObject's `new`. The object
        // stays on the test thread and never enters NetworkExtension.
        let object: Option<Retained<AnyObject>> = unsafe { msg_send![class, new] };
        let object = object.ok_or_else(|| io::Error::other("flow recorder returned null"))?;
        RECORDING.with_borrow_mut(|state| {
            if state.is_some() {
                return Err(io::Error::other("the thread already has a flow recorder"));
            }
            *state = Some(Recording {
                object: Retained::as_ptr(&object),
                observations: Vec::new(),
            });
            Ok(Self(object))
        })
    }

    fn observed(&self, expected: &[Observation]) -> bool {
        RECORDING.with_borrow(|state| {
            state.as_ref().is_some_and(|state| {
                state.object == Retained::as_ptr(&self.0) && state.observations == expected
            })
        })
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        RECORDING.with_borrow_mut(|state| *state = None);
    }
}

#[test]
fn unadopted_loan_aborts_both_directions_and_releases_its_session() -> io::Result<()> {
    let recorder = Recorder::new()?;
    let incoming = || IncomingFlow {
        object: recorder.0.clone(),
        transport: IncomingTransport::Udp,
    };
    drop(incoming());
    if !recorder.observed(&[]) {
        return Err(io::Error::other("refusal closed an unclaimed flow"));
    }

    let session = Session {
        counter: Counter::new(1),
    };
    session.counter.open();
    let loan = incoming().claim(session.lease()?);
    session.counter.close();
    let mut cx = Context::from_waker(Waker::noop());
    if session.counter.poll_drained(&mut cx).is_ready() {
        return Err(io::Error::other("unopened flow did not retain its session"));
    }
    drop(loan);
    if !recorder.observed(&[(true, Some(5)), (false, Some(5))])
        || session.counter.poll_drained(&mut cx).is_pending()
    {
        return Err(io::Error::other("unopened flow did not abort and retire"));
    }
    Ok(())
}
