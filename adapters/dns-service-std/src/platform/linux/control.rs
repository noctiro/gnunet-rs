//! Linux fixed-purpose interception controls with observed routing effects.
use super::{Routing, continue_startup, pump::Pump};
use gnunet_native::{
    linux_namespace::NetworkNamespace,
    linux_routing::{
        self, Acknowledgment, DefaultPresence, DirectDefault, Family, RouteChange, RouteInventory,
    },
    linux_tools::NetworkTool,
};
use lease::Lease;
use std::{
    io,
    num::NonZeroU32,
    path::Path,
    process::{ExitStatus, Stdio},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::Command,
    time::{Instant, timeout_at},
};
mod lease;
mod rules;
const STEP_COUNT: usize = 8;

struct Output {
    status: ExitStatus,
    bytes: Vec<u8>,
}
#[derive(Clone, Copy)]
enum CommandMode {
    Status,
    Capture,
    Change,
}

async fn command(
    lease: &Lease,
    program: &Path,
    args: &[String],
    mode: CommandMode,
) -> io::Result<Output> {
    let until = Instant::now() + Duration::from_secs(3);
    // fork/exec inherits the calling thread's network namespace.
    lease.namespace().require(NetworkNamespace::current()?)?;
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(if matches!(mode, CommandMode::Capture) {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if matches!(mode, CommandMode::Change) {
        lease.inherit(command.as_std_mut())?;
    }
    let mut child = command.spawn()?;
    drop(command);
    let mut stdout = child.stdout.take();
    let result = timeout_at(until, async {
        let mut bytes = Vec::new();
        if let Some(pipe) = stdout.as_mut() {
            bytes
                .try_reserve_exact(65537)
                .map_err(|_| io::Error::other("DNS control query allocation"))?;
            pipe.take(65537).read_to_end(&mut bytes).await?;
            if bytes.len() > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DNS control query bound",
                ));
            }
        }
        let status = child.wait().await?;
        Ok(Output { status, bytes })
    })
    .await;
    match result {
        Ok(Ok(out)) => Ok(out),
        other => {
            let original = match other {
                Ok(Err(e)) => e,
                Err(_) => io::Error::new(
                    io::ErrorKind::TimedOut,
                    "original DNS control process deadline",
                ),
                Ok(Ok(_)) => return Err(io::Error::other("unreachable DNS command outcome")),
            };
            let killed = child.kill().await;
            let waited = child.wait().await;
            if let Err(cleanup) = killed
                && cleanup.kind() != io::ErrorKind::InvalidInput
            {
                return Err(io::Error::other(format!(
                    "{original}; independent control kill: {cleanup}; wait={waited:?}"
                )));
            }
            Err(original)
        }
    }
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| (*s).to_owned()).collect()
}
#[derive(Debug)]
pub(super) struct Cleanup {
    errors: [Option<io::Error>; STEP_COUNT],
    count: usize,
}
impl Default for Cleanup {
    fn default() -> Self {
        Self {
            errors: std::array::from_fn(|_| None),
            count: 0,
        }
    }
}
impl Cleanup {
    fn push(&mut self, error: io::Error) {
        if let Some(slot) = self.errors.get_mut(self.count) {
            *slot = Some(error);
            self.count += 1;
        }
    }
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}
struct Step {
    operation: Operation,
    admitted: bool,
}

enum Operation {
    Command(CommandStep),
    Route(DirectDefault),
}

struct CommandStep {
    program: &'static Path,
    add: Vec<String>,
    remove: Vec<String>,
    observation: Observation,
}

enum Observation {
    Firewall(Vec<String>),
    Rule(Vec<String>),
}

async fn route_inventory(lease: &Lease, route: DirectDefault) -> io::Result<RouteInventory> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let namespace = lease.namespace();
    // The original worker performs one bounded, private read-only netlink dump.
    tokio::task::spawn_blocking(move || linux_routing::inventory(namespace, route, deadline))
        .await
        .map_err(io::Error::other)?
}

async fn change_route(
    lease: &Lease,
    route: DirectDefault,
    action: RouteChange,
) -> io::Result<Acknowledgment> {
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let lease = lease.clone();
    // A dropped join handle cannot cancel an already running route mutation.
    tokio::task::spawn_blocking(move || {
        let result = linux_routing::change(lease.namespace(), route, action, deadline);
        drop(lease);
        result
    })
    .await
    .map_err(io::Error::other)?
}

impl CommandStep {
    async fn present(&self, lease: &Lease) -> io::Result<bool> {
        match &self.observation {
            Observation::Firewall(check) => {
                let present = command(lease, self.program, check, CommandMode::Status).await?;
                if present.status.code() == Some(1) {
                    Ok(false)
                } else if present.status.success() {
                    Ok(true)
                } else {
                    Err(io::Error::other("DNS original rule presence unknown"))
                }
            }
            Observation::Rule(check) => {
                let present = command(lease, self.program, check, CommandMode::Capture).await?;
                if !present.status.success() {
                    return Err(io::Error::other("DNS original policy presence unknown"));
                }
                Ok(!present.bytes.iter().all(u8::is_ascii_whitespace))
            }
        }
    }
}

impl Step {
    async fn install(&mut self, lease: &Lease) -> io::Result<()> {
        self.admitted = true;
        match &self.operation {
            Operation::Command(step) => {
                let out = command(lease, step.program, &step.add, CommandMode::Change).await?;
                if !out.status.success() {
                    return Err(io::Error::other(format!(
                        "DNS original control add failed: {}",
                        out.status
                    )));
                }
            }
            Operation::Route(route) => {
                if let Acknowledgment::Rejected(error) =
                    change_route(lease, *route, RouteChange::Install).await?
                {
                    self.admitted = false;
                    return Err(error);
                }
                if !route_inventory(lease, *route).await?.is_exclusive_default() {
                    return Err(io::Error::other(
                        "DNS default route lacks an exclusive table",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn retire(&mut self, lease: &Lease) -> io::Result<()> {
        if !self.admitted {
            return Ok(());
        }
        match &self.operation {
            Operation::Command(step) => {
                if step.present(lease).await? {
                    let removed =
                        command(lease, step.program, &step.remove, CommandMode::Change).await?;
                    if !removed.status.success() {
                        return Err(io::Error::other(format!(
                            "DNS original control removal failed: {}",
                            removed.status
                        )));
                    }
                }
            }
            Operation::Route(route) => retire_route(lease, *route).await?,
        }
        self.admitted = false;
        Ok(())
    }
}

async fn retire_route(lease: &Lease, route: DirectDefault) -> io::Result<()> {
    match route_inventory(lease, route).await?.default_route() {
        DefaultPresence::Absent => return Ok(()),
        DefaultPresence::Exact => {}
        DefaultPresence::Conflicting => {
            return Err(io::Error::other(
                "DNS original default route changed or has conflicting selectors",
            ));
        }
    }
    if let Acknowledgment::Rejected(error) = change_route(lease, route, RouteChange::Remove).await?
        && error.raw_os_error() != Some(libc::ESRCH)
    {
        return Err(error);
    }
    if route_inventory(lease, route).await?.default_route() != DefaultPresence::Absent {
        return Err(io::Error::other(
            "DNS original default route removal not observed",
        ));
    }
    Ok(())
}
/// One locked routing lease, with independent exact cleanup.
pub(super) struct Controls {
    lease: Lease,
    steps: Vec<Step>,
}
impl Controls {
    pub async fn acquire(
        interface_index: u32,
        gid: u32,
        routing: Routing,
        pump: &mut Pump,
    ) -> io::Result<Option<Self>> {
        if !continue_startup(pump).await? {
            return Ok(None);
        }
        let ip = NetworkTool::Ip.resolve()?;
        let iptables = NetworkTool::Iptables.resolve()?;
        let ip6tables = NetworkTool::Ip6tables.resolve()?;
        let lease = Lease::acquire()?;
        let table = routing.table.to_string();
        let priority = routing.priority.to_string();
        let mark = routing.mark.to_string();
        let index = NonZeroU32::new(interface_index)
            .ok_or_else(|| io::Error::other("missing original DNS interface index"))?;
        // This marker has no effect on route selection in the exclusive table.
        // It distinguishes our instance's row from ordinary defaults on the link.
        let metric = NonZeroU32::new(std::process::id())
            .ok_or_else(|| io::Error::other("missing original DNS process identity"))?;
        let routes = [("-4", Family::Ipv4), ("-6", Family::Ipv6)].map(|(flag, family)| {
            (
                flag,
                DirectDefault {
                    family,
                    table: routing.table,
                    interface: index,
                    metric,
                },
            )
        });
        // The ledger is both the installation order and, reversed, the cleanup
        // order. A mark must never precede its route, policy rule or exemption.
        let mut steps = Vec::new();
        steps
            .try_reserve_exact(STEP_COUNT)
            .map_err(|_| io::Error::other("DNS control ledger allocation"))?;
        for (_, route) in routes {
            steps.push(Step {
                operation: Operation::Route(route),
                admitted: false,
            });
        }
        // Never adopt a route or priority already used by the deployment.
        for (family, route) in routes {
            if !continue_startup(pump).await? {
                return Ok(None);
            }
            if !route_inventory(&lease, route).await?.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("DNS routing table {table} is not empty"),
                ));
            }
            if !continue_startup(pump).await? {
                return Ok(None);
            }
            let query = args(&[family, "rule", "show", "priority", &priority]);
            let out = command(&lease, ip, &query, CommandMode::Capture).await?;
            if !out.status.success() {
                return Err(io::Error::other(format!(
                    "DNS routing priority {priority} presence unknown"
                )));
            }
            if !out.bytes.iter().all(u8::is_ascii_whitespace) {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("DNS routing priority {priority} is in use"),
                ));
            }
            steps.push(Step {
                operation: Operation::Command(CommandStep {
                    program: ip,
                    add: args(&[
                        family, "rule", "add", "priority", &priority, "fwmark", &mark, "table",
                        &table, "protocol", "static",
                    ]),
                    remove: args(&[
                        family, "rule", "del", "priority", &priority, "fwmark", &mark, "table",
                        &table, "protocol", "static",
                    ]),
                    observation: Observation::Rule(query),
                }),
                admitted: false,
            });
        }
        let tag = format!("GNUnet-DNS-Rust-{}", std::process::id());
        let gid = gid.to_string();
        for action in [rules::Action::OwnerExemption, rules::Action::Intercept] {
            for (family, program) in [
                (rules::Family::Ipv4, iptables),
                (rules::Family::Ipv6, ip6tables),
            ] {
                if !continue_startup(pump).await? {
                    return Ok(None);
                }
                let rules::Commands { add, check, remove } =
                    rules::commands(family, action, &gid, &tag, &mark);
                let pre = command(&lease, program, &check, CommandMode::Status).await?;
                if pre.status.code() != Some(1) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "DNS exact rule is present or query unknown",
                    ));
                }
                steps.push(Step {
                    operation: Operation::Command(CommandStep {
                        program,
                        add,
                        remove,
                        observation: Observation::Firewall(check),
                    }),
                    admitted: false,
                });
            }
        }
        Ok(Some(Self { lease, steps }))
    }
    pub async fn install(
        &mut self,
        mut continue_startup: impl AsyncFnMut() -> io::Result<bool>,
    ) -> io::Result<bool> {
        for step in &mut self.steps {
            if !continue_startup().await? {
                return Ok(false);
            }
            // An admitted mutation must settle before it can be rolled back.
            step.install(&self.lease).await?;
        }
        continue_startup().await
    }
    pub async fn cleanup(&mut self) -> Cleanup {
        let mut errors = Cleanup::default();
        // Remove mark first, exemption second, then policy rules/routes. Every
        // actually admitted/unknown command gets an original exact presence query.
        for step in self.steps.iter_mut().rev() {
            if let Err(e) = step.retire(&self.lease).await {
                errors.push(e);
            }
        }
        errors
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell_step(script: &str) -> Step {
        Step {
            operation: Operation::Command(CommandStep {
                program: Path::new("/bin/sh"),
                add: args(&["-c", script]),
                remove: args(&["-c", script]),
                observation: Observation::Firewall(args(&["-c", script])),
            }),
            admitted: false,
        }
    }

    #[test]
    fn stop_between_commands_rolls_back_only_admitted_steps() -> io::Result<()> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let mut controls = Controls {
                    lease: Lease::fixture()?,
                    // The second command fails if either install or cleanup invokes it.
                    steps: vec![shell_step("exit 0"), shell_step("exit 2")],
                };
                let mut first = true;
                let installed = controls
                    .install(async || Ok(std::mem::take(&mut first)))
                    .await?;
                let admitted = controls.steps.iter().filter(|step| step.admitted).count();
                if installed || admitted != 1 {
                    return Err(io::Error::other("stop did not fence the second command"));
                }
                let cleanup = controls.cleanup().await;
                if !cleanup.is_empty() || controls.steps.iter().any(|step| step.admitted) {
                    return Err(io::Error::other(format!(
                        "cleanup did not retire only the admitted command: {cleanup:?}"
                    )));
                }
                Ok(())
            })
    }
}
