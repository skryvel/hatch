//! The rmcp server: tools, auth layer, verdict mapping.
//!
//! # Why HTTP on loopback, and why the token is load-bearing
//!
//! The daemon has to live *outside* the sandbox: it is the thing that shows a
//! human what the agent asked for and applies it only if they agree. So stdio
//! transport is unusable — an MCP client speaking stdio spawns the server
//! itself, which would place the daemon inside the very sandbox it exists to
//! guard. That leaves a socket, and loopback HTTP is the transport every MCP
//! client already speaks.
//!
//! Loopback, though, is shared. The sandboxed agent can reach it, and so can
//! every other process running as any user on the machine. Nothing about
//! `127.0.0.1` restricts who may connect. The bearer token is therefore not
//! decoration: it is the only thing separating "the agent hatch was configured
//! for" from "anything else on this machine that can open a socket". It is 32
//! bytes of OS entropy, it lives in a 0600 file, and it is checked on every
//! request before any request body is parsed.
//!
//! Three further defences sit alongside it:
//!
//! * The listener binds `127.0.0.1` explicitly, never `0.0.0.0`, so the port
//!   is not exposed to the network at all.
//! * `allowed_hosts` rejects requests whose `Host` header is not a loopback
//!   name, which is what stops a web page in the user's browser from being
//!   used to reach the daemon by a rebound DNS name.
//! * The agent-controlled strings are capped in bytes *before* anything
//!   renders them, so a hostile size cannot stall the approval window.
//!
//! And behind all of it: reaching the tools is not the same as getting
//! anything to happen. Every operation still has to be rendered to a person
//! and approved.
//!
//! # One request, in order
//!
//! `Daemon::decide` is the whole of it, and the order of its steps is the
//! design rather than an implementation detail.
//!
//! 1. **Validate and render**, every operation of the request. Everything
//!    hatch can refuse without asking anybody is refused here: a protected
//!    path, a symlink, a missing parent, a patch that does not apply, a
//!    working directory that is not one, a request for something this build
//!    cannot do. Prompting for a request that is going to be refused spends
//!    the scarcest resource in the design — a person's attention — on nothing,
//!    so no refusal ever reaches the queue.
//! 2. **Take the approval lock.** One window at a time on this machine, in
//!    arrival order. The wait here is bounded only by the client: see below.
//! 3. **Open the window, and only now start the clock.** The approval deadline
//!    runs from the moment the window is spawned, so a request that spent ten
//!    minutes queued still gets a full window rather than one that is already
//!    expiring.
//! 4. **Wait for a verdict, or for one of the four ways there will never be
//!    one.** The window is answered, the deadline passes, the client cancels,
//!    or the client's connection dies — and the window can also end without
//!    deciding, which arrives on the same await as the verdict. Every one of
//!    those denies.
//! 5. **Release the lock at the verdict**, not at completion, and then carry
//!    the operations out, in order, each to its end before the next. From
//!    here the deny rule no longer applies: a window that dies now costs the
//!    Kill button and the live view, and nothing else.
//! 6. **Write one audit line for each operation**, from one place.
//!
//! `run_command` is not a second copy of any of this. It is a batch of one
//! command, converted before its first field is checked, so every step above
//! is the same step for both tools.
//!
//! ## The second gate, and the three things it can leave behind
//!
//! A `root: true` operation has a gate step 5 does not: after the approval,
//! polkit asks for a password in a dialog of its own. That wait sits inside
//! the execution timeout, because the dialog lives inside the lifetime of the
//! process hatch spawned, and that process is what the execution deadline
//! kills. Nothing is added to the bound the tool description advertises, and
//! there is no path on which a dialog nobody answers blocks the call past it.
//!
//! What comes back is not a second verdict. It is one of three facts, and the
//! daemon has to keep them apart:
//!
//! * **It ran.** The status is the command's, and this is an ordinary
//!   approval.
//! * **Nothing ran** — the dialog was dismissed, or there was no way to ask.
//!   That is [`LogVerdict::ElevationFailed`], never a nonzero exit code: a
//!   refusal and a failing command end with the same status, so reporting the
//!   number would send the agent off to fix a command that never started. It
//!   is also not a denial by the user; they approved this, and something
//!   after them did not.
//! * **hatch cannot tell.** That is [`LogVerdict::ElevationUnclear`], and it
//!   is not a softer version of either of the others. Both of those are
//!   claims; this is the absence of one, and the only honest answer when the
//!   evidence that separates them is missing.
//!
//! ## A second question after the run
//!
//! A reader who ticks "Show me the output before it is sent" is asked again
//! once a command has run, and the output waits in the daemon until they
//! answer. Unlike the password dialog this wait is not inside the execution
//! timeout — the command is over — so it has a deadline of its own, the
//! approval's number again, and the tool descriptions count it in the bound
//! they state. See [`Config::review_timeout_secs`].
//!
//! Every ending of that wait that is not an answer withholds the output: the
//! deadline, a window that goes, an abandoned call. The reader's instruction
//! was *show me first*, and sending the output because they stopped answering
//! would overrule it in the one case it exists for. What the agent is then
//! told, and what it is told about output that was trimmed, is set out in
//! [`crate::review`].
//!
//! ## Why every operation gets exactly one audit line
//!
//! Not because every exit path remembers to write one. `Outcome` is the
//! return type of the flow, so a path that ends without saying how it ended
//! does not compile, and `Daemon::serve` is the single place that turns one
//! into records — one per operation, for the reason given in
//! [`crate::audit`]. Seven exit paths that each remember to log would be
//! seven chances to forget.
//!
//! ## What follows a failed operation
//!
//! Whatever the agent chose, within a line it cannot move. See [`Status`] for
//! what failure is for each kind of operation, [`Failure`] for the two kinds
//! and why only one of them is the agent's to decide about, and
//! [`BatchParams::stop_on_failure`] for why that choice is the agent's at all.
//! Nothing that ran is ever undone.
//!
//! ## What the agent is told
//!
//! Everything that is not an approval is a *recoverable* tool error: an
//! `Ok(CallToolResult)` with `isError` and the reason in its content, never
//! `Err(ErrorData)`. Clients render a protocol error opaquely, so `Err` would
//! tell an agent the server is broken where a person merely said no. The
//! wording of each is chosen so the agent can tell a decision from a
//! non-decision: a denial names the user, a timeout says nobody answered, a
//! size cap and an unsupported request both say plainly that nobody was asked.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use chrono::{Local, Utc};
use rmcp::ErrorData;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    ProtocolVersion,
    CallToolResult, ClientJsonRpcMessage, ClientNotification, ContentBlock, GetExtensions,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProgressNotificationParam,
    ProgressToken, RequestId, ServerJsonRpcMessage, Tool,
};
use rmcp::service::{Peer, RequestContext};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::session::{
    RestoreOutcome, ServerSseMessage, SessionId, SessionManager,
};
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{RoleServer, ServerHandler, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::audit::{
    AuditLog, AuditRecord, LogDetail, LogVerdict, PromptEnd, ReviewEnd, RunDetail, SwapDetail,
    SwapForm,
};
use crate::config::{self, Config};
use crate::denylist::Denylist;
use crate::exec::interpreter::Interpreter;
use crate::exec::{invocation_line, shell_line};
use crate::render::language::{Language, Snippet};
use crate::exec::elevate::{Elevation, RootOutcome};
use crate::exec::env::build_child_env;
use crate::exec::interactive::NoTerminal;
use crate::exec::{Chunk, Env, Output, RunOpts};
use crate::paths::Paths;
use crate::prompter::{Outbox, ProcessPrompter, PromptSession, Prompter};
use crate::protocol::{
    EarlierEnd, Payload, Release, Request as PromptRequest, Resent, ReviseKind, Unanswered,
    Unheard, Verdict,
};
use crate::render::diff::{FileDiff, diff_files};
use crate::render::render_command_naming;
use crate::render::files::named_files;
use crate::render::roster::roster;
use crate::render::unicode::defang;
use crate::queue::ApprovalQueue;
use crate::review::{Captured, Matcher, Section, Sections, Trimmed};
use crate::swap::{ApplyError, PlanKind, RootWrite, SwapPlan};
use crate::{exec, protocol, swap};

/// Caps on the agent-controlled strings, in **bytes** of UTF-8, not
/// characters.
///
/// Bytes, because the cost these caps exist to bound is per byte: the
/// rendering passes walk the string, and some of them are super-linear, so
/// 100 KB of `$A` measured at 940 ms in a single pass. A character count
/// would also be ambiguous — scalar values or grapheme clusters? — and the
/// cheaper reading of it is trivially inflated with astral characters.
///
/// The command gets a larger allowance than the one-line fields because a
/// legitimate command can be a small inline script. `content` gets the
/// largest because it is a whole file, and matches the cap on captured
/// output for the same reason: past that size a human is no longer reading a
/// diff, they are scrolling past one.
pub const MAX_FIELD_BYTES: usize = 4 * 1024;
/// Cap on a command's `command`. See [`MAX_FIELD_BYTES`].
pub const MAX_COMMAND_BYTES: usize = 16 * 1024;
/// Cap on a write's `content`. See [`MAX_FIELD_BYTES`].
pub const MAX_CONTENT_BYTES: usize = 256 * 1024;
/// Cap on a write's `patch`, and on the file that patch produces.
///
/// One number for both ends of it, and it is [`MAX_CONTENT_BYTES`]: the two
/// forms say the same thing, so how a request was encoded must not change how
/// much of a file a person can be asked to read. A larger allowance for the
/// patch would make the second form a way around the cap on the first, and a
/// smaller one would refuse an honest patch of a file `content` may replace
/// outright.
///
/// The *output* needs a check of its own for a reason the input cap cannot
/// cover: a few hundred bytes of hunks can name a great deal of file. See
/// [`crate::patch::apply`], which takes the cap rather than compiling one in.
pub const MAX_PATCH_BYTES: usize = MAX_CONTENT_BYTES;

/// How many operations one `batch` may carry, for now.
///
/// One, and the number is a statement about this build rather than about the
/// design. Everything behind the boundary is shaped for a list: the request a
/// window receives, the loop that carries operations out, the policy that
/// decides what follows a failure, the log line each operation gets. What is
/// not built yet is a window that can show several operations to a person in
/// a way they can actually check, and approving operations nobody could read
/// is the one thing hatch will not do to get a feature out. So the list is
/// capped at the length the window can honestly draw.
///
/// The cap is what the tool description quotes, and it is what the blocking
/// bound is computed from — see [`Config::client_timeout_secs`] — so raising
/// it moves both, and neither can be left behind saying the old number.
pub const MAX_OPERATIONS: usize = 1;

/// The longest batch over [`MAX_OPERATIONS`] that is recorded before it is
/// refused.
///
/// # Why an over-long batch is recorded at all
///
/// Whether agents would group operations if they could is the question the
/// multi-operation window waits on, and a batch refused at the boundary left
/// no trace to answer it with. So one within this bound is validated,
/// prepared exactly like any other request, and refused with one `refused`
/// line per operation -- `hatch log` then shows what an agent tried to put
/// together. Nobody is asked and nothing runs, as before.
///
/// # Why a bound
///
/// Preparing is where the per-byte work is, and the caps bound it per field
/// and not per list. Past this the call is refused at the boundary and not
/// recorded, as every longer list was before: thirty-two operations is more
/// than anyone could read in one window, so a longer list says nothing about
/// grouping that a shorter one would not.
pub const MAX_OPERATIONS_RECORDED: usize = 32;

/// How many unanswered windows are remembered for the next one to mention.
///
/// Eight, which is more than a person will have missed in a sitting and few
/// enough that the sentence stays a sentence. It is a bound on memory as much
/// as on wording: an agent that cannot reach a screen could otherwise retry
/// all night and leave a list as long as the night was.
const MAX_UNANSWERED: usize = 8;

/// How many calls recent windows showed are remembered, so that one the
/// client sends again can name the window it was.
///
/// A client sends a call again seconds after the first send, not hours, so
/// only the last few windows are ever the one it was. Sixty-four is a few
/// with room to spare, and a bound on memory against a client that sends a
/// new ID with every call.
const MAX_EARLIER_CALLS: usize = 64;

/// Parameters of `run_command`.
///
/// Every field is agent-controlled and every one of them except `root` and
/// `interactive` is rendered to a human, so each is length-checked at the
/// boundary before it reaches a renderer — the same boundary a `batch` goes
/// through, because this call becomes one. See [`BatchParams::from`].
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RunCommandParams {
    /// The one-line intent, as the user should read it.
    pub title: String,
    /// The command, as a shell would run it — or, with `run_with`, the
    /// program that interpreter is to be handed.
    pub command: String,
    /// What reads `command`. The shell when absent.
    ///
    /// `python3`, `node`, `ruby`, `perl`, `lua`, `bash`, `sh`, `zsh`, `bb`,
    /// `clojure`, `clj`, with a version suffix and a directory both allowed.
    /// The program travels as one argument, so nothing in it is quoted, split
    /// or expanded on the way — which is the point of saying it here rather
    /// than writing `python3 - <<'PY'` or `python3 -c '…'` into `command` and
    /// hoping the quoting survives two readers.
    #[serde(default)]
    pub run_with: Option<String>,
    /// Why this is needed now.
    pub reason: String,
    /// Run the command as root.
    #[serde(default)]
    pub root: bool,
    /// Absolute working directory. Defaults to the child environment's
    /// `HOME`, which is the one the command will actually see.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Whether the command needs a terminal of its own.
    ///
    /// A floor and not a choice: a request that asks for one gets one
    /// whatever the person does at the window, because a command that needs a
    /// terminal and is denied one hangs rather than failing. The person can
    /// add a terminal to a request that did not ask for one — they can often
    /// see a prompt coming that the agent could not — and that is the only
    /// direction the control moves in.
    #[serde(default)]
    pub interactive: bool,
}

/// `run_command` is a batch of exactly one command, and this is the whole of
/// the difference between the two tools.
///
/// A conversion of the *wire* parameters, before any of them is checked,
/// rather than a second constructor of the checked [`Batch`]. That placement
/// is what makes "one path" true all the way out to the edge: the caps, the
/// refusals and their wording are [`Batch::of`]'s whichever tool was called,
/// so no rule can be added to one of them and forgotten in the other.
impl From<RunCommandParams> for BatchParams {
    fn from(params: RunCommandParams) -> BatchParams {
        let RunCommandParams { title, command, run_with, reason, root, cwd, interactive } = params;
        BatchParams {
            title,
            reason,
            operations: vec![OperationParams {
                path: None,
                content: None,
                patch: None,
                command: Some(command),
                run_with,
                cwd,
                interactive: Some(interactive),
                root,
            }],
            // Moot with one operation, and false for the reason it is the
            // default: see `BatchParams::stop_on_failure`.
            stop_on_failure: false,
        }
    }
}

/// Parameters of `batch`. See [`RunCommandParams`] on why every string in
/// here is length-checked before anything renders it.
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct BatchParams {
    /// The one-line intent of the whole batch, as the user should read it.
    pub title: String,
    /// Why this is needed now.
    pub reason: String,
    /// What to do, in the order to do it. One operation for now.
    pub operations: Vec<OperationParams>,
    /// Stop at the first operation that fails, instead of running the rest.
    ///
    /// # Why the agent chooses, and why the default is to carry on
    ///
    /// "Failure" has no reliable definition for a command. `grep` finding
    /// nothing, `diff` finding a difference and `test -f` answering no all
    /// exit non-zero, and in each case the status is the *answer* the command
    /// was run for. A policy fixed in hatch would either halt batches on
    /// answers or carry on past real failures, and hatch cannot tell which
    /// one it is looking at. The agent wrote the commands and can; so the
    /// choice is the agent's, it is shown to the person before they approve
    /// — see [`crate::protocol::Request::stop_on_failure`] — and experience
    /// will say whether carrying on is the right default.
    ///
    /// Two things are not the agent's to choose. An operation that ends in a
    /// state hatch cannot account for ends the run whatever this says — see
    /// [`Failure::Unsettled`] — and nothing is ever rolled back.
    #[serde(default)]
    pub stop_on_failure: bool,
}

/// One operation of a `batch`, as it arrived: a file write or a command.
///
/// Every field is optional here, which is the only place in hatch where an
/// operation can be both kinds or neither: see [`Batch::of`] for why the wire
/// type is allowed to be wrong and why nothing past it can be.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OperationParams {
    /// A file write: absolute path of the file to write.
    #[serde(default)]
    pub path: Option<String>,
    /// A file write: the complete new contents.
    #[serde(default)]
    pub content: Option<String>,
    /// A file write: a unified diff against the file's current contents.
    #[serde(default)]
    pub patch: Option<String>,
    /// A command: the command, as a shell would run it — or, with `run_with`,
    /// the program that interpreter is to be handed.
    #[serde(default)]
    pub command: Option<String>,
    /// A command: what reads it. The shell when absent. See
    /// [`RunCommandParams::run_with`].
    #[serde(default)]
    pub run_with: Option<String>,
    /// A command: absolute working directory. Defaults to `HOME`.
    #[serde(default)]
    pub cwd: Option<String>,
    /// A command: whether it needs a terminal of its own.
    #[serde(default)]
    pub interactive: Option<bool>,
    /// Carry this operation out as root.
    #[serde(default)]
    pub root: bool,
}

/// What the agent sent to say what the file should contain.
///
/// The type that makes "exactly one of two" unrepresentable. Past
/// [`Batch::of`] there is no value in hatch that can carry both forms or
/// neither, so no later code has to check for it, and none of it can forget
/// to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwapSource {
    /// The complete new contents of the file.
    Content(String),
    /// A unified diff, applied to the file's current contents before anybody
    /// is asked anything. See [`crate::patch`].
    Patch(String),
}

impl SwapSource {
    /// How this arrived, for the audit log — the one place the difference
    /// survives.
    fn form(&self) -> SwapForm {
        match self {
            SwapSource::Content(_) => SwapForm::Content,
            SwapSource::Patch(_) => SwapForm::Patch,
        }
    }
}

/// One `batch` call, once the boundary has had it.
///
/// The difference between this and [`BatchParams`] is the whole of the rules
/// about what an operation can be: the wire type is shaped by what JSON can
/// express, and this one by what a request can be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Batch {
    /// The one-line intent, as the user should read it.
    pub title: String,
    /// Why this is needed now.
    pub reason: String,
    /// The operations, in the order they will run. Never empty, and never
    /// longer than [`MAX_OPERATIONS`] unless `over_cap` says so.
    pub operations: Vec<Operation>,
    /// Whether to stop at the first operation that fails.
    pub stop_on_failure: bool,
    /// Longer than this build takes, and here only to be recorded and then
    /// refused -- see [`MAX_OPERATIONS_RECORDED`].
    ///
    /// Said by the boundary rather than worked out from the length later,
    /// because the daemon behind it is built for a list and its own tests
    /// hand it one: what is capped is what an agent may ask for, not what the
    /// daemon can carry out.
    pub over_cap: bool,
}

/// One operation, once the boundary has had it: exactly one kind, carrying
/// exactly the fields that kind has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    /// Replace or create one file.
    Write {
        /// Absolute path of the file to write, as the agent spelled it.
        path: String,
        /// What the file should contain, in whichever form was sent.
        source: SwapSource,
        /// Write it as root.
        root: bool,
    },
    /// Run one command through an interpreter.
    Command {
        /// The command line, as the agent wrote it.
        command: String,
        /// What reads it: the shell unless the request named something else.
        ///
        /// Resolved at the boundary rather than carried as the name the agent
        /// wrote, so that a name hatch cannot hand a program to is refused
        /// with a sentence before anything renders -- and so that nothing
        /// downstream has to know there was ever a choice.
        interpreter: Interpreter,
        /// Where to run it, when the agent said.
        cwd: Option<String>,
        /// Whether the agent asked for a terminal.
        interactive: bool,
        /// Run it as root.
        root: bool,
    },
}

impl Batch {
    /// Length-check every agent-controlled string of a call, settle what kind
    /// each operation is and which form each write is in, or refuse the call
    /// at the boundary.
    ///
    /// # Why the rules are enforced here and not by the type on the wire
    ///
    /// An enum expresses "a write or a command" exactly, and "`content` or
    /// `patch`" too, and neither can be the wire type. `#[serde(untagged)]`
    /// accepts a value carrying *both* shapes — it matches the first variant
    /// and ignores the rest — and the `deny_unknown_fields` that would stop it
    /// is not allowed on a flattened enum. A tagged enum would make the agent
    /// spell out a kind that the fields already say. And deserialisation could
    /// be hand-written to refuse, but a serde error surfaces as a
    /// protocol-level "invalid params" with no room for a sentence in it, and
    /// every refusal hatch makes is a sentence: an agent that cannot tell a
    /// limit from a person saying no reports a denial that never happened.
    ///
    /// So the wire type is permissive, this is the only way past it, and
    /// [`Operation`] and [`SwapSource`] are what everything downstream sees.
    /// Each rule is checked once, in one place, and is unrepresentable
    /// everywhere else.
    ///
    /// # The order of the checks
    ///
    /// The count comes before anything inside the operations. A batch over
    /// the cap is not going to run however well-formed its third operation
    /// is, and the agent's next move depends on hearing that first.
    pub fn of(params: BatchParams) -> Result<Batch, String> {
        within_cap("title", &params.title, MAX_FIELD_BYTES)?;
        within_cap("reason", &params.reason, MAX_FIELD_BYTES)?;
        let count = params.operations.len();
        if count == 0 {
            return Err(at_the_boundary(
                "this batch carries no operations",
                "Send at least one: a file write, with `path` and `content` or `patch`, or a \
                 command, with `command`.",
            ));
        }
        // Over the cap but within the recorded bound goes on, to be validated
        // here and refused in `decide` with a line per operation. See
        // `MAX_OPERATIONS_RECORDED`.
        if count > MAX_OPERATIONS_RECORDED {
            return Err(over_the_operation_cap(count));
        }
        let operations = params
            .operations
            .into_iter()
            .enumerate()
            .map(|(index, operation)| {
                // A field named on its own where there is only one operation
                // it could belong to, which is also the spelling a
                // `run_command` call's own fields have; and by its place in
                // the list where there is more than one, which is the
                // spelling the agent's JSON has.
                let field = |name: &str| match count {
                    1 => name.to_string(),
                    _ => format!("operations[{index}].{name}"),
                };
                Operation::of(operation, &field)
            })
            .collect::<Result<Vec<_>, String>>()
            // An over-long batch that is malformed as well hears about the
            // length, which is what stands between it and running at all.
            // Malformed, it has nothing a log line could record either.
            .map_err(|problem| match count > MAX_OPERATIONS {
                true => over_the_operation_cap(count),
                false => problem,
            })?;
        Ok(Batch {
            title: params.title,
            reason: params.reason,
            operations,
            stop_on_failure: params.stop_on_failure,
            over_cap: count > MAX_OPERATIONS,
        })
    }
}

impl Operation {
    /// Settle what one operation is, or refuse the call it is part of.
    ///
    /// `field` spells a field's name the way the agent would find it in what
    /// it sent. See [`Batch::of`].
    fn of(params: OperationParams, field: &dyn Fn(&str) -> String) -> Result<Operation, String> {
        let OperationParams { path, content, patch, command, run_with, cwd, interactive, root } = params;
        match (path, command) {
            (Some(_), Some(_)) => Err(at_the_boundary(
                &format!(
                    "an operation carries both `{}` and `{}`",
                    field("path"),
                    field("command")
                ),
                "An operation is a file write or a command, never both at once. Send them as two \
                 operations, in the order they should happen.",
            )),
            (None, None) => Err(at_the_boundary(
                &format!(
                    "an operation carries neither `{}` nor `{}`",
                    field("path"),
                    field("command")
                ),
                "A file write needs `path`, and `content` or `patch`; a command needs `command`.",
            )),
            (Some(path), None) => {
                // A field that belongs to the other kind is refused rather
                // than ignored. hatch will not guess whether a write carrying
                // `cwd` was meant to be a command, and an ignored field is a
                // part of the call the agent believes was honoured.
                if let Some(stray) = [
                    ("cwd", cwd.is_some()),
                    ("interactive", interactive.is_some()),
                    ("run_with", run_with.is_some()),
                ]
                .into_iter()
                .find_map(|(name, present)| present.then_some(name))
                {
                    return Err(at_the_boundary(
                        &format!(
                            "a file write carries `{}`, which only a command has",
                            field(stray)
                        ),
                        "A write lands at the path it names and runs nothing, so there is no \
                         working directory, terminal or interpreter for it to use. Leave the \
                         field out, or send the command it was meant for as an operation of its \
                         own.",
                    ));
                }
                within_cap(&field("path"), &path, MAX_FIELD_BYTES)?;
                let source = match (content, patch) {
                    (Some(content), None) => {
                        within_cap(&field("content"), &content, MAX_CONTENT_BYTES)?;
                        SwapSource::Content(content)
                    }
                    (None, Some(patch)) => {
                        within_cap(&field("patch"), &patch, MAX_PATCH_BYTES)?;
                        SwapSource::Patch(patch)
                    }
                    (Some(_), Some(_)) => {
                        return Err(at_the_boundary(
                            &format!(
                                "a file write takes either `{}` or `{}`, and this one carries both",
                                field("content"),
                                field("patch")
                            ),
                            "They are two ways of saying what the file should contain, and hatch \
                             will not guess which one was meant: send `content` alone to replace \
                             the file outright, or `patch` alone to edit it.",
                        ));
                    }
                    (None, None) => {
                        return Err(at_the_boundary(
                            &format!(
                                "a file write needs either `{}` or `{}`, and this one carries \
                                 neither",
                                field("content"),
                                field("patch")
                            ),
                            "Send `content` — the complete new contents — to create a file or \
                             replace one outright, or `patch` — a unified diff against the file \
                             as it is now — to edit one.",
                        ));
                    }
                };
                Ok(Operation::Write { path, source, root })
            }
            (None, Some(command)) => {
                if let Some(stray) = [("content", content.is_some()), ("patch", patch.is_some())]
                    .into_iter()
                    .find_map(|(name, present)| present.then_some(name))
                {
                    return Err(at_the_boundary(
                        &format!("a command carries `{}`, which only a file write has", field(stray)),
                        "To write a file, send the write as an operation of its own, with `path`; \
                         a command that is handed file contents does nothing with them.",
                    ));
                }
                within_cap(&field("command"), &command, MAX_COMMAND_BYTES)?;
                if let Some(cwd) = &cwd {
                    within_cap(&field("cwd"), cwd, MAX_FIELD_BYTES)?;
                }
                let interpreter = match &run_with {
                    None => Interpreter::shell(),
                    Some(name) => {
                        within_cap(&field("run_with"), name, MAX_FIELD_BYTES)?;
                        // Refused with the list rather than guessed at. hatch
                        // has to know *how* a program is handed to an
                        // interpreter -- `-c` here, `-e` there -- and an
                        // invented flag builds an argv that fails at the far
                        // end with the reader having approved something that
                        // never ran. See `crate::exec::interpreter`.
                        Interpreter::named(name).ok_or_else(|| {
                            at_the_boundary(
                                &format!(
                                    "`{}` names {name:?}, which hatch does not know how to hand \
                                     a program to",
                                    field("run_with")
                                ),
                                &format!(
                                    "It knows {}. A version suffix and a directory are fine — \
                                     `python3.12` and `/usr/bin/node` both work. To run anything \
                                     else, write the invocation out in `command`, which is a \
                                     shell line and can run any program on the machine.",
                                    listed_names(&Interpreter::known())
                                ),
                            )
                        })?
                    }
                };
                Ok(Operation::Command {
                    command,
                    interpreter,
                    cwd,
                    interactive: interactive.unwrap_or(false),
                    root,
                })
            }
        }
    }
}

/// `a`, `b` and `c`, backticked, for a refusal that names a list.
///
/// The window has its own [`crate::prompt_ui::panes`] version for prose it
/// draws; this one is for text an agent reads, where a name is a token to
/// copy rather than a word in a sentence.
fn listed_names(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [only] => format!("`{only}`"),
        [head @ .., last] => {
            let head: Vec<String> = head.iter().map(|name| format!("`{name}`")).collect();
            format!("{} and `{last}`", head.join(", "))
        }
    }
}

/// Refuse a field that is over its cap, with the text the agent will read.
///
/// Nothing is truncated. A truncated command is a command the user did not
/// approve, and a truncated file is not the file the agent meant to write;
/// silently shrinking either would make the rendered window a lie. So the
/// call is refused whole.
///
/// The wording matters as much as the refusal. An agent that reads this as a
/// human saying "no" will report a denial that never happened and stop
/// trying. So the message says plainly that nobody was asked, that nothing
/// ran, and that the fix is a smaller input.
fn within_cap(field: &str, value: &str, cap: usize) -> Result<(), String> {
    let len = value.len();
    if len <= cap {
        return Ok(());
    }
    Err(format!(
        "hatch refused this call at its own boundary: `{field}` is {len} bytes, over the \
         {cap}-byte limit for that field. Nothing was rendered, nobody was asked, and nothing \
         ran — this is a size limit, not a decision by the user. Send a smaller `{field}`: put a \
         long script in a file and run the file, or write a large file in pieces you can each \
         justify."
    ))
}

/// What the agent is told when a call is malformed in a way hatch can see
/// without looking at anything outside it.
///
/// The same skeleton [`within_cap`] uses and for the same reason: an agent
/// that reads a boundary refusal as a person saying no will report a denial
/// that never happened and stop trying. `what` names what is wrong with the
/// call; `fix` says what to send instead.
fn at_the_boundary(what: &str, fix: &str) -> String {
    format!(
        "hatch refused this call at its own boundary: {what}. Nothing was rendered, nobody was \
         asked, and nothing ran — this is hatch's own rule, not a decision by the user. {fix}"
    )
}

/// What the agent is told when a batch is longer than this build takes.
///
/// Not [`at_the_boundary`], and the difference is the point. That skeleton
/// opens with "refused", and a tool that accepts a list and then refuses
/// every list longer than one reads as broken — an agent that meets that once
/// goes back to writing files with here-documents, which is the habit this
/// tool exists to replace. So the sentence says what is true: nothing about
/// the operations was judged, the limit is this build's and temporary, and the
/// way forward is the same operations sent one per call — with the one wrong
/// way forward named, because it is the one the agent is most likely to take.
fn over_the_operation_cap(count: usize) -> String {
    let cap = match MAX_OPERATIONS {
        1 => "one operation".to_string(),
        n => format!("{n} operations"),
    };
    format!(
        "hatch has not run this batch: it carries {count} operations, and this version of \
         hatch takes {cap} per batch for now. That is a temporary limit of this build — longer \
         batches are coming — and not a judgement of anything in them: nothing was rendered, \
         nobody was asked, nobody decided anything and nothing ran. Send the operations as \
         batches of one, in the order you listed them. Do not fold the file writes into a \
         `run_command` here-document to get round this: a write sent as a write is shown to \
         the person as a diff and checked against the file when it lands, and one inside a \
         shell command is neither."
    )
}

// ---- what the transport knows and a tool handler cannot --------------------

/// One in-flight call's connection, as the transport sees it.
///
/// # Why this exists at all
///
/// A request has two ways to be abandoned and the daemon has to tell them
/// apart, because a window left on a person's screen for a client that is
/// already gone is exactly the failure the approval flow exists to prevent,
/// and because a log that cannot distinguish them cannot show that both are
/// handled.
///
/// * **Cancellation.** The client sends `notifications/cancelled`. rmcp routes
///   that to the injected [`CancellationToken`], which is the arm the flow
///   selects on.
/// * **Disconnect.** The client's process dies and its HTTP connection drops.
///   Nothing in rmcp reports this to a tool handler, and the obvious guess is
///   wrong in a way worth writing down: **a dropped connection does not drop
///   the handler future.** rmcp spawns every request handler as a detached
///   task, so a drop guard held for the lifetime of the handler never fires;
///   the injected token stays uncancelled; and a progress notification sent
///   into the dead stream still reports success, because the session layer
///   swallows the send error. Measured, not assumed.
///
/// What *is* observable is the response stream. The transport builds one SSE
/// stream per request, hands it to the HTTP layer as the response body, and
/// the body is dropped when the connection dies. [`WatchedSessions`] wraps the
/// session manager so that stream's end cancels `Hangup::gone`, and puts
/// this handle in the request's extensions where the flow can find it.
///
/// # Why the two stay distinguishable
///
/// A cancellation *also* ends the response stream — the session worker closes
/// the request-wise channel the moment it sees the notification — so `gone`
/// fires for both, and it fires for a cancellation slightly *before* the
/// injected token does. Whichever wakes the flow first, the classification is
/// the flag: `WatchedSessions::accept_message` sets `cancelled` when it sees
/// the notification, strictly before it hands the notification on to the
/// session that closes the stream. So a call whose stream ended and whose flag
/// is set was cancelled, and one whose stream ended with no flag was dropped.
#[derive(Clone)]
pub struct Hangup(Arc<HangupState>);

#[derive(Default)]
struct HangupState {
    gone: CancellationToken,
    cancelled: AtomicBool,
}

impl Hangup {
    fn new() -> Hangup {
        Hangup(Arc::new(HangupState::default()))
    }

    /// Fires when the response stream carrying this call is dropped.
    fn gone(&self) -> CancellationToken {
        self.0.gone.clone()
    }

    /// Record that the client asked for this call to be cancelled.
    fn note_cancelled(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether a `notifications/cancelled` named this call.
    fn was_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }
}

/// The calls whose response streams are still open, by request id.
///
/// Small and self-emptying: an entry is made when a request's stream is
/// created and removed when that stream is dropped, which for every request is
/// exactly once. It exists only so that a `notifications/cancelled` arriving
/// on a *different* HTTP connection can find the call it names.
#[derive(Default)]
pub struct Calls(Mutex<HashMap<RequestId, Hangup>>);

impl Calls {
    fn begin(&self, id: RequestId) -> Hangup {
        let hangup = Hangup::new();
        locked(&self.0).insert(id, hangup.clone());
        hangup
    }

    fn forget(&self, id: &RequestId) {
        locked(&self.0).remove(id);
    }

    /// Flag the call `id` as cancelled, if it is still open.
    fn note_cancelled(&self, id: &RequestId) {
        if let Some(hangup) = locked(&self.0).get(id) {
            hangup.note_cancelled();
        }
    }

    /// How many calls are open. Diagnostics, and the test that proves an entry
    /// is not left behind.
    #[cfg(test)]
    fn open(&self) -> usize {
        locked(&self.0).len()
    }
}

/// A poisoned lock here means a thread panicked while holding it, which cannot
/// leave the map in a state worth protecting: every operation on it is a whole
/// insert or a whole remove. Take the map back rather than propagating a panic
/// into a request that has nothing to do with it.
fn locked<T>(lock: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The response stream for one call, with the end of it wired to a token.
///
/// The inner stream is boxed rather than projected because it is an opaque
/// `impl Stream` from the wrapped manager: boxing costs one allocation per
/// request and buys a `Drop` this type can write for itself.
struct Watched {
    inner: Pin<Box<dyn futures_core::Stream<Item = ServerSseMessage> + Send + Sync>>,
    _end: Option<StreamEnd>,
}

impl futures_core::Stream for Watched {
    type Item = ServerSseMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

/// Says the connection is over, however the stream it lives in ended.
///
/// A separate type rather than a `Drop` on [`Watched`] so that the field can
/// be `Option`: a message that is not a request gets no token and no entry.
struct StreamEnd {
    id: RequestId,
    hangup: Hangup,
    calls: Arc<Calls>,
}

impl Drop for StreamEnd {
    fn drop(&mut self) {
        self.calls.forget(&self.id);
        self.hangup.0.gone.cancel();
    }
}

/// How long a client's MCP session may go without a message before it is
/// dropped.
///
/// rmcp's default is five minutes, and five minutes is shorter than an
/// ordinary gap between two calls from one agent: a build, a long read, a
/// person away from the desk. A call on a dropped session is answered 404,
/// and Claude Code, at the time of writing, does not pass that on. It opens a
/// new session and sends the same call again by itself, and that second send
/// is a window on somebody's screen. About a second later it gives up on that
/// one too, tells the agent the session expired, and the agent asks a third
/// time. From the chair that is a window that appears, vanishes and comes
/// back; in the audit log it is `disconnected` after about a second, and it
/// came after five quiet minutes or more every time it was looked for.
///
/// A day is longer than any gap between two calls that was looked at,
/// overnight included. It is not forever, because a client that goes away
/// without ending its session leaves it behind, and a session that never
/// expires is never freed.
const SESSION_IDLE: Duration = Duration::from_secs(24 * 60 * 60);

/// [`LocalSessionManager`], plus the one fact it does not pass on.
///
/// Every method but two is a straight delegation. `create_stream` mints a
/// [`Hangup`] for the request, puts it in the request's extensions — which
/// rmcp carries all the way into [`RequestContext::extensions`] — and wraps
/// the stream so its end cancels the token. `accept_message` watches for a
/// cancellation notification and flags the call it names before passing it on.
///
/// Wrapping the *session manager* rather than the HTTP layer is what makes
/// this cheap: the manager is handed the already-parsed JSON-RPC message, so
/// the request id and the request's extensions are both in hand, and nothing
/// has to re-read or buffer a body.
pub struct WatchedSessions {
    inner: LocalSessionManager,
    calls: Arc<Calls>,
}

impl WatchedSessions {
    /// A session manager that reports its disconnects into `calls`, and
    /// keeps a quiet session for [`SESSION_IDLE`].
    pub fn new(calls: Arc<Calls>) -> WatchedSessions {
        let mut inner = LocalSessionManager::default();
        inner.session_config.keep_alive = Some(SESSION_IDLE);
        WatchedSessions { inner, calls }
    }
}

impl SessionManager for WatchedSessions {
    type Error = <LocalSessionManager as SessionManager>::Error;
    type Transport = <LocalSessionManager as SessionManager>::Transport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        self.inner.create_session().await
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        self.inner.initialize_session(id, message).await
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        self.inner.has_session(id).await
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.inner.close_session(id).await
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl futures_core::Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error>
    {
        let mut message = message;
        // The token is registered and planted *before* the message is pushed
        // into the session, so the handler cannot start without it, and a
        // client that hangs up in the same instant finds it already cancelled.
        let end = match &mut message {
            ClientJsonRpcMessage::Request(request) => {
                let hangup = self.calls.begin(request.id.clone());
                request.request.extensions_mut().insert(hangup.clone());
                Some(StreamEnd { id: request.id.clone(), hangup, calls: Arc::clone(&self.calls) })
            }
            _ => None,
        };
        let inner = self.inner.create_stream(id, message).await?;
        Ok(Watched { inner: Box::pin(inner), _end: end })
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        if let ClientJsonRpcMessage::Notification(notification) = &message
            && let ClientNotification::CancelledNotification(cancelled) =
                &notification.notification
            && let Some(request_id) = &cancelled.params.request_id
        {
            // Before the delegation, not after: passing it on is what closes
            // the response stream, and the flag has to be readable by the time
            // the flow wakes up to find the stream gone.
            self.calls.note_cancelled(request_id);
        }
        self.inner.accept_message(id, message).await
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl futures_core::Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error>
    {
        self.inner.create_standalone_stream(id).await
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl futures_core::Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error>
    {
        self.inner.resume(id, last_event_id).await
    }

    async fn restore_session(
        &self,
        id: SessionId,
    ) -> Result<RestoreOutcome<Self::Transport>, Self::Error> {
        self.inner.restore_session(id).await
    }
}

/// The tool descriptions the client actually sees.
///
/// They cannot be `#[tool(description = ...)]` string literals, because the
/// number that calibrates the agent — how long a call may block — comes from
/// the user's config and is only known at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDescriptions {
    batch: String,
    run_command: String,
}

impl ToolDescriptions {
    /// The runtime description for `name`, or `None` if the tool has none.
    pub fn for_tool(&self, name: &str) -> Option<&str> {
        match name {
            "batch" => Some(&self.batch),
            "run_command" => Some(&self.run_command),
            _ => None,
        }
    }
}

/// Build the tool descriptions for `config`.
///
/// Prior experiments with tools like these failed on *calibration*: agents
/// either reached for them constantly or never. So these say four things
/// explicitly.
///
/// 1. Use them only when the work must happen on the host. Anything doable in
///    the workspace belongs in the workspace.
/// 2. Each call interrupts a person and may block for the **whole** bound —
///    the approval wait *plus* the operations' own runtime. Quoting the
///    approval timeout alone understates it by more than three times and
///    teaches the agent that these calls are cheap.
/// 3. Gather related work into one call.
/// 4. `title` is the intent a human reads first, not the syntax; `reason` is
///    why it is needed now.
///
/// And the two descriptions have a division of labour to keep, because the
/// incentive runs the wrong way. One command costs one interruption through
/// either tool, and a file written with a here-document inside that command
/// costs nothing extra — while giving up the diff, the landing mode and
/// owner, the symlink check and the drift refusal. So `batch` claims anything
/// that touches a file, `run_command` sends a file edit to `batch` by name,
/// and both name the shell habits that are the way around it.
///
/// Each quotes its own bound. `run_command` is one command however large a
/// batch may grow, so its number is the approval wait and one execution; the
/// batch's is the approval wait and one execution per operation it may
/// carry. At a cap of one they are the same number, and a test holds them to
/// their own formulas rather than to each other.
pub fn tool_descriptions(config: &Config) -> ToolDescriptions {
    let approval = config.timeout_secs;
    let exec = config.exec_timeout_secs;
    let review = config.review_timeout_secs();
    let one = config.blocking_bound_secs(1);
    let total = config.client_timeout_secs();
    // From the table rather than written out, so the list an agent is shown
    // is the list the boundary accepts.
    let interpreters = Interpreter::known()
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ");
    // Only where `run_command` is offered. An agent told about a tool it
    // cannot see does the reasonable thing with the description it has: it
    // builds each operation in that tool's shape -- `title`, `reason` and
    // `command` together -- and every call fails validation.
    let shortcut = match config.tools {
        crate::config::Tools::Both => " For a single command, `run_command` is the shortcut.",
        crate::config::Tools::Batch => "",
    };

    let run_command = format!(
        "Run one shell command on the host machine, outside your sandbox.\n\
         \n\
         This is the shortcut for a `batch` of exactly one command: the same window, the same \
         checks, the same answer. Use `batch` for anything that writes a file.\n\
         \n\
         Use this only when the work has to happen on the host: installing a system package, \
         restarting a service, reading or changing something outside your workspace, inspecting \
         the machine itself. Anything you can do inside your own workspace with your ordinary \
         tools, do it there — that is faster and it interrupts nobody.\n\
         \n\
         Every call opens a window on a person's screen and waits for them to read the command \
         and decide. One call can block for up to {one} seconds: up to {approval}s waiting for \
         that decision, then up to {exec}s while the command runs, then — only if the person \
         chose to read the output before you get it — up to {review}s while they do. Plan for \
         that. Batch related commands into a single command — chain them with `&&`, or write a \
         short script — instead of making a run of separate calls, because each extra call is \
         another interruption.\n\
         \n\
         To run a program that is not shell, name what should read it in `run_with` — \
         {interpreters} — and put the program \
         itself in `command`. It travels as a single argument, so nothing in it is quoted, \
         split or expanded on the way, and the person sees it drawn as a program rather than \
         as one long string. Prefer this to wrapping a here-document or a `-c` argument in a \
         shell command: `run_with: \"python3\"` says in one field what `python3 - <<'PY' … PY` \
         says in two layers of quoting, and it cannot come apart on a quote character.\n\
         \n\
         The person may refuse the command, ask you to explain it, ask for a form of it that \
         is easier to read, or decide to run it themselves. You get back what actually \
         happened, which is not always what you asked for.\n\
         \n\
         The person may also read the output before you receive it, and send you only part of \
         it. A section they trimmed says so in its heading — lines are missing, or the text was \
         edited — so do not treat it as everything the command printed. If they send none of \
         it, or do not answer in time, you are told the command ran and its output was \
         withheld: do not run it again just to see the output; ask them for what you need.\n\
         \n\
         **To change a file, use `batch` instead.** Reading one here is exactly what this tool \
         is for — `cat` it, `grep` it, list a directory. Writing one is not. The difference is \
         what the person is asked to check: a write in a `batch` shows them a diff, the mode \
         and owner the file will land at, and a target hatch has confirmed is not a symlink and \
         has not changed since hatch read it to draw that diff. A `cat > file` here-document, a \
         `sed -i`, a `tee` or a `>>` shows them a shell command whose effect on the file they \
         have to work out in their head, and none of those checks happen at all. This holds even when the shell \
         one-liner is shorter, and even for a single line in a config.\n\
         \n\
         Fields:\n\
         - title: the intent in one plain line. It is the first thing the person reads, so write \
         \"Install ripgrep\", not \"pacman -S ripgrep\". The point, not the syntax.\n\
         - command: the exact command, run through a shell.\n\
         - reason: why this is needed now, in a sentence or two.\n\
         - cwd: absolute working directory. Optional.\n\
         - interactive: true if the command needs a terminal — a full-screen program, a pager, a \
         prompt that expects typing. The person can also give a terminal to a command that did \
         not ask for one, because they can often see a prompt coming that you could not, so plan \
         for either answer. A command that runs in a terminal comes back differently: one \
         `transcript` of everything that appeared in it, with `stdout` and `stderr` empty, \
         because a terminal is a single stream and hatch will not split it into two it never \
         had. That transcript includes anything the person typed into the terminal. Nothing in \
         it is a deadline's business either: a command in a terminal is not cut off at the \
         {exec}s limit, because the person watching it is the one who decides when it has gone \
         on long enough.\n\
         - root: true runs it as root. Ask for this only when the work genuinely needs it — a \
         permission error without it is a normal result you may retry with it. It costs the \
         person a second interruption: after they approve in hatch's window, the system asks \
         them for a password in a dialog of its own, and dismissing that dialog stops the \
         command. Both of those waits are inside the {one} seconds above. A root command may \
         also be given a terminal where an ordinary one is not, so it may colour its output.\n\
         \n\
         Two answers mean the command did not run and you may ask again: the person refused it, \
         or the password dialog was dismissed. A third says hatch could not tell whether it ran. \
         That one is not a failure to retry — running it again may run it a second time — so ask \
         the person to check instead."
    );

    let batch = format!(
        "hatch's `batch` tool. Write files and run commands on the host machine, outside your \
         sandbox: a list of operations that one person reads and approves at once.\n\
         \n\
         A call looks like this — `title` and `reason` once, at the top, for the whole batch, \
         and each operation carrying only its own fields, never a title or a reason:\n\
         \n\
         {{\"title\": \"Point the terminal at the new font\",\n \
         \"reason\": \"The old font was removed by the last update, so it falls back to a bitmap one.\",\n \
         \"operations\": [\n  \
         {{\"path\": \"/home/me/.config/foot/foot.ini\", \"content\": \"font=Iosevka:size=11\\n\"}},\n  \
         {{\"command\": \"fc-cache -f\"}}\n \
         ]}}\n\
         \n\
         One command alone is `\"operations\": [{{\"command\": \"…\"}}]`.\n\
         \n\
         **Put operations that belong together in one batch.** A file and the command that \
         puts it to use — write the unit, then reload it — are one decision to the person \
         reading them, and sent together they are approved together, with the write shown as a \
         diff rather than hidden inside a shell line.\n\
         \n\
         Use this only when the work has to happen on the host: a config under /etc, a dotfile \
         in the person's home directory, a service unit, a command that has to run outside your \
         workspace. For anything inside your own workspace, use your ordinary tools — never \
         this one.\n\
         \n\
         **This is the tool for anything that touches a file.** Whenever what you want is \"this \
         file should now say X\" — a unit, a dotfile, something under /etc — send a write here, \
         and not a command with a redirect, a `tee`, a here-document or a `sed -i`. A write \
         is the form a person can actually check: they read a diff rather than reconstructing \
         what a shell line would do, they see the mode and owner the file will land at, and the \
         write is refused outright if the target is a symlink or the file changed between \
         hatch reading it and writing it, so an edit someone else makes in the meantime is \
         reported to you instead of being overwritten.{shortcut}\n\
         \n\
         Every call opens a window on a person's screen and waits for them to read it and \
         decide. One call can block for up to {total} seconds: up to {approval}s waiting for \
         that decision, then up to {exec}s for each operation while it runs, and up to {review}s \
         more for each command whose output the person chooses to read before it reaches you. \
         Plan for that, and \
         gather related work into as few calls as you can, because each call is another \
         interruption. The person may refuse, ask you to explain, ask for a form that is easier \
         to read, or decide to do it themselves; you get back what actually happened.\n\
         \n\
         Each operation is a file write or a command, never both:\n\
         - A file write has `path` — the absolute path of the file — and exactly one of `patch` \
         or `content`. **Editing a file that is already there? Send `patch`**: a unified diff \
         against the file as it is now, which costs you the lines you touch instead of the \
         whole file. Send `content` — the complete new contents — to create a file or to \
         replace one wholesale. Both is an error, and so is neither. Read the file first — a \
         command running `cat` — so that what you send is an edit of what is really there. \
         hatch applies a patch itself before anybody is asked, and what the person approves is \
         the bytes it produces, exactly as with `content`. A patch applies only where its hunk \
         headers say it does, and hatch never searches nearby for a better fit: a hunk whose \
         context does not match is refused, naming the line and what was found there, and \
         nothing is written and nobody is interrupted.\n\
         - A command has `command`, the exact command, run through a shell. Optionally: `cwd`, \
         an absolute working directory; `interactive`, true if it needs a terminal — a prompt, a \
         pager, a full-screen program — in which case you get back one `transcript` of \
         everything that appeared in the terminal instead of `stdout` and `stderr`; and \
         `run_with`, to hand a program that is not shell to what should read it — \
         {interpreters} — with the program itself in `command`, as one argument, nothing \
         quoted or expanded. Prefer that to a here-document or a `python3 -c '…'` inside a \
         shell command. The person \
         may read a command's output before you receive it and send only part of it, which its \
         headings then say, or none of it: then do not run it again to see the output, ask them \
         for what you need.\n\
         - Either kind takes `root`: true carries that operation out as root, and costs the \
         person a password dialog of its own after they approve; dismissing it means that \
         operation does not happen. A root write keeps the file's existing owner and mode, or \
         creates it owned by root — the window states which, and the write either matches what \
         it stated or does not happen.\n\
         \n\
         Operations run in the order you list them, and the person sees them in that order. \
         You get back what became of every one: done, failed, or not attempted. A write fails \
         when it is refused at the moment of writing — most often because the file changed \
         after hatch read it to draw the diff — or when its password dialog is dismissed. A command \
         fails when it exits with a non-zero status, cannot be started, is killed, runs out of \
         time, or its password dialog is dismissed. By default the batch carries on past a \
         failed operation and runs the rest; set `stop_on_failure` to stop at the first failure \
         instead. Choose on purpose: many commands exit non-zero as an answer — `grep` finding \
         nothing, `diff` finding a difference — and \"write the config, then reload\" reloads \
         against the old file if the write failed and the batch carried on. The person sees \
         which you chose before approving. Either way, nothing runs after an operation that was \
         killed, ran out of time, or ended in a state hatch cannot account for; those leave \
         the rest not attempted. Nothing is ever rolled back.\n\
         \n\
         Fields:\n\
         - title: the intent of the whole batch in one plain line. It is the first thing the \
         person reads, so write \"Point the editor at the new font\", not the path and the \
         bytes. The point, not the syntax.\n\
         - reason: why this is needed now, in a sentence or two.\n\
         - operations: the list, in the order to carry it out.\n\
         - stop_on_failure: true stops at the first operation that fails. Optional; false by \
         default."
    );

    ToolDescriptions { batch, run_command }
}

/// The MCP server. One is built per client session by the transport's
/// factory; they all share the one daemon behind them.
pub struct Hatch {
    daemon: Arc<Daemon>,
    tool_router: ToolRouter<Hatch>,
}

#[tool_router]
impl Hatch {
    /// A server in front of `daemon`.
    pub fn new(daemon: Arc<Daemon>) -> Hatch {
        Hatch { daemon, tool_router: Hatch::tool_router() }
    }

    /// The declared tools, with their static descriptions replaced by the
    /// ones built from the running config.
    ///
    /// A tool with no runtime description keeps its static one rather than
    /// losing it; `every_tool_has_a_runtime_description` is what makes sure
    /// that fallback is never actually taken.
    fn described_tools(&self) -> Vec<Tool> {
        let descriptions = tool_descriptions(self.daemon.config());
        let offered = self.daemon.config().tools;
        self.tool_router
            .list_all()
            .into_iter()
            // The one place a client learns what exists. A tool filtered out
            // here is still refused if a client calls it anyway -- see
            // `Daemon::run_command` -- because a list is what an agent is
            // told and not what it is held to.
            .filter(|declared| match offered {
                crate::config::Tools::Both => true,
                crate::config::Tools::Batch => declared.name != "run_command",
            })
            .map(|mut declared| {
                if let Some(text) = descriptions.for_tool(&declared.name) {
                    declared.description = Some(text.to_string().into());
                }
                declared
            })
            .collect()
    }

    // The `description` here is a placeholder the macro requires as a string
    // literal. `list_tools` replaces it with the runtime text, which is the
    // one a client ever sees.
    //
    // `RequestContext` is taken and not ignored: it carries the cancellation
    // token, the progress token and the connection this call arrived on, which
    // between them are three of the four ways a request ends without a
    // verdict.
    #[tool(description = "Write files and run commands on the host, outside the sandbox.")]
    async fn batch(
        &self,
        Parameters(params): Parameters<BatchParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        // `Ok`, always: every outcome a person or a clock can produce is a
        // recoverable tool error the agent can read. `Err(ErrorData)` is
        // reserved for parameters rmcp could not deserialise at all, which it
        // rejects before reaching here.
        Ok(self.daemon.batch(params, Caller::of(&context)).await)
    }

    // See the note on `batch`: this description is a placeholder, and the
    // handler is one line because the tool is a batch of one command.
    #[tool(description = "Run a shell command on the host, outside the sandbox.")]
    async fn run_command(
        &self,
        Parameters(params): Parameters<RunCommandParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.daemon.run_command(params, Caller::of(&context)).await)
    }
}

// ---- the daemon ------------------------------------------------------------

/// How long the daemon gives a window to draw the final outcome before it is
/// killed.
///
/// The window closes on the `Finished` frame by itself, so this is the time it
/// takes to read one line and exit, not a period anybody looks at anything.
/// It is bounded because [`PromptSession::close`] is unconditional and a
/// wedged window must not be able to hold a finished request open.
///
/// It is not the linger, and it must never be spent as one: a window still
/// on screen when this runs out is killed mid-sentence, which is a flash. A
/// window that stays to show something — a watched run, or an ending that is
/// news — stays for as long as [`crate::prompt_ui`] says it does, and this
/// daemon waits none of it: see [`Windup`].
const FINAL_FRAME_GRACE: Duration = Duration::from_millis(500);

/// How often the client is told the request is still alive.
///
/// The whole request is covered — the queue wait, the approval wait and the
/// execution — because the longest silence is in the middle and a client that
/// hears nothing for ninety seconds is a client that gives up on a window
/// somebody is still reading.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

/// How many output chunks may be queued for the live view before the reader
/// waits.
///
/// Bounded, and drained by a task of its own: the task awaiting
/// [`exec::run`] must never be the task forwarding its output, or a window
/// that stops reading stalls the command it is watching.
const OUTPUT_QUEUE: usize = 64;

/// Everything one daemon shares across every session and every request.
///
/// One of these exists per `hatch serve`. The queue in particular has to be
/// shared: an approval window at a time means *at a time on this machine*, not
/// per MCP session, and several sandboxed agents can hold sessions at once.
pub struct Daemon {
    config: Arc<Config>,
    prompter: Arc<dyn Prompter>,
    queue: ApprovalQueue,
    audit: AuditLog,
    denylist: Denylist,
    /// How this build runs an approved operation as root.
    ///
    /// A `dyn` and not `Run0`, because the whole of hatch's knowledge about
    /// `run0`, polkit and systemd is meant to sit behind this one value and
    /// the daemon is meant never to learn which implementation it is holding
    /// — see [`crate::exec::elevate`]. It is also what makes every root
    /// outcome reachable from a test: the four things a password dialog can
    /// do cannot be produced on demand, and a fake implementation returning
    /// each of them in turn can.
    elevation: Arc<dyn Elevation>,
    /// Where approved bytes wait between the approval and a root write.
    stage_dir: PathBuf,
    /// Windows that ended with nobody deciding, waiting for a window to say
    /// so in.
    ///
    /// A `Mutex` and not a channel: it is read once, by the next request to
    /// build a window, and a channel would make "what has happened since"
    /// into a thing that can be consumed by the wrong reader. Draining it is
    /// what stops a notice being shown twice.
    unanswered: Mutex<Vec<Unanswered>>,
    /// The calls recent windows showed, oldest first, for a call sent again
    /// to look itself up in.
    ///
    /// A `Mutex` for the reason `unanswered` is one, and not drained: a call
    /// can be sent a third time, and the window that answers that send has
    /// to find the second.
    earlier_calls: Mutex<VecDeque<EarlierCall>>,
}

/// One call, as far as telling whether it was sent before needs.
///
/// Two things, and a call is the same only if both match: the client's ID
/// for it, and a digest of what it asked for, taken from the arguments
/// before hatch reads anything out of them. The ID alone would let a
/// client name a new command after a call the reader has already approved,
/// and the window would then tell them they had approved it. The digest is
/// SHA-256 and not the standard library's hasher: whoever writes the
/// command can also search for a collision.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SameCall {
    id: String,
    sent: [u8; 32],
}

impl SameCall {
    /// The call `id` names, asking for `params`.
    fn of(id: String, params: &BatchParams) -> SameCall {
        // JSON because it already spells every field of the parameters
        // unambiguously, which a digest over strings put end to end would
        // not. It cannot fail on a struct of strings, numbers and booleans;
        // if it did, every call would digest the same empty input, and the
        // ID would still have to match.
        let bytes = serde_json::to_vec(params).unwrap_or_default();
        SameCall { id, sent: Sha256::digest(bytes).into() }
    }
}

/// A call an earlier window showed, and how that window ended.
struct EarlierCall {
    call: SameCall,
    number: u64,
    ended: EarlierEnd,
}

impl Daemon {
    /// A daemon over the directories `paths` names, asking `prompter` for
    /// decisions.
    ///
    /// The denylist is built from [`Paths::protected`] and [`Paths::home`]
    /// together, so the set of directories it protects cannot fall out of step
    /// with the set the daemon writes to, and the home it anchors the
    /// `~/.claude*` entries on is the real one rather than one inferred from a
    /// directory that no longer sits inside it.
    pub fn new(paths: &Paths, config: Config, prompter: Arc<dyn Prompter>) -> Daemon {
        let denylist = Denylist::new(&paths.protected(), paths.home(), &config.denylist_extra);
        // Not swept here. `run_serve` empties the staging directory once, at
        // startup, before it binds anything — which is the only moment a
        // sweep is safe, because at any later one it would delete the staged
        // bytes of a request somebody is deciding on in another window.
        let stage_dir = paths.stage_dir();
        Daemon {
            config: Arc::new(config),
            prompter,
            queue: ApprovalQueue::new(),
            audit: AuditLog::new(&paths.log_dir()),
            denylist,
            elevation: Arc::from(crate::exec::elevate::platform()),
            stage_dir,
            unanswered: Mutex::new(Vec::new()),
            earlier_calls: Mutex::new(VecDeque::new()),
        }
    }

    /// The same daemon, elevating through `elevation` instead of through the
    /// platform's mechanism.
    ///
    /// Behind the test feature and not `cfg(test)`, for the reason
    /// [`crate::prompter::StubPrompter`] is: the integration tests link the
    /// library compiled without `cfg(test)`. There is no production caller —
    /// a build that could be handed an elevation of somebody else's choosing
    /// is a build where "this ran as root" means whatever that choice says.
    #[cfg(any(test, feature = "test-stub-prompter"))]
    pub fn with_elevation(mut self, elevation: Arc<dyn Elevation>) -> Daemon {
        self.elevation = elevation;
        self
    }

    /// Remember that a window ended with nobody having decided, so the next
    /// one can say so.
    ///
    /// Called on every ending that is not a verdict, and on no ending that
    /// is. A poisoned lock is stepped over rather than panicked on: failing
    /// to keep a notice must not take down the daemon that was going to draw
    /// it, and the cost of losing one is a line that is not shown.
    fn remember_unanswered(&self, number: Option<u64>, how: Unheard) {
        if let Ok(mut held) = self.unanswered.lock() {
            held.push(Unanswered { number, at: Utc::now(), how });
            // A reader cannot use a list of forty, and the window has one
            // line to say it in. What is dropped is the oldest, because the
            // recent ones are the ones they might still act on.
            let over = held.len().saturating_sub(MAX_UNANSWERED);
            held.drain(..over);
        }
    }

    /// Take everything remembered, leaving nothing.
    fn take_unanswered(&self) -> Vec<Unanswered> {
        self.unanswered.lock().map(|mut held| std::mem::take(&mut *held)).unwrap_or_default()
    }

    /// Remember that window `number` showed `call` and ended as `ended`.
    ///
    /// Called once per window, when it stops asking. A poisoned lock is
    /// stepped over, as in [`Daemon::remember_unanswered`]: what is lost is a
    /// line that is not shown.
    fn remember_shown(&self, call: SameCall, number: u64, ended: EarlierEnd) {
        if let Ok(mut held) = self.earlier_calls.lock() {
            held.push_back(EarlierCall { call, number, ended });
            if held.len() > MAX_EARLIER_CALLS {
                held.pop_front();
            }
        }
    }

    /// The latest window that showed `call`, if one did.
    ///
    /// Asked when a request becomes a window, and by then every earlier
    /// window for the same call has ended: the approval lock opens windows
    /// one at a time and in arrival order, and a client sends a call again
    /// only after sending it once.
    fn shown_before(&self, call: &SameCall) -> Option<Resent> {
        let held = self.earlier_calls.lock().ok()?;
        let earlier = held.iter().rev().find(|shown| shown.call == *call)?;
        Some(Resent { number: earlier.number, ended: earlier.ended })
    }

    /// The running config, for the tool descriptions.
    pub fn config(&self) -> &Arc<Config> {
        &self.config
    }
}

/// What the request flow needs from the client's side of one call.
///
/// A plain struct rather than [`RequestContext`] itself, so that the flow is
/// reachable from a test without building an rmcp peer, and so that the two
/// abandonment signals arrive as two named fields instead of as one context
/// whose behaviour has to be remembered.
pub struct Caller {
    /// Fires when the client sends `notifications/cancelled` for this call.
    cancelled: CancellationToken,
    /// The call's connection, when it has one. Absent only for a call that did
    /// not arrive over the streamable-HTTP transport, which in production is
    /// nothing and in tests is most things.
    hangup: Option<Hangup>,
    /// Where progress goes, and only when the client asked for it: a progress
    /// notification with no token from the request's `_meta` is one no client
    /// can associate with anything.
    progress: Option<(Peer<RoleServer>, ProgressToken)>,
    /// The client's own name for this call, when it gives one: see
    /// [`call_id`]. It is how a call the client sends twice is known to be one
    /// call, and nothing else reads it.
    call_id: Option<String>,
}

/// The `_meta` key Claude Code puts its name for a call under.
///
/// The ID of the `tool_use` block the call came from. One block is one call
/// however many times the client sends it, and a new block, even for the
/// same command, is a new one. No other client is known to send it, and a
/// client that sends nothing here gets no notice, which is the right side to
/// fail on.
const CALL_ID_KEY: &str = "claudecode/toolUseId";

/// The longest call ID hatch keeps.
///
/// Claude Code's are about thirty bytes. The cap is there because the daemon
/// keeps recent ones in memory, and a client is free to send any string it
/// likes; a longer one is ignored rather than cut, since a cut one could
/// match a different call.
const MAX_CALL_ID_BYTES: usize = 128;

/// The call ID in a request's `_meta`, if there is a usable one.
fn call_id(meta: &JsonObject) -> Option<String> {
    let id = meta.get(CALL_ID_KEY)?.as_str()?;
    (!id.is_empty() && id.len() <= MAX_CALL_ID_BYTES).then(|| id.to_string())
}

impl Caller {
    /// The caller behind one rmcp request.
    fn of(context: &RequestContext<RoleServer>) -> Caller {
        Caller {
            cancelled: context.ct.clone(),
            hangup: context.extensions.get::<Hangup>().cloned(),
            progress: context
                .meta
                .get_progress_token()
                .map(|token| (context.peer.clone(), token)),
            call_id: call_id(&context.meta),
        }
    }

    /// A caller that never cancels, never hangs up and wants no progress.
    #[cfg(test)]
    fn quiet() -> Caller {
        Caller { cancelled: CancellationToken::new(), hangup: None, progress: None, call_id: None }
    }

    /// The same caller, naming its call `id`.
    #[cfg(test)]
    fn calling(self, id: &str) -> Caller {
        Caller { call_id: Some(id.to_string()), ..self }
    }

    /// Resolves when the client's connection ends.
    ///
    /// Pending forever when there is no connection to watch, which is the
    /// right answer rather than a missing one: an arm that is never ready
    /// simply never wins its select.
    async fn hung_up(&self) {
        match &self.hangup {
            Some(hangup) => hangup.gone().cancelled().await,
            None => std::future::pending().await,
        }
    }

    /// Which of the two abandonments this was.
    ///
    /// Asked only once the connection is known to be gone. See [`Hangup`] for
    /// why the flag decides it and the timing does not.
    fn abandonment(&self) -> LogVerdict {
        let cancelled =
            self.cancelled.is_cancelled() || self.hangup.as_ref().is_some_and(Hangup::was_cancelled);
        if cancelled { LogVerdict::Cancelled } else { LogVerdict::Disconnected }
    }
}

// ---- one request, from arrival to audit line -------------------------------

/// Which of the long waits a request is in, for the progress ticker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Phase {
    Queued = 0,
    AwaitingApproval = 1,
    Executing = 2,
    Elevating = 3,
    Reviewing = 4,
}

impl Phase {
    fn message(self) -> &'static str {
        match self {
            Phase::Queued => "queued behind another approval",
            Phase::AwaitingApproval => "awaiting the user's decision",
            Phase::Executing => "approved; running",
            // One message covering the whole elevated run rather than two,
            // because hatch is never told that the password was typed: there
            // is no moment at which it could honestly switch to "running".
            // This sentence is true from the spawn to the end either way.
            Phase::Elevating => "approved; waiting for the system password dialog, then running",
            // Said, because this wait can be as long as the approval was and
            // a client that hears "running" for ten minutes has been told
            // something that stopped being true when the command ended.
            Phase::Reviewing => "ran; waiting for the user to review its output",
        }
    }

    fn of(value: u8) -> Phase {
        match value {
            0 => Phase::Queued,
            1 => Phase::AwaitingApproval,
            2 => Phase::Executing,
            3 => Phase::Elevating,
            _ => Phase::Reviewing,
        }
    }
}

/// The progress ticker for one request.
///
/// Dropping it stops the ticker, which is the only reason it is a value at
/// all: "stopped when the request ends" then holds on every path out of the
/// flow, including the ones that return early, rather than on the paths
/// somebody remembered.
struct Progress {
    phase: Arc<AtomicU8>,
    stop: CancellationToken,
}

impl Progress {
    /// Start ticking for `caller`, if the client asked for progress.
    fn start(caller: &Caller) -> Progress {
        let phase = Arc::new(AtomicU8::new(Phase::Queued as u8));
        let stop = CancellationToken::new();
        if let Some((peer, token)) = caller.progress.clone() {
            let (phase, stop) = (Arc::clone(&phase), stop.clone());
            tokio::spawn(async move {
                let started = tokio::time::Instant::now();
                loop {
                    // Before the first wait, not after it: a client learns
                    // that its call is alive and queued at once rather than
                    // one interval later, and that first frame is also what
                    // says the request was accepted at all.
                    let message = Phase::of(phase.load(Ordering::Relaxed)).message();
                    let sent = peer
                        .notify_progress(
                            ProgressNotificationParam::new(
                                token.clone(),
                                started.elapsed().as_secs_f64(),
                            )
                            .with_message(message),
                        )
                        .await;
                    // A send that fails says the peer is no longer taking
                    // notifications, and says nothing at all about whether the
                    // request should continue: the transport reports a dead
                    // stream as a successful send anyway, so this is not a
                    // disconnect signal and is deliberately not treated as
                    // one. Stop ticking; the request goes on being decided by
                    // the user, the deadline and `Hangup`.
                    if sent.is_err() {
                        return;
                    }
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(PROGRESS_INTERVAL) => {}
                    }
                }
            });
        }
        Progress { phase, stop }
    }

    fn enter(&self, phase: Phase) {
        self.phase.store(phase as u8, Ordering::Relaxed);
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// How one request ended: the lines for the log and the answer for the agent,
/// as one value.
///
/// This type is why every request is recorded, and recorded once. Every exit
/// from the flow — a refusal, a denial, a timeout, a cancellation, a dropped
/// client, a dead window, a batch that ran — is a `return` of one of these,
/// so the flow cannot end without saying how it ended, and
/// `Daemon::serve` appends in the single place that receives it. Seven exit
/// paths that each remember to log would be seven chances to forget; a return
/// type cannot be forgotten.
///
/// One record per operation, all of them written from that one place: see
/// [`crate::audit`] for why a batch is several lines rather than one line
/// holding a list. `effects` is never shorter than the request, so an
/// operation cannot go unrecorded by being the one a path forgot.
struct Outcome {
    /// How each operation ended and what is known about it, in order: one
    /// entry for every operation the request carried.
    effects: Vec<Effect>,
    /// What the user typed, when a user typed anything.
    note: Option<String>,
    /// What the agent gets back.
    result: CallToolResult,
}

/// One operation's line in the log, as complete as its outcome knows how to
/// make it.
struct Effect {
    verdict: LogVerdict,
    detail: LogDetail,
}

impl Outcome {
    /// An outcome that carries a recoverable tool error, and gives every
    /// operation the same verdict.
    ///
    /// Every non-approval is one of these. Never `Err(ErrorData)`: that is a
    /// protocol error, and MCP clients render protocol errors opaquely, so an
    /// agent would be told the server is broken instead of being told what the
    /// person decided. One verdict for all of them, because a decision that
    /// was not an approval was a decision about the whole request: nobody
    /// denies the second operation of a batch and approves the first.
    fn refusing(
        verdict: LogVerdict,
        note: Option<String>,
        details: Vec<LogDetail>,
        message: String,
    ) -> Outcome {
        Outcome {
            effects: details.into_iter().map(|detail| Effect { verdict, detail }).collect(),
            note,
            result: CallToolResult::error(vec![ContentBlock::text(message)]),
        }
    }
}

/// An operation that has passed validation and been rendered: everything
/// needed to show it, and everything needed to carry it out if it is
/// approved.
struct Job {
    payload: Payload,
    detail: LogDetail,
    work: Work,
}

/// An operation hatch will not put in front of anybody, and the line that
/// records it.
struct Refusal {
    detail: LogDetail,
    message: String,
}

/// The two ways preparing one operation can end.
///
/// An enum rather than a `Result`, for the reason [`Prepared`] is one: a
/// refused operation is an ordinary answer and not an error.
enum Rendered {
    /// Validated and rendered. Boxed, because a rendering and its diff rows
    /// are several times the size of a refusal, and every refusal would
    /// otherwise be moved about at that size.
    Ready(Box<Job>),
    /// Refused, with what to record and what to say.
    Refused(Refusal),
}

/// What an approval authorises.
enum Work {
    Run(RunPlan),
    Swap { path: PathBuf, content: Vec<u8>, plan: SwapPlan, root: bool },
}

/// Everything an approved command needs in order to run, and to be read
/// afterwards.
///
/// One struct rather than four parameters, for the reason [`RunOpts`] is one:
/// the four travel together from the moment they are built to the moment they
/// are used, and a signature that spreads them out is a signature whose call
/// sites can put two booleans in the wrong order.
struct RunPlan {
    argv: Vec<String>,
    env: Env,
    cwd: PathBuf,
    /// Whether `argv` elevates.
    ///
    /// Carried rather than re-derived from the argv, because "does this start
    /// with run0" is exactly the kind of platform knowledge the elevation
    /// module exists to keep out of the daemon. It decides how the finished
    /// run is *read* — an elevated run's exit status may not be the command's
    /// at all — so getting it wrong is not a cosmetic error.
    elevated: bool,
    /// Whether the *agent* asked for a terminal.
    ///
    /// Kept apart from what the verdict says, because the two are not the same
    /// claim and only one of them can be overruled. This one is a floor: an
    /// approval that came back without a terminal cannot take one away from a
    /// request that asked for it, and the window is built not to try. Holding
    /// it here means the daemon does not have to trust that it did not.
    asked_for_a_terminal: bool,
}

/// What an approval said about carrying a command out, and about what
/// becomes of its window and its output afterwards.
///
/// One struct for the reason [`RunPlan`] is one: four booleans in a row are a
/// call site that can put two of them in the wrong order, and two of these
/// four decide what reaches the agent.
#[derive(Debug, Clone, Copy)]
struct Asked {
    /// The reader ticked Stream.
    stream: bool,
    /// The reader, or the agent, asked for a terminal.
    terminal: bool,
    /// The window is closing itself on its verdict.
    closing: bool,
    /// The reader asked to see the output before the agent does.
    review: bool,
}

impl Daemon {
    /// Run one `run_command` call to its end: as the batch of one command it
    /// is.
    ///
    /// There is no second path behind this. The conversion happens before a
    /// single field is checked, so everything a `batch` call goes through —
    /// the caps, the refusals, the window, the execution, the log — is what
    /// this call goes through, because it is one. See the `From` conversion
    /// on [`BatchParams`].
    pub async fn run_command(&self, params: RunCommandParams, caller: Caller) -> CallToolResult {
        // Refused here rather than only hidden from the list, because a list
        // is advertising and this is the rule. A client with a stale list, or
        // one that never read it, gets an answer that says what to send
        // instead -- every `run_command` call has an exact `batch` spelling,
        // so nothing it wanted is unavailable.
        //
        // Not an audit line, for the reason the other boundary refusals are
        // not: nothing was rendered and nobody was asked.
        if self.config().tools == crate::config::Tools::Batch {
            return CallToolResult::error(vec![ContentBlock::text(
                "This hatch offers `batch` only. Send the same command as a batch of one \
                 operation: {\"title\": …, \"reason\": …, \"operations\": [{\"command\": …}]}. \
                 Nothing was rendered, nobody was asked and nothing ran.",
            )]);
        }
        self.batch(BatchParams::from(params), caller).await
    }

    /// Run one `batch` call to its end.
    pub async fn batch(&self, params: BatchParams, caller: Caller) -> CallToolResult {
        // The caps run before anything else touches these strings. Rendering
        // is where the super-linear work lives, so checking afterwards would
        // check nothing. The shape rules — what an operation is, which form a
        // write is in, how many there are — ride along because they are the
        // same kind of refusal.
        //
        // A call refused here is deliberately *not* an audit line. It never
        // became a request: nothing was rendered, no window was opened, and
        // the record would have to carry the very field that is too large or
        // too malformed to handle in the first place.
        //
        // What the call is, for knowing it again, is taken first: `Batch::of`
        // takes the parameters apart, and a call sent twice is the same in
        // what was sent, not in what hatch made of it.
        let same = caller.call_id.clone().map(|id| SameCall::of(id, &params));
        match Batch::of(params) {
            Ok(batch) => self.serve(batch, same, caller).await,
            Err(refusal) => CallToolResult::error(vec![ContentBlock::text(refusal)]),
        }
    }

    /// One request, and the one place its audit records are written.
    async fn serve(&self, batch: Batch, same: Option<SameCall>, caller: Caller) -> CallToolResult {
        // The two agent-written lines every window and every log record
        // carries, defanged: the agent chooses this text and it frames the
        // whole decision, so a bidi override in it would reorder everything
        // the reader sees.
        let (title, reason) = (defang(&batch.title), defang(&batch.reason));
        let stop_on_failure = batch.stop_on_failure;
        let mut shown = Shown::default();
        let outcome = self.decide(batch, same, caller, &title, &reason, &mut shown).await;
        let Shown { number, window_ms, same_call_as } = shown;

        // The only `append` in the crate's request path. See `Outcome`.
        //
        // One timestamp for every line of the request, taken once: the lines
        // record one decision, and two of its operations a second apart in
        // the file would read as two.
        let ts = Local::now();
        let operations = outcome.effects.len();
        for (index, Effect { verdict, detail }) in outcome.effects.into_iter().enumerate() {
            let record = AuditRecord {
                ts,
                number,
                title: title.clone(),
                reason: reason.clone(),
                operation: index + 1,
                operations,
                stop_on_failure,
                verdict,
                window_ms,
                same_call_as,
                note: outcome.note.clone(),
                detail,
            };
            if let Err(error) = self.audit.append(&record) {
                // The operation has already happened, or has already been
                // refused. Turning a log failure into a tool error would
                // report an outcome that is not the one the user got; the
                // honest thing is to say so where the daemon's own output
                // goes and answer the agent with what actually happened.
                eprintln!("hatch could not write an audit record: {error:#}");
            }
        }
        outcome.result
    }

    /// Everything between arrival and the outcome.
    ///
    /// The order is the whole design: refuse before queueing, queue before
    /// prompting, start the clock at the window and not at the queue, and stop
    /// applying the deny rule the moment a verdict arrives.
    ///
    /// `shown` is written as this request becomes a window and as the window
    /// stops asking, and is left alone otherwise -- see [`Shown`], and
    /// [`Daemon::serve`], which reads it however this function returns.
    async fn decide(
        &self,
        batch: Batch,
        same: Option<SameCall>,
        caller: Caller,
        title: &str,
        reason: &str,
        shown: &mut Shown,
    ) -> Outcome {
        let Batch { operations, stop_on_failure, over_cap, .. } = batch;

        // Step 1. Validate and render, every operation of it. A refusal never
        // reaches a person: prompting for something that is going to be
        // refused spends the scarcest resource in the design on nothing.
        let count = operations.len();
        let prepared = self.prepare(operations);
        // A batch longer than this build takes is refused whatever preparing
        // it found. It was prepared only so that the log can say what each
        // operation was -- see `MAX_OPERATIONS_RECORDED`.
        if over_cap {
            let details = match prepared {
                Prepared::Ready(jobs) => jobs.into_iter().map(|job| job.detail).collect(),
                Prepared::Refused(refused) => {
                    refused.effects.into_iter().map(|effect| effect.detail).collect()
                }
            };
            return Outcome::refusing(
                LogVerdict::Refused,
                None,
                details,
                over_the_operation_cap(count),
            );
        }
        let jobs = match prepared {
            Prepared::Ready(jobs) => jobs,
            Prepared::Refused(refused) => return refused,
        };
        // Taken apart in order, and kept in order: the payloads go to the
        // window, and the details and the work stay here, index for index.
        let mut payloads = Vec::with_capacity(jobs.len());
        let mut details = Vec::with_capacity(jobs.len());
        let mut works = Vec::with_capacity(jobs.len());
        for Job { payload, detail, work } in jobs {
            payloads.push(payload);
            details.push(detail);
            works.push(work);
        }

        // Started here and stopped by its own `Drop`, so it covers the queue
        // wait, the approval wait and the execution, and cannot outlive any
        // path out of this function.
        let progress = Progress::start(&caller);

        // Step 2. The approval lock, in arrival order. The wait is bounded by
        // the client and by nothing else: the approval deadline has not
        // started, because a request that spent its window queueing would open
        // one that is already expiring.
        let admission = tokio::select! {
            admission = self.queue.acquire() => admission,
            () = caller.cancelled.cancelled() => {
                return abandoned(LogVerdict::Cancelled, details);
            }
            () = caller.hung_up() => {
                return abandoned(caller.abandonment(), details);
            }
        };
        let badge = admission.queue_depth();
        // The request is a window from here on, so this is where it gets its
        // number: the same one the title bar wears and the audit records
        // carry. See `queue::Admission::number` for why the counter is the
        // queue's and why it starts again at one on every run.
        let number = admission.number();
        shown.number = Some(number);
        // And whether this call has been on screen before, asked now and not
        // on arrival: an earlier window for it may still have been open then,
        // and by now it has ended. See `Daemon::shown_before`.
        let resent = same.as_ref().and_then(|call| self.shown_before(call));
        shown.same_call_as = resent.map(|resent| resent.number);
        let (permit, depths) = admission.into_parts();

        // Step 3. The window, and only now the clock. The deadline is computed
        // before the window is opened so that the countdown it draws and the
        // timer that enforces it are the same instant. It is one deadline for
        // the whole batch, because it is one window and one decision.
        progress.enter(Phase::AwaitingApproval);
        let window = Duration::from_secs(self.config.timeout_secs);
        let expires_at = tokio::time::Instant::now() + window;
        let request = PromptRequest {
            title: title.to_string(),
            reason: reason.to_string(),
            deadline: Utc::now() + chrono::Duration::seconds(self.config.timeout_secs as i64),
            queue_depth: badge,
            number: Some(number),
            operations: payloads,
            stop_on_failure,
            // Drained, so a notice is shown once. This window is the first
            // place these could have been drawn, and it is also the last: a
            // second window repeating them would be telling a reader about
            // something they have already been told about, which is how a
            // line that only appears when it is true stops being read.
            unanswered: self.take_unanswered(),
            resent,
        };
        let mut session = match self.prompter.prompt(request, depths).await {
            Ok(session) => session,
            Err(error) => {
                return Outcome::refusing(
                    LogVerdict::PromptDied,
                    None,
                    details,
                    format!(
                        "hatch could not open the approval window, so nobody was asked and \
                         nothing ran: {error:#}. This is not a decision by the user."
                    ),
                );
            }
        };

        // From here the window is on somebody's screen. What this measures is
        // how long it was there before it stopped asking -- not how long the
        // command then took, which is `duration_ms` and a different question.
        let opened_at = tokio::time::Instant::now();

        // A window still asking at half its time tells the reader wherever
        // `notify_url` says. Only the wait is cancelled with the window: a
        // message that has started going goes. See `crate::notify`.
        let nudge = (!self.config.notify_url.is_empty()).then(|| {
            let url = self.config.notify_url.clone();
            let form = self.config.notify_form.clone();
            let json = self.config.notify_json;
            let left = window - crate::notify::after(window);
            let at = expires_at - left;
            let message = crate::notify::message(&crate::notify::host(), number, left);
            tokio::spawn(async move {
                tokio::time::sleep_until(at).await;
                tokio::spawn(crate::notify::send(url, form, json, message));
            })
        });

        // Step 4. The verdict, or one of the four ways there is never going to
        // be one. Every one of those four denies.
        let ending = tokio::select! {
            // Biased, and the verdict first: a decision that arrives in the
            // same instant as the deadline is a decision, not a timeout.
            biased;
            verdict = session.verdict() => Ending::Decided(verdict),
            () = caller.cancelled.cancelled() => Ending::Cancelled,
            () = caller.hung_up() => Ending::HungUp,
            () = tokio::time::sleep_until(expires_at) => Ending::Expired,
        };
        if let Some(nudge) = nudge {
            nudge.abort();
        }
        // One place, after every one of the five endings and before any of
        // them is acted on, so no path can forget it.
        shown.window_ms = Some(opened_at.elapsed().as_millis() as u64);
        // Here for the same reason, and before the approval lock opens below:
        // a send of this call waiting behind it must find it.
        if let Some(call) = same {
            self.remember_shown(call, number, ending.earlier());
        }

        let verdict = match ending {
            Ending::Decided(Ok(verdict)) => verdict,
            Ending::Decided(Err(gone)) => {
                self.remember_unanswered(Some(number), Unheard::WindowDied);
                session.close().await;
                return Outcome::refusing(
                    LogVerdict::PromptDied,
                    None,
                    details,
                    format!(
                        "{gone}, so nothing ran. The window was closed or its process died \
                         before anyone decided; this is not a decision by the user, and you may \
                         ask again."
                    ),
                );
            }
            Ending::Expired => {
                self.remember_unanswered(Some(number), Unheard::Expired);
                session.close().await;
                return Outcome::refusing(
                    LogVerdict::Timeout,
                    None,
                    details,
                    format!(
                        "timed out awaiting the user after {}s. Nobody answered the window, so \
                         nothing ran and nobody decided anything. You may ask again, or find \
                         another way to make progress without them.",
                        self.config.timeout_secs
                    ),
                );
            }
            Ending::Cancelled => {
                self.remember_unanswered(Some(number), Unheard::AgentLeft);
                session.close().await;
                return abandoned(LogVerdict::Cancelled, details);
            }
            Ending::HungUp => {
                self.remember_unanswered(Some(number), Unheard::AgentLeft);
                session.close().await;
                return abandoned(caller.abandonment(), details);
            }
        };

        // Step 5. A verdict has arrived, so the lock is released now — not
        // when the operations it authorised finish. A five-minute upgrade must
        // not hold every other agent behind it.
        drop(permit);

        let (stream, terminal, closing, review, note) = match verdict {
            Verdict::Approve { stream, terminal, closing, review, note } => {
                (stream, terminal, closing, review, note)
            }
            other => {
                session.close().await;
                return declined(other, details);
            }
        };

        // From here the deny rule no longer applies. Every operation is
        // authorised: a window that dies now loses the Kill button and the
        // live view, and nothing else. Killing what it authorised could leave
        // a half-finished state the user never asked for — and so, for the
        // same reason, a window dying between two operations does not stop
        // the second. It was approved with the first.
        //
        // In order, one at a time, and each to its end before the next
        // starts. What happens after one fails is `Step::ends_the_run`'s to
        // say, and nothing that has run is ever undone: a command cannot be
        // un-run, and restoring a file while leaving a command's effects in
        // place would describe a state that never existed.
        let mut reached = Vec::with_capacity(works.len());
        let mut effects = Vec::with_capacity(works.len());
        let mut windup = Windup::Close;
        let mut stopped_at = None;
        for (index, (work, mut detail)) in works.into_iter().zip(details).enumerate() {
            if stopped_at.is_some() {
                reached.push(Reached::NotAttempted { label: label_of(&detail) });
                effects.push(Effect { verdict: LogVerdict::NotAttempted, detail });
                continue;
            }
            // For a root operation there is a second gate inside this step:
            // the user has approved, and the system is about to ask them for
            // a password in a dialog of its own. That wait can be the longest
            // part of the whole call, so the client's ticker has to describe
            // it rather than claim the operation is running.
            progress.enter(match work.elevated() {
                true => Phase::Elevating,
                false => Phase::Executing,
            });
            let step = match work {
                Work::Run(run) => {
                    let asked = Asked { stream, terminal, closing, review };
                    self.run_it(&run, asked, &mut session, &caller, &progress, &mut detail).await
                }
                Work::Swap { path, content, plan, root } => {
                    self.swap_it(&path, &content, &plan, root, &session, &mut detail).await
                }
            };
            note_prompt_death(&session, closing, &mut detail);
            if step.ends_the_run(stop_on_failure) {
                stopped_at = Some(index);
            }
            // Any operation the window is staying for keeps it, not only the
            // last: one failed write among several that landed is exactly the
            // ending a window that closed would hide. See
            // `protocol::Outcome::is_news`, where the rule for a batch is.
            //
            // And never a window that closed itself on its verdict. The frame
            // it sent said it was going, and handing over a window that has
            // gone would leave a process nothing is watching or reaping.
            if step.windup == Windup::Detach && !closing {
                windup = Windup::Detach;
            }
            reached.push(Reached::Ran { label: label_of(&detail), status: step.status, result: step.result });
            effects.push(Effect { verdict: step.verdict, detail });
        }

        match windup {
            Windup::Close => {
                // The window closes on the frame that was just sent; this
                // waits for it to do so, under a bound of the daemon's own,
                // and then ends it.
                let _ =
                    tokio::time::timeout(FINAL_FRAME_GRACE, session.window_gone().cancelled())
                        .await;
                session.close().await;
            }
            // Nothing is waited for here, and that is the point: the agent's
            // result must not depend on how long a person reads a window.
            Windup::Detach => session.detach(),
        }

        // Not `LogVerdict::Approve` unconditionally. An approval that hit a
        // dismissed password dialog is an approval whose operation never
        // happened, one whose elevation hatch could not read is an approval it
        // cannot report either way, and one the run never reached was never
        // tried; each is its own verdict, and the log is where anyone later
        // asks what actually ran as root.
        //
        // The note goes to both places it goes for every other verdict: into
        // the result the agent reads, and onto the audit lines. `None` rather
        // than an empty string when nobody typed anything, because the field
        // means "what the user typed, if anything" and a run of empty notes
        // down the log would say they typed nothing five different ways.
        Outcome {
            effects,
            note: (!note.is_empty()).then(|| note.clone()),
            result: with_note(report(reached, stop_on_failure), &note),
        }
    }
}

impl Work {
    /// Whether carrying this out will ask for a password.
    fn elevated(&self) -> bool {
        match self {
            Work::Run(run) => run.elevated,
            Work::Swap { root, .. } => *root,
        }
    }
}

/// The two ways preparation can end.
///
/// An enum rather than a `Result`, because both arms are ordinary and neither
/// is an error: a refusal is a complete outcome with its own audit lines, and
/// it is as large as a success, which `Result` would make every caller pay for
/// on the way past.
enum Prepared {
    /// Every operation validated and rendered, ready to be shown to a person.
    Ready(Vec<Job>),
    /// Refused before anyone was interrupted.
    Refused(Outcome),
}

// ---- what one operation came to --------------------------------------------

/// How one operation that was attempted ended: what the log says, what the
/// agent reads, what becomes of the window, and whether it failed.
struct Step {
    verdict: LogVerdict,
    result: CallToolResult,
    windup: Windup,
    status: Status,
}

/// Whether an operation did what was approved.
///
/// # What failure is, for each kind of operation
///
/// **A command** is done when it exits with status zero. It has failed when
///
/// * it exits with any other status — the failure the policy exists for,
///   because the status may equally be the answer it was run to get;
/// * it ends on a signal nobody in hatch sent, such as a segmentation fault;
/// * it cannot be started at all: nothing ran;
/// * its password dialog is dismissed, or elevation is not possible: nothing
///   ran;
/// * the person presses Kill, or hatch ends it at the execution deadline; or
/// * it was elevated, and hatch cannot say whether it ran.
///
/// **A file write** is done when the file landed as the window described it —
/// including a root write hatch could not re-examine afterwards, which is
/// reported as such. It has failed when
///
/// * the write is refused at the moment of writing: the file changed since
///   the diff was drawn, a create found something already there, the target
///   became a symlink or a protected path. The file is untouched.
/// * a root write's password dialog is dismissed, or elevation is not
///   possible: nothing was written;
/// * a root write's `install` ran and failed, which can leave the file short;
/// * a root write landed, and what is on disk is not what was approved; or
/// * a root write was elevated, and hatch cannot say whether it happened.
///
/// A patch that does not apply is not on either list, and cannot be. A patch
/// is applied when the request is prepared, before anybody is asked, and what
/// is approved and written is the bytes it produced; a file that changed
/// under a patch after that is a file that changed, and is refused as drift.
/// A patch that does not apply at preparation refuses the whole request
/// before there is a window, which is not an operation failing but a request
/// never becoming one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Done,
    Failed(Failure),
}

/// The two kinds of failure, told apart by what they leave behind.
///
/// This is the distinction the stop policy turns on, and the reason the
/// policy is not the whole story.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// hatch can say what state the operation left: nothing happened — a
    /// write refused for drift, a password dialog dismissed, a command that
    /// could not start — or a command ran to its end and said how it went,
    /// with a status or a crash.
    ///
    /// Whether the run carries on past one of these is the agent's choice,
    /// [`BatchParams::stop_on_failure`], because only the agent knows whether
    /// the status was a failure or an answer.
    Settled,
    /// The operation was cut short, or hatch cannot tell what it did: a
    /// command the person killed, a command hatch ended at the execution
    /// deadline, an elevation whose result hatch could not read, a root write
    /// that may have left its file neither version, a write that landed as
    /// something other than what was approved.
    ///
    /// Nothing runs after one of these, whatever the agent chose. Carrying on
    /// would run approved operations against a state that is not only
    /// unpictured by the person who approved them but unknown to hatch
    /// itself, and a Kill in particular is a person intervening — running the
    /// next operation past it would overrule them.
    Unsettled,
}

impl Step {
    /// Whether nothing more should run after this.
    ///
    /// A failure that left an unknown state ends the run under either policy;
    /// one that left a known state ends it only when the agent asked for that.
    fn ends_the_run(&self, stop_on_failure: bool) -> bool {
        match self.status {
            Status::Done => false,
            Status::Failed(Failure::Settled) => stop_on_failure,
            Status::Failed(Failure::Unsettled) => true,
        }
    }
}

/// What became of one operation of an approved request, for the report.
enum Reached {
    /// It was attempted, and this is how that went.
    Ran { label: String, status: Status, result: CallToolResult },
    /// The run ended before it got there.
    NotAttempted { label: String },
}

/// How an operation is named in a report of several: its kind, and for a
/// write the file, because that is what an agent sorting out which of three
/// writes failed needs to see first.
fn label_of(detail: &LogDetail) -> String {
    match detail {
        LogDetail::RunCommand(_) => "a command".to_string(),
        LogDetail::SwapFile(swap) => format!("a write to {}", swap.path),
    }
}

/// The text of a result, whichever blocks it was made of.
fn text_of(result: &CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|text| text.text.as_str()))
        .collect()
}

/// What the agent reads about an approved request, once every operation has
/// run, failed or been passed over.
///
/// # One operation
///
/// Exactly what that operation said, unchanged. With one operation, how the
/// operation ended and how the request ended are the same fact, and a header
/// announcing "operation 1 of 1: failed" above an exit status would say it
/// twice — and would change the answer every existing `run_command` caller
/// already knows how to read, for no information at all.
///
/// # Several
///
/// A sentence naming the policy, then every operation in order under a
/// heading that says what became of it: `done`, `failed` or `not attempted`,
/// and for the last, why. Every operation is reported, including the ones
/// that never ran, because an agent that is told about two of three
/// operations will assume something about the third.
///
/// # `isError`
///
/// Set when any part of the approved request was not carried out: an
/// operation whose own report is an error, or an operation never attempted.
/// A command that ran to a non-zero exit is not one of those — its report is
/// its answer, as it has always been for `run_command` — so a batch whose
/// last command exits 1 is `failed` in its heading and not an error, and a
/// batch that stopped before its last operation is an error whatever the
/// operation that stopped it said.
fn report(mut reached: Vec<Reached>, stop_on_failure: bool) -> CallToolResult {
    if reached.len() == 1
        && matches!(reached[0], Reached::Ran { .. })
        && let Some(Reached::Ran { result, .. }) = reached.pop()
    {
        return result;
    }

    let count = reached.len();
    let mut text = format!(
        "{count} operations, carried out in the order given; this batch was to {}.\n",
        match stop_on_failure {
            true => "stop at the first operation that failed",
            false => "carry on past any operation that failed",
        }
    );
    let mut is_error = false;
    // The last operation that ran, and how. Everything after the one that
    // ended the run is `NotAttempted`, so when one of those is reached this
    // is the operation that ended it.
    let mut last_ran: Option<(usize, Status)> = None;
    for (index, entry) in reached.into_iter().enumerate() {
        let position = index + 1;
        match entry {
            Reached::Ran { label, status, result } => {
                is_error |= result.is_error == Some(true);
                last_ran = Some((position, status));
                let word = match status {
                    Status::Done => "done",
                    Status::Failed(_) => "failed",
                };
                text.push_str(&format!(
                    "\noperation {position} of {count}, {label}: {word}\n{}\n",
                    text_of(&result).trim_end()
                ));
            }
            Reached::NotAttempted { label } => {
                is_error = true;
                let why = match last_ran {
                    Some((at, Status::Failed(Failure::Unsettled))) => format!(
                        "operation {at} was cut short or left a state hatch cannot account for, \
                         and nothing runs after that whichever way the batch was set"
                    ),
                    Some((at, _)) => format!(
                        "operation {at} failed and this batch was set to stop at the first failure"
                    ),
                    // Not a state the loop can produce -- the first operation
                    // is always attempted -- and said plainly rather than
                    // dressed up as one of the two above if it ever is.
                    None => "the run ended before any operation started".to_string(),
                };
                text.push_str(&format!(
                    "\noperation {position} of {count}, {label}: not attempted, because {why}. \
                     It did not run.\n"
                ));
            }
        }
    }
    match is_error {
        true => CallToolResult::error(vec![ContentBlock::text(text)]),
        false => CallToolResult::success(vec![ContentBlock::text(text)]),
    }
}

/// What becomes of the window once the operation it authorised is over.
///
/// Two arms rather than a `bool` because the difference is not a flag on one
/// behaviour: one of them waits for the window and ends it, and the other
/// stops owning it entirely. The step that reads this is the last thing the
/// request does, so the name is what says which of the two happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Windup {
    /// End it. The window closes itself on the outcome frame; the daemon
    /// gives it [`FINAL_FRAME_GRACE`] to do so and then kills and reaps it.
    Close,
    /// Let it go. The window is staying to show what happened — the output
    /// of a run its reader asked to watch, or an ending that is news — so
    /// the request stops waiting for it and stops ending it: see
    /// [`crate::prompter::PromptSession::detach`] and `tell_the_window`.
    Detach,
}

/// What the log keeps about the window a request became.
///
/// Out-parameters of [`Daemon::decide`] rather than fields on `Outcome`, and
/// that is the point of them: each is learnt in one place half way through
/// `decide`, and every one of the eight ways out of that function after it
/// would otherwise have to remember to carry it. Written where each is
/// learnt and read by [`Daemon::serve`], no exit path is involved at all.
#[derive(Default)]
struct Shown {
    /// The window's number, drawn when the request leaves the queue. A
    /// request refused before the queue never opens a window, never draws a
    /// number, and leaves this `None`.
    number: Option<u64>,
    /// How long the window was on screen, known at the one moment it stops
    /// being on screen.
    window_ms: Option<u64>,
    /// The earlier window that showed this same call, when the client sent
    /// it again. Known with the number.
    same_call_as: Option<u64>,
}

/// Which of the four things happened while the window was open.
enum Ending {
    Decided(Result<Verdict, crate::prompter::PromptGone>),
    Expired,
    Cancelled,
    HungUp,
}

impl Ending {
    /// How this ending reads to a later window for the same call.
    fn earlier(&self) -> EarlierEnd {
        match self {
            Ending::Decided(Ok(Verdict::Approve { .. })) => EarlierEnd::Approved,
            Ending::Decided(Ok(_)) => EarlierEnd::Declined,
            Ending::Decided(Err(_)) | Ending::Expired | Ending::Cancelled | Ending::HungUp => {
                EarlierEnd::Undecided
            }
        }
    }
}

// ---- step 1: validate and render, before anybody is interrupted ------------

/// What the agent is told when it asks for something this build cannot do.
///
/// Worded as a limit and not as a decision, for the same reason the size caps
/// are: an agent that reads this as a person saying no will report a denial
/// that never happened.
fn not_yet(what: &str, instead: &str) -> String {
    format!(
        "hatch cannot {what} yet: this build does not carry that path. Nothing was rendered, \
         nobody was asked and nothing ran — this is a missing feature, not a decision by the \
         user. {instead}"
    )
}

/// What the agent is told when hatch refuses a request outright.
fn refusal_text(reason: &str) -> String {
    format!(
        "hatch refused this before showing it to anyone: {reason}. Nothing was rendered, nobody \
         was asked and nothing ran — this is hatch's own rule, not a decision by the user."
    )
}

impl Daemon {
    /// Validate and render every operation of one request, or refuse it.
    ///
    /// Every refusal that can be known without asking a person is known here:
    /// an unsupported request, a working directory that is not one, a path
    /// hatch protects, a symlink, a missing parent, a patch that does not
    /// apply, content nothing can draw a diff of. All of them return an
    /// outcome carrying [`LogVerdict::Refused`], and all of them return it
    /// before the queue is touched.
    ///
    /// One refused operation refuses the request. A person cannot be asked to
    /// approve a sequence with a hole in it, and approving the operations
    /// around the hole would run a script nobody wrote. Every operation is
    /// still prepared, though, and every refusal among them is reported at
    /// once: an agent told about the first of two problems finds the second
    /// on its next call, and each call is an interruption.
    ///
    /// Every operation is prepared against the machine as it is *now*, before
    /// any of them has run. That is what the window shows and what each write
    /// is re-checked against, so a later operation cannot lean on an earlier
    /// one having happened: a write into a directory a command before it
    /// creates is refused here for its missing parent, and a write to a file a
    /// command before it changes fails at the moment of writing, as drift.
    fn prepare(&self, operations: Vec<Operation>) -> Prepared {
        let count = operations.len();
        let mut jobs = Vec::with_capacity(count);
        let mut details = Vec::with_capacity(count);
        let mut refusals = Vec::new();
        for (index, operation) in operations.into_iter().enumerate() {
            let prepared = match operation {
                Operation::Command { command, interpreter, cwd, interactive, root } => {
                    self.prepare_run(command, interpreter, cwd, interactive, root)
                }
                Operation::Write { path, source, root } => self.prepare_swap(path, source, root),
            };
            match prepared {
                Rendered::Ready(job) => {
                    details.push(job.detail.clone());
                    jobs.push(*job);
                }
                Rendered::Refused(Refusal { detail, message }) => {
                    details.push(detail);
                    refusals.push((index + 1, message));
                }
            }
        }
        if refusals.is_empty() {
            return Prepared::Ready(jobs);
        }
        // One operation's refusal reads exactly as it always has. Several say
        // which operation each belongs to, since the sentences alone name a
        // path or a directory and not a place in the list.
        let message = match (count, refusals.as_slice()) {
            (1, [(_, message)]) => message.clone(),
            _ => refusals
                .iter()
                .map(|(position, message)| format!("operation {position} of {count}: {message}"))
                .collect::<Vec<_>>()
                .join("\n\n"),
        };
        Prepared::Refused(Outcome::refusing(LogVerdict::Refused, None, details, message))
    }

    /// Validate and render one command, or refuse it.
    fn prepare_run(
        &self,
        command: String,
        interpreter: Interpreter,
        given_cwd: Option<String>,
        interactive: bool,
        root: bool,
    ) -> Rendered {
        let env = build_child_env(&self.config);
        // `$HOME` as the child will see it, not as the daemon sees it: the
        // window states the directory, and a directory taken from a different
        // environment than the one the command runs in would be a stated fact
        // that is not true.
        let cwd = match &given_cwd {
            Some(given) => PathBuf::from(given),
            None => PathBuf::from(env.get("HOME").map_or("/", String::as_str)),
        };
        let detail = |cwd: &Path| {
            LogDetail::RunCommand(RunDetail {
                command: command.clone(),
                root,
                cwd: cwd.display().to_string(),
                // Settled by the verdict, not by the call: see `RunDetail`.
                interactive: None,
                exit_code: None,
                duration_ms: None,
                killed_by_user: None,
                timed_out: None,
                prompt: None,
                review: None,
            })
        };
        let refuse = |message: String| Rendered::Refused(Refusal { detail: detail(&cwd), message });

        // Absolute, because a relative directory is resolved against hatch's
        // own working directory, which is not the one the request was written
        // against and is not the one the window would be describing.
        if !cwd.is_absolute() {
            return refuse(refusal_text(&format!(
                "the working directory {} is not absolute",
                cwd.display()
            )));
        }
        // Checked here rather than inside `exec::run`, so a directory that
        // does not exist costs the user no attention at all.
        match std::fs::metadata(&cwd) {
            Ok(md) if md.is_dir() => {}
            Ok(_) => {
                return refuse(refusal_text(&format!(
                    "the working directory {} is not a directory",
                    cwd.display()
                )));
            }
            Err(error) => {
                return refuse(refusal_text(&format!(
                    "the working directory {} cannot be used: {error}",
                    cwd.display()
                )));
            }
        }

        // Whether this machine can give a command a terminal at all, asked
        // once and used twice: to refuse a request that asked for one there
        // is none of, and to tell the window why its control is dead.
        //
        // Against the child's environment, which is the one the terminal is
        // spawned with -- see `exec::interactive::run`, which is handed this
        // same `env`.
        let no_terminal = exec::interactive::unavailable(&self.config.terminal, &env);
        // A request that asked for a terminal cannot be answered without one,
        // and the failure it would otherwise reach is the worst shape this
        // path has: a command that needs a terminal and is denied one does
        // not fail, it hangs, with nowhere for the person to type. Refused
        // here for the reason a root request on a machine that cannot elevate
        // is refused here -- it is a fact about the machine, not a decision
        // anybody made, and nobody should be asked about it.
        if interactive && let Some(reason) = &no_terminal {
            return refuse(refusal_text(&reason.clause()));
        }

        // Everything below is decided twice, once for each path, and the two
        // halves have to agree on three things: the argv that runs, the
        // environment it runs with, and the line the window draws. They are
        // built together here so that they cannot be made to disagree.
        //
        // For an elevated request the environment splits in two. `run0` is
        // spawned with a forced locale so that hatch can read its
        // diagnostics; the command receives the constructed environment plus
        // hatch's pager defaults, passed explicitly as `--setenv`. The window
        // resolves variables against the *command's* environment, because
        // that is the one the command will actually have — resolving against
        // the spawner's would put a value on screen that the command never
        // sees. See `crate::exec::elevate::Run0::spawner_env`.
        let (argv, spawn_env, line, roster_line, break_at, script_at, caveat) = if root {
            let elevated = match self.elevation.argv_with(&interpreter, &command, &env) {
                Ok(elevated) => elevated,
                // Nothing was rendered and nobody was asked: this build
                // cannot elevate here at all, which is a fact about the
                // machine rather than a decision anybody made.
                Err(unavailable) => return refuse(refusal_text(&unavailable.to_string())),
            };
            (
                elevated.as_slice().to_vec(),
                self.elevation.spawner_env(&env),
                // The whole line, `run0` and every `--setenv` included. The
                // reader is approving a root command, and the parts of a root
                // command line somebody would most want folded away are the
                // parts that decide what it does.
                elevated.display_line(),
                // ...and the same argv with every argument quoted, for the
                // roster: a list of what will run has to see the program
                // under the wrapper as the one word it is to `execve`, not
                // as the shell it may happen to look like. See
                // `ElevatedArgv::quoted_line`.
                elevated.quoted_line(),
                // ...and a break where the approved command begins, so the
                // reader does not have to walk the whole wrapper to reach
                // the part they were asked about. Layout only: the line is
                // the same line. See `ElevatedArgv::inner_at`.
                elevated.inner_at(),
                // ...and which of that line is the program the reader came
                // to read. It is drawn there as itself, unquoted, so this is
                // what marks it out as one argument. See
                // `ElevatedArgv::script_at` and `exec::invocation_line`.
                elevated.script_at(),
                self.elevation.caveat(),
            )
        } else {
            // A direct argv, never a string handed to another shell: the
            // rendering below is a rendering *of these three arguments*.
            let argv = interpreter.argv(&command);
            match interpreter.language() {
                // The shell, which is what every request got before there was
                // anything to name: the line is the command the agent wrote
                // and nothing else, because `bash -c` is the documented
                // default and drawing it would put six characters of hatch's
                // own in front of every command on every window.
                Language::Shell => {
                    let quoted = command.clone();
                    (argv, env.clone(), command.clone(), quoted, None, None, None)
                }
                // Anything else is drawn as the invocation it is. A reader
                // shown twenty lines of Python with no sign of what will read
                // them has been told the least useful true thing about the
                // request -- and the one fact that decides what those lines
                // do is the program named in front of them.
                _ => {
                    let (line, at) = invocation_line(&argv);
                    let quoted = shell_line(&argv);
                    (argv, env.clone(), line, quoted, None, at, None)
                }
            }
        };
        let render_env = match root {
            true => self.elevation.child_env(&env),
            false => env.clone(),
        };

        // Whether the program is read again as shell, and whether the
        // rendering can carry a claim about it at all, are both the
        // renderer's: see `render_command_naming`.
        let (spans, program) = render_command_naming(
            &line,
            &render_env,
            break_at,
            script_at.map(|at| Snippet::declared(at, interpreter.language())),
        );
        // The roster is built from the same *argv* the spans are, which is
        // what keeps the list above the panes and the text in them from
        // describing two different requests. It is not the same string: the
        // drawn line has the program in it unquoted, and a list of what will
        // run has to read that program as the one word it is to `execve`
        // rather than as the shell it may happen to look like. `roster` reads
        // a shell line, so it gets the fully quoted rendering of the very
        // same argv. For every request that names no interpreter the two
        // strings are identical.
        //
        // Against the same `render_env`, because the whole claim it makes is
        // about the environment the command receives. It touches the
        // filesystem, which is why it is here and not in the window: the
        // child `PATH` is this process's config.
        let runs = roster(&roster_line, &render_env, &cwd);
        // The files it names, on the roster's terms and for its reasons:
        // the same line, the same environment, the same directory.
        let files = named_files(&roster_line, &render_env, &cwd);
        // Danger markers are display-only and land with the marker heuristics;
        // an empty list has never been a claim that a command is safe.
        let payload =
            Payload::command(&spans, Vec::new(), cwd.clone(), root, interactive)
                .with_caveat(caveat)
                .with_program(program)
                .with_runs(runs)
                .with_files(files)
                .with_no_terminal(no_terminal.as_ref().map(NoTerminal::sentence));
        Rendered::Ready(Box::new(Job {
            detail: detail(&cwd),
            payload,
            work: Work::Run(RunPlan {
                argv,
                env: spawn_env,
                cwd,
                elevated: root,
                asked_for_a_terminal: interactive,
            }),
        }))
    }

    /// Turn one file write into the bytes it proposes, the plan for where
    /// they land and the diff a person will read — or refuse it.
    ///
    /// # Where a patch stops being a patch
    ///
    /// Here, and that placement is the whole of what makes the second form
    /// safe. A patch is applied against the bytes on disk *now*, before
    /// anybody is asked anything, and what comes out is an ordinary
    /// `Vec<u8>`. Everything below this point — the plan, the rows, the work
    /// an approval authorises, the hash the write is re-checked against —
    /// cannot tell the two forms apart, because by then there is nothing to
    /// tell apart. What a person approves is bytes, never an instruction for
    /// producing bytes; see [`crate::patch`].
    fn prepare_swap(&self, spelling: String, source: SwapSource, root: bool) -> Rendered {
        let path = PathBuf::from(&spelling);
        let form = source.form();
        let detail = |hash_before: Option<String>| {
            LogDetail::SwapFile(SwapDetail {
                path: spelling.clone(),
                root,
                form,
                hash_before,
                hash_after: None,
                mode: None,
                owner: None,
                bytes: None,
            })
        };
        let refuse = |message: String| Rendered::Refused(Refusal { detail: detail(None), message });

        // Before the denylist and before the filesystem, because it is the
        // one refusal here that is about the machine rather than about the
        // request: a build with no way to elevate cannot honour this whatever
        // the path turns out to be, and finding that out after the user has
        // read a diff spends their attention on a write that was never going
        // to happen.
        if root && let Err(unavailable) = self.elevation.available(&build_child_env(&self.config)) {
            return refuse(refusal_text(&unavailable.to_string()));
        }
        if let Err(refusal) = swap::validate(&path, &self.denylist) {
            return refuse(refusal_text(&refusal.to_string()));
        }

        // The file as it stands, read once and used twice: it is what a patch
        // is applied to, and it is the left-hand side of the diff on screen.
        // Reading it a second time for the second job would let those two be
        // different files, and the person would then approve a diff whose left
        // side is not what the right side was made from.
        //
        // Absence is not an error here. `validate` has already refused
        // everything that is *wrong* about the path; what is left is a file
        // that exists and a file that does not, and a create is an ordinary
        // request with nothing on the left.
        let on_disk = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Vec::new()
            }
            Err(error) => {
                return refuse(refusal_text(&format!(
                    "{} cannot be read: {error}",
                    path.display()
                )));
            }
        };

        let content = match source {
            SwapSource::Content(text) => text.into_bytes(),
            SwapSource::Patch(text) => match crate::patch::apply(&on_disk, &text, MAX_PATCH_BYTES) {
                Ok(bytes) => bytes,
                Err(error) => return refuse(refusal_text(&error.to_string())),
            },
        };

        let plan = match swap::plan(&path, &content, root) {
            Ok(plan) => plan,
            Err(error) => return refuse(refusal_text(&format!("{error:#}"))),
        };
        // The plan and not the read decides whether there is a file to diff
        // against, because the plan is the stat the write is checked against:
        // a create is drawn against nothing, whatever a read that raced it
        // happened to turn up.
        let before = match plan.kind {
            PlanKind::Create => Vec::new(),
            PlanKind::Replace => on_disk,
        };

        let rows = match diff_files(&before, &content, self.config.output_cap_bytes) {
            FileDiff::Rows(rows) => rows,
            // Binary or oversized: there is no diff to draw, and the window's
            // wire format has no way yet to say "here is a summary instead of
            // a comparison". Drawing an empty diff would tell the reader
            // nothing changes, which is the one thing it must never say, so
            // the request is refused until the summary form exists.
            FileDiff::Unrenderable { .. } => {
                return Rendered::Refused(Refusal {
                    detail: detail(plan.hash_before.clone()),
                    message: not_yet(
                        "show a diff of this file",
                        "One side of it is binary or larger than the display cap, and hatch will \
                         not ask anyone to approve a change it cannot draw. Send a smaller, \
                         textual replacement.",
                    ),
                });
            }
        };

        Rendered::Ready(Box::new(Job {
            detail: detail(plan.hash_before.clone()),
            payload: Payload::swap(path.clone(), plan.clone(), &rows),
            work: Work::Swap { path, content, plan, root },
        }))
    }
}

// ---- step 5: what an approval authorises -----------------------------------

impl Daemon {
    /// Run an approved command to completion and describe what happened.
    ///
    /// The second half of the answer is what to do with the window, which only
    /// this function knows: it is the one that sent the outcome frame, and
    /// whether the window has a reason to stay depends on whether that frame
    /// was sent at all and on whether anybody asked to watch.
    async fn run_it(
        &self,
        run: &RunPlan,
        asked: Asked,
        session: &mut PromptSession,
        caller: &Caller,
        progress: &Progress,
        detail: &mut LogDetail,
    ) -> Step {
        let Asked { stream, terminal, closing, review } = asked;
        let RunPlan { argv, env, cwd, elevated, asked_for_a_terminal } = run;
        let elevated = *elevated;
        // Either half is enough. The window is built so that a request which
        // asked for a terminal comes back having been given one, and this is
        // the daemon declining to depend on that: a command that needs a
        // terminal and is denied one hangs, so the floor is enforced where the
        // run is decided rather than only where it is drawn.
        let terminal = terminal || *asked_for_a_terminal;
        // Streaming and a terminal are exclusive — the terminal is the stream
        // — and so are streaming and a window that is closing itself, which
        // has nowhere to put a live view. The window clears the box in both
        // cases; recomputed here for the same reason the line above is, and
        // because what it decides is whether a forwarding task is wired to a
        // reader that is already gone.
        let stream = stream && !terminal && !closing;
        // The live view is a display preference and nothing else: execution is
        // identical either way, so the only difference is whether a sink is
        // wired at all.
        let (chunks, pump) = if stream {
            let (tx, rx) = mpsc::channel(OUTPUT_QUEUE);
            // A task of its own. The task awaiting `run` must not be the one
            // forwarding output, or a window that stops reading stalls the
            // command it is watching.
            (Some(tx), Some(tokio::spawn(pump_output(rx, session.outbox()))))
        } else {
            (None, None)
        };

        // Immediately before the spawn, because that is when the dialog
        // appears and there is nothing between the two. The window has its
        // verdict and has shrunk to a running indicator; without this it
        // would say the operation is running while a password dialog it
        // cannot see sits on top of it, unexplained.
        if elevated {
            session.outbox().elevating().await;
        }

        let started = std::time::Instant::now();
        let ran = match terminal {
            // No deadline, and that is the point of the branch rather than an
            // oversight in it. The execution timeout is a runaway-process
            // guard, and in a terminal the guard is the person sitting in
            // front of it: applying the deadline would end their session
            // mid-keystroke, in the middle of an editor or halfway through a
            // package upgrade's confirmation. The Kill button is still there
            // and still reaches the whole tree — see
            // `crate::exec::interactive`.
            true => {
                exec::interactive::run(
                    argv,
                    env,
                    cwd,
                    exec::interactive::TerminalOpts {
                        terminal: &self.config.terminal,
                        parent: &self.stage_dir,
                        cancel: session.kill_requested(),
                        cap_bytes: self.config.output_cap_bytes,
                    },
                )
                .await
            }
            false => {
                exec::run(
                    argv,
                    env,
                    cwd,
                    RunOpts {
                        timeout: Some(Duration::from_secs(self.config.exec_timeout_secs)),
                        cancel: session.kill_requested(),
                        cap_bytes: self.config.output_cap_bytes,
                        chunks,
                    },
                )
                .await
            }
        };
        let elapsed = started.elapsed();
        if let Some(pump) = pump {
            let _ = pump.await;
        }

        let output = match ran {
            Ok(output) => output,
            // Nothing was executed. The user approved and hatch could not
            // carry it out, which is neither an approval that happened nor a
            // decision anybody made, so the agent is told plainly and may
            // retry without wondering what already ran.
            Err(error) => {
                // Not "exited" and not "was signalled": both would be a
                // plausible-looking lie about a command that never started.
                // The window is told what the agent is told.
                let windup = tell_the_window(
                    session,
                    protocol::Outcome::Failed {
                        message: format!("hatch could not start it, so nothing ran: {error}"),
                    },
                    stream,
                )
                .await;
                return Step {
                    // The elevation program failing to start is an elevation
                    // failure and nothing else: nothing was elevated, so
                    // nothing ran, and the log has a verdict that says so.
                    verdict: match elevated {
                        true => LogVerdict::ElevationFailed,
                        false => LogVerdict::Approve,
                    },
                    result: CallToolResult::error(vec![ContentBlock::text(format!(
                        "the user approved this, but hatch could not start it, so nothing ran: \
                         {error}"
                    ))]),
                    windup,
                    // A failure that left nothing behind: nothing started.
                    status: Status::Failed(Failure::Settled),
                };
            }
        };

        // What the run means. For an unelevated command that is the exit
        // status and nothing else; for an elevated one the status may not be
        // the command's at all, so it is read through the elevation that
        // produced it. `None` here is "no interpretation needed", not "it
        // worked".
        let root = elevated.then(|| self.read_root(&output, env));
        // The exit code, only when it is the command's. An elevated run that
        // was refused ends with a status too — the same 1 a failing command
        // produces — and reading that number as the command's would put a
        // command's result on a command that never ran.
        let exit = match &root {
            Some(RootOutcome::Ran { exit }) => *exit,
            Some(_) => None,
            None => output.exit_code,
        };

        if let LogDetail::RunCommand(run) = detail {
            run.exit_code = exit;
            run.duration_ms = Some(u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX));
            run.killed_by_user = Some(output.killed_by_user);
            run.timed_out = Some(output.timed_out);
            run.interactive = Some(terminal);
        }
        // Where the window was while it ran, settled now and not after a
        // review: a window that closes itself on answering one has done what
        // it was asked, and read afterwards it would be filed as a death.
        note_prompt_death(session, closing, detail);

        // Which of the endings carries the command's output to the agent.
        // Only those can be reviewed, and every one of them is: a review
        // that covered the ordinary ending and not the unclear elevation
        // would send a root command's output past the person who asked to
        // read it on exactly the run they would most want to.
        let carries_output = match &root {
            None | Some(RootOutcome::Ran { .. } | RootOutcome::Unclear { .. }) => true,
            Some(RootOutcome::Denied | RootOutcome::Failed { .. }) => false,
        };
        let (verdict, frame, status) = match &root {
            // Unelevated, or elevated and the command demonstrably ran: the
            // status is the command's and is reported as it always was.
            None | Some(RootOutcome::Ran { .. }) => {
                (LogVerdict::Approve, finished_frame(&output), run_status(&output, exit))
            }
            Some(outcome) => {
                let (verdict, _, frame) = elevation_ending(outcome);
                (verdict, Some(frame), elevation_status(outcome))
            }
        };

        // Held back, when the reader asked. The window is told the ending
        // here as well, after the output it is about, because the frame it
        // decides on has to find the question already there.
        //
        // Asked as the run ends, not as it was approved: the reader can tick
        // or untick the box while it runs, and this is where that is read,
        // once. See `PromptMsg::ReviewWanted`.
        let review = session.review_wanted(review);
        let (reviewed, windup) = match review && carries_output {
            true => {
                progress.enter(Phase::Reviewing);
                let reviewed = self.held_for_review(session, caller, &output, frame).await;
                if let LogDetail::RunCommand(run) = detail {
                    run.review = Some(reviewed.log_end());
                }
                // Always ended, never handed over. The window either
                // answered, in which case it closed itself on the frame it
                // sent, or it did not, in which case the question it is
                // showing is over and nobody may answer it any more.
                (Some(reviewed), Windup::Close)
            }
            false => {
                // See `tell_the_window` for which windows stay. A run with no
                // frame to send is one the window was never told had ended,
                // and it is closed.
                let windup = match frame {
                    Some(frame) => tell_the_window(session, frame, stream).await,
                    None => Windup::Close,
                };
                (None, windup)
            }
        };

        let result = match root {
            None | Some(RootOutcome::Ran { .. }) => CallToolResult::success(vec![
                ContentBlock::text(describe_run(&output, elapsed, reviewed.as_ref())),
            ]),
            Some(outcome) => {
                let (_, message, _) = elevation_ending(&outcome);
                // What goes with the message depends on what the outcome
                // claims, and the difference is the whole point of the three
                // being separate.
                //
                // `Denied` and `Failed` say **nothing ran**. There is no
                // exit code, no stdout and no stderr belonging to a command
                // that never started, and printing `describe_run`'s "exit
                // code: 1 / stdout: (empty)" underneath them would hand the
                // agent the one number this module exists to keep it away
                // from — the status a refusal and a failing command share.
                // Only the elevation program's own first line goes with it.
                //
                // `Unclear` says hatch does not know, and there the captured
                // output is the evidence: it is what anybody deciding whether
                // the command ran would look at, and withholding it would
                // leave the question unanswerable as well as unanswered —
                // unless the reader asked to review it, when it is what they
                // released and no more.
                let text = match &outcome {
                    RootOutcome::Unclear { .. } => format!(
                        "{message}\n\n{}",
                        describe_run(&output, elapsed, reviewed.as_ref())
                    ),
                    _ => match first_line(diagnostics(&output)) {
                        "" => message,
                        line => format!("{message}\n\n{line}"),
                    },
                };
                CallToolResult::error(vec![ContentBlock::text(text)])
            }
        };
        // On every arm above, including the elevation failures: a person who
        // read the output and wrote something about it said it about this
        // operation, whatever hatch made of how it ended.
        let result = with_review_note(result, reviewed.as_ref());
        Step { verdict, result, windup, status }
    }

    /// Put a finished run's output in front of the reader who asked to see
    /// it, and wait for what they let the agent have.
    ///
    /// # Everything that is not an answer withholds
    ///
    /// The deadline, a window that goes, a call that is abandoned, a window
    /// that could not be told: in each of them nobody decided what may reach
    /// the agent, and the reader's standing instruction is the tick they gave
    /// before any of it — *show me first*. Sending the output anyway when they
    /// stop answering would override that choice in exactly the case it
    /// exists for: the person who ticked it because of what might be in there
    /// and then got called away. So the agent is told the command ran, and
    /// none of its output.
    ///
    /// The deadline is the daemon's, like the approval's, and the window only
    /// draws it. See [`Config::review_timeout_secs`] for how long it is.
    async fn held_for_review(
        &self,
        session: &mut PromptSession,
        caller: &Caller,
        output: &Output,
        frame: Option<protocol::Outcome>,
    ) -> Reviewed {
        // A run the window cannot be told the end of is a run it cannot ask
        // about either; see `finished_frame` for why that arm is not reached.
        let Some(frame) = frame else {
            return Reviewed::unanswered(Withheld::Unasked);
        };
        let wait = Duration::from_secs(self.config.review_timeout_secs());
        let expires_at = tokio::time::Instant::now() + wait;
        let captured = captured_output(output);
        let review = protocol::Review {
            deadline: Utc::now() + chrono::Duration::seconds(wait.as_secs() as i64),
            output: captured.clone(),
        };
        let outbox = session.outbox();
        if !(outbox.review(review).await && outbox.finished(frame).await) {
            return Reviewed::unanswered(Withheld::Unasked);
        }

        let answer = tokio::select! {
            // Biased, and the answer first, for the reason the verdict is: an
            // answer in the same instant as the deadline is an answer.
            biased;
            answer = session.release() => answer,
            () = caller.cancelled.cancelled() => return Reviewed::unanswered(Withheld::CallGone),
            () = caller.hung_up() => return Reviewed::unanswered(Withheld::CallGone),
            () = tokio::time::sleep_until(expires_at) => {
                return Reviewed::unanswered(Withheld::NotInTime { secs: wait.as_secs() });
            }
        };
        match answer {
            Err(_gone) => Reviewed::unanswered(Withheld::WindowGone),
            Ok(Release::Withhold { note }) => Reviewed::Withheld(Withheld::ByUser, note),
            Ok(Release::Send { output: released, kept, note }) => {
                Reviewed::of(&captured, released, &kept, note)
            }
        }
    }

    /// What an elevated run that has finished actually means.
    ///
    /// A wrapper around [`Elevation::classify`] holding the one thing that
    /// function cannot see: whether hatch ended the run itself.
    ///
    /// `classify` is a pure function of how the process ended, and a process
    /// hatch killed ended with a signal and an empty standard error — which
    /// reads exactly like a command that ran and was killed. On this path it
    /// is not: the password dialog lives inside `run0`'s lifetime, so a run
    /// killed at the execution deadline may be a command hatch stopped, or
    /// may be a dialog nobody ever answered with nothing behind it at all.
    /// hatch has no way to tell those apart — nothing reports that a password
    /// was typed — so it says so, and the captured output is returned
    /// alongside for whoever can tell.
    ///
    /// This is deliberately not [`RootOutcome::Denied`]. A dialog nobody
    /// answered is not a person refusing: the agent must be able to
    /// distinguish an absent user from a refusing one here for the same
    /// reason the approval timeout is distinct from a denial.
    ///
    /// One thing this does not know and nothing in hatch currently does:
    /// `run0` runs the command as a transient systemd unit rather than as a
    /// child in its own process group, so hatch's kill may end the client
    /// that was watching and leave the unit running. That is one more reason
    /// the answer here is "unclear" rather than "killed", and it wants
    /// measuring.
    fn read_root(&self, output: &Output, spawned_with: &Env) -> RootOutcome {
        if output.timed_out || output.killed_by_user {
            let how = match output.timed_out {
                true => format!(
                    "hatch ended it at the {}s execution deadline",
                    self.config.exec_timeout_secs
                ),
                false => "the user pressed Kill".to_string(),
            };
            return RootOutcome::Unclear {
                exit: output.exit_code,
                message: format!(
                    "{how}, and the password dialog sits inside the elevated run, so hatch \
                     cannot tell a command it stopped from a dialog nobody answered"
                ),
            };
        }
        self.elevation.classify(output.exit_code, diagnostics(output), spawned_with)
    }

    /// Apply an approved file replacement and describe what happened.
    async fn swap_it(
        &self,
        path: &Path,
        content: &[u8],
        plan: &SwapPlan,
        root: bool,
        session: &PromptSession,
        detail: &mut LogDetail,
    ) -> Step {
        if root {
            return self.swap_as_root(path, content, plan, session, detail).await;
        }
        // Re-validated and re-hashed inside `apply`, which is what makes every
        // error here a guarantee that the file on disk was not touched.
        let applied = swap::apply(path, content, plan, &self.denylist);
        let landed = applied.is_ok();

        if landed {
            record_landing(detail, content, plan);
        }

        // The same fact the tool result states, in the window's words. A write
        // has no process and so no exit code of its own, and the reason it
        // did not happen is the one sentence a person who approved it can act
        // on.
        let frame = match &applied {
            Ok(()) => protocol::Outcome::Written,
            Err(error) => protocol::Outcome::Failed { message: error.to_string() },
        };
        // Nobody watches a write, so it stays only for news.
        let windup = tell_the_window(session, frame, false).await;

        let result = match applied {
            Ok(()) => CallToolResult::success(vec![ContentBlock::text(format!(
                "wrote {}: {} bytes, mode {:04o}, owner {}:{}",
                path.display(),
                content.len(),
                plan.landing_mode,
                plan.landing_owner,
                plan.landing_group,
            ))]),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(describe_apply(&error))]),
        };
        // A write says nothing and nobody can have asked to watch one, so its
        // window closes on a landing and stays for a refusal, which is the
        // only one of the two its reader did not already see.
        Step {
            verdict: LogVerdict::Approve,
            result,
            windup,
            // Every `ApplyError` guarantees the file was not touched, so a
            // refused write is a failure that left nothing behind.
            status: match landed {
                true => Status::Done,
                false => Status::Failed(Failure::Settled),
            },
        }
    }

    /// Apply an approved file replacement as root: stage the bytes, then let
    /// `install` land them.
    ///
    /// The shape is deliberately the same as the unelevated path's and the
    /// differences are all in one direction. The checks are the same checks
    /// in the same order — [`swap::stage_root`] runs them — and what changes
    /// is only who does the writing and how long the gap between the last
    /// check and the write is. See that function for where the residual
    /// window is and why it is wider here.
    async fn swap_as_root(
        &self,
        path: &Path,
        content: &[u8],
        plan: &SwapPlan,
        session: &PromptSession,
        detail: &mut LogDetail,
    ) -> Step {
        let env = build_child_env(&self.config);

        // Re-check, then stage. Nothing is written anywhere until both checks
        // have passed, so a refusal here leaves the target untouched and
        // leaves no approved bytes on disk either.
        let staged = match swap::stage_root(path, content, plan, &self.denylist, &self.stage_dir) {
            Ok(staged) => staged,
            Err(error) => {
                let windup = tell_the_window(
                    session,
                    protocol::Outcome::Failed { message: error.to_string() },
                    false,
                )
                .await;
                // The re-check refused before anything was staged or
                // elevated: the file is untouched, as with any refused write.
                return Step {
                    verdict: LogVerdict::Approve,
                    result: CallToolResult::error(vec![ContentBlock::text(describe_apply(&error))]),
                    windup,
                    status: Status::Failed(Failure::Settled),
                };
            }
        };
        // Destructured, not consumed: `staged.staged` is the drop guard that
        // removes the approved bytes, and it has to outlive the command that
        // reads them. Holding it in a binding until the end of this function
        // is what makes "removed on every exit path" true without a cleanup
        // call on each of them.
        let RootWrite { staged, argv } = staged;

        let elevated = match self.elevation.elevate(argv, &env) {
            Ok(elevated) => elevated,
            Err(unavailable) => {
                return self
                    .elevation_ended(session, &RootOutcome::from(unavailable), "")
                    .await;
            }
        };

        // After the re-check, not before it. A swap that is about to be
        // refused for drift asks for no password at all, and a window that
        // had already been told to expect one would be describing a dialog
        // that never appears.
        session.outbox().elevating().await;

        let ran = exec::run(
            elevated.as_slice(),
            // The spawner's environment, not the command's. `install` is not
            // the approved command — it is hatch's own way of landing bytes a
            // human approved — but `run0` is still the process whose
            // diagnostics decide what this outcome means, so it gets the
            // forced locale for the same reason a root `run_command` does.
            &self.elevation.spawner_env(&env),
            // `/` because every path in the argv is absolute and nothing here
            // resolves a relative one. The request named a file, not a
            // working directory, so there is none to honour.
            Path::new("/"),
            RunOpts {
                timeout: Some(Duration::from_secs(self.config.exec_timeout_secs)),
                cancel: session.kill_requested(),
                cap_bytes: self.config.output_cap_bytes,
                chunks: None,
            },
        )
        .await;

        let output = match ran {
            Ok(output) => output,
            Err(error) => {
                return self
                    .elevation_ended(
                        session,
                        &RootOutcome::Failed {
                            message: format!(
                                "hatch could not start {}, so nothing was written: {error}",
                                self.elevation.mechanism()
                            ),
                        },
                        "",
                    )
                    .await;
            }
        };

        // The staged bytes have been read by now if they were ever going to
        // be. Dropped here rather than at the end of the function so that the
        // approved content is gone before anything is reported about it.
        drop(staged);

        match self.read_root(&output, &self.elevation.spawner_env(&env)) {
            RootOutcome::Ran { exit: Some(0) } => {
                // `install` said it did the work. The unelevated path proves
                // the file is what the window described *before* writing, by
                // examining the descriptor it is about to rename; this path
                // cannot, because the writing was done under a privilege
                // hatch does not have. So it looks afterwards. That cannot
                // refuse anything, and it is not there to: it is there so
                // that hatch does not report "mode 0640, owner alice" for a
                // file that came out some other way.
                let landed = swap::landed_as_approved(path, plan);
                let described = format!(
                    "{}: {} bytes, mode {:04o}, owner {}:{}",
                    path.display(),
                    content.len(),
                    plan.landing_mode,
                    plan.landing_owner,
                    plan.landing_group,
                );
                if let swap::Landed::Different { found } = &landed {
                    // The bytes went somewhere, and not to a file matching
                    // what anybody approved. Reported as an error even though
                    // the write happened, because the agent's next move —
                    // and the user's — depends on knowing that the thing on
                    // disk is not the thing on the screen.
                    let windup = tell_the_window(
                        session,
                        protocol::Outcome::Failed {
                            message: format!(
                                "the write happened, but what is on disk is not what was \
                                 approved: {} is now {found}, and the window said {described}",
                                path.display(),
                            ),
                        },
                        false,
                    )
                    .await;
                    return Step {
                        verdict: LogVerdict::Approve,
                        result: CallToolResult::error(vec![ContentBlock::text(format!(
                            "the write happened, but what is on disk is not what was approved. \
                             The window said {described}, and {} is now {found}. Something \
                             changed the target between the check and the write, or the owner \
                             the window named resolved to a different one. Look at the file \
                             before doing anything else.",
                            path.display(),
                        ))]),
                        windup,
                        // Something landed, and it is not the thing on the
                        // screen: whatever runs next runs against a file
                        // nobody approved.
                        status: Status::Failed(Failure::Unsettled),
                    };
                }
                record_landing(detail, content, plan);
                let windup = tell_the_window(session, protocol::Outcome::Written, false).await;
                Step {
                    verdict: LogVerdict::Approve,
                    result: CallToolResult::success(vec![ContentBlock::text(format!(
                        "wrote {described} as root{}",
                        confirmation_note(&landed)
                    ))]),
                    windup,
                    status: Status::Done,
                }
            }
            // Elevation succeeded and `install` itself failed: a read-only
            // mount, an immutable attribute, an owner that does not resolve.
            // An ordinary failed write, reported as one — the user gave a
            // password and it was used, so this is not an elevation outcome.
            RootOutcome::Ran { exit } => {
                let how = match exit {
                    Some(code) => format!("exited {code}"),
                    None => "ended on a signal".to_string(),
                };
                let windup = tell_the_window(
                    session,
                    protocol::Outcome::Failed {
                        message: match first_line(&output.stderr) {
                            "" => format!(
                                "{} {how}; a root write is not a rename, so the file may be \
                                 left short",
                                self.elevation.mechanism(),
                            ),
                            line => format!(
                                "{} {how}: {line}; a root write is not a rename, so the file \
                                 may be left short",
                                self.elevation.mechanism(),
                            ),
                        },
                    },
                    false,
                )
                .await;
                Step {
                    verdict: LogVerdict::Approve,
                    result: CallToolResult::error(vec![ContentBlock::text(format!(
                        "the user approved this and the elevation succeeded, but the write \
                         failed: {} exited {}. {} Read the file before asking again — unlike \
                         an unelevated write, a root write is not a rename, so a write that \
                         failed part way through can leave the file short rather than \
                         untouched.",
                        self.elevation.mechanism(),
                        match exit {
                            Some(code) => code.to_string(),
                            None => "on a signal".to_string(),
                        },
                        first_line(&output.stderr),
                    ))]),
                    windup,
                    // `install` truncates rather than renaming, so a write
                    // that failed part way can leave the file neither version.
                    status: Status::Failed(Failure::Unsettled),
                }
            }
            outcome => {
                let note = root_write_note(&outcome, path, &output.stderr);
                self.elevation_ended(session, &outcome, &note).await
            }
        }
    }

    /// Tell the window, the log and the agent the same thing about an
    /// elevation that did not end in a command running.
    ///
    /// One function for all three so that they cannot disagree, which on this
    /// path is the failure worth designing against: a window that closes
    /// saying "nothing ran" over a log line saying `approve` is worse than
    /// either being wrong on its own.
    async fn elevation_ended(
        &self,
        session: &PromptSession,
        outcome: &RootOutcome,
        tail: &str,
    ) -> Step {
        let (verdict, message, frame) = elevation_ending(outcome);
        // Every one of these is news; see `tell_the_window`.
        let windup = tell_the_window(session, frame, false).await;
        let text = match tail.trim().is_empty() {
            true => message,
            false => format!("{message}\n\n{}", tail.trim()),
        };
        Step {
            verdict,
            result: CallToolResult::error(vec![ContentBlock::text(text)]),
            windup,
            status: elevation_status(outcome),
        }
    }
}

/// Fill in the half of a swap record that only a completed write knows.
///
/// Shared by the two apply paths rather than written twice, because the two
/// have to record the same facts about the same plan: a root write whose log
/// line said something different from an unelevated one would make the audit
/// log's own answer to "what landed here" depend on how it got there.
fn record_landing(detail: &mut LogDetail, content: &[u8], plan: &SwapPlan) {
    if let LogDetail::SwapFile(swap) = detail {
        swap.hash_after = Some(sha256_hex(content));
        swap.mode = Some(format!("{:04o}", plan.landing_mode));
        swap.owner = Some(format!("{}:{}", plan.landing_owner, plan.landing_group));
        swap.bytes = Some(content.len() as u64);
    }
}

/// What a successful root write adds about hatch's own confidence in it.
///
/// Empty when hatch looked and the file is what the window described, which
/// is the ordinary case and needs no sentence. The other answer is not folded
/// into that silence: hatch being unable to look is a smaller thing than a
/// mismatch and a larger one than nothing, and an agent told only "wrote it"
/// would have no way to know the difference.
///
/// [`swap::Landed::Different`] never reaches here — the caller returns an
/// error before it — so this function is about the two endings that are still
/// a successful write.
fn confirmation_note(landed: &swap::Landed) -> String {
    match landed {
        swap::Landed::Unchecked { why } => {
            format!("\nhatch could not re-examine the file to confirm this: {why}")
        }
        _ => String::new(),
    }
}

/// What goes with an elevation outcome that ended a root *write* rather than
/// a root command.
///
/// The difference is [`RootOutcome::Unclear`], and it matters because of what
/// `install` is. A root command hatch cannot account for leaves the machine
/// in an unknown state; a root *write* hatch cannot account for leaves a
/// named file in one, and `install` truncates its destination rather than
/// renaming onto it — so "hatch cannot say whether it ran" has to carry "and
/// that file may be neither version". Naming the path is the whole value: it
/// is the one thing the reader can act on.
///
/// Every other outcome means nothing was written, and the elevation
/// program's own first line is all there is to add.
fn root_write_note(outcome: &RootOutcome, path: &Path, stderr: &str) -> String {
    match outcome {
        RootOutcome::Unclear { .. } => format!(
            "{}\n\nRead {} before anything else: a root write is not a rename, so one that was \
             cut short can leave the file neither as it was nor as it was going to be.",
            first_line(stderr),
            path.display(),
        ),
        _ => first_line(stderr).to_string(),
    }
}

/// The first line of `text`, trimmed. What a diagnostic's useful part is, and
/// the only part of another program's standard error hatch puts in a sentence
/// of its own.
fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("").trim()
}

/// The verdict, the sentence and the closing frame for an elevation that did
/// not end in a command running.
///
/// The three answers are produced together because they are three renderings
/// of one fact and the whole design here is that they agree. Each arm is a
/// different claim about the world and the difference between them is the
/// point:
///
/// * [`RootOutcome::Denied`] and [`RootOutcome::Failed`] both mean **nothing
///   ran**, which is a positive statement hatch can make and which tells the
///   agent it is safe to ask again.
/// * [`RootOutcome::Unclear`] means hatch does not know, which is not a
///   weaker version of either. It gets its own log verdict for that reason:
///   somebody auditing what ran as root has to be able to find the lines
///   where the answer is unknown, and neither `approve` nor
///   `elevation_failed` would bring them back.
fn elevation_ending(outcome: &RootOutcome) -> (LogVerdict, String, protocol::Outcome) {
    match outcome {
        RootOutcome::Denied | RootOutcome::Failed { .. } => {
            // `elevation_failure` answers `Some` for exactly these two and
            // `None` for the other two, so this is not a default: it is the
            // module that owns the distinction being asked for its own words.
            let message = outcome
                .elevation_failure()
                .unwrap_or_else(|| "the elevation did not happen".to_string());
            (
                LogVerdict::ElevationFailed,
                format!(
                    "approved, but root elevation failed or was cancelled: {message}. This is \
                     not a refusal by the user — they approved this in hatch's window, and the \
                     system then asked for a password separately. Nothing ran and nothing \
                     changed, so asking again is safe."
                ),
                protocol::Outcome::ElevationFailed { message },
            )
        }
        RootOutcome::Unclear { exit, message } => {
            let exit = match exit {
                Some(code) => format!("status {code}"),
                None => "a signal".to_string(),
            };
            (
                LogVerdict::ElevationUnclear,
                format!(
                    "approved, and hatch cannot say whether it ran: {message} (it ended with \
                     {exit}). Do not retry this — if it did run, a retry runs it a second \
                     time. Ask the user to check the machine and tell you what they find."
                ),
                protocol::Outcome::Unclear { message: message.clone() },
            )
        }
        // `Ran` is matched out by both callers before they get here, so
        // reaching this is hatch having lost track of an elevated run. Fail
        // towards saying so: a run reported as unclear costs a question, and
        // one reported as having succeeded costs the guarantee.
        RootOutcome::Ran { .. } => {
            let message =
                "hatch mishandled the result of an elevated run and cannot say whether it ran"
                    .to_string();
            (
                LogVerdict::ElevationUnclear,
                message.clone(),
                protocol::Outcome::Unclear { message },
            )
        }
    }
}

/// The tool error for an apply that did not happen.
///
/// Every [`ApplyError`] guarantees the file on disk is untouched, so every one
/// of them is safe to retry — and saying so is the difference between an agent
/// that re-reads the file and asks again and one that gives up.
fn describe_apply(error: &ApplyError) -> String {
    format!(
        "the user approved this, but the write did not happen: {error}. The file on disk is \
         exactly as it was, so reading it again and asking again is safe."
    )
}

/// How the window is told the command ended, or `None` when nothing true can
/// be said about it.
///
/// A child that neither exited nor was signalled is not a state Linux reports,
/// so this arm is unreachable — and it answers `None` rather than picking a
/// number, because the window closes on this frame and an invented exit code
/// is the last thing a person would see.
fn finished_frame(output: &Output) -> Option<protocol::Outcome> {
    match (output.exit_code, output.signal) {
        (Some(code), _) => Some(protocol::Outcome::Exit { code }),
        (None, Some(signal)) => Some(protocol::Outcome::Signal { signal }),
        (None, None) => None,
    }
}

/// Tell the window how its operation ended, and say what that leaves the
/// daemon to do with the window.
///
/// The window stays to show a run its reader asked to watch (`watched`), and
/// any ending that is news — see [`protocol::Outcome::is_news`], which is
/// where the rule and its reasons are. The window reads the same rule off the
/// same frame, and that is why this asks it rather than restating it: a
/// daemon that ended a window the window meant to keep would kill it half a
/// second into what it stayed to say, which is the flash the rule exists to
/// prevent.
///
/// Only once the frame has actually arrived. A window that was not told how
/// its operation ended has no reason to close itself, and handing that one
/// over would be leaving it for the reader to explain.
async fn tell_the_window(
    session: &PromptSession,
    frame: protocol::Outcome,
    watched: bool,
) -> Windup {
    // Never under review: a reviewed run's window is told its ending by
    // `Daemon::held_for_review`, which keeps hold of it for the answer.
    let stays = frame.stays(watched, false);
    let told = session.outbox().finished(frame).await;
    match told && stays {
        true => Windup::Detach,
        false => Windup::Close,
    }
}

/// Whether a command that ran did what it was asked, and if it did not, what
/// it left.
///
/// `exit` is the command's own status, already separated from an elevation's
/// — see `run_it`. A run hatch cut short is unsettled whatever status it
/// ended with, because the status of a killed process says how it was
/// killed and nothing about how far it got. See [`Status`] for the rest.
fn run_status(output: &Output, exit: Option<i32>) -> Status {
    if output.timed_out || output.killed_by_user {
        return Status::Failed(Failure::Unsettled);
    }
    match exit {
        Some(0) => Status::Done,
        _ => Status::Failed(Failure::Settled),
    }
}

/// What an elevation that did not end in the operation running leaves.
///
/// The same split [`elevation_ending`] makes, from the same facts: a denied
/// or impossible elevation ran nothing, and an unclear one may have run
/// anything. `Ran` does not reach here on any path that is working, and is
/// treated as the unclear case it would be if it did.
fn elevation_status(outcome: &RootOutcome) -> Status {
    match outcome {
        RootOutcome::Denied | RootOutcome::Failed { .. } => Status::Failed(Failure::Settled),
        RootOutcome::Unclear { .. } | RootOutcome::Ran { .. } => {
            Status::Failed(Failure::Unsettled)
        }
    }
}

/// What the agent reads about a command that ran.
///
/// The two streams are kept apart, because a diagnostic the command wrote to
/// stderr is not part of its answer, and every way the run was cut short is
/// named: a truncated result that reads as a complete one is the failure this
/// whole project is built to avoid.
///
/// A command that ran in a terminal gets one section instead of two, under a
/// different name, and the difference is not cosmetic. A pty is a single
/// stream: standard output, standard error and whatever the person typed
/// arrive interleaved with nothing marking which was which. Printing that
/// under `stdout:` would be hatch handing the agent a separation that did not
/// exist, which is the same class of untruth as a rendering that does not
/// match the command — so the heading says what it is, and the two stream
/// headings are absent rather than empty.
///
/// # A reviewed run
///
/// `reviewed` is what its reader let through, when they were asked. Withheld
/// output leaves the status and the timings — which say what happened to the
/// command and nothing of what it said — and a sentence in place of every
/// section. Released output keeps the sections, each under the heading
/// [`crate::review::heading`] gives it, below a line saying a person read it
/// first and whether what follows is all of it. That line and those headings
/// are the whole of what the agent learns about the review; see
/// [`crate::review`] for what they may and may not say.
fn describe_run(
    output: &Output,
    elapsed: std::time::Duration,
    reviewed: Option<&Reviewed>,
) -> String {
    let mut text = String::new();
    match output.exit_code {
        Some(code) => text.push_str(&format!("exit code: {code}\n")),
        None => match output.signal {
            Some(signal) => text.push_str(&format!("ended by signal {signal}\n")),
            None => text.push_str("ended without an exit code\n"),
        },
    }
    text.push_str(&format!("duration: {}ms\n", elapsed.as_millis()));
    if output.timed_out {
        text.push_str("timed out: hatch killed it at the execution deadline\n");
    }
    if output.killed_by_user {
        text.push_str("killed: the user pressed Kill while it ran\n");
    }
    let released = match reviewed {
        Some(Reviewed::Withheld(why, _)) => {
            text.push_str(&format!("\n{}\n", why.sentence()));
            return text;
        }
        Some(Reviewed::Sent { sections, kept, .. }) => {
            text.push_str(match sections.iter().any(|(_, _, trimmed)| trimmed.is_trimmed()) {
                true => {
                    "reviewed: the user read this output before it was released to you and \
                     trimmed it, so what follows is not everything the command printed\n"
                }
                false => {
                    "reviewed: the user read this output before it was released to you and \
                     released all of it\n"
                }
            });
            Some((sections, kept))
        }
        None => None,
    };
    for (section, captured) in captured_output(output).iter() {
        let name = section.name();
        let (heading, body, trimmed) = match released
            .and_then(|(sections, kept)| {
                sections.iter().find(|(s, _, _)| *s == section).map(|found| (found, kept))
            }) {
            Some(((_, body, trimmed), kept)) => {
                (crate::review::heading(section, *trimmed, kept), body.as_str(), *trimmed)
            }
            None => (format!("{name}:"), captured.text.as_str(), Trimmed::Whole),
        };
        text.push_str(&format!("\n{heading}\n"));
        if body.is_empty() {
            text.push_str(match trimmed.is_trimmed() {
                // Not "(empty)": the command may well have printed plenty,
                // and a trimmed section with nothing in it reading as a
                // silent command is the confident misreading the label is
                // there to prevent.
                true => "(nothing was released)\n",
                false => "(empty)\n",
            });
        } else {
            text.push_str(body);
            if !body.ends_with('\n') {
                text.push('\n');
            }
        }
        if captured.truncated {
            text.push_str(&format!("({name} was truncated at hatch's output cap)\n"));
        }
    }
    text
}

/// A run's output as it would reach the agent, section by section.
///
/// The one place the two shapes of a run are told apart for the purposes of
/// what is sent: the tool result is built from it, and so is what a reviewing
/// window is shown, so the reader reviews exactly the text the agent would
/// otherwise have had.
fn captured_output(output: &Output) -> Sections<Captured> {
    match &output.transcript {
        Some(transcript) => Sections::Transcript {
            transcript: Captured {
                text: transcript.clone(),
                truncated: output.transcript_truncated,
            },
        },
        None => Sections::Streams {
            stdout: Captured { text: output.stdout.clone(), truncated: output.stdout_truncated },
            stderr: Captured { text: output.stderr.clone(), truncated: output.stderr_truncated },
        },
    }
}

/// What became of the output of a run its reader asked to review.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reviewed {
    /// The reader sent this: every section as they left it, with what was
    /// done to it read off the text, and the keep patterns that may be named.
    Sent {
        sections: Vec<(Section, String, Trimmed)>,
        /// Empty unless every one of them could be believed; see
        /// [`Reviewed::of`].
        kept: Vec<String>,
        /// What the reader said about it. Empty when they said nothing.
        note: String,
    },
    /// None of it reached the agent, why, and whatever the reader said about
    /// it.
    ///
    /// The words ride beside the reason rather than inside it, so that
    /// [`Withheld`] stays what it is: the set of ways output does not reach
    /// an agent, only one of which is a person choosing. The string is empty
    /// on every one of the others, because on those there was nobody there
    /// to type it.
    Withheld(Withheld, String),
}

/// Why reviewed output reached the agent as nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Withheld {
    /// The reader chose to send none of it.
    ByUser,
    /// Nobody answered before the review deadline, which was this long.
    NotInTime { secs: u64 },
    /// The window went without answering.
    WindowGone,
    /// The call was cancelled, or its connection lost, while the review was
    /// open. The agent is rarely there to read this, and the log is.
    CallGone,
    /// The review could not be put in front of the reader at all.
    Unasked,
    /// The reader's answer did not fit the output it was about.
    Unreadable,
}

impl Withheld {
    /// What the agent is told instead of the output.
    ///
    /// Every one of them says the command ran, because it did and the status
    /// above says so, and every one says none of the output was released, so
    /// that nothing about the absence of sections reads as a command that
    /// printed nothing. Only the reader's own choice is called a choice; the
    /// rest say what happened instead, for the reason a timeout is not a
    /// denial.
    fn sentence(self) -> String {
        let reason = match self {
            Withheld::ByUser => {
                return "output withheld: the user read this command's output and chose to \
                        release none of it to you. The command ran; its status above is all you \
                        are told about it. Do not run it again to see the output; ask the user \
                        for what you need."
                    .to_string();
            }
            Withheld::NotInTime { secs } => {
                format!("did not do so within {secs}s")
            }
            Withheld::WindowGone => "the window closed before they released any of it".to_string(),
            Withheld::CallGone => {
                "this call was cancelled before they released any of it".to_string()
            }
            Withheld::Unasked => "hatch could not put it in front of them".to_string(),
            Withheld::Unreadable => {
                "hatch could not read what they chose to release".to_string()
            }
        };
        format!(
            "output withheld: the command ran, but the user asked to read its output before it \
             reached you and {reason}, so none of it was released. Its status above is all you \
             are told about it. Do not run it again to see the output; ask the user for what you \
             need."
        )
    }
}

impl Reviewed {
    /// Output that did not reach the agent for a reason nobody chose.
    ///
    /// Every withholding but the reader's own goes through here, and the
    /// empty note is the point of it: a daemon-decided ending has no
    /// person's words behind it and must not be able to acquire any.
    fn unanswered(why: Withheld) -> Reviewed {
        debug_assert!(why != Withheld::ByUser, "the reader's own choice can carry their words");
        Reviewed::Withheld(why, String::new())
    }

    /// What the reader said, whichever way they answered.
    fn note(&self) -> &str {
        match self {
            Reviewed::Sent { note, .. } | Reviewed::Withheld(_, note) => note,
        }
    }

    /// Read a release against the output it is about.
    ///
    /// What was done to each section is worked out here from the two texts —
    /// see [`Trimmed::of`] — and the window's own account of it is not asked
    /// for. The keep patterns are the one thing taken from the release, and
    /// only to be repeated where the text bears them out; a set that cannot
    /// be built is set aside whole rather than in part, and the sections are
    /// described by what can be seen instead.
    ///
    /// A release shaped differently from the capture — two streams answered
    /// with a transcript — is not a release of this output, and nothing is
    /// sent on it.
    fn of(
        captured: &Sections<Captured>,
        released: Sections<String>,
        kept: &[String],
        note: String,
    ) -> Reviewed {
        let Some(pairs) = captured.zip(&released) else {
            // The note goes with the output it was written about. An answer
            // hatch cannot read is not one it can carry half of.
            return Reviewed::unanswered(Withheld::Unreadable);
        };
        let (matcher, kept) = match Matcher::new(kept) {
            Ok(matcher) => (matcher, crate::review::meaningful(kept)),
            Err(_) => (Matcher::none(), Vec::new()),
        };
        let sections = pairs
            .into_iter()
            .map(|(section, captured, released)| {
                (section, released.clone(), Trimmed::of(&captured.text, released, &matcher))
            })
            .collect::<Vec<_>>();
        // Named only if some section is actually limited to them. A keep
        // pattern the text does not bear out anywhere is not repeated, and one
        // that is borne out somewhere is what those sections' headings name.
        let kept = match sections.iter().any(|(_, _, t)| matches!(t, Trimmed::Kept { .. })) {
            true => kept,
            false => Vec::new(),
        };
        Reviewed::Sent { sections, kept, note }
    }

    /// Which line the audit log gets.
    fn log_end(&self) -> ReviewEnd {
        match self {
            Reviewed::Withheld(Withheld::ByUser, _) => ReviewEnd::Withheld,
            Reviewed::Withheld(..) => ReviewEnd::Unreviewed,
            // The most that was done to any section: one edited section makes
            // the output edited, whatever was only filtered beside it.
            Reviewed::Sent { sections, .. } => {
                let trims = || sections.iter().map(|(_, _, trimmed)| *trimmed);
                if trims().any(|trimmed| trimmed == Trimmed::Edited) {
                    ReviewEnd::Edited
                } else if trims().any(Trimmed::is_trimmed) {
                    ReviewEnd::Filtered
                } else {
                    ReviewEnd::Released
                }
            }
        }
    }
}

/// Whatever the run left that a diagnostic could be read out of.
///
/// The elevation classifier reads `run0`'s own words, and on the ordinary path
/// those arrive on standard error. In a terminal there is no standard error to
/// arrive on: everything is one transcript, `run0`'s refusal included. So the
/// transcript stands in — it is a weaker source, because the command's own
/// output is mixed into it and could in principle carry the same phrases, and
/// it is the only source there is. Empty rather than absent when there is
/// neither, so every caller can treat this as text.
fn diagnostics(output: &Output) -> &str {
    match &output.transcript {
        Some(transcript) => transcript,
        None => &output.stderr,
    }
}

/// Lowercase hex SHA-256, the same form `sha256sum` prints.
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// What the user's own words are labelled with where they reach the agent
/// beside hatch's.
///
/// Trailing space included: it is a prefix, and the one place it is written
/// is the one place it can be got wrong.
const USER_NOTE_PREFIX: &str = "the user's note: ";

/// The same, for words written at the review rather than at the verdict.
///
/// Two labels and not one, because a person can write both on the same
/// operation and they are about different things: the first was typed before
/// anybody knew what the command would print, and the second while reading
/// it. A reply carrying two blocks under one label would be a person
/// apparently saying two things at once about the same moment.
///
/// It says *when* rather than *which screen*, because the agent has no
/// concept of hatch's screens and the timing is the part that changes what
/// the words mean.
const REVIEW_NOTE_PREFIX: &str = "the user's note, written while reading this output: ";

/// Put the user's note at the end of an approved operation's result, in their
/// name.
///
/// A result is hatch's own account of what happened — an exit status, the
/// bytes written, the mode the file was left at, the sentence saying hatch
/// could not re-examine it afterwards. The note is the one part of the answer
/// a *person* wrote. Run together they read as one voice, and both misreadings
/// are bad in the same way: the agent takes "do the other one first" for
/// hatch's instruction, or takes hatch's "only 3 of 40 lines changed" for
/// something the user said. So the prefix names whose words follow, and it is
/// put on the user's text and on nothing else.
///
/// It is a block of its own after a blank line rather than an interpolation
/// into a sentence, because the person's text ends the result: everything
/// after the prefix is theirs, which is the simplest boundary to state and
/// the only one that survives a note with a line break in it.
///
/// The note is relayed exactly as it was typed. It is a person's own message
/// to their own agent, and the escaping that the agent-written fields get
/// exists to stop *those* forging a line in hatch's log — a separate problem,
/// still solved separately: the log renders every string through
/// [`crate::audit`]'s `visible`, this note included.
///
/// An empty note adds nothing at all. A blank line with a label over nothing
/// is hatch reporting that somebody spoke when nobody did.
fn with_note(mut result: CallToolResult, note: &str) -> CallToolResult {
    if note.trim().is_empty() {
        return result;
    }
    result.content.push(ContentBlock::text(format!("\n\n{USER_NOTE_PREFIX}{note}")));
    result
}

/// Put what the reader said at the review at the end of that run's result.
///
/// At the end, and never beside the "reviewed:" line it is about, for the
/// reason [`with_note`] gives and one more that is specific to this screen:
/// the output's own sections follow that line. A note with a line break in it
/// sitting above them could be read as a section heading -- a person who
/// typed `stdout:` would appear to be labelling the command's output -- and
/// the end of the result is the one position where everything after the
/// prefix is unambiguously theirs.
fn with_review_note(result: CallToolResult, reviewed: Option<&Reviewed>) -> CallToolResult {
    let Some(note) = reviewed.map(Reviewed::note).filter(|note| !note.trim().is_empty()) else {
        return result;
    };
    let mut result = result;
    result.content.push(ContentBlock::text(format!("\n\n{REVIEW_NOTE_PREFIX}{note}")));
    result
}

// ---- the outcomes that are not an approval ---------------------------------

/// The tool error for a request whose client stopped waiting.
///
/// Both forms deny and both close the window; only the log tells them apart.
/// The agent very often never reads this at all — for a disconnect its
/// connection is gone by definition — so it is written for the case where it
/// does: a cancelled call whose client is still there.
fn abandoned(verdict: LogVerdict, details: Vec<LogDetail>) -> Outcome {
    let how = match verdict {
        LogVerdict::Cancelled => "your client cancelled this call",
        _ => "the connection carrying this call was lost",
    };
    Outcome::refusing(
        verdict,
        None,
        details,
        format!(
            "{how} before anyone decided, so the approval window was closed and nothing ran. \
             Nobody refused this."
        ),
    )
}

/// The tool error for each verdict that is not an approval.
///
/// The note the user typed is returned verbatim in the text *and* stored on
/// the audit line, so the person's own words are what the agent acts on.
///
/// "I'll do it myself" is one verdict with two sentences, as it is one button
/// with two labels. A person who runs a command has output to hand back; one
/// who writes a file by hand has none, and an agent told to ask for it asks
/// for something that does not exist. The window words its button for the
/// operation it draws, and this words the answer for the operations it
/// declines: a request that is nothing but writes gets the write's sentence,
/// and one with a command in it the command's, because that is the one with
/// output the agent may need.
fn declined(verdict: Verdict, details: Vec<LogDetail>) -> Outcome {
    let writes_only = !details.is_empty()
        && details.iter().all(|detail| matches!(detail, LogDetail::SwapFile(_)));
    let (log_verdict, note, message) = match verdict {
        Verdict::Deny { note } => (
            LogVerdict::Deny,
            note.clone(),
            format!("denied by user: {note}"),
        ),
        Verdict::Revise { kind: ReviseKind::Explain, note } => (
            LogVerdict::Explain,
            note.clone(),
            format!("not run — the user asks you to explain: {note}"),
        ),
        Verdict::Revise { kind: ReviseKind::Simplify, note } => (
            LogVerdict::Simplify,
            note.clone(),
            format!("not run — the user asks for a more legible form: {note}"),
        ),
        Verdict::SelfRun { note } if writes_only => (
            LogVerdict::SelfRun,
            note.clone(),
            format!(
                "not written — the user will make this change themselves; do not retry it, and \
                 ask them to tell you when it is done: {note}"
            ),
        ),
        Verdict::SelfRun { note } => (
            LogVerdict::SelfRun,
            note.clone(),
            format!(
                "not run — the user will run this themselves; ask them for the output rather \
                 than retrying: {note}"
            ),
        ),
        // The one refusal that refuses nothing. Everything above is about
        // the request; this is about the work, so the sentence has to say so
        // in the same breath as it says stop, or an agent reads "not run" as
        // a denial and does what a denial invites — ask for a better version
        // of the same thing.
        Verdict::StopAndSync { note } => (
            LogVerdict::StopAndSync,
            note.clone(),
            format!(
                "not run — the user has stopped to sync with you: nothing was judged about \
                 the request itself, so do not retry it or a variation of it and do not pick \
                 up something else instead; stop here and wait for them: {note}"
            ),
        ),
        // `decide` matches `Approve` out before calling this, so reaching here
        // would mean an approval was about to be reported as a refusal. Fail
        // closed and say so rather than silently denying an approved request.
        Verdict::Approve { .. } => (
            LogVerdict::Deny,
            String::new(),
            "hatch mishandled an approval and did not run it; nothing happened".to_string(),
        ),
    };
    Outcome::refusing(log_verdict, Some(note), details, message)
}

/// Record where the window was while the approved operation ran.
///
/// Not a verdict of its own: the verdict was already given, and what a missing
/// window costs is the Kill button and the live view rather than the
/// authorisation.
///
/// `closing` is the whole reason this is not simply "is the window still
/// there". A window whose reader ticked "Close when I decide" is gone by the
/// time this is asked, *every time*, and reading that absence as a death would
/// write `(prompt died while it ran)` under every approved command that person
/// ever runs. So the window says on its way out that it is leaving, and the
/// two are filed apart: what is asked here is not whether the window is there
/// but whether its absence is news.
///
/// Settled once. A command's run records it the moment the run is over, before
/// any review of its output — a window that closes itself on answering one has
/// done what it was asked — and the call the batch loop makes afterwards finds
/// it settled and leaves it alone.
fn note_prompt_death(session: &PromptSession, closing: bool, detail: &mut LogDetail) {
    let end = match (closing, session.window_gone().is_cancelled()) {
        (true, _) => PromptEnd::Dismissed,
        (false, true) => PromptEnd::Died,
        (false, false) => PromptEnd::Held,
    };
    if let LogDetail::RunCommand(run) = detail
        && run.prompt.is_none()
    {
        run.prompt = Some(end);
    }
}

// ---- the live view ---------------------------------------------------------

/// Forward an approved command's output to the window, decoding across chunk
/// boundaries.
///
/// The daemon decodes and the window draws. A chunk boundary falls wherever
/// the kernel split the output, very often mid-character, so a window that
/// decoded for itself would draw a replacement character for a character that
/// was never broken.
///
/// # Decoded, and nothing else — including for a root command
///
/// `run0 --pipe` gives the command a terminal, so a root command sees `isatty`
/// true where the same command run unelevated sees a pipe. It may therefore
/// colour its output, and a command that redraws a line with a carriage
/// return will do that too. Those escapes arrive here and are passed on.
///
/// Stripping them was considered and refused, and the reason is not that the
/// escapes are harmless. It is that this function feeds the *live view* and
/// nothing else: the same bytes are captured separately and go back to the
/// agent as the tool result. Cleaning one copy and not the other would leave
/// the window and the result disagreeing about what the command printed, and
/// a reader who compares the two would be right to trust neither. The
/// alternative — stripping both — is hatch editing a root command's output
/// before anybody sees it, which is the same class of thing as editing its
/// command line.
///
/// So the difference is disclosed instead of hidden:
/// [`crate::exec::elevate::Elevation::caveat`] says a root command may be
/// given a terminal and may colour its output, and the approval window draws
/// that sentence *before* the reader approves. The cost is a live view that
/// can show escape characters as glyphs for a colourful root command. That is
/// a legibility cost, paid by the reader who asked to watch, and it is the
/// cheaper of the two.
///
/// If this is ever revisited, the thing to change is both copies together and
/// the caveat with them — not this function on its own.
async fn pump_output(mut chunks: mpsc::Receiver<Chunk>, outbox: Outbox) {
    let mut tails: [Vec<u8>; 2] = [Vec::new(), Vec::new()];
    while let Some(chunk) = chunks.recv().await {
        let slot = usize::from(chunk.stream == exec::Stream::Stderr);
        tails[slot].extend_from_slice(&chunk.bytes);
        if let Some(text) = take_decodable(&mut tails[slot]) {
            // A window that has gone is not an error after an approval and
            // must not stop the command, so the answer is ignored.
            outbox.output(chunk.stream, text).await;
        }
    }
    // Whatever is left is all there is ever going to be, so a partial
    // character at the end is drawn as the replacement it is.
    for (slot, stream) in [(0, exec::Stream::Stdout), (1, exec::Stream::Stderr)] {
        if !tails[slot].is_empty() {
            outbox.output(stream, String::from_utf8_lossy(&tails[slot]).into_owned()).await;
        }
    }
}

/// Split off the longest prefix of `buffer` that is text, leaving the rest.
///
/// A tail that is an *unfinished* character is kept for the next chunk; a
/// sequence that is simply wrong is taken now, because no later byte will ever
/// make it valid and holding it back would stall the view forever.
fn take_decodable(buffer: &mut Vec<u8>) -> Option<String> {
    let take = match std::str::from_utf8(buffer) {
        Ok(_) => buffer.len(),
        Err(error) => match error.error_len() {
            Some(bad) => error.valid_up_to() + bad,
            None => error.valid_up_to(),
        },
    };
    if take == 0 {
        return None;
    }
    let head: Vec<u8> = buffer.drain(..take).collect();
    Some(String::from_utf8_lossy(&head).into_owned())
}

#[tool_handler(
    name = "hatch",
    instructions = "hatch performs operations on the host machine, outside your sandbox, and \
                    only after a person has seen the operation rendered and approved it. Reach \
                    for these tools only when the work cannot be done in your own workspace: \
                    every call interrupts someone and can block for minutes."
)]
impl ServerHandler for Hatch {
    /// The generated `list_tools` would serve the macro's static
    /// descriptions. This serves the ones built from the running config,
    /// which is the only place the blocking bound is known.
    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.described_tools()))
    }

    /// Speak only the protocol version this build actually implements.
    ///
    /// The default advertises every version the SDK knows the *name* of,
    /// including ones whose semantics it does not implement. A client that
    /// negotiates one of those gets answers in the older shape and rejects
    /// them — observed as `tools/list` failing validation on `ttlMs` and
    /// `cacheScope`, fields that belong to the newer discovery result and
    /// that nothing here produces.
    ///
    /// Claiming a version is a promise about the whole protocol, not about
    /// the parts that happen to overlap. Narrowing this to what is
    /// implemented makes a client negotiate down and work, instead of
    /// negotiating up and failing.
    fn supported_protocol_versions(&self) -> std::borrow::Cow<'static, [ProtocolVersion]> {
        std::borrow::Cow::Borrowed(&[ProtocolVersion::V_2025_11_25])
    }
}

/// SHA-256 of `bytes`.
fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Compare two digests without letting the time taken depend on where they
/// differ.
///
/// The loop always runs all 32 bytes: no `==`, no early return, no `?`.
fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut differing = 0u8;
    for i in 0..32 {
        differing |= a[i] ^ b[i];
    }
    // `black_box` keeps the optimiser from noticing it could bail out of the
    // fold as soon as `differing` is non-zero.
    std::hint::black_box(differing) == 0
}

/// Extract the credential from an `Authorization: Bearer <token>` header.
///
/// Per RFC 7235 the scheme is case-insensitive. The scheme is not a secret,
/// so parsing it may short-circuit; only the credential comparison has to be
/// constant-time.
fn bearer_credential(value: &[u8]) -> Option<&[u8]> {
    let (scheme, credential) = value.split_at_checked("Bearer ".len())?;
    scheme.eq_ignore_ascii_case(b"Bearer ").then_some(credential)
}

/// Reject anything that does not carry the configured bearer token.
///
/// **What is compared, and why it is sound.** Comparing the presented
/// credential against the expected one byte by byte leaks its length through
/// the early exit, and leaks a prefix match through where the loop stops. So
/// both sides are hashed first and the fixed-width 32-byte digests are
/// compared instead: SHA-256 runs in time that depends on the input's length
/// but never on its content, the digests are always the same size whatever
/// the inputs were, and recovering a token from timing on the digest
/// comparison would mean finding a preimage. That is why `subtle` is not a
/// dependency here — hashing removes the length channel that a byte-wise
/// constant-time compare would still have to be paired with.
///
/// **401, not 403, and not a dropped connection.** 401 is what RFC 7235 says
/// for a request whose credentials are missing or wrong, and it is what makes
/// an MCP client report a configuration problem rather than a broken server.
/// 403 would mean the credentials were understood and *accepted*, and the
/// principal was merely not permitted — which tells a prober that the token
/// it guessed was real. Dropping the connection hides nothing (the port
/// already answered the TCP handshake) and costs the legitimate user their
/// only diagnostic. The missing-header case and the wrong-token case return
/// byte-identical responses, so the reply distinguishes "you sent nothing"
/// from "you sent the wrong thing" not at all.
///
/// **What the body says: as little as possible.** No product name, no token
/// length, no hint about the format. A user who has misconfigured their
/// client has `hatch token` to consult; an unauthenticated prober learns only
/// that something here wants a bearer token.
async fn require_bearer(
    State(expected): State<Arc<[u8; 32]>>,
    request: Request,
    next: Next,
) -> Response {
    let presented = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| bearer_credential(value.as_bytes()))
        // An empty credential is never right, whatever is configured. Without
        // this, a config carrying an empty token — which `load_or_create`
        // will not produce, but which `app` cannot refuse — would let
        // `Authorization: Bearer ` through and leave the daemon open to
        // everything on the machine.
        .filter(|credential| !credential.is_empty())
        .map(digest);

    match presented {
        Some(presented) if constant_time_eq(&presented, &expected) => next.run(request).await,
        _ => unauthorized(),
    }
}

/// The single response every unauthenticated request gets, whatever it asked
/// for and whatever it presented.
fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        "Unauthorized\n",
    )
        .into_response()
}

/// The `Host` values a request may carry.
///
/// This is DNS-rebinding protection. Without it, a page in the user's browser
/// could point a name it controls at `127.0.0.1` and have the *browser* — a
/// process that is allowed to reach loopback — make requests to the daemon.
/// It would still need the token, but it should not get as far as the
/// transport. Only names that genuinely mean "this machine" are accepted.
/// Entries without a port match any port, which is what lets a user change
/// `port` in the config without editing this list.
///
/// Reaching the server by any other name — a `/etc/hosts` alias, a second
/// loopback address such as `127.0.0.2`, the machine's own hostname — gets a
/// 403 from the transport, after the token check has already passed. The fix
/// is to use the URL exactly as `hatch token` prints it.
fn loopback_hosts() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "localhost".to_string(), "::1".to_string()]
}

/// The whole HTTP surface: the MCP endpoint, behind the auth layer.
///
/// The layer goes on the router, not on the route, so it also covers the
/// fallback: an unauthenticated request to any path at all gets the same 401
/// and cannot be used to map what this daemon serves.
pub fn app(daemon: Arc<Daemon>) -> Router {
    let expected = Arc::new(digest(daemon.config().token.as_bytes()));

    // The registry is shared between the transport, which fills it in, and
    // every `Hatch` the factory builds, which read out of it through the
    // request extensions the transport plants. See `Hangup`.
    let calls = Arc::new(Calls::default());
    let service = StreamableHttpService::new(
        move || Ok(Hatch::new(Arc::clone(&daemon))),
        Arc::new(WatchedSessions::new(Arc::clone(&calls))),
        StreamableHttpServerConfig::default().with_allowed_hosts(loopback_hosts()),
    );

    Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(expected, require_bearer))
}

/// Bind the loopback listener.
///
/// `Ipv4Addr::LOCALHOST`, never `0.0.0.0`: the daemon approves operations on
/// this machine on behalf of the person sitting at it, and there is no reason
/// for it to be reachable from the network. Port 0 asks the OS for a free
/// port, which is how the tests get one.
async fn bind(port: u16) -> anyhow::Result<TcpListener> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    TcpListener::bind(addr).await.with_context(|| {
        format!(
            "binding {addr}. Another hatch may already be running, or something else holds the \
             port; stop it, or set a different `port` in config.toml, which lives under \
             $XDG_CONFIG_HOME/hatch — by default ~/.config/hatch"
        )
    })
}

/// Delete whatever the last run left in `stage`.
///
/// Staged bytes are approved-but-unwritten file contents. A run that died
/// between approval and the write leaves them there, and nothing that comes
/// later has any way to tell them apart from its own. They are not a cache to
/// reuse: an operation the user approved yesterday is not one they approved
/// now.
///
/// A `$XDG_RUNTIME_DIR` stage is already empty here, because the login session
/// that held the crashed run took it away. This is what stands in for that on
/// the machines and the fallbacks where it is not.
fn sweep_stage(stage: &Path) -> anyhow::Result<()> {
    let entries = std::fs::read_dir(stage)
        .with_context(|| format!("reading {} to sweep it", stage.display()))?;
    for entry in entries {
        let entry = entry.with_context(|| format!("listing {}", stage.display()))?;
        let path = entry.path();
        let removed = if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        removed.with_context(|| format!("removing the stale staged file {}", path.display()))?;
    }
    Ok(())
}

/// Run the daemon (MCP server on loopback) for `hatch serve`.
///
/// Order: load the config, sweep the stage, **bind**, then print the
/// registration line, then serve.
///
/// Binding before printing is the part that matters. The registration line is
/// an instruction to the user — paste this and your client will reach the
/// daemon — and printing it before knowing the port is ours would make it a
/// false one: the commonest startup failure by far is a second `hatch serve`
/// against a port the first already holds, and there the user would be handed
/// a working-looking line for a daemon that is about to exit. Bound first, the
/// failure surfaces as one error naming the address and what to do about it,
/// and no registration line is printed at all.
pub fn run_serve() -> anyhow::Result<()> {
    let paths = Paths::from_env()?;
    paths.report();
    let config = Config::load_or_create(&paths)?;
    sweep_stage(&paths.stage_dir())?;

    // Located before the listener is bound, so a build that cannot find its
    // own executable fails at startup rather than on the first request, when
    // the failure would be a window that never opens.
    let prompter = Arc::new(ProcessPrompter::new()?);
    let port = config.port;
    let daemon = Arc::new(Daemon::new(&paths, config, prompter));

    let runtime = tokio::runtime::Runtime::new().context("starting the async runtime")?;
    runtime.block_on(async move {
        let listener = bind(port).await?;
        config::print_client_line_for(daemon.config())?;
        axum::serve(listener, app(daemon)).await.context("serving MCP")
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_the_protocol_version_this_build_implements_is_offered() {
        // Advertising a version whose semantics are not implemented makes a
        // newer client negotiate up and then reject the answers: observed as
        // tools/list failing validation on ttlMs and cacheScope, fields of a
        // discovery result nothing here produces. Narrow beats optimistic.
        let offered = ServerHandler::supported_protocol_versions(&Hatch::new(bare_daemon(test_config())));
        assert_eq!(&*offered, &[ProtocolVersion::V_2025_11_25]);
        assert!(
            !offered.contains(&ProtocolVersion::V_2026_07_28),
            "a version is a promise about the whole protocol, not the overlapping parts"
        );
    }
    use super::*;
    use crate::config::Config;
    use std::sync::Arc;
    use std::time::Duration;

    /// Every test here waits on a socket, a task, a channel or a child. None
    /// may outlive this.
    const CEILING: Duration = Duration::from_secs(10);

    /// A hard ceiling on anything that waits for a decision that may never
    /// come. A test that can hang forever takes the whole run with it.
    async fn within<T>(fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(CEILING, fut)
            .await
            .expect("this waited on something that never happened")
    }

    /// A daemon for the tests that only need a server to answer, and never
    /// reach a tool: the hatch directory is therefore never touched, and the
    /// window is a program that exits at once.
    fn bare_daemon(config: Config) -> Arc<Daemon> {
        Arc::new(Daemon::new(
            &Paths::scratch(Path::new("/nonexistent-hatch-directory")),
            config,
            Arc::new(crate::prompter::ProcessPrompter::with_argv(["false"])),
        ))
    }

    /// Bind a server on an ephemeral loopback port and return its address.
    async fn spawn(config: Config) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = bind(0).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = app(bare_daemon(config));
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    fn test_config() -> Config {
        Config { token: "test-token".to_string(), ..Config::default() }
    }

    /// A daemon over a real, temporary hatch directory, for the tests that do
    /// reach a tool but are not about the verdict.
    fn scratch_daemon() -> (tempfile::TempDir, Arc<Daemon>) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::scratch(dir.path());
        Config::load_or_create(&paths).unwrap();
        let daemon = Arc::new(Daemon::new(
            &paths,
            test_config(),
            Arc::new(crate::prompter::ProcessPrompter::with_argv(["false"])),
        ));
        (dir, daemon)
    }

    #[tokio::test]
    async fn rejects_a_request_with_no_token() {
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let response = reqwest::Client::new()
                .post(format!("http://{addr}/mcp"))
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 401);
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn rejects_a_request_with_a_wrong_token() {
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let response = reqwest::Client::new()
                .post(format!("http://{addr}/mcp"))
                .header("Authorization", "Bearer wrong")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 401);
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn binds_only_to_loopback() {
        tokio::time::timeout(CEILING, async {
            let listener = bind(0).await.unwrap();
            let addr = listener.local_addr().unwrap();
            assert!(addr.ip().is_loopback(), "bound to {addr}, which is reachable off-box");
        })
        .await
        .expect("binding must not hang");
    }

    #[test]
    fn tool_descriptions_state_the_full_blocking_bound() {
        let config = Config::default();
        for name in ["run_command", "batch"] {
            let text = tool_descriptions(&config).for_tool(name).unwrap().to_string();
            assert!(text.contains("1500"), "the blocking bound must be the full one: {text}");
            assert!(text.contains("only when"), "the description must narrow when to reach for it");
        }
        assert_eq!(config.client_timeout_secs(), 1500, "the bound the description quotes");
    }

    // --- the auth layer -------------------------------------------------

    #[tokio::test]
    async fn accepts_the_configured_token() {
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let response = reqwest::Client::new()
                .post(format!("http://{addr}/mcp"))
                .header("Authorization", "Bearer test-token")
                .body("{}")
                .send()
                .await
                .unwrap();
            assert_ne!(
                response.status(),
                401,
                "the configured token must get past the layer; the transport may then complain \
                 about the body, which is its business and not ours"
            );
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn a_path_the_router_does_not_serve_is_also_behind_the_layer() {
        // The layer is on the router, not on the route: an unauthenticated
        // request must not be able to tell a served path from an unserved one
        // and map what this daemon exposes.
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let response =
                reqwest::Client::new().get(format!("http://{addr}/")).send().await.unwrap();
            assert_eq!(response.status(), 401);
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn the_two_rejections_are_byte_identical() {
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let client = reqwest::Client::new();
            let url = format!("http://{addr}/mcp");

            let absent = client.post(&url).body("{}").send().await.unwrap();
            let wrong = client
                .post(&url)
                .header("Authorization", "Bearer wrong")
                .body("{}")
                .send()
                .await
                .unwrap();

            assert_eq!(absent.status(), wrong.status());
            assert_eq!(absent.headers(), wrong.headers());
            assert_eq!(
                absent.text().await.unwrap(),
                wrong.text().await.unwrap(),
                "the reply must not say which of the two went wrong"
            );
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn a_prefix_of_the_token_is_not_enough() {
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;
            let client = reqwest::Client::new();
            let url = format!("http://{addr}/mcp");
            let near_misses =
                ["Bearer test-toke", "Bearer test-tokenx", "Bearer  test-token", "test-token"];
            for near_miss in near_misses {
                let response = client
                    .post(&url)
                    .header("Authorization", near_miss)
                    .body("{}")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 401, "{near_miss:?} must not authenticate");
            }
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[tokio::test]
    async fn an_empty_token_authenticates_nothing() {
        // The daemon never runs with one, but `app` cannot refuse a config,
        // and "no token configured" must not mean "no token needed".
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(Config { token: String::new(), ..Config::default() }).await;
            let client = reqwest::Client::new();
            let url = format!("http://{addr}/mcp");
            for header in ["Bearer ", "Bearer", ""] {
                let response = client
                    .post(&url)
                    .header("Authorization", header)
                    .body("{}")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), 401, "{header:?} must not authenticate");
            }
            task.abort();
        })
        .await
        .expect("the server must answer well inside the ceiling");
    }

    #[test]
    fn the_unauthorized_reply_names_the_scheme_and_nothing_else() {
        let response = unauthorized();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Bearer",
            "RFC 7235 wants the scheme; a client with no token needs to know which kind"
        );
    }

    #[test]
    fn the_bearer_scheme_is_case_insensitive_but_the_credential_is_not() {
        assert_eq!(bearer_credential(b"Bearer abc"), Some(&b"abc"[..]));
        assert_eq!(bearer_credential(b"bearer abc"), Some(&b"abc"[..]));
        assert_eq!(bearer_credential(b"BEARER abc"), Some(&b"abc"[..]));
        assert_eq!(bearer_credential(b"Bearer "), Some(&b""[..]));
        assert_eq!(bearer_credential(b"Basic  abc"), None);
        assert_eq!(bearer_credential(b"Bearerabc"), None);
        assert_eq!(bearer_credential(b"Bear"), None, "a short header must not panic");
        assert_eq!(bearer_credential(b""), None);
    }

    #[test]
    fn constant_time_eq_still_answers_the_question() {
        // It is a comparison first and a timing property second; if it stops
        // being a correct comparison the timing does not matter.
        let a = digest(b"a");
        let b = digest(b"b");
        assert!(constant_time_eq(&a, &a));
        assert!(!constant_time_eq(&a, &b));

        let mut nearly = a;
        nearly[31] ^= 1;
        assert!(!constant_time_eq(&a, &nearly), "a difference in the last byte must be seen");
        let mut early = a;
        early[0] ^= 1;
        assert!(!constant_time_eq(&a, &early), "a difference in the first byte must be seen");
    }

    // --- the length cap -------------------------------------------------

    fn run_params(field: &str, value: String) -> RunCommandParams {
        let mut p = RunCommandParams {
            run_with: None,
            title: "t".to_string(),
            command: "c".to_string(),
            reason: "r".to_string(),
            root: false,
            cwd: None,
            interactive: false,
        };
        match field {
            "title" => p.title = value,
            "command" => p.command = value,
            "reason" => p.reason = value,
            "cwd" => p.cwd = Some(value),
            other => panic!("no such field {other}"),
        }
        p
    }

    /// A `run_command` call put through the boundary it shares with `batch`.
    fn check_run_command(params: RunCommandParams) -> Result<Batch, String> {
        Batch::of(BatchParams::from(params))
    }

    /// One file write, on its own in a batch, with nothing in it set.
    fn a_write() -> OperationParams {
        OperationParams {
            run_with: None,
            path: None,
            content: None,
            patch: None,
            command: None,
            cwd: None,
            interactive: None,
            root: false,
        }
    }

    /// A batch of one file write with `field` set to `value`.
    fn write_params(field: &str, value: String) -> BatchParams {
        let mut operation = OperationParams {
            path: Some("/p".to_string()),
            content: Some("c".to_string()),
            ..a_write()
        };
        let mut p = BatchParams {
            title: "t".to_string(),
            reason: "r".to_string(),
            operations: Vec::new(),
            stop_on_failure: false,
        };
        match field {
            "title" => p.title = value,
            "path" => operation.path = Some(value),
            "content" => operation.content = Some(value),
            // Filling one form empties the other, because a call carrying both
            // is refused for that before any length is looked at.
            "patch" => {
                operation.content = None;
                operation.patch = Some(value);
            }
            "reason" => p.reason = value,
            other => panic!("no such field {other}"),
        }
        p.operations.push(operation);
        p
    }

    #[test]
    fn every_capped_field_of_run_command_is_checked() {
        for (field, cap) in [
            ("title", MAX_FIELD_BYTES),
            ("command", MAX_COMMAND_BYTES),
            ("reason", MAX_FIELD_BYTES),
            ("cwd", MAX_FIELD_BYTES),
        ] {
            assert!(
                check_run_command(run_params(field, "a".repeat(cap))).is_ok(),
                "exactly at the cap is allowed: {field}"
            );
            let refusal = check_run_command(run_params(field, "a".repeat(cap + 1)))
                .expect_err(&format!("one byte over the cap must be refused: {field}"));
            assert!(refusal.contains(field), "the refusal must name the field: {refusal}");
        }
    }

    #[test]
    fn every_capped_field_of_a_file_write_is_checked() {
        for (field, cap) in [
            ("title", MAX_FIELD_BYTES),
            ("path", MAX_FIELD_BYTES),
            ("content", MAX_CONTENT_BYTES),
            ("patch", MAX_PATCH_BYTES),
            ("reason", MAX_FIELD_BYTES),
        ] {
            assert!(
                Batch::of(write_params(field, "a".repeat(cap))).is_ok(),
                "exactly at the cap is allowed: {field}"
            );
            let refusal = Batch::of(write_params(field, "a".repeat(cap + 1)))
                .expect_err(&format!("one byte over the cap must be refused: {field}"));
            assert!(refusal.contains(field), "the refusal must name the field: {refusal}");
        }
    }

    #[test]
    fn the_caps_leave_room_for_ordinary_work() {
        // A cap that refuses ordinary work is not a cap, it is an outage. The
        // sizes are part of the tool contract, so they are pinned here rather
        // than left to drift.
        assert!(
            check_run_command(run_params("command", "a".repeat(8 * 1024))).is_ok(),
            "an 8 KB inline script is ordinary work"
        );
        assert!(
            check_run_command(run_params("title", "a".repeat(2 * 1024))).is_ok(),
            "a long but sane title is ordinary work"
        );
        assert!(
            Batch::of(write_params("content", "a".repeat(100 * 1024))).is_ok(),
            "a 100 KB config file is ordinary work"
        );
        assert!(
            Batch::of(write_params("path", "a".repeat(2 * 1024))).is_ok(),
            "a deep path is ordinary work"
        );
        assert!(
            Batch::of(write_params("patch", "a".repeat(100 * 1024))).is_ok(),
            "a large patch of a large file is ordinary work"
        );
    }

    #[test]
    fn the_two_forms_of_a_swap_are_capped_at_the_same_number() {
        // Not a coincidence to be preserved by hand: the two forms say the
        // same thing, so how a request is encoded must not change how much of
        // a file a person can be asked to read. A larger allowance for the
        // patch would make it a way around the cap on `content`.
        assert_eq!(MAX_PATCH_BYTES, MAX_CONTENT_BYTES);
    }

    #[test]
    fn the_cap_counts_bytes_not_characters() {
        // Four bytes each, one character each. A cap that counted characters
        // would let four times as much through.
        let astral = "\u{1f600}".repeat(MAX_FIELD_BYTES / 4);
        assert_eq!(astral.chars().count(), MAX_FIELD_BYTES / 4);
        assert!(check_run_command(run_params("title", astral.clone())).is_ok());
        let one_over = format!("{astral}\u{1f600}");
        assert!(check_run_command(run_params("title", one_over)).is_err());
    }

    #[test]
    fn an_over_cap_call_is_told_it_was_not_a_decision() {
        let refusal = within_cap("command", &"a".repeat(MAX_COMMAND_BYTES + 1), MAX_COMMAND_BYTES)
            .expect_err("over the cap");
        // The agent has to be able to tell this apart from a human saying no,
        // or it will report a denial nobody made.
        assert!(refusal.contains("nothing ran"), "{refusal}");
        assert!(refusal.contains("nobody was asked"), "{refusal}");
        assert!(refusal.contains("not a decision by the user"), "{refusal}");
        assert!(refusal.contains(&MAX_COMMAND_BYTES.to_string()), "{refusal}");
    }

    #[test]
    fn nothing_is_truncated() {
        // The cap refuses; it never shortens. A command the user approved must
        // be the command the agent sent.
        let long = "a".repeat(MAX_COMMAND_BYTES + 1);
        let refusal = check_run_command(run_params("command", long.clone()));
        assert!(refusal.is_err());
        let params = BatchParams::from(run_params("command", long.clone()));
        assert_eq!(
            params.operations[0].command.as_deref(),
            Some(long.as_str()),
            "the input must be left exactly as it came in"
        );
    }

    #[tokio::test]
    async fn the_cap_refuses_before_the_tool_body_runs() {
        let (_dir, daemon) = scratch_daemon();
        let over = run_params("command", "a".repeat(MAX_COMMAND_BYTES + 1));
        let result = within(daemon.run_command(over, Caller::quiet())).await;
        assert_eq!(result.is_error, Some(true));
        let text = result_text(&result);
        assert!(text.contains("`command` is"), "the cap must answer, not the body: {text}");
    }

    #[tokio::test]
    async fn a_call_within_the_cap_reaches_the_body() {
        // The window here is a program that exits at once, so reaching the
        // body reads as a dead prompt — which is the point: it is not the
        // cap's refusal.
        let (_dir, daemon) = scratch_daemon();
        let at_the_cap = run_params("command", "a".repeat(MAX_COMMAND_BYTES));
        let text = result_text(&within(daemon.run_command(at_the_cap, Caller::quiet())).await);
        assert!(!text.contains("byte limit"), "the cap must not answer: {text}");

        let at_the_cap = write_params("content", "a".repeat(MAX_CONTENT_BYTES));
        let text = result_text(&within(daemon.batch(at_the_cap, Caller::quiet())).await);
        assert!(!text.contains("byte limit"), "the cap must not answer: {text}");
    }

    // --- what an operation can be -----------------------------------------

    #[test]
    fn run_command_is_a_batch_of_exactly_one_command_and_nothing_else() {
        // The alias is the conversion, so the conversion is what is pinned:
        // every field lands where the batch reads it, nothing lands anywhere
        // else, and the result is the batch a `batch` call spelling the same
        // command would have made. If `run_command` ever grows a field the
        // batch does not carry, this is where it has nowhere to go.
        let params = RunCommandParams {
            run_with: None,
            title: "Install ripgrep".to_string(),
            command: "pacman -S ripgrep".to_string(),
            reason: "the search is slow".to_string(),
            root: true,
            cwd: Some("/srv".to_string()),
            interactive: true,
        };
        let batch = check_run_command(params).expect("an ordinary call passes the boundary");
        assert_eq!(
            batch,
            Batch {
                title: "Install ripgrep".to_string(),
                reason: "the search is slow".to_string(),
                operations: vec![Operation::Command {
                    interpreter: Interpreter::shell(),
                    command: "pacman -S ripgrep".to_string(),
                    cwd: Some("/srv".to_string()),
                    interactive: true,
                    root: true,
                }],
                stop_on_failure: false,
                over_cap: false,
            }
        );

        let spelled_as_a_batch = Batch::of(BatchParams {
            title: "Install ripgrep".to_string(),
            reason: "the search is slow".to_string(),
            operations: vec![OperationParams {
                command: Some("pacman -S ripgrep".to_string()),
                cwd: Some("/srv".to_string()),
                interactive: Some(true),
                root: true,
                ..a_write()
            }],
            stop_on_failure: false,
        })
        .expect("and so does the same call spelled as a batch");
        assert_eq!(batch, spelled_as_a_batch);
    }

    #[test]
    fn a_request_may_name_what_reads_its_command() {
        // The whole point: the program travels as one argument, so nothing
        // in it is quoted, split or expanded on the way. The alternative an
        // agent reaches for is `bash -c` wrapping `python3 - <<PY`, which is
        // two layers of quoting over a program that is not shell.
        let mut params = run_params("command", "print('hi')".to_string());
        params.run_with = Some("python3".to_string());
        let batch = check_run_command(params).expect("a named interpreter passes the boundary");
        let [Operation::Command { command, interpreter, .. }] = &batch.operations[..] else {
            panic!("{:?}", batch.operations)
        };
        assert_eq!(command, "print('hi')");
        assert_eq!(interpreter.argv(command), vec!["python3", "-c", "print('hi')"]);
        assert_eq!(interpreter.language(), Language::Python);
    }

    #[test]
    fn a_request_that_names_nothing_gets_the_shell_it_always_got() {
        let batch = check_run_command(run_params("command", "ls -l".to_string())).expect("passes");
        let [Operation::Command { command, interpreter, .. }] = &batch.operations[..] else {
            panic!("{:?}", batch.operations)
        };
        assert_eq!(interpreter.argv(command), crate::exec::shell_argv("ls -l"));
    }

    #[test]
    fn an_interpreter_hatch_cannot_hand_a_program_to_is_refused_with_the_list() {
        // Refused, not guessed at. hatch has to know *how* a program is given
        // to an interpreter, and an invented flag builds an argv that fails
        // at the far end with the reader having approved something that never
        // ran. The sentence has to leave the agent somewhere to go, so it
        // names both the list and the way round it.
        let mut params = run_params("command", "SELECT 1".to_string());
        params.run_with = Some("psql".to_string());
        let message = check_run_command(params).expect_err("an unknown interpreter is refused");

        assert!(message.contains("psql"), "the name it refused is not in it: {message}");
        for known in ["`python`", "`node`", "`bash`"] {
            assert!(message.contains(known), "the list is not in it: {message}");
        }
        assert!(message.contains("`command`"), "no way round it was offered: {message}");
        assert!(
            !message.contains("nobody decided"),
            "a boundary refusal read as a denial: {message}"
        );
    }

    #[test]
    fn a_file_write_that_names_an_interpreter_is_refused() {
        // A write lands bytes and runs nothing. An ignored field is a part of
        // the call the agent believes was honoured.
        let mut params = write_params("content", "c".to_string());
        params.operations[0].run_with = Some("python3".to_string());
        let message = Batch::of(params).expect_err("a write with an interpreter is refused");
        assert!(message.contains("run_with"), "{message}");
        assert!(message.contains("only a command has"), "{message}");
    }

    #[test]
    fn a_batch_over_the_operation_cap_is_told_the_limit_is_temporary_and_not_a_refusal() {
        // A tool that takes a list and turns away every list longer than one
        // reads as broken, and an agent that meets that once goes back to
        // writing files with here-documents. So the sentence has to say the
        // three things that make it survivable: the limit is this build's and
        // temporary, nobody judged anything, and what to send instead -- and
        // it must not open with the word every other boundary refusal opens
        // with.
        let over = MAX_OPERATIONS_RECORDED + 1;
        let mut params = write_params("content", "c".to_string());
        params.operations = vec![params.operations[0].clone(); over];
        let message = Batch::of(params).expect_err("over the recorded bound does not pass");

        assert!(message.contains(&over.to_string()), "the count it carried is not named: {message}");
        for claim in ["temporary", "nothing ran", "nobody decided anything", "batches of one"] {
            assert!(message.contains(claim), "the message does not say {claim:?}: {message}");
        }
        assert!(!message.contains("refused"), "a temporary limit reads as a refusal: {message}");
        assert!(!message.contains("denied"), "{message}");
        assert!(
            message.contains("here-document"),
            "the one wrong way round the limit is not named: {message}"
        );

        // An over-cap batch whose operations are also malformed hears about
        // the cap, because that is the thing standing between it and running
        // at all -- on either side of the recorded bound.
        for length in [MAX_OPERATIONS + 1, over] {
            let mut malformed = write_params("content", "c".to_string());
            malformed.operations = vec![a_write(); length];
            let message = Batch::of(malformed).expect_err("still over the cap");
            assert!(message.contains("temporary"), "{length}: {message}");
        }

        // And within the bound it passes, marked, to be recorded and refused
        // further in. Only the boundary marks it.
        let mut within = write_params("content", "c".to_string());
        within.operations = vec![within.operations[0].clone(); MAX_OPERATIONS + 1];
        assert!(Batch::of(within).expect("within the recorded bound").over_cap);
        assert!(!Batch::of(write_params("content", "c".to_string())).unwrap().over_cap);

        // And an empty list is not the cap: it is a call with nothing in it.
        let mut empty = write_params("content", "c".to_string());
        empty.operations.clear();
        let message = Batch::of(empty).expect_err("an empty batch does not pass");
        assert!(message.contains("no operations"), "{message}");
        assert!(message.contains("nothing ran"), "{message}");
    }

    #[test]
    fn an_operation_is_a_write_or_a_command_and_carries_only_that_kinds_fields() {
        let with = |edit: &dyn Fn(&mut OperationParams)| {
            let mut operation = a_write();
            edit(&mut operation);
            let mut params = write_params("content", "c".to_string());
            params.operations = vec![operation];
            Batch::of(params)
        };
        type Edit<'a> = &'a dyn Fn(&mut OperationParams);
        let cases: [(&str, Edit); 8] = [
            ("both `path` and `command`", &|o| {
                o.path = Some("/etc/hosts".into());
                o.content = Some("x".into());
                o.command = Some("true".into());
            }),
            ("neither `path` nor `command`", &|o| o.root = true),
            ("carries `cwd`", &|o| {
                o.path = Some("/etc/hosts".into());
                o.content = Some("x".into());
                o.cwd = Some("/".into());
            }),
            ("carries `interactive`", &|o| {
                o.path = Some("/etc/hosts".into());
                o.content = Some("x".into());
                o.interactive = Some(false);
            }),
            ("carries `content`", &|o| {
                o.command = Some("true".into());
                o.content = Some("x".into());
            }),
            ("carries `patch`", &|o| {
                o.command = Some("true".into());
                o.patch = Some("@@ -1 +1 @@\n-a\n+b\n".into());
            }),
            ("carries both", &|o| {
                o.path = Some("/etc/hosts".into());
                o.content = Some("x".into());
                o.patch = Some("@@ -1 +1 @@\n-a\n+b\n".into());
            }),
            ("carries neither", &|o| o.path = Some("/etc/hosts".into())),
        ];
        for (needle, edit) in cases {
            let refusal = with(edit).expect_err(&format!("{needle} passed the boundary"));
            assert!(refusal.contains(needle), "the refusal does not say {needle:?}: {refusal}");
            assert!(refusal.contains("nothing ran"), "{refusal}");
            assert!(refusal.contains("not a decision by the user"), "{refusal}");
        }

        // And the two well-formed shapes pass, with `interactive` left out
        // meaning no terminal rather than being refused.
        assert!(matches!(
            with(&|o| {
                o.path = Some("/etc/hosts".into());
                o.patch = Some("@@ -1 +1 @@\n-a\n+b\n".into());
            })
            .map(|b| b.operations),
            Ok(ops) if matches!(ops[..], [Operation::Write { source: SwapSource::Patch(_), .. }])
        ));
        assert!(matches!(
            with(&|o| o.command = Some("true".into())).map(|b| b.operations),
            Ok(ops) if matches!(ops[..], [Operation::Command { interactive: false, .. }])
        ));
    }

    #[test]
    fn a_field_of_one_of_several_operations_is_named_by_its_place_in_the_list() {
        // Past the cap this is unreachable through the tool, and it is the
        // wording the day the cap lifts: "`content` is too large" is no use
        // to an agent that sent three contents. One operation keeps the
        // spelling a `run_command` call's own field has.
        let over = OperationParams {
            path: Some("/etc/hosts".into()),
            content: Some("a".repeat(MAX_CONTENT_BYTES + 1)),
            ..a_write()
        };
        let named = |count: usize, index: usize| {
            move |name: &str| match count {
                1 => name.to_string(),
                _ => format!("operations[{index}].{name}"),
            }
        };
        let alone = Operation::of(over.clone(), &named(1, 0)).expect_err("over the cap");
        assert!(alone.contains("`content` is"), "{alone}");
        let third = Operation::of(over, &named(3, 2)).expect_err("over the cap");
        assert!(third.contains("`operations[2].content` is"), "{third}");
    }

    fn result_text(result: &CallToolResult) -> String {
        result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("")
    }

    // --- the declared tools ---------------------------------------------

    #[test]
    fn declares_exactly_the_two_tools() {
        // `swap_file` is not among them. Every guarantee it carried is a
        // property of writing a file on this host and is tested below through
        // `batch`; what is gone is a second way to ask for it.
        let mut names: Vec<String> = Hatch::new(bare_daemon(test_config()))
            .described_tools()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        names.sort_unstable();
        assert_eq!(names, ["batch", "run_command"]);
    }

    #[test]
    fn a_batch_only_hatch_offers_one_tool_and_it_is_the_larger_one() {
        // The one that can write a file. `run_command` is a batch of exactly
        // one command -- the test of that name says so -- so hiding it takes
        // nothing away, and leaving it visible is what lets an agent reach
        // for the tool that cannot write and then write with a here-document
        // instead.
        let mut config = test_config();
        config.tools = crate::config::Tools::Batch;
        let names: Vec<String> = Hatch::new(bare_daemon(config))
            .described_tools()
            .into_iter()
            .map(|t| t.name.to_string())
            .collect();
        assert_eq!(names, ["batch"]);
    }

    #[test]
    fn both_tools_are_offered_unless_the_config_says_otherwise() {
        assert_eq!(Config::default().tools, crate::config::Tools::Both);
    }

    #[test]
    fn every_tool_has_a_runtime_description() {
        let config = test_config();
        let descriptions = tool_descriptions(&config);
        for tool in Hatch::new(bare_daemon(config)).described_tools() {
            assert!(
                descriptions.for_tool(&tool.name).is_some(),
                "{} would ship the macro's placeholder",
                tool.name
            );
        }
    }

    #[test]
    fn each_tool_sends_a_file_edit_to_the_batch() {
        // An agent that writes a config with `cat > file` or `sed -i` has not
        // done anything hatch forbids — but it has swapped a diff, a landing
        // mode, a symlink check and a drift check for a shell line the reader
        // has to simulate in their head. The descriptions are the only place
        // that choice is made, so both sides say it: one says where a file
        // edit belongs, the other says it is the place.
        let descriptions = tool_descriptions(&test_config());
        let run = descriptions.for_tool("run_command").expect("run_command is described");
        let batch = descriptions.for_tool("batch").expect("batch is described");

        assert!(run.contains("use `batch` instead"), "run_command does not send a file edit on: {run}");
        assert!(
            batch.contains("tool for anything that touches a file"),
            "batch does not claim file writes: {batch}"
        );
        // The shapes an agent actually reaches for, named rather than implied,
        // on both sides.
        for reach in ["sed -i", "here-document", "tee"] {
            assert!(run.contains(reach), "run_command does not name {reach:?}: {run}");
            assert!(batch.contains(reach), "batch does not name {reach:?}: {batch}");
        }
        // And the division of labour is stated from the other end too: a
        // single command has a shortcut, and the shortcut says what it is.
        assert!(batch.contains("`run_command` is the shortcut"), "{batch}");
        assert!(run.contains("shortcut for a `batch` of exactly one command"), "{run}");
    }

    #[test]
    fn the_batch_description_points_an_edit_at_the_cheap_form() {
        // The description is where the choice between the two forms is
        // actually made: a description that argued against the incentive
        // would lose, so it has to make the cheap path the obvious one and
        // say plainly which is which. Both names, both jobs, and the rule
        // that exactly one of them belongs in a write.
        let batch = tool_descriptions(&test_config())
            .for_tool("batch")
            .expect("batch is described")
            .to_string();

        assert!(batch.contains("Send `patch`"), "the cheap form is not the obvious one: {batch}");
        for claim in ["create", "replace one wholesale", "Both is an error"] {
            assert!(batch.contains(claim), "the description does not say {claim:?}: {batch}");
        }
        // What a refusal will cost it, said before it costs anything.
        assert!(
            batch.contains("never searches nearby"),
            "an agent must learn the no-fuzz rule here, not from a refusal: {batch}"
        );
    }

    #[test]
    fn the_batch_description_asks_for_grouping_and_says_what_follows_a_failure() {
        // Two things an agent can only learn from this text before it costs
        // a round trip. That related operations go in one batch -- and *not*
        // the cap: this text used to say "one operation per batch for now",
        // agents did exactly that, and a list nobody sends measures nothing.
        // The cap is said by the refusal instead, which is recorded; see
        // `MAX_OPERATIONS_RECORDED`. And the execution contract: order, the
        // three outcomes, the default, the option that changes it, the
        // failures no option runs past, and that nothing is undone.
        let batch = tool_descriptions(&test_config())
            .for_tool("batch")
            .expect("batch is described")
            .to_string();

        assert!(batch.contains("in one batch"), "{batch}");
        for discouraging in ["per batch", "for now", "as a batch of its own", "batch of one"] {
            assert!(!batch.contains(discouraging), "it still says {discouraging:?}: {batch}");
        }
        for claim in [
            "in the order you list them",
            "done, failed, or not attempted",
            "`stop_on_failure`",
            "carries on past a failed operation",
            "exits with a non-zero status",
            "changed after hatch read it to draw the diff",
            "sees which you chose",
            "killed, ran out of time",
            "Nothing is ever rolled back",
        ] {
            assert!(batch.contains(claim), "the description does not say {claim:?}: {batch}");
        }
    }

    #[test]
    fn the_example_call_in_the_batch_description_is_one_hatch_accepts() {
        // Agents in a client that wraps hatch as one tool kept putting
        // `title` and `reason` inside each operation. The example is what
        // shows where they go, so it has to be a call the boundary takes as
        // it stands -- an example that fails validation teaches the failure.
        let batch = tool_descriptions(&test_config())
            .for_tool("batch")
            .expect("batch is described")
            .to_string();
        let start = batch.find("{\"title\"").expect("the description carries an example call");
        let end = start + batch[start..].find("]}").expect("the example closes") + 2;
        let example: serde_json::Value = serde_json::from_str(&batch[start..end])
            .unwrap_or_else(|e| panic!("the example is not JSON ({e}): {}", &batch[start..end]));

        for operation in example["operations"].as_array().expect("operations is a list") {
            for field in ["title", "reason"] {
                assert!(operation.get(field).is_none(), "an operation carries {field}: {operation}");
            }
        }
        let params: BatchParams = serde_json::from_value(example).expect("the example deserialises");
        let accepted = Batch::of(params).expect("the example passes the boundary");
        assert_eq!(accepted.operations.len(), 2, "the example shows a write and a command");
    }

    #[test]
    fn a_batch_only_hatch_never_mentions_the_tool_it_hides() {
        // Told that a command's fields "mean what they mean in `run_command`"
        // by a hatch that does not offer `run_command`, agents built every
        // operation in that tool's shape and every call failed validation.
        let only = Config { tools: crate::config::Tools::Batch, ..test_config() };
        let batch = tool_descriptions(&only).for_tool("batch").expect("described").to_string();
        assert!(!batch.contains("run_command"), "{batch}");
        // Where it is offered, the shortcut is still named.
        let both = Config { tools: crate::config::Tools::Both, ..test_config() };
        let batch = tool_descriptions(&both).for_tool("batch").expect("described").to_string();
        assert!(batch.contains("`run_command` is the shortcut"), "{batch}");
    }

    #[test]
    fn both_descriptions_name_every_interpreter_the_boundary_accepts() {
        // The list is the table's, so neither description can offer a name
        // the boundary refuses or leave out one it takes.
        let descriptions = tool_descriptions(&test_config());
        for tool in ["batch", "run_command"] {
            let text = descriptions.for_tool(tool).expect("described");
            for name in Interpreter::known() {
                assert!(text.contains(&format!("`{name}`")), "{tool} does not name {name}");
            }
        }
    }

    #[test]
    fn the_listed_descriptions_are_the_runtime_ones() {
        let config = test_config();
        let descriptions = tool_descriptions(&config);
        for tool in Hatch::new(bare_daemon(config)).described_tools() {
            assert_eq!(
                tool.description.as_deref(),
                descriptions.for_tool(&tool.name),
                "{} kept a description that is not the runtime one",
                tool.name
            );
        }
    }

    #[test]
    fn each_tool_gets_its_own_description() {
        let descriptions = tool_descriptions(&Config::default());
        assert_ne!(descriptions.for_tool("run_command"), descriptions.for_tool("batch"));
        assert_eq!(descriptions.for_tool("swap_file"), None, "a removed tool is still described");
        assert_eq!(descriptions.for_tool("nothing_of_the_sort"), None);
    }

    #[test]
    fn the_blocking_bound_follows_the_config() {
        // Guards against interpolating the approval timeout alone, which
        // understates the bound by more than three times -- and, for the
        // batch, against counting one execution for a call that may carry
        // several. The review is the approval's number again, so it is the
        // 11 counted a second time.
        let config = Config { timeout_secs: 11, exec_timeout_secs: 700, ..Config::default() };
        let descriptions = tool_descriptions(&config);
        let run = descriptions.for_tool("run_command").unwrap();
        let batch = descriptions.for_tool("batch").unwrap();
        assert!(run.contains("722"), "run_command must state the full bound: {run}");
        let batch_bound = 11 + (700 + 11) * MAX_OPERATIONS as u64;
        assert!(
            batch.contains(&format!("up to {batch_bound} seconds")),
            "batch must state the bound for its largest call: {batch}"
        );
        for text in [run, batch] {
            assert!(text.contains("11s"), "the approval half must be named too: {text}");
            assert!(text.contains("700s"), "the execution half must be named too: {text}");
        }
        assert!(batch.contains("700s for each operation"), "{batch}");
    }

    #[test]
    fn both_descriptions_narrow_when_to_reach_for_the_tool() {
        let descriptions = tool_descriptions(&Config::default());
        for name in ["run_command", "batch"] {
            let text = descriptions.for_tool(name).unwrap();
            assert!(text.contains("only when"), "{name} must say when not to: {text}");
            assert!(text.contains("workspace"), "{name} must point at the workspace: {text}");
        }
        assert!(
            descriptions.for_tool("run_command").unwrap().contains("Batch related commands"),
            "run_command must ask for one command rather than a chain of calls"
        );
    }

    // --- the tools over the wire -----------------------------------------

    /// One JSON-RPC POST to `/mcp`, authenticated, returning the response
    /// headers and the decoded result.
    ///
    /// The transport answers in SSE by default, so the body is a stream of
    /// `data:` lines rather than a bare JSON object.
    async fn rpc(
        addr: std::net::SocketAddr,
        session: Option<&str>,
        body: serde_json::Value,
    ) -> (reqwest::header::HeaderMap, Option<serde_json::Value>) {
        let mut request = reqwest::Client::new()
            .post(format!("http://{addr}/mcp"))
            .header("Authorization", "Bearer test-token")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .body(body.to_string());
        if let Some(id) = session {
            request = request.header("Mcp-Session-Id", id);
        }
        let response = request.send().await.unwrap();
        assert!(response.status().is_success(), "{:?} for {body}", response.status());
        let headers = response.headers().clone();
        let text = response.text().await.unwrap();
        // The stream opens with a priming event carrying an empty `data:`,
        // so take the first one that actually holds a message.
        let decoded = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .find(|payload| payload.starts_with('{'))
            .or(if text.starts_with('{') { Some(text.as_str()) } else { None })
            .map(|json| serde_json::from_str(json).unwrap());
        (headers, decoded)
    }

    /// [`rpc`] without the socket: the router called directly, in memory.
    ///
    /// For the tests on a paused clock. A paused clock skips ahead whenever
    /// every task is waiting, and waiting on a socket counts, so over a real
    /// connection it would skip past a timeout nobody had reached. The status
    /// is returned rather than asserted, because what these tests ask about is
    /// sometimes a 404.
    async fn rpc_in_memory(
        app: &Router,
        session: Option<&str>,
        body: serde_json::Value,
    ) -> (axum::http::StatusCode, axum::http::HeaderMap, Option<serde_json::Value>) {
        use tower::ServiceExt as _;
        let mut request = axum::http::Request::post("/mcp")
            .header("Host", "127.0.0.1")
            .header("Authorization", "Bearer test-token")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream");
        if let Some(id) = session {
            request = request.header("Mcp-Session-Id", id);
        }
        let request = request.body(axum::body::Body::from(body.to_string())).unwrap();
        let (parts, body) = app.clone().oneshot(request).await.unwrap().into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let decoded = text
            .lines()
            .filter_map(|line| line.strip_prefix("data:"))
            .map(str::trim)
            .find(|payload| payload.starts_with('{'))
            .and_then(|json| serde_json::from_str(json).ok());
        (parts.status, parts.headers, decoded)
    }

    #[tokio::test(start_paused = true)]
    async fn a_session_left_quiet_overnight_is_still_there() {
        // The window that appears and vanishes within a second. A session
        // dropped for being quiet answers the next call with a 404, and the
        // client's own retry of that call is the window -- which the client
        // then abandons. So a session has to outlast the quiet between two
        // calls, and a night is the longest of those there is.
        let app = app(bare_daemon(test_config()));
        let (status, headers, _) = rpc_in_memory(
            &app,
            None,
            serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" },
                },
            }),
        )
        .await;
        assert!(status.is_success(), "{status}");
        let session = headers.get("mcp-session-id").map(|v| v.to_str().unwrap().to_string());
        assert!(session.is_some(), "the handshake handed out no session");
        rpc_in_memory(
            &app,
            session.as_deref(),
            serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        )
        .await;
        let list = serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });

        tokio::time::sleep(Duration::from_secs(12 * 60 * 60)).await;
        let (status, _, listed) = rpc_in_memory(&app, session.as_deref(), list.clone()).await;
        assert_eq!(status, 200, "a session quiet for a night was dropped");
        assert!(
            listed.is_some_and(|listed| listed["result"]["tools"].is_array()),
            "the session answered, but not with the tools"
        );

        // And it does end, a day after its last message: a client that left
        // without ending its session does not leave it here for good.
        tokio::time::sleep(SESSION_IDLE + Duration::from_secs(60)).await;
        let (status, _, _) = rpc_in_memory(&app, session.as_deref(), list).await;
        assert_eq!(status, 404, "a session nobody has used for over a day is still held");
    }

    #[tokio::test]
    async fn an_authenticated_client_is_served_the_runtime_descriptions() {
        // The whole path a real client walks: the token gets it in, the
        // handshake completes, and `tools/list` answers with the descriptions
        // built from the running config rather than the macro's placeholders.
        tokio::time::timeout(CEILING, async {
            let (addr, task) = spawn(test_config()).await;

            let (headers, initialized) = rpc(
                addr,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" },
                    },
                }),
            )
            .await;
            let initialized = initialized.expect("initialize must answer");
            assert_eq!(initialized["result"]["serverInfo"]["name"], "hatch");
            let session = headers
                .get("mcp-session-id")
                .map(|v| v.to_str().unwrap().to_string());

            rpc(
                addr,
                session.as_deref(),
                serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;

            let (_, listed) = rpc(
                addr,
                session.as_deref(),
                serde_json::json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            )
            .await;
            let tools = listed.expect("tools/list must answer")["result"]["tools"]
                .as_array()
                .expect("a tool list")
                .clone();

            let names: Vec<&str> =
                tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, ["batch", "run_command"], "both tools must be offered");
            for tool in &tools {
                let description = tool["description"].as_str().unwrap();
                assert!(
                    description.contains("1500"),
                    "{} shipped a description without the blocking bound: {description}",
                    tool["name"]
                );
            }

            // The schema is the only thing an agent reads before it writes a
            // call, so a batch whose operations advertise one form of write,
            // or one kind of operation, offers one. Every field of an
            // operation is optional there and none can be required: which of
            // them an operation must carry is a rule about the set, and the
            // one place it is enforced is `Batch::of`, where a refusal can be
            // a sentence.
            let batch = tools.iter().find(|t| t["name"] == "batch").expect("batch is listed");
            let schema = &batch["inputSchema"];
            let required = |at: &serde_json::Value, name: &str| {
                at["required"].as_array().is_some_and(|r| r.iter().any(|field| field == name))
            };
            for field in ["title", "reason", "operations"] {
                assert!(required(schema, field), "a batch without {field} is accepted: {schema}");
            }
            assert!(
                !required(schema, "stop_on_failure"),
                "the policy has a default and must not be demanded: {schema}"
            );
            // The operation's own schema, wherever the generator put it.
            let items = &schema["properties"]["operations"]["items"];
            let operation = match items["$ref"].as_str() {
                Some(reference) => {
                    let name = reference.rsplit('/').next().expect("a named definition");
                    match &schema["$defs"][name] {
                        serde_json::Value::Null => &schema["definitions"][name],
                        found => found,
                    }
                }
                None => items,
            };
            for field in ["path", "content", "patch", "command", "cwd", "interactive", "root"] {
                assert!(
                    !operation["properties"][field].is_null(),
                    "an operation does not advertise {field}: {schema}"
                );
                assert!(
                    !required(operation, field),
                    "{field} is required on its own, which refuses every operation without it: \
                     {schema}"
                );
            }

            task.abort();
        })
        .await
        .expect("the handshake must finish well inside the ceiling");
    }

    // --- startup ---------------------------------------------------------

    #[test]
    fn only_loopback_names_are_accepted_as_hosts() {
        let hosts = loopback_hosts();
        for name in ["127.0.0.1", "localhost", "::1"] {
            assert!(hosts.iter().any(|h| h == name), "{name} must be reachable");
        }
        assert!(
            !hosts.iter().any(|h| h == "0.0.0.0" || h.is_empty()),
            "an entry that means \"anything\" would undo the protection"
        );
    }

    #[test]
    fn a_write_hatch_could_not_confirm_says_so_rather_than_reading_as_confirmed() {
        // The ordinary ending adds nothing: hatch looked, it matched.
        assert_eq!(confirmation_note(&crate::swap::Landed::AsApproved), "");
        // Not looking is a different answer from looking and agreeing, and
        // the agent is told which one it got. Folding this into silence would
        // make "wrote it" mean two different things.
        let note = confirmation_note(&crate::swap::Landed::Unchecked {
            why: "/etc/secret could not be examined afterwards: Permission denied".to_string(),
        });
        assert!(note.contains("could not re-examine"), "{note}");
        assert!(note.contains("Permission denied"), "{note}");
    }

    #[test]
    fn an_unaccountable_root_write_names_the_file_a_reader_has_to_look_at() {
        let path = Path::new("/etc/systemd/zram-generator.conf");
        let unclear = RootOutcome::Unclear {
            exit: None,
            message: "hatch ended it at the deadline".to_string(),
        };

        let note = root_write_note(&unclear, path, "");
        // `install` truncates rather than renaming, so an unaccountable root
        // write leaves a named file possibly neither version. Naming it is
        // the one thing the reader can act on.
        assert!(note.contains("zram-generator.conf"), "{note}");
        assert!(note.contains("not a rename"), "{note}");

        // Every other outcome means nothing was written, so there is no file
        // to send anybody to look at — only what the elevation said.
        let denied = root_write_note(&RootOutcome::Denied, path, "Access denied
rest");
        assert_eq!(denied, "Access denied");
        assert!(!denied.contains("zram-generator.conf"), "{denied}");
    }

    #[test]
    fn the_first_line_is_what_reaches_a_reader_from_another_programs_diagnostics() {
        // This decides which part of the elevation program's standard error
        // is quoted back to the agent and drawn in the window, so an empty
        // answer is a message that says a root operation failed and does not
        // say why.
        assert_eq!(
            first_line("Failed to start transient service unit: Access denied
more
"),
            "Failed to start transient service unit: Access denied"
        );
        assert_eq!(first_line("  padded  
second"), "padded");
        // Nothing to quote is an empty answer, which the callers test for
        // before they build a message around it.
        assert_eq!(first_line(""), "");
        assert_eq!(first_line("

later"), "");
    }

    #[test]
    fn only_an_elevated_operation_makes_the_ticker_mention_a_password() {
        let run = |elevated| {
            Work::Run(RunPlan {
                argv: Vec::new(),
                env: Env::new(),
                cwd: PathBuf::from("/"),
                elevated,
                asked_for_a_terminal: false,
            })
        };
        let swap = |root| Work::Swap {
            path: PathBuf::from("/etc/hosts"),
            content: Vec::new(),
            plan: SwapPlan {
                kind: PlanKind::Create,
                landing_mode: 0o644,
                landing_owner: crate::swap::Principal::user(0),
                landing_group: crate::swap::Principal::group(0),
                hash_before: None,
                size_delta: 0,
            },
            root,
        };
        assert!(run(true).elevated());
        assert!(!run(false).elevated());
        assert!(swap(true).elevated());
        assert!(!swap(false).elevated());
    }

    #[test]
    fn the_elevated_phase_says_something_the_others_do_not() {
        // The ticker is what keeps a long wait alive: each notification
        // resets the client's idle timer, and the longest silence on a root
        // request is the one where a password dialog is sitting unanswered.
        // So the phase has to survive the round trip through the atomic, and
        // it has to say something an ordinary run does not.
        for phase in
            [Phase::Queued, Phase::AwaitingApproval, Phase::Executing, Phase::Elevating]
        {
            assert_eq!(Phase::of(phase as u8), phase, "{phase:?} did not survive the ticker");
        }
        let elevating = Phase::Elevating.message();
        assert!(elevating.contains("password"), "{elevating}");
        assert_ne!(elevating, Phase::Executing.message());
        // And it stays true for the whole elevated run, because hatch is
        // never told the password was typed: there is no moment at which it
        // could honestly change to "running".
        assert!(elevating.contains("running"), "{elevating}");
    }

    #[test]
    fn the_sweep_clears_what_a_crashed_run_left_staged() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::scratch(dir.path());
        Config::load_or_create(&paths).unwrap();
        let stage = paths.stage_dir();
        std::fs::write(stage.join("leftover"), b"approved yesterday, never written").unwrap();
        std::fs::create_dir(stage.join("nested")).unwrap();
        std::fs::write(stage.join("nested").join("deeper"), b"more of it").unwrap();

        sweep_stage(&stage).unwrap();

        assert_eq!(std::fs::read_dir(&stage).unwrap().count(), 0, "the stage must be empty");
        assert!(stage.is_dir(), "the sweep must leave the directory itself");
    }

    #[tokio::test]
    async fn binding_a_held_port_says_which_address_and_what_to_do() {
        tokio::time::timeout(CEILING, async {
            let held = bind(0).await.unwrap();
            let port = held.local_addr().unwrap().port();
            let error = bind(port).await.expect_err("the port is held");
            let text = format!("{error:#}");
            assert!(text.contains(&port.to_string()), "{text}");
            assert!(text.contains("config.toml"), "the user needs the way out: {text}");
        })
        .await
        .expect("binding must not hang");
    }

    // --- the request flow -------------------------------------------------

    /// The verdict mapping, the deadline, the two abandonments and the
    /// post-approval rule, driven against a scripted window.
    ///
    /// Behind the feature and not `cfg(test)` for the same reason
    /// `StubPrompter` is: the integration tests link the library compiled
    /// without `cfg(test)`.
    #[cfg(feature = "test-stub-prompter")]
    mod flow {
        use super::*;
        use crate::audit::LogVerdict;
        use crate::exec::elevate::Rehearsed;
        use crate::prompter::{ProcessPrompter, Reply, Reviewer, StubPrompter};
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        use crate::protocol::{Verdict, approved};

        /// One daemon over a temporary hatch directory, with a scripted
        /// window in front of it.
        struct Harness {
            /// The temporary root the three directories sit under, held so
            /// that they outlive the harness.
            dir: tempfile::TempDir,
            paths: Paths,
            daemon: Arc<Daemon>,
            prompter: Arc<StubPrompter>,
        }

        /// A config whose two clocks are short enough for a test to wait out
        /// and long enough that a working path never hits them.
        fn quick(paths: &Paths) -> Config {
            let mut config = Config::load_or_create(paths).unwrap();
            config.timeout_secs = 1;
            config.exec_timeout_secs = 8;
            // The default `cwd`. A directory that exists, and one this test
            // owns, so nothing depends on the machine's real home.
            std::fs::create_dir_all(paths.home()).unwrap();
            config.exec_env.insert("HOME".to_string(), paths.home().display().to_string());
            config
        }

        impl Harness {
            fn new(script: Vec<Reply>) -> Harness {
                Harness::configured(script, |_| {})
            }

            /// The same harness with the config altered first.
            ///
            /// The one thing several of these have to change is `terminal`: a
            /// real one opens a window and a test suite has no screen. What
            /// goes in its place is `bash`, which is a terminal in the only
            /// sense this path depends on — a program handed the runner's path
            /// that starts it and waits — so everything downstream of it is
            /// the code that will really run.
            fn configured(script: Vec<Reply>, edit: impl FnOnce(&mut Config)) -> Harness {
                let dir = tempfile::tempdir().unwrap();
                let paths = Paths::scratch(dir.path());
                let mut config = quick(&paths);
                config.terminal = vec!["bash".to_string()];
                edit(&mut config);
                let prompter = Arc::new(StubPrompter::new(script));
                let daemon =
                    Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));
                Harness { dir, paths, daemon, prompter }
            }

            /// Every audit record written so far, decoded.
            fn logged(&self) -> Vec<serde_json::Value> {
                let path = AuditLog::new(&self.paths.log_dir()).current_path();
                let text = std::fs::read_to_string(path).unwrap_or_default();
                text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
            }

            /// The one record this request produced. Exactly one: the count is
            /// asserted here so that every test which reads a verdict also
            /// proves the record was not written twice or not at all.
            fn only_record(&self) -> serde_json::Value {
                let records = self.logged();
                assert_eq!(records.len(), 1, "exactly one record per request: {records:?}");
                records.into_iter().next().unwrap()
            }

            fn verdict(&self) -> String {
                self.only_record()["verdict"].as_str().unwrap().to_string()
            }
        }

        fn run_of(command: &str) -> RunCommandParams {
            RunCommandParams {
                run_with: None,
                title: "a test".to_string(),
                command: command.to_string(),
                reason: "because a test asked".to_string(),
                root: false,
                cwd: None,
                interactive: false,
            }
        }

        fn approve() -> Reply {
            Reply::verdict(approved(false))
        }

        // --- verdict mapping ----------------------------------------------

        #[tokio::test]
        async fn every_non_approve_verdict_is_a_recoverable_tool_error() {
            for verdict in refusing_verdicts() {
                let (needle, logged) = expected_of(&verdict);
                let harness = Harness::new(vec![Reply::verdict(verdict.clone())]);
                let result = within(harness.daemon.run_command(run_of("true"), Caller::quiet()))
                    .await;

                // A recoverable tool error, never a protocol error: the flow's
                // return type is a `CallToolResult` and not a `Result`, so
                // `Err(ErrorData)` is unreachable by construction. What has to
                // be asserted is that it is marked as an error and carries the
                // note.
                assert_eq!(result.is_error, Some(true), "{verdict:?}");
                let text = result_text(&result);
                assert!(text.contains(needle), "{verdict:?} produced {text}");
                assert_eq!(harness.verdict(), logged.as_str(), "{verdict:?}");
                assert_eq!(
                    harness.only_record()["note"].as_str(),
                    Some(match &verdict {
                        Verdict::Deny { note }
                        | Verdict::Revise { note, .. }
                        | Verdict::SelfRun { note }
                        | Verdict::StopAndSync { note } => note.as_str(),
                        Verdict::Approve { .. } => unreachable!(),
                    }),
                    "the user's own words belong on the line"
                );
            }
        }

        #[tokio::test]
        async fn a_write_the_person_takes_over_asks_them_to_say_when_it_is_done() {
            // The window's button says "I'll write it myself", and a person
            // who edits a file by hand has no output to give back. An agent
            // told to ask for it asks for something that does not exist.
            let harness = Harness::new(vec![Reply::verdict(Verdict::SelfRun {
                note: "I have it open already".to_string(),
            })]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            let result =
                within(harness.daemon.batch(swap_of(&target, "after\n", false), Caller::quiet()))
                    .await;

            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(
                text.contains("not written — the user will make this change themselves"),
                "{text}"
            );
            assert!(text.contains("do not retry it"), "{text}");
            assert!(text.contains("tell you when it is done"), "{text}");
            assert!(!text.contains("output"), "a write has no output to ask for: {text}");
            assert!(!text.contains("run this"), "nobody runs a file: {text}");
            assert!(text.contains("I have it open already"), "{text}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
            assert_eq!(harness.verdict(), "self_run", "one verdict, whatever it is worded as");
        }

        #[tokio::test]
        async fn an_approval_relays_what_the_person_typed_to_both_tools() {
            // The window's field is called "Note to the agent", and an
            // approval was the one press that threw away what was in it.
            // Both tools, because the sentence the note lands after is
            // different in each and the landing must not be.
            let typed = "fine — but check the mount afterwards";
            let approve =
                || Reply::verdict(Verdict::Approve {
                    stream: false,
                    terminal: false,
                    closing: false,
                    review: false,
                    note: typed.to_string(),
                });
            let tail = format!("{USER_NOTE_PREFIX}{typed}");

            let harness = Harness::new(vec![approve()]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            let text = result_text(&result);
            assert_ne!(result.is_error, Some(true), "{text}");
            assert!(text.contains("exit code: 0"), "hatch's own report went missing: {text}");
            assert!(text.ends_with(&tail), "the run said nothing for the user: {text}");
            assert_eq!(harness.only_record()["note"].as_str(), Some(typed));

            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", false), Caller::quiet()),
            )
            .await;
            let text = result_text(&result);
            assert_ne!(result.is_error, Some(true), "{text}");
            assert!(text.contains("wrote "), "hatch's own report went missing: {text}");
            assert!(text.ends_with(&tail), "the write said nothing for the user: {text}");
            assert_eq!(harness.only_record()["note"].as_str(), Some(typed));
        }

        #[tokio::test]
        async fn an_approval_with_an_empty_field_speaks_for_nobody() {
            // Silence is not a message. A label over nothing would have the
            // agent looking for words the person did not write, and an empty
            // string on every approved line would bury the ones they did.
            let harness = Harness::new(vec![approve()]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let text = result_text(&result);
            assert!(!text.contains("the user's note"), "an empty field spoke: {text}");
            assert!(text.ends_with("(empty)\n"), "and nothing was appended at all: {text}");
            assert_eq!(harness.verdict(), "approve");
            assert!(
                harness.only_record().get("note").is_none(),
                "an empty note belongs on no line: {}",
                harness.only_record()
            );
        }

        /// A one-shot HTTP server on loopback: the URL to POST to, and the
        /// request it got, if one came within `wait`.
        async fn a_listener(
            wait: Duration,
        ) -> (String, tokio::task::JoinHandle<Option<String>>) {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/a-topic", listener.local_addr().unwrap());
            let got = tokio::spawn(async move {
                let (mut stream, _) =
                    tokio::time::timeout(wait, listener.accept()).await.ok()?.ok()?;
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                // Until the body is in: the message ends in a full stop, and
                // a JSON body in the brace that closes its object.
                while !request.ends_with(b".") && !request.ends_with(b"}") {
                    let read = tokio::time::timeout(wait, stream.read(&mut buf)).await.ok()?.ok()?;
                    if read == 0 {
                        break;
                    }
                    request.extend_from_slice(&buf[..read]);
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                Some(String::from_utf8_lossy(&request).into_owned())
            });
            (url, got)
        }

        #[tokio::test]
        async fn a_window_nobody_answers_posts_to_the_notify_url_at_half_its_time() {
            let (url, got) = a_listener(Duration::from_secs(10)).await;
            let harness = Harness::configured(vec![Reply::silent()], |config| {
                config.timeout_secs = 2;
                config.notify_url = url;
            });
            let started = std::time::Instant::now();
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            assert!(result_text(&result).contains("timed out awaiting the user"));

            let request = got.await.unwrap().expect("nothing was posted");
            assert!(request.starts_with("POST /a-topic "), "{request}");
            assert!(request.contains("Title: hatch"), "{request}");
            assert!(request.ends_with("is waiting for you: 1 second left to decide."), "{request}");
            // Nothing of the request: not its title, not its command.
            assert!(!request.contains("a test"), "{request}");
            assert!(started.elapsed() >= Duration::from_secs(1), "sent before half the window");
        }

        #[tokio::test]
        async fn a_notify_form_is_posted_as_a_form_with_the_message_in_it() {
            // Pushover's shape, and the credentials are in the body only.
            let (url, got) = a_listener(Duration::from_secs(10)).await;
            let harness = Harness::configured(vec![Reply::silent()], |config| {
                config.timeout_secs = 2;
                config.notify_url = url;
                config.notify_form = std::collections::BTreeMap::from([
                    ("token".to_string(), "app-token".to_string()),
                    ("user".to_string(), "user-key".to_string()),
                ]);
            });
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let request = got.await.unwrap().expect("nothing was posted");
            assert!(request.contains("application/x-www-form-urlencoded"), "{request}");
            assert!(!request.contains("Title: hatch"), "{request}");
            let body = request.split("\r\n\r\n").nth(1).expect("a body");
            let fields = "token=app-token&user=user-key&title=hatch&message=Window%20";
            assert!(body.starts_with(fields), "{body}");
            assert!(body.ends_with("%201%20second%20left%20to%20decide."), "{body}");
        }

        #[tokio::test]
        async fn notify_json_posts_the_title_and_message_as_a_json_object() {
            // A Pushover webhook's shape: the URL is the credential, and it
            // reaches curl through its environment, not its arguments.
            let (url, got) = a_listener(Duration::from_secs(10)).await;
            let harness = Harness::configured(vec![Reply::silent()], |config| {
                config.timeout_secs = 2;
                config.notify_url = url;
                config.notify_json = true;
            });
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let request = got.await.unwrap().expect("nothing was posted");
            assert!(request.starts_with("POST /a-topic "), "{request}");
            assert!(request.contains("Content-Type: application/json"), "{request}");
            assert!(!request.contains("Title: hatch"), "{request}");
            let body = request.split("\r\n\r\n").nth(1).expect("a body");
            let body: serde_json::Value = serde_json::from_str(body).expect("JSON");
            assert_eq!(body["title"], "hatch");
            let message = body["message"].as_str().expect("a message");
            assert!(message.ends_with("is waiting for you: 1 second left to decide."), "{message}");
        }

        #[tokio::test]
        async fn a_window_decided_before_half_its_time_posts_nothing() {
            let (url, got) = a_listener(Duration::from_secs(3)).await;
            let denied = Reply::verdict(Verdict::Deny { note: String::new() });
            let harness = Harness::configured(vec![denied], |config| {
                config.timeout_secs = 2;
                config.notify_url = url;
            });
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            assert_eq!(got.await.unwrap(), None, "a decided window still notified");
        }

        #[tokio::test]
        async fn timeout_is_distinguishable_from_denial() {
            // A window nobody answers. The agent has to be able to tell an
            // absent user from a refusing one, or it reports a decision that
            // was never made.
            let harness = Harness::new(vec![Reply::silent()]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(text.contains("timed out awaiting the user"), "{text}");
            assert!(!text.contains("denied"), "a timeout must not read as a denial: {text}");
            assert_eq!(harness.verdict(), "timeout");
            assert!(harness.prompter.seen().len() == 1, "the window was shown, just unanswered");
        }

        #[tokio::test]
        async fn every_line_says_how_long_the_window_was_on_screen() {
            // The file said what ended a request and could not say whether a
            // person was there. A denial after four seconds is somebody
            // reading; a denial after eighty milliseconds is not a decision
            // at all, and the two were written down identically.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Deny {
                note: "no".to_string(),
            })]);
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let record = harness.only_record();
            assert!(
                record.get("window_ms").is_some_and(serde_json::Value::is_u64),
                "no window lifetime on the line: {record}"
            );
        }

        #[tokio::test]
        async fn a_request_nobody_was_shown_has_no_window_lifetime() {
            // Absent rather than zero. A zero would say the window was on
            // screen and answered instantly, which is the exact reading this
            // field exists to make possible -- so it must not be manufactured
            // for a request that never reached a screen at all.
            let harness = Harness::new(Vec::new());
            let protected = harness.paths.config_file();
            let _ = within(harness.daemon.batch(
                BatchParams {
                    title: "take hatch over".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        path: Some(protected.display().to_string()),
                        content: Some("x".to_string()),
                        root: false,
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            assert!(harness.prompter.seen().is_empty(), "the test stopped refusing early");
            let record = harness.only_record();
            assert_eq!(record["verdict"], "refused");
            assert!(
                record.get("window_ms").is_none(),
                "a request nobody saw claimed a window lifetime: {record}"
            );
        }

        #[tokio::test]
        async fn the_next_window_says_the_last_one_ended_without_anybody() {
            // The complaint this exists for: a window appears, goes away on
            // its own, and the person is never told. The agent learns three
            // different things from the three endings and the reader used to
            // learn none of them, which leaves a denial nobody remembers
            // making as the only available explanation.
            let harness = Harness::new(vec![
                Reply::silent(),
                Reply::verdict(Verdict::Deny { note: String::new() }),
            ]);
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), 2, "two windows were opened");
            assert!(seen[0].unanswered.is_empty(), "the first had nothing to report");
            assert_eq!(seen[1].unanswered.len(), 1, "the second said nothing about the first");
            assert_eq!(seen[1].unanswered[0].how, Unheard::Expired);
            assert_eq!(
                seen[1].unanswered[0].number, seen[0].number,
                "the notice names a window other than the one that ended"
            );
        }

        #[tokio::test]
        async fn a_window_the_agent_dropped_is_reported_to_the_one_that_replaces_it() {
            // The shape read off a real log: a window ends `disconnected`
            // inside a second, the agent asks again, and a second window
            // opens for the same command. From where a reader sits that is a
            // window that popped up, vanished, and came back -- and it is the
            // ending that is *least* about them, so the replacement has to
            // say so. `the_next_window_says_the_last_one_ended_without_anybody`
            // covers the deadline; this covers the ending that arrives in a
            // second rather than in ten minutes.
            let harness = Harness::new(vec![
                Reply::silent(),
                Reply::verdict(Verdict::Deny { note: String::new() }),
            ]);
            let dropped = Hangup::new();
            let caller = Caller {
                cancelled: CancellationToken::new(),
                hangup: Some(dropped.clone()),
                progress: None,
                call_id: None,
            };
            // The drop has to land *after* the window is up, and the wait is
            // not politeness: a request whose caller is already gone is
            // abandoned at the queue and never opens one at all -- which is
            // the right answer and the opposite of what this is about. A
            // window nobody can answer is the one thing a reader sees.
            let daemon = Arc::clone(&harness.daemon);
            let first = tokio::spawn(async move { daemon.run_command(run_of("true"), caller).await });
            let prompter = Arc::clone(&harness.prompter);
            within(async move {
                while prompter.seen().is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await;
            // The stream ends with no `notifications/cancelled` behind it,
            // which is what makes this a drop rather than a cancellation.
            dropped.gone().cancel();
            let _ = within(first).await.expect("the first call finished");
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), 2, "two windows were opened");
            assert_eq!(seen[1].unanswered.len(), 1, "the second said nothing about the first");
            assert_eq!(seen[1].unanswered[0].how, Unheard::AgentLeft);
            assert_eq!(seen[1].unanswered[0].number, seen[0].number);
            // And the log says which ending it was, with how long the window
            // stood: a disconnect is over in under a second, and an answered
            // window is not, which is the difference a reader is trying to
            // account for.
            let first = &harness.logged()[0];
            assert_eq!(first["verdict"], "disconnected");
            assert!(first["window_ms"].is_u64(), "{first}");
        }

        #[tokio::test]
        async fn a_call_the_client_sends_again_names_the_window_that_showed_it() {
            // The shape read off a real log: window 31 approved and running,
            // and window 32 the same command half a second before 31
            // finished, for one call in the agent's transcript. The client
            // had sent the call again on a new connection, so the reader was
            // asked twice for one thing, and approving both runs it twice.
            let harness = Harness::new(vec![approve(), Reply::verdict(Verdict::Deny {
                note: String::new(),
            })]);
            for _ in 0..2 {
                let caller = Caller::quiet().calling("toolu_01");
                let _ = within(harness.daemon.run_command(run_of("true"), caller)).await;
            }

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), 2, "two windows were opened");
            assert_eq!(seen[0].resent, None, "the first send named an earlier window");
            let first = seen[0].number.expect("a numbered window");
            assert_eq!(seen[1].resent, Some(Resent { number: first, ended: EarlierEnd::Approved }));

            // And the log ties the two together, so the same command on two
            // lines reads as one request sent twice.
            let records = harness.logged();
            assert_eq!(records.len(), 2, "{records:?}");
            assert!(records[0].get("same_call_as").is_none(), "{}", records[0]);
            assert_eq!(records[1]["same_call_as"], first, "{}", records[1]);
        }

        #[tokio::test]
        async fn only_the_same_id_with_the_same_arguments_is_the_same_call() {
            // The ID is the client's word, and a client can send any. Matched
            // alone, it would let a new command borrow an old one's window:
            // the reader would be told they had approved a call they have
            // never seen.
            let deny = || Reply::verdict(Verdict::Deny { note: String::new() });
            let harness =
                Harness::new(vec![Reply::silent(), deny(), deny(), deny(), deny(), deny()]);
            let sends = [
                (Some("toolu_01"), "true"),
                // The same ID for another command.
                (Some("toolu_01"), "false"),
                // Another ID for the same command.
                (Some("toolu_02"), "true"),
                // No ID at all.
                (None, "true"),
                // The first call, sent again, and then once more.
                (Some("toolu_01"), "true"),
                (Some("toolu_01"), "true"),
            ];
            for (id, command) in sends {
                let caller = match id {
                    Some(id) => Caller::quiet().calling(id),
                    None => Caller::quiet(),
                };
                let _ = within(harness.daemon.run_command(run_of(command), caller)).await;
            }

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), sends.len());
            let numbers: Vec<u64> = seen.iter().map(|request| request.number.unwrap()).collect();
            for (index, request) in seen.iter().enumerate().take(4) {
                assert_eq!(request.resent, None, "send {index} was taken for another call");
            }
            // Nobody answered the first window, and a send of it says so.
            assert_eq!(
                seen[4].resent,
                Some(Resent { number: numbers[0], ended: EarlierEnd::Undecided })
            );
            // A third send names the latest window, and how that one ended.
            assert_eq!(
                seen[5].resent,
                Some(Resent { number: numbers[4], ended: EarlierEnd::Declined })
            );
        }

        #[tokio::test]
        async fn the_call_id_is_read_from_meta_on_a_new_session() {
            // The other tests name the call by hand. This one sends the key
            // where Claude Code puts it, in the call's `_meta`, and sends it
            // again on a second session, as the client does once it has given
            // up on the first. A change in what rmcp passes on from `_meta`
            // fails here, and not as a line that quietly stops appearing.
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.token = "test-token".to_string();
            let deny = || Reply::verdict(Verdict::Deny { note: String::new() });
            let prompter = Arc::new(StubPrompter::new(vec![deny(), deny()]));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));
            let app = app(daemon);

            for session in 0..2 {
                let (_, headers, _) = rpc_in_memory(
                    &app,
                    None,
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {},
                            "clientInfo": { "name": "test", "version": "0" },
                        },
                    }),
                )
                .await;
                let id = headers.get("mcp-session-id").expect("a session").to_str().unwrap();
                rpc_in_memory(
                    &app,
                    Some(id),
                    serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                )
                .await;
                let (_, _, answered) = rpc_in_memory(
                    &app,
                    Some(id),
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                        "params": {
                            "name": "run_command",
                            "arguments": {
                                "title": "a test", "command": "true",
                                "reason": "because a test asked"
                            },
                            "_meta": { "claudecode/toolUseId": "toolu_01Taildrop" },
                        },
                    }),
                )
                .await;
                assert!(answered.is_some(), "session {session} got no answer");
            }

            let seen = prompter.seen();
            assert_eq!(seen.len(), 2, "two windows were opened");
            assert_eq!(seen[0].resent, None);
            assert_eq!(
                seen[1].resent,
                Some(Resent { number: seen[0].number.unwrap(), ended: EarlierEnd::Declined })
            );
        }

        #[test]
        fn a_call_id_is_kept_only_when_it_is_a_short_string() {
            let meta = |value: serde_json::Value| {
                JsonObject::from_iter([(CALL_ID_KEY.to_string(), value)])
            };
            assert_eq!(call_id(&meta("toolu_01".into())), Some("toolu_01".to_string()));
            assert_eq!(call_id(&JsonObject::new()), None);
            assert_eq!(call_id(&meta("".into())), None);
            assert_eq!(call_id(&meta(7.into())), None);
            // Ignored rather than cut: a cut ID could be another call's.
            let long = "x".repeat(MAX_CALL_ID_BYTES + 1);
            assert_eq!(call_id(&meta(long.into())), None);
        }

        #[tokio::test]
        async fn a_notice_is_shown_once_and_not_to_every_window_after() {
            // Drained when it is handed over. A line that appears only when
            // it is true stops being read the moment it starts repeating,
            // and this one has to be read on the day it matters.
            let harness = Harness::new(vec![
                Reply::silent(),
                Reply::verdict(Verdict::Deny { note: String::new() }),
                Reply::verdict(Verdict::Deny { note: String::new() }),
            ]);
            for _ in 0..3 {
                let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            }

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), 3);
            assert_eq!(seen[1].unanswered.len(), 1, "the second window carried the notice");
            assert!(seen[2].unanswered.is_empty(), "the third repeated a notice already shown");
        }

        #[tokio::test]
        async fn a_window_somebody_answered_is_not_reported_as_unanswered() {
            // Only the endings that are not decisions are remembered. A
            // denial is a decision the reader made and telling them about it
            // afterwards would be noise -- and worse, it would make the
            // notice mean nothing, because it would then appear after
            // windows they remember perfectly well.
            let harness = Harness::new(vec![
                Reply::verdict(Verdict::Deny { note: "no".to_string() }),
                Reply::verdict(Verdict::Deny { note: String::new() }),
            ]);
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            let _ = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let seen = harness.prompter.seen();
            assert!(seen[1].unanswered.is_empty(), "a decided window was reported as missed");
        }

        #[tokio::test]
        async fn a_decision_in_the_same_instant_as_the_deadline_is_still_a_decision() {
            // The select is biased with the verdict first, so a verdict that
            // is ready in the same poll as the timer wins it.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Deny {
                note: "just in time".to_string(),
            })
            .after(Duration::from_secs(1))]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            let text = result_text(&result);
            assert!(
                text.contains("denied by user") || text.contains("timed out"),
                "one or the other, never something else: {text}"
            );
        }

        #[tokio::test]
        async fn a_dead_prompt_before_a_verdict_denies() {
            let harness = Harness::new(vec![Reply::dies()]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            assert_eq!(harness.verdict(), LogVerdict::PromptDied.as_str());
        }

        #[tokio::test]
        async fn a_window_that_never_opens_denies_too() {
            let harness = Harness::new(vec![Reply::fails("no display")]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            assert!(result_text(&result).contains("no display"));
            assert_eq!(harness.verdict(), LogVerdict::PromptDied.as_str());
        }

        // --- the terminal ---------------------------------------------------

        #[tokio::test]
        async fn a_command_that_asked_for_a_terminal_gets_one_from_an_ordinary_approval() {
            // The floor. `approved(false)` is the verdict the window sends
            // when nobody touched anything, and it carries `terminal: false`;
            // a request that asked for a terminal still has to get one,
            // because a command that needs one and is denied it hangs rather
            // than failing.
            let harness = Harness::new(vec![approve()]);
            let params =
                RunCommandParams { interactive: true, ..run_of("echo ran in a terminal") };
            let result = within(harness.daemon.run_command(params, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(false), "{text}");
            assert!(text.contains("ran in a terminal"), "{text}");
            assert_eq!(harness.verdict(), "approve");
            assert_eq!(
                harness.only_record()["interactive"],
                serde_json::json!(true),
                "the log is where anyone asks later which kind of run this was"
            );
        }

        #[tokio::test]
        async fn the_tool_that_is_not_offered_is_also_refused() {
            // A list is what an agent is told; this is what it is held to. A
            // client with a stale list, or one that never asked for one, must
            // not get a window out of a tool this hatch does not offer.
            let harness = Harness::configured(vec![approve()], |config| {
                config.tools = crate::config::Tools::Batch;
            });
            let result =
                within(harness.daemon.run_command(run_of("echo never"), Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            // And it says what to send instead, because nothing the agent
            // wanted is actually unavailable -- every `run_command` call has
            // an exact `batch` spelling.
            assert!(text.contains("batch"), "{text}");
            assert!(text.contains("operations"), "the spelling is not shown: {text}");
            assert!(text.contains("nothing ran"), "{text}");
            assert!(harness.prompter.seen().is_empty(), "a window was opened for it anyway");
        }

        #[tokio::test]
        async fn a_batch_is_still_served_where_run_command_is_not() {
            // The flag withdraws a spelling, not the work. The same command
            // sent the other way has to reach a window and run.
            let harness = Harness::configured(vec![approve()], |config| {
                config.tools = crate::config::Tools::Batch;
            });
            let params = BatchParams::from(run_of("echo through the batch"));
            let result = within(harness.daemon.batch(params, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(false), "{text}");
            assert!(text.contains("through the batch"), "{text}");
        }

        #[tokio::test]
        async fn a_request_that_asked_for_a_terminal_this_machine_has_not_got_is_refused() {
            // Refused rather than answered without one, and the difference is
            // not a nicety: a command that needs a terminal and is denied one
            // does not fail, it hangs, with nowhere for the person to type.
            // The agent asked for a terminal because it knows something about
            // the command; running it anyway would be hatch overruling that
            // on a machine that cannot honour it either way.
            let harness = Harness::configured(vec![approve()], |config| {
                config.terminal = vec!["a-terminal-nobody-has".to_string()];
            });
            let params = RunCommandParams { interactive: true, ..run_of("echo never") };
            let result = within(harness.daemon.run_command(params, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            // As spelled, so the person reading the agent's transcript can go
            // and look for that name in the config file.
            assert!(text.contains("a-terminal-nobody-has"), "{text}");
            // And the one thing the agent can do about it. A refusal that
            // names no way forward is a refusal the agent can only repeat.
            assert!(text.contains("ask again without a terminal"), "{text}");
            assert!(text.contains("nothing ran"), "{text}");
            // Before anybody was asked. This costs the person no attention at
            // all, which is the whole reason it is decided here.
            assert!(harness.prompter.seen().is_empty(), "somebody was asked about it anyway");
        }

        #[tokio::test]
        async fn a_window_on_a_machine_with_no_terminal_is_told_why() {
            // The other half. The agent asked for nothing, so there is a
            // command worth approving -- but the control that would give it a
            // terminal cannot work, and a dead control that does not say why
            // is the failure this field exists to prevent.
            let harness = Harness::configured(
                vec![Reply::verdict(Verdict::Deny { note: String::new() })],
                |config| config.terminal = Vec::new(),
            );
            within(harness.daemon.run_command(run_of("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let Payload::Command { no_terminal, .. } =
                shown.operations.into_iter().next().expect("an operation")
            else {
                panic!("not a command payload");
            };
            let said = no_terminal.expect("the window was not told");
            assert!(said.contains("No terminal is configured"), "{said}");
            assert!(said.contains("config file"), "{said}");
        }

        #[tokio::test]
        async fn a_window_on_a_machine_that_has_one_is_told_nothing() {
            // `None` is the ordinary case and has to stay silent: a sentence
            // about a terminal that is available would be a notice nobody
            // needs beside a control that works.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Deny { note: String::new() })]);
            within(harness.daemon.run_command(run_of("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let Payload::Command { no_terminal, .. } =
                shown.operations.into_iter().next().expect("an operation")
            else {
                panic!("not a command payload");
            };
            assert_eq!(no_terminal, None);
        }

        #[tokio::test]
        async fn a_terminal_chosen_at_the_window_runs_the_command_in_one() {
            // The direction the control exists for: the agent asked for
            // nothing and the person could see a prompt coming.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Approve {
                stream: false,
                terminal: true,
                closing: false,
                review: false,
                note: String::new(),
            })]);
            let result =
                within(harness.daemon.run_command(run_of("echo chosen"), Caller::quiet())).await;

            let text = result_text(&result);
            assert!(text.contains("chosen"), "{text}");
            assert_eq!(harness.only_record()["interactive"], serde_json::json!(true));
        }

        #[tokio::test]
        async fn a_terminal_run_answers_with_one_transcript_and_no_streams() {
            // A pty is one stream. Reporting it under `stdout:` would hand the
            // agent a separation the run did not have, so the two headings are
            // absent rather than empty and the one that is there says what it
            // is.
            let harness = Harness::new(vec![approve()]);
            let params = RunCommandParams {
                interactive: true,
                ..run_of("echo to out; echo to err >&2; exit 4")
            };
            let text =
                result_text(&within(harness.daemon.run_command(params, Caller::quiet())).await);

            assert!(text.contains("transcript:"), "{text}");
            assert!(!text.contains("stdout:"), "{text}");
            assert!(!text.contains("stderr:"), "{text}");
            assert!(text.contains("to out") && text.contains("to err"), "{text}");
            assert!(text.contains("exit code: 4"), "the status came off the file: {text}");
        }

        #[tokio::test]
        async fn a_terminal_run_is_not_cut_off_at_the_execution_deadline() {
            // The deadline is a runaway-process guard, and in a terminal the
            // guard is the person in front of it: cutting the run off at it
            // would end their session mid-keystroke. One second here, against
            // a command that takes three.
            let harness = Harness::configured(vec![approve()], |config| {
                config.exec_timeout_secs = 1;
            });
            let params = RunCommandParams { interactive: true, ..run_of("sleep 3; echo survived") };
            let text =
                result_text(&within(harness.daemon.run_command(params, Caller::quiet())).await);

            assert!(text.contains("survived"), "hatch killed it at the deadline: {text}");
            assert!(!text.contains("timed out"), "{text}");
            assert!(text.contains("exit code: 0"), "{text}");
        }

        #[tokio::test]
        async fn a_terminal_that_will_not_start_is_an_error_and_not_a_finished_command() {
            // kitty exits 0 for a program it could not run, so "the terminal
            // came back" is not "the command ran". The agent is told plainly
            // that nothing happened, because the retry is safe and it needs to
            // know that.
            let harness = Harness::configured(vec![approve()], |config| {
                config.terminal = vec!["no-such-terminal-anywhere".to_string()];
            });
            let params = RunCommandParams { interactive: true, ..run_of("echo never") };
            let result = within(harness.daemon.run_command(params, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("nothing ran"), "{text}");
            assert!(text.contains("no-such-terminal-anywhere"), "{text}");
        }

        #[tokio::test]
        async fn an_ordinary_run_still_keeps_its_two_streams_apart() {
            // The other side of the transcript change: nothing about the
            // ordinary path moved, and a diagnostic is still not part of an
            // answer.
            let harness = Harness::new(vec![approve()]);
            let text = result_text(
                &within(harness.daemon.run_command(
                    run_of("echo to out; echo to err >&2"),
                    Caller::quiet(),
                ))
                .await,
            );

            assert!(text.contains("stdout:\nto out\n"), "{text}");
            assert!(text.contains("stderr:\nto err\n"), "{text}");
            assert!(!text.contains("transcript:"), "{text}");
            assert_eq!(harness.only_record()["interactive"], serde_json::json!(false));
        }

        // --- the deny rule stops at Approve -------------------------------

        #[tokio::test]
        async fn a_dead_prompt_after_approve_still_runs_the_command() {
            // Invariant 3. Killing an authorised command could leave a
            // half-finished state the user never asked for.
            let harness = Harness::new(vec![approve().then_dies()]);
            let marker = harness.dir.path().join("marker");
            let command = format!("sleep 0.3; echo done > {}", marker.display());

            let result =
                within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await;

            assert_ne!(result.is_error, Some(true), "an approved command is not an error");
            assert_eq!(std::fs::read_to_string(&marker).unwrap().trim(), "done");

            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(
                record["prompt"], "died",
                "the lost live view is recorded: {record}"
            );
            assert_eq!(record["exit_code"], 0);
        }

        #[tokio::test]
        async fn a_window_that_lives_records_that_it_did() {
            let harness = Harness::new(vec![approve()]);
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            assert_eq!(harness.only_record()["prompt"], "held");
        }

        #[tokio::test]
        async fn a_window_that_was_asked_to_go_is_not_a_window_that_died() {
            // The trap under the whole "close when I decide" control. From
            // here the two look identical — the verdict arrives and the child
            // is gone — so the window says which it is on its way out, and
            // this is the claim that the daemon believes it. Filed as a death
            // instead, `(prompt died while it ran)` would appear under every
            // approved command belonging to anyone who ticked that box, and
            // the one line that means something went wrong would be the line
            // that means nothing.
            let harness = Harness::new(vec![
                Reply::verdict(Verdict::Approve {
                    stream: false,
                    terminal: false,
                    closing: true,
                    review: false,
                    note: String::new(),
                })
                .then_dies(),
            ]);
            let result =
                within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            assert_ne!(result.is_error, Some(true), "the approved command still ran");
            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["prompt"], "dismissed", "a deliberate close was filed as a death");
            assert_eq!(record["exit_code"], 0);
        }

        #[tokio::test]
        async fn an_approved_command_returns_what_actually_happened() {
            let harness = Harness::new(vec![approve()]);
            let result = within(
                harness
                    .daemon
                    .run_command(run_of("echo out; echo err 1>&2; exit 3"), Caller::quiet()),
            )
            .await;

            assert_ne!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(text.contains("exit code: 3"), "{text}");
            assert!(text.contains("out"), "{text}");
            assert!(text.contains("err"), "{text}");
            let record = harness.only_record();
            assert_eq!(record["exit_code"], 3);
            assert_eq!(record["timed_out"], serde_json::Value::Bool(false));
            assert_eq!(record["killed_by_user"], serde_json::Value::Bool(false));
        }

        #[tokio::test]
        async fn the_approval_lock_is_released_at_the_verdict_not_at_completion() {
            // A five-minute upgrade must not hold every other agent behind it.
            let harness = Harness::new(vec![approve(), approve()]);
            let daemon = Arc::clone(&harness.daemon);
            let slow = tokio::spawn(async move {
                daemon.run_command(run_of("sleep 2"), Caller::quiet()).await
            });

            // Wait until the slow command is past its verdict and running.
            let started = tokio::time::Instant::now();
            while harness.prompter.seen().is_empty() && started.elapsed() < CEILING {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }

            let quick = within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            assert_ne!(quick.is_error, Some(true), "the second request must not wait for the first");
            assert!(started.elapsed() < Duration::from_secs(2), "it waited for the sleep");
            within(slow).await.unwrap();
        }

        // --- abandonment ---------------------------------------------------

        /// Whether any process on this machine has `marker` in its command
        /// line. The prompt is a child process of the daemon's, so this is how
        /// a test asks whether one is still on screen.
        fn any_process_named(marker: &str) -> bool {
            let Ok(entries) = std::fs::read_dir("/proc") else {
                return false;
            };
            entries.filter_map(Result::ok).any(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|line| String::from_utf8_lossy(&line).contains(marker))
            })
        }

        /// A daemon whose windows are real processes: a shell that swallows
        /// the request and then sits there, exactly as an unanswered window
        /// does, with a marker in its command line so a test can find it.
        fn harness_with_real_windows(marker: &str) -> Harness {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let config = quick(&paths);
            let prompter =
                ProcessPrompter::with_argv(["sh", "-c", "cat >/dev/null", marker]);
            let daemon = Arc::new(Daemon::new(&paths, config, Arc::new(prompter)));
            // The stub is unused on this path; the script is empty because
            // nothing consults it.
            Harness {
                dir,
                paths,
                daemon,
                prompter: Arc::new(StubPrompter::new(Vec::<Reply>::new())),
            }
        }

        #[tokio::test]
        async fn client_cancellation_kills_the_pending_prompt() {
            let marker = format!("hatch-cancel-{}", uuid::Uuid::new_v4());
            let harness = harness_with_real_windows(&marker);
            // Long enough that the deadline cannot be what ends this.
            let mut config = quick(&harness.paths);
            config.timeout_secs = 600;
            let daemon = Arc::new(Daemon::new(
                &harness.paths,
                config,
                Arc::new(ProcessPrompter::with_argv(["sh", "-c", "cat >/dev/null", &marker])),
            ));

            let cancelled = CancellationToken::new();
            let caller = Caller {
                cancelled: cancelled.clone(),
                hangup: None,
                progress: None,
                call_id: None,
            };
            let call = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { daemon.run_command(run_of("true"), caller).await })
            };

            let waited = tokio::time::Instant::now();
            while !any_process_named(&marker) && waited.elapsed() < CEILING {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(any_process_named(&marker), "the window must be on screen to be killed");

            cancelled.cancel();
            let result = within(call).await.unwrap();

            assert_eq!(result.is_error, Some(true));
            assert!(!any_process_named(&marker), "the window outlived the call that opened it");

            let path = AuditLog::new(&harness.paths.log_dir()).current_path();
            let text = std::fs::read_to_string(path).unwrap();
            let record: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
            assert_eq!(record["verdict"], LogVerdict::Cancelled.as_str());
        }

        #[tokio::test]
        async fn cancellation_while_queued_never_opens_a_window() {
            // A request waiting its turn has no window yet, so abandoning it
            // must cost nobody anything and must still leave a record.
            let harness = Harness::new(vec![Reply::silent(), Reply::silent()]);
            let holder = {
                let daemon = Arc::clone(&harness.daemon);
                tokio::spawn(async move {
                    daemon.run_command(run_of("first"), Caller::quiet()).await
                })
            };
            while harness.prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let cancelled = CancellationToken::new();
            let caller = Caller {
                cancelled: cancelled.clone(),
                hangup: None,
                progress: None,
                call_id: None,
            };
            let queued = {
                let daemon = Arc::clone(&harness.daemon);
                tokio::spawn(async move { daemon.run_command(run_of("second"), caller).await })
            };
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancelled.cancel();

            let result = within(queued).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            assert_eq!(harness.prompter.seen().len(), 1, "the queued request never got a window");
            within(holder).await.unwrap();

            let verdicts: Vec<String> = harness
                .logged()
                .iter()
                .map(|r| r["verdict"].as_str().unwrap().to_string())
                .collect();
            assert!(verdicts.contains(&"cancelled".to_string()), "{verdicts:?}");
        }

        #[tokio::test]
        async fn a_lost_connection_denies_and_is_not_a_cancellation() {
            // The unit half of the disconnect story; the wire half is
            // `transport_disconnect_is_logged_separately_from_cancellation`.
            let harness = Harness::new(vec![Reply::silent()]);
            let hangup = Hangup::new();
            let caller = Caller {
                cancelled: CancellationToken::new(),
                hangup: Some(hangup.clone()),
                progress: None,
                call_id: None,
            };
            let call = {
                let daemon = Arc::clone(&harness.daemon);
                tokio::spawn(async move { daemon.run_command(run_of("true"), caller).await })
            };
            while harness.prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            hangup.0.gone.cancel();

            let result = within(call).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            assert_eq!(harness.verdict(), LogVerdict::Disconnected.as_str());
        }

        #[tokio::test]
        async fn a_cancelled_call_whose_stream_dies_first_is_still_a_cancellation() {
            // A cancellation closes the response stream *before* rmcp's own
            // token fires, so the flag and not the timing is what decides.
            let harness = Harness::new(vec![Reply::silent()]);
            let hangup = Hangup::new();
            let caller = Caller {
                cancelled: CancellationToken::new(),
                hangup: Some(hangup.clone()),
                progress: None,
                call_id: None,
            };
            let call = {
                let daemon = Arc::clone(&harness.daemon);
                tokio::spawn(async move { daemon.run_command(run_of("true"), caller).await })
            };
            while harness.prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            hangup.note_cancelled();
            hangup.0.gone.cancel();

            within(call).await.unwrap();
            assert_eq!(harness.verdict(), LogVerdict::Cancelled.as_str());
        }

        // --- refusals -------------------------------------------------------

        #[tokio::test]
        async fn refusals_happen_before_any_prompt_is_shown() {
            let harness = Harness::new(Vec::new());
            let protected = harness.paths.config_file();
            let result = within(harness.daemon.batch(
                BatchParams {
                    title: "take hatch over".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        path: Some(protected.display().to_string()),
                        content: Some("x".to_string()),
                        root: false,
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            assert_eq!(result.is_error, Some(true));
            assert!(harness.prompter.seen().is_empty(), "a refused request reached the user");
            assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
        }

        #[tokio::test]
        async fn a_working_directory_that_is_not_one_is_refused_before_prompting() {
            for cwd in ["/no/such/directory/anywhere", "not-absolute"] {
                let harness = Harness::new(Vec::new());
                let mut params = run_of("true");
                params.cwd = Some(cwd.to_string());
                let result =
                    within(harness.daemon.run_command(params, Caller::quiet())).await;

                assert_eq!(result.is_error, Some(true), "{cwd}");
                assert!(harness.prompter.seen().is_empty(), "{cwd} cost the user attention");
                assert_eq!(harness.verdict(), LogVerdict::Refused.as_str(), "{cwd}");
            }
            // A directory that exists but is a file is the third shape of the
            // same refusal.
            let harness = Harness::new(Vec::new());
            let file = harness.dir.path().join("a-file");
            std::fs::write(&file, b"not a directory").unwrap();
            let mut params = run_of("true");
            params.cwd = Some(file.display().to_string());
            within(harness.daemon.run_command(params, Caller::quiet())).await;
            assert!(harness.prompter.seen().is_empty());
            assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
        }

        // --- the root path ----------------------------------------------------

        /// A harness whose daemon elevates through `elevation` instead of
        /// through the platform's mechanism.
        ///
        /// This is what makes every root outcome reachable. A password dialog
        /// cannot be driven from a test, nothing in this file may invoke
        /// `run0`, and the four things that dialog can do are exactly what the
        /// mapping under test has to get right — so the dialog's seam is
        /// replaced and everything on this side of it is the real flow.
        fn rooted(script: Vec<Reply>, elevation: Arc<dyn Elevation>) -> Harness {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let config = quick(&paths);
            let prompter = Arc::new(StubPrompter::new(script));
            let daemon = Arc::new(
                Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>)
                    .with_elevation(elevation),
            );
            Harness { dir, paths, daemon, prompter }
        }

        fn root_run(command: &str) -> RunCommandParams {
            let mut params = run_of(command);
            params.root = true;
            params
        }

        /// A batch of one file write, in the whole-file form.
        fn swap_of(path: &Path, content: &str, root: bool) -> BatchParams {
            write_of(path, Some(content), None, root)
        }

        /// The same request said the other way, so that a test can hold the
        /// two forms side by side.
        fn patch_of(path: &Path, patch: &str) -> BatchParams {
            write_of(path, None, Some(patch), false)
        }

        /// A batch of one file write carrying whichever forms it is given,
        /// including both and neither.
        fn write_of(
            path: &Path,
            content: Option<&str>,
            patch: Option<&str>,
            root: bool,
        ) -> BatchParams {
            BatchParams {
                title: "change it".to_string(),
                reason: "because a test asked".to_string(),
                operations: vec![OperationParams {
                    path: Some(path.display().to_string()),
                    content: content.map(str::to_string),
                    patch: patch.map(str::to_string),
                    ..a_write()
                }],
                stop_on_failure: false,
            }
            .with_root(root)
        }

        /// A batch of the operations of several, in order, as one request.
        ///
        /// The tool refuses this past the cap, so it is handed to the daemon
        /// behind the boundary: see the note over the tests of a batch of
        /// several for why that is a fair test of the path the cap guards and
        /// not a way around it.
        fn several(stop_on_failure: bool, batches: Vec<BatchParams>) -> Batch {
            let mut operations = Vec::new();
            for params in batches {
                let one = Batch::of(params).expect("each operation passes the boundary alone");
                operations.extend(one.operations);
            }
            Batch {
                title: "several things".to_string(),
                reason: "because a test asked".to_string(),
                operations,
                stop_on_failure,
                over_cap: false,
            }
        }

        impl BatchParams {
            /// The same batch with every operation's `root` set to `root`.
            fn with_root(mut self, root: bool) -> BatchParams {
                for operation in &mut self.operations {
                    operation.root = root;
                }
                self
            }
        }

        /// Every frame the one window was sent.
        ///
        /// Once the window has finished with its channel, which is not the
        /// moment the request returns for a window that stayed to show its
        /// ending: the daemon lets go of that one without waiting. See
        /// `StubPrompter::settled`.
        async fn frames(harness: &Harness) -> Vec<crate::protocol::DaemonMsg> {
            harness.prompter.settled().await;
            harness.prompter.recorded()[0].sent.clone()
        }

        // --- and what `hatch preview` draws -------------------------------

        /// A directory with an executable named `run0` in it.
        ///
        /// Nothing here ever spawns what it finds: it exists so that
        /// `Run0::available` answers yes and the daemon composes a real
        /// elevated line instead of refusing, on a machine that may have no
        /// `run0` of its own. Same fixture as `elevate`'s own tests, for the
        /// same reason.
        fn a_path_with_run0(dir: &Path) -> PathBuf {
            let bin = dir.join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            let program = bin.join("run0");
            std::fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
            bin
        }

        #[tokio::test]
        async fn a_preview_is_the_payload_the_daemon_would_have_sent() {
            // The whole warrant for `hatch preview`, and the reason
            // `preview::Sample` keeps the words it was built from. A preview
            // that assembled its payloads by a route of its own would be a
            // picture of a window nobody is ever shown: it could look right
            // for years while the daemon drifted underneath it, and the
            // README's images would document something that does not exist.
            //
            // So every scenario is built twice. Once by `preview::build`, and
            // once by handing the very same request to a real daemon and
            // taking the payload off the window it opened. They have to be
            // equal field for field -- the spans, the one-line form, the raw
            // text, the working directory, the root flag, the caveat, the
            // roster of what the command runs, and for a swap the plan and
            // every diff row. The roster is the one that reaches the
            // filesystem, so this is also what holds the two lookups to the
            // same `PATH`: the daemon's and the preview's are the same
            // config's or the payloads differ.
            for scenario in crate::preview::Scenario::all() {
                let dir = tempfile::tempdir().unwrap();
                let paths = Paths::scratch(dir.path());
                let mut config = quick(&paths);
                // A name this machine has not got, deliberately. Nothing is
                // spawned here -- every scenario is denied -- so the value is
                // free, and a terminal that *is* installed would make
                // `no_terminal` null on both sides of the comparison, which
                // is a field this test could then never see. No sample asks
                // for a terminal, so nothing is refused for the want of one.
                config.terminal = vec!["a-terminal-nobody-has".to_string()];
                // So that the root scenario has something to elevate with on
                // whatever machine this is running on. The daemon and the
                // preview are then resolving `run0` off the same `PATH`,
                // which is the only way the two lines can be compared at all.
                config.exec_path =
                    format!("{}:{}", a_path_with_run0(dir.path()).display(), config.exec_path);

                // Denied, so nothing runs and nothing is written: this test
                // is about what the window was shown, not about what came
                // afterwards. Two answers, because a command is asked for
                // twice -- see below.
                let deny = || Reply::verdict(Verdict::Deny { note: String::new() });
                let prompter = Arc::new(StubPrompter::new(vec![deny(), deny()]));
                let daemon = Arc::new(Daemon::new(
                    &paths,
                    config.clone(),
                    Arc::clone(&prompter) as Arc<_>,
                ));

                let elevation = crate::exec::elevate::platform();
                let sample = crate::preview::build(
                    scenario,
                    &config,
                    elevation.as_ref(),
                    &dir.path().join("preview"),
                )
                .unwrap_or_else(|e| panic!("{scenario:?} could not be built: {e:#}"));

                // Every sample as the one operation of a batch, which is the
                // shape every request now has. A command sample is sent a
                // second time through `run_command`, so that the windows the
                // README shows are held to both of the tools that open them:
                // the alias has to open the window the batch does, field for
                // field, or it is not an alias.
                let operation = match &sample.asked {
                    crate::preview::Asked::Command {
                        command,
                        run_with,
                        cwd,
                        root,
                        interactive,
                    } => {
                        daemon
                            .run_command(
                                RunCommandParams {
                                    run_with: run_with.clone(),
                                    title: sample.title.clone(),
                                    command: command.clone(),
                                    reason: sample.reason.clone(),
                                    root: *root,
                                    cwd: Some(cwd.display().to_string()),
                                    interactive: *interactive,
                                },
                                Caller::quiet(),
                            )
                            .await;
                        OperationParams {
                            command: Some(command.clone()),
                            run_with: run_with.clone(),
                            cwd: Some(cwd.display().to_string()),
                            interactive: Some(*interactive),
                            root: *root,
                            ..a_write()
                        }
                    }
                    crate::preview::Asked::Write { path, content, root } => OperationParams {
                        path: Some(path.display().to_string()),
                        content: Some(content.clone()),
                        root: *root,
                        ..a_write()
                    },
                };
                daemon
                    .batch(
                        BatchParams {
                            title: sample.title.clone(),
                            reason: sample.reason.clone(),
                            operations: vec![operation],
                            stop_on_failure: false,
                        },
                        Caller::quiet(),
                    )
                    .await;

                let recorded = prompter.recorded();
                let expected = match &sample.asked {
                    crate::preview::Asked::Command { .. } => 2,
                    crate::preview::Asked::Write { .. } => 1,
                };
                assert_eq!(
                    recorded.len(),
                    expected,
                    "{scenario:?} did not reach a window every time: the daemon refused a \
                     request the preview draws"
                );
                for window in &recorded {
                    let request = &window.request;
                    assert_eq!(
                        request.operations,
                        vec![sample.payload.clone()],
                        "{scenario:?}: the preview and the daemon built different payloads"
                    );
                    assert!(!request.stop_on_failure, "{scenario:?}");
                    assert_eq!(request.title, sample.title, "{scenario:?}");
                    assert_eq!(request.reason, sample.reason, "{scenario:?}");
                }
            }
        }

        #[tokio::test]
        async fn a_root_command_runs_through_the_elevation_and_is_recorded_as_approved() {
            let elevation = Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) }));
            let harness = rooted(vec![approve()], Arc::clone(&elevation) as Arc<_>);

            let result =
                within(harness.daemon.run_command(root_run("echo hi"), Caller::quiet())).await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            assert!(result_text(&result).contains("hi"), "{}", result_text(&result));
            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["root"], true);
            assert_eq!(record["exit_code"], 0);
            // The command went through the elevation rather than round it.
            assert_eq!(elevation.seen(), vec![vec!["bash".to_string(), "-c".to_string(), "echo hi".to_string()]]);
        }

        #[tokio::test]
        async fn the_window_shows_the_whole_elevated_line_and_the_caveat() {
            let harness = rooted(
                vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            within(harness.daemon.run_command(root_run("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let Payload::Command { raw, root, caveat, .. } = shown.operations.into_iter().next().expect("an operation") else {
                panic!("not a command payload");
            };
            // The elevation program is in the line the reader approves, not
            // folded away behind a flag. A window showing `echo hi` for a
            // request that runs `<something> bash -c 'echo hi'` would be the
            // rendering-fidelity failure this whole tool exists to avoid.
            assert!(raw.contains("bash -c"), "the wrapper is not on screen: {raw}");
            // Unquoted: the command is drawn as a region rather than as a
            // word. See `exec::invocation_line`.
            assert!(raw.ends_with("bash -c echo hi"), "{raw}");
            assert!(root, "the header would not say ROOT");
            // And the reader is told, before approving, that a root command
            // may behave differently from the same command run as them.
            let caveat = caveat.expect("a root request drew no caveat");
            assert!(caveat.contains("terminal"), "{caveat}");
        }

        #[tokio::test]
        async fn the_window_is_told_which_of_the_elevated_line_is_the_script() {
            // The half that could be silently dead. The renderer reads the
            // script as shell and the window parses it for constructs, and
            // both need the daemon to say which bytes those are -- a request
            // that arrived without it would draw forty lines of shell as one
            // quoted string and nothing would fail.
            let harness = rooted(
                vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            let script = "for f in a b; do\n  cat $f\ndone";
            within(harness.daemon.run_command(root_run(script), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let payload = shown.operations.into_iter().next().expect("an operation");
            let Payload::Command { raw, program, .. } = &payload else {
                panic!("not a command payload");
            };
            let program = program.clone().expect("the window was not told where the script is");
            assert_eq!(&raw[program.range()], script, "{raw}");
            assert_eq!(program.language(), Language::Shell);
            // And the rendering that arrived reads it as shell: `for` is the
            // word that names what runs, inside a quoted argument.
            let spans = payload.rendering().expect("a rendering the window would accept");
            let named: Vec<&str> = spans
                .iter()
                .filter(|span| span.kind() == &crate::render::SpanKind::Command)
                .map(crate::render::Span::text)
                .collect();
            assert!(named.contains(&"for"), "{named:?}");
            assert!(named.contains(&"cat"), "{named:?}");
        }

        #[tokio::test]
        async fn a_named_interpreter_is_on_the_line_and_its_program_is_not_read_as_shell() {
            let harness =
                Harness::new(vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })]);
            // Double quotes on purpose: a program containing a `'` is one
            // `shell_quote` rewrites, and hatch declines to name a run whose
            // drawn bytes are not the program's own. That is its own case,
            // covered in `exec::mod`.
            let program = "for f in [\"a\", \"b\"]:\n    print(f)";
            let mut params = run_of(program);
            params.run_with = Some("python3".to_string());
            within(harness.daemon.run_command(params, Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let payload = shown.operations.into_iter().next().expect("an operation");
            let Payload::Command { raw, program: at, .. } = &payload else {
                panic!("not a command payload");
            };
            // The invocation is on the line. A reader shown twenty lines of
            // Python with no sign of what will read them has been told the
            // least useful true thing about the request.
            assert!(raw.starts_with("python3 -c "), "{raw}");
            let at = at.clone().expect("the window was not told where the program is");
            assert_eq!(&raw[at.range()], program, "{raw}");
            assert_eq!(at.language(), Language::Python);

            // And it is drawn as the data it is. `for` here is Python's, and
            // marking it as the word that names what runs -- or bracketing it
            // to a `done` that is not there -- would be a reading of the
            // wrong language with the confidence of the right one.
            let spans = payload.rendering().expect("a rendering the window would accept");
            let named: Vec<&str> = spans
                .iter()
                .filter(|span| span.kind() == &crate::render::SpanKind::Command)
                .map(crate::render::Span::text)
                .collect();
            assert_eq!(named, vec!["python3"], "{named:?}");
            assert_eq!(crate::render::unrender(&spans), *raw);
        }

        #[tokio::test]
        async fn a_root_request_that_names_an_interpreter_wraps_that_one() {
            // `run0 … -- python3 -c '<program>'`, and not a shell in between:
            // a shell under it would re-parse the program at a level the
            // reader was never shown.
            let elevation = Arc::new(Rehearsed::recording(RootOutcome::Ran { exit: Some(0) }));
            let harness = rooted(
                vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })],
                Arc::clone(&elevation) as Arc<_>,
            );
            let mut params = root_run("print(1)");
            params.run_with = Some("python3".to_string());
            within(harness.daemon.run_command(params, Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let Payload::Command { raw, program, .. } =
                shown.operations.into_iter().next().expect("an operation")
            else {
                panic!("not a command payload");
            };
            // The elevation was handed the interpreter's argv, not a shell
            // wrapping it: a shell under it would re-parse the program at a
            // level the reader was never shown.
            assert_eq!(
                elevation.seen(),
                vec![vec!["python3".to_string(), "-c".to_string(), "print(1)".to_string()]]
            );
            assert!(raw.ends_with("python3 -c print(1)"), "{raw}");
            assert!(!raw.contains("bash"), "a shell was put under it: {raw}");
            let program = program.expect("the window was not told where the program is");
            assert_eq!(&raw[program.range()], "print(1)", "{raw}");
            assert_eq!(program.language(), Language::Python);
        }

        #[tokio::test]
        async fn an_unelevated_command_draws_neither_the_wrapper_nor_a_caveat() {
            let harness =
                Harness::new(vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })]);
            within(harness.daemon.run_command(run_of("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let Payload::Command { raw, root, caveat, program, .. } = shown.operations.into_iter().next().expect("an operation") else {
                panic!("not a command payload");
            };
            assert_eq!(raw, "echo hi");
            assert!(!root);
            assert_eq!(caveat, None, "an ordinary command was given a root warning");
            assert_eq!(program, None, "a command nobody quoted claimed hatch had quoted it");
        }

        #[tokio::test]
        async fn the_elevated_line_breaks_where_the_approved_command_begins() {
            // The wrapper stays on screen in full -- that is the rule, and the
            // test above is what holds it there. What it must not do is push
            // the command the reader came to read out past a wall of
            // `--setenv` whose length is the size of the child environment.
            // So the line breaks once, before the argv the wrapper wraps, and
            // the approved command starts at the start of a line.
            let harness = rooted(
                vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            within(harness.daemon.run_command(root_run("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let spans = shown.operations[0].rendering().expect("a rendering the window can rebuild");
            let broken: Vec<_> = spans.iter().filter(|span| span.break_before()).collect();
            assert_eq!(broken.len(), 1, "one break, and the daemon asked for it");
            assert!(
                broken[0].text().starts_with("bash -c"),
                "the line breaks somewhere other than the command: {}",
                broken[0].text()
            );
            // Layout, and layout only: the line the reader approves is the
            // same line, byte for byte.
            let Payload::Command { raw, .. } = &shown.operations[0] else {
                panic!("not a command payload");
            };
            assert_eq!(&crate::render::unrender(&spans), raw);
        }

        #[tokio::test]
        async fn an_unelevated_line_breaks_only_where_the_command_itself_asks() {
            // The offset belongs to the elevated line and to nothing else.
            // An ordinary request draws the command the agent wrote, and the
            // only thing that may break it is the command's own structure --
            // which `echo hi` has none of.
            let harness =
                Harness::new(vec![Reply::verdict(Verdict::Deny { note: "no".to_string() })]);
            within(harness.daemon.run_command(run_of("echo hi"), Caller::quiet())).await;

            let shown = harness.prompter.seen().into_iter().next().expect("a window");
            let spans = shown.operations[0].rendering().expect("a rendering the window can rebuild");
            assert!(
                spans.iter().all(|span| !span.break_before()),
                "an unelevated line was broken somewhere the command did not ask for"
            );
        }

        #[tokio::test]
        async fn a_dismissed_password_dialog_is_an_elevation_failure_and_never_an_exit_code() {
            // The command exits 1 *and* the dialog was dismissed, which is the
            // collision the whole classifier exists for: both produce status 1.
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Denied)),
            );

            let result =
                within(harness.daemon.run_command(root_run("exit 1"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(text.contains("elevation failed or was cancelled"), "{text}");
            assert!(text.contains("not a refusal by the user"), "{text}");
            assert!(text.contains("asking again is safe"), "{text}");
            // The number a refusal and a failing command share must not be
            // reported as the command's. This is the mutant worth catching:
            // saying "exit code: 1" sends the agent off to fix a command that
            // never ran.
            assert!(!text.contains("exit code"), "a refusal was reported as an exit code: {text}");

            let record = harness.only_record();
            assert_eq!(record["verdict"], "elevation_failed");
            assert_eq!(record["exit_code"], serde_json::Value::Null, "{record}");
            // And the window closed saying nothing ran, rather than drawing a
            // status for a command that never started.
            assert!(
                frames(&harness).await.iter().any(|f| matches!(
                    f,
                    crate::protocol::DaemonMsg::Finished(protocol::Outcome::ElevationFailed { .. })
                )),
                "{:?}",
                frames(&harness).await
            );
        }

        #[tokio::test]
        async fn an_elevation_that_could_not_happen_is_a_failure_and_not_a_denial() {
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Failed {
                    message: "no authentication agent is running".to_string(),
                })),
            );

            let result =
                within(harness.daemon.run_command(root_run("true"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            assert!(
                result_text(&result).contains("no authentication agent"),
                "{}",
                result_text(&result)
            );
            assert_eq!(harness.verdict(), "elevation_failed");
        }

        #[tokio::test]
        async fn an_unclear_elevation_is_reported_as_neither_a_success_nor_a_command_failure() {
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Unclear {
                    exit: Some(1),
                    message: "hatch cannot read this mechanism's diagnostics".to_string(),
                })),
            );

            let result =
                within(harness.daemon.run_command(root_run("echo out; exit 1"), Caller::quiet()))
                    .await;

            let text = result_text(&result);
            // Not a success.
            assert_eq!(result.is_error, Some(true), "{text}");
            // Not "nothing ran" either — that is a claim, and the point of
            // this outcome is that hatch has no evidence for either claim.
            assert!(!text.contains("Nothing ran"), "{text}");
            assert!(!text.contains("asking again is safe"), "{text}");
            assert!(text.contains("cannot say whether it ran"), "{text}");
            assert!(text.contains("Do not retry"), "{text}");
            // The output goes with it: it is the evidence anyone deciding
            // what happened would actually look at.
            assert!(text.contains("out"), "{text}");

            let record = harness.only_record();
            assert_eq!(
                record["verdict"], "elevation_unclear",
                "an unknown outcome was filed as something known: {record}"
            );
            assert_eq!(record["exit_code"], serde_json::Value::Null, "{record}");
            assert!(
                frames(&harness).await.iter().any(|f| matches!(
                    f,
                    crate::protocol::DaemonMsg::Finished(protocol::Outcome::Unclear { .. })
                )),
                "the window closed on a claim: {:?}",
                frames(&harness).await
            );
        }

        #[tokio::test]
        async fn a_root_run_hatch_ended_itself_is_unclear_rather_than_killed() {
            // The elevation would have said the command ran. It cannot know:
            // the password dialog lives inside the elevated process, so a run
            // hatch killed may be a command it stopped or a dialog nobody
            // answered. This is the timeout case the tool description
            // promises is bounded.
            let harness = rooted(
                vec![approve().then_kills_after(Duration::from_millis(150))],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );

            let result =
                within(harness.daemon.run_command(root_run("sleep 30"), Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("cannot say whether it ran"), "{text}");
            assert!(text.contains("Kill"), "{text}");
            assert_eq!(harness.verdict(), "elevation_unclear");
        }

        #[tokio::test]
        async fn an_unelevated_run_hatch_ended_itself_is_still_a_plain_killed_run() {
            // The other half of the rule above: nothing changes for a command
            // with no second gate in front of it, because there is nothing
            // hatch does not know about it.
            let harness =
                Harness::new(vec![approve().then_kills_after(Duration::from_millis(150))]);

            let result =
                within(harness.daemon.run_command(run_of("sleep 30"), Caller::quiet())).await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            assert!(result_text(&result).contains("killed"), "{}", result_text(&result));
            assert_eq!(harness.verdict(), "approve");
        }

        #[tokio::test]
        async fn the_window_is_told_a_password_dialog_is_coming_before_it_is() {
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            within(harness.daemon.run_command(root_run("true"), Caller::quiet())).await;

            let sent = frames(&harness).await;
            let elevating = sent
                .iter()
                .position(|f| matches!(f, crate::protocol::DaemonMsg::Elevating))
                .expect("the window was never told: {sent:?}");
            let finished = sent
                .iter()
                .position(|f| matches!(f, crate::protocol::DaemonMsg::Finished(_)))
                .expect("no outcome frame");
            // Before, not after. A reader told about the dialog once it is
            // gone has been told nothing: the whole value of the frame is
            // that the window stops claiming the operation is running while a
            // dialog they have to answer is sitting on top of it.
            assert!(elevating < finished, "{sent:?}");
        }

        #[tokio::test]
        async fn an_unelevated_run_never_says_a_password_dialog_is_coming() {
            let harness = Harness::new(vec![approve()]);
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            assert!(
                !frames(&harness).await
                    .iter()
                    .any(|f| matches!(f, crate::protocol::DaemonMsg::Elevating)),
                "{:?}",
                frames(&harness).await
            );
        }

        #[tokio::test]
        async fn a_build_that_cannot_elevate_refuses_before_anybody_is_asked() {
            for root in [true, false] {
                let harness = rooted(
                    vec![approve()],
                    Arc::new(Rehearsed::unavailable("there is no way to elevate here")),
                );
                let mut params = run_of("true");
                params.root = root;
                let result = within(harness.daemon.run_command(params, Caller::quiet())).await;

                if root {
                    assert_eq!(result.is_error, Some(true));
                    assert!(
                        result_text(&result).contains("no way to elevate"),
                        "{}",
                        result_text(&result)
                    );
                    assert!(harness.prompter.seen().is_empty(), "it cost the user attention");
                    assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
                } else {
                    // The refusal is about elevation and nothing else: an
                    // ordinary command on a machine with no `run0` still runs.
                    assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
                }
            }
        }

        // --- the root file path ------------------------------------------------

        #[tokio::test]
        async fn a_root_swap_installs_with_the_mode_and_owner_the_window_stated() {
            let elevation = Arc::new(Rehearsed::recording(RootOutcome::Ran { exit: Some(0) }));
            let harness = rooted(vec![approve()], Arc::clone(&elevation) as Arc<_>);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();

            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()),
            )
            .await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            let argv = elevation.seen().into_iter().next().expect("nothing was elevated");
            assert_eq!(argv[0], "install");
            // The mode and owner the window drew, and not any other ones. A
            // write at 0644 where the window said 0640 is a different file
            // from the one that was approved.
            assert_eq!(after(&argv, "-m"), Some("0640".to_string()));
            assert_eq!(
                after(&argv, "-o"),
                Some(crate::swap::Principal::user(nix::unistd::geteuid().as_raw()).to_string())
            );
            assert_eq!(argv.last().unwrap(), &target.display().to_string());

            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["root"], true);
            assert_eq!(record["mode"], "0640");
            assert_eq!(told_the_window(&harness).await, Some(protocol::Outcome::Written));
        }

        /// How the window was told the one operation ended, if it was.
        async fn told_the_window(harness: &Harness) -> Option<protocol::Outcome> {
            frames(harness).await.iter().find_map(|frame| match frame {
                crate::protocol::DaemonMsg::Finished(outcome) => Some(outcome.clone()),
                _ => None,
            })
        }

        /// The argument after `flag`.
        fn after(argv: &[String], flag: &str) -> Option<String> {
            argv.iter().position(|a| a == flag).and_then(|at| argv.get(at + 1)).cloned()
        }

        #[tokio::test]
        async fn a_root_swap_lands_the_exact_approved_bytes() {
            // `Rehearsed::running` really runs the `install` it is handed, as
            // whoever runs the test — so this exercises the argv end to end
            // against a real `install`, with no privilege and no dialog.
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();

            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()),
            )
            .await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "after\n");
            assert_eq!(
                std::fs::metadata(&target).unwrap().mode() & 0o7777,
                0o640,
                "the mode the window stated is not the mode that landed"
            );
            // And nothing approved is left lying about afterwards.
            assert_eq!(staged_files(&harness), 0);
        }

        /// How many approved-but-unwritten files are sitting in the staging
        /// directory.
        fn staged_files(harness: &Harness) -> usize {
            std::fs::read_dir(harness.paths.stage_dir()).map(|d| d.count()).unwrap_or(0)
        }

        #[tokio::test]
        async fn a_root_swap_that_landed_differently_from_the_plan_says_so() {
            // `recording`, so nothing writes: the test is about what hatch
            // does when the file it re-examines is not the file the window
            // described, and the cheapest way to produce that is to change
            // the target's mode while the window is up. The content is left
            // alone, so the hash re-check passes and the write proceeds —
            // which is exactly the shape of the real risk, because the mode
            // is the part of the plan the content hash cannot see.
            let harness = rooted(
                vec![approve().after(Duration::from_millis(250))],
                Arc::new(Rehearsed::recording(RootOutcome::Ran { exit: Some(0) })),
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();

            let moved = target.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                std::fs::set_permissions(&moved, std::fs::Permissions::from_mode(0o600)).unwrap();
            });

            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()),
            )
            .await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("not what was approved"), "{text}");
            assert!(text.contains("0640"), "the approved landing is not named: {text}");
            assert!(text.contains("0600"), "what is actually there is not named: {text}");
            // It happened, so it is logged as an approval that ran — but
            // without a landing record, because the landing is the thing that
            // did not match.
            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["mode"], serde_json::Value::Null, "{record}");
            // And the window is told the same two facts, not an exit code:
            // this is the ending its reader most needs to read.
            let Some(protocol::Outcome::Failed { message }) = told_the_window(&harness).await else {
                panic!("the window was not told the write landed differently")
            };
            assert!(message.contains("0640") && message.contains("0600"), "{message}");
        }

        #[tokio::test]
        async fn the_staged_bytes_are_gone_after_a_dismissed_password_dialog() {
            // `recording`, because a dismissed dialog means the `install`
            // never ran: the double that runs what it is handed would write
            // the file and then report that nothing had.
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::recording(RootOutcome::Denied)),
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()),
            )
            .await;

            assert_eq!(result.is_error, Some(true));
            assert_eq!(harness.verdict(), "elevation_failed");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
            // The file the user approved must not outlive the request that
            // approved it. This is the mutant worth catching: a drop guard
            // that stops removing leaves approved content on disk after every
            // refusal.
            assert_eq!(staged_files(&harness), 0, "approved bytes survived a denial");
            let record = harness.only_record();
            assert_eq!(record["hash_after"], serde_json::Value::Null, "{record}");
        }

        #[tokio::test]
        async fn a_root_swap_that_drifted_under_review_never_asks_for_a_password() {
            let elevation = Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) }));
            let harness = rooted(
                vec![approve().after(Duration::from_millis(250))],
                Arc::clone(&elevation) as Arc<_>,
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            // Somebody else writes the file while the window is up.
            let drifting = target.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                std::fs::write(&drifting, b"somebody else got there first\n").unwrap();
            });

            let result = within(
                harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()),
            )
            .await;

            assert_eq!(result.is_error, Some(true));
            assert!(result_text(&result).contains("changed between hatch reading it and going to write it"), "{}", result_text(&result));
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                "somebody else got there first\n"
            );
            // The re-check runs before the elevation, so a write that is
            // going to be refused never spends a password the user would have
            // had to type first.
            assert!(elevation.seen().is_empty(), "a password was asked for a refused write");
            assert_eq!(staged_files(&harness), 0);
        }

        #[tokio::test]
        async fn a_root_swap_whose_install_failed_is_a_failed_write_and_not_an_elevation_outcome() {
            // The password was given and used; `install` then could not do
            // the work. That is an ordinary failed write and must not be
            // filed as an elevation problem.
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(1) })),
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            // An owner this process cannot give the file, so the real
            // `install` the double runs fails the way a read-only mount would.
            let params = swap_of(&target, "after\n", true);
            std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o500))
                .unwrap();

            let result = within(harness.daemon.batch(params, Caller::quiet())).await;
            std::fs::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();

            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(text.contains("the write failed"), "{text}");
            // And it does not claim the file is untouched. `install`
            // truncates its destination, so a write that failed part way
            // through can leave it short — the unelevated path's "nothing was
            // written" guarantee does not hold here and must not be repeated.
            assert!(!text.contains("exactly as it was"), "{text}");
            assert!(text.contains("not a rename"), "{text}");
            assert_eq!(harness.verdict(), "approve", "a failed write was filed as an elevation problem");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
            assert_eq!(staged_files(&harness), 0);
            let Some(protocol::Outcome::Failed { message }) = told_the_window(&harness).await else {
                panic!("the window was not told the write failed")
            };
            assert!(message.contains("not a rename"), "the window was promised an untouched file: {message}");
        }

        #[tokio::test]
        async fn a_denied_root_swap_stages_nothing_and_writes_nothing() {
            let elevation = Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) }));
            let harness = rooted(
                vec![Reply::verdict(Verdict::Deny { note: "not that".to_string() })],
                Arc::clone(&elevation) as Arc<_>,
            );
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            within(harness.daemon.batch(swap_of(&target, "after\n", true), Caller::quiet()))
                .await;

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
            assert!(elevation.seen().is_empty());
            assert_eq!(staged_files(&harness), 0);
            assert_eq!(harness.verdict(), "deny");
        }

        #[tokio::test]
        async fn a_root_swap_is_refused_on_a_protected_path_like_any_other() {
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            let protected = harness.paths.config_file();

            let result = within(
                harness.daemon.batch(swap_of(&protected, "x", true), Caller::quiet()),
            )
            .await;

            // Root does not buy a way past hatch's own denylist. It is the
            // one set of paths where the answer does not depend on privilege.
            assert_eq!(result.is_error, Some(true));
            assert!(harness.prompter.seen().is_empty());
            assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
        }

        #[tokio::test]
        async fn the_advertised_ceiling_still_bounds_a_root_call() {
            // The password wait sits inside the execution timeout, because
            // the dialog lives inside the elevated process and that process
            // is what the execution deadline kills. So the number the tool
            // description quotes — the approval wait, the execution wait and
            // the review wait — still bounds the whole call, with nothing
            // added for the dialog and nothing unbounded anywhere in it.
            let harness = rooted(
                vec![approve()],
                Arc::new(Rehearsed::running(RootOutcome::Ran { exit: Some(0) })),
            );
            // The bound for a call of one command, which is the number
            // `run_command`'s description quotes whatever a batch may carry.
            let config = harness.daemon.config();
            let ceiling = config.blocking_bound_secs(1);
            assert_eq!(
                ceiling,
                config.timeout_secs + config.exec_timeout_secs + config.review_timeout_secs()
            );

            let started = tokio::time::Instant::now();
            // A command that outlasts the execution deadline stands in for a
            // dialog nobody answers: both are the elevated process failing to
            // finish, and hatch ends both the same way.
            let result =
                within(harness.daemon.run_command(root_run("sleep 60"), Caller::quiet())).await;

            assert!(
                started.elapsed() < Duration::from_secs(ceiling),
                "a root call blocked past the ceiling the agent was told"
            );
            assert_eq!(result.is_error, Some(true));
            assert!(
                result_text(&result).contains("execution deadline"),
                "{}",
                result_text(&result)
            );
            assert_eq!(harness.verdict(), "elevation_unclear");
        }

        // --- the file path ---------------------------------------------------

        #[tokio::test]
        async fn an_approved_swap_writes_the_file_and_records_it() {
            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            let result = within(harness.daemon.batch(
                BatchParams {
                    title: "change it".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        path: Some(target.display().to_string()),
                        content: Some("after\n".to_string()),
                        root: false,
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "after\n");
            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["form"], "content", "the whole-file form is recorded too: {record}");
            assert_eq!(record["bytes"], 6);
            assert_eq!(
                record["hash_before"],
                "9160d4be34c8695bd172a76c7c7966587ea5a4d991ad22c87b2b91af54aa9ebb",
                "the hash of what was there: {record}"
            );
            assert_eq!(
                record["hash_after"],
                "7b9a72466d3960eb2aacccfc848939453490db0678bd4725def3f789b891c919",
                "the hash of what was written: {record}"
            );
            assert!(
                harness.prompter.recorded()[0].sent.contains(
                    &crate::protocol::DaemonMsg::Finished(protocol::Outcome::Written)
                ),
                "the window must be told it landed: {:?}",
                harness.prompter.recorded()[0].sent
            );
        }

        #[tokio::test]
        async fn a_denied_swap_leaves_the_file_alone() {
            let harness = Harness::new(vec![Reply::verdict(Verdict::Deny {
                note: "not that".to_string(),
            })]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            within(harness.daemon.batch(
                BatchParams {
                    title: "change it".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        path: Some(target.display().to_string()),
                        content: Some("after\n".to_string()),
                        root: false,
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
        }

        // --- the same request, encoded the other way --------------------------

        #[tokio::test]
        async fn a_patch_and_the_whole_file_it_produces_open_the_same_window() {
            // The claim the second form stands on, and the only test that can
            // make it: one file, one state, two encodings, and the payloads
            // compared field for field -- the plan, the hash the write will be
            // re-checked against, every row of the diff. Both requests are
            // denied, so the file is the same file for the second as it was
            // for the first.
            //
            // If this ever fails, a person is being shown something that
            // depends on how the agent chose to spell its request, which is
            // the one thing about a patch that must never reach the window.
            let deny = || Reply::verdict(Verdict::Deny { note: "not now".to_string() });
            let harness = Harness::new(vec![deny(), deny()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            let before = "one\ntwo\nthree\nfour\nfive\n";
            std::fs::write(&target, before).unwrap();

            within(harness.daemon.batch(
                patch_of(&target, "@@ -2,3 +2,3 @@\n two\n-three\n+THREE\n four\n"),
                Caller::quiet(),
            ))
            .await;
            within(harness.daemon.batch(
                swap_of(&target, "one\ntwo\nTHREE\nfour\nfive\n", false),
                Caller::quiet(),
            ))
            .await;

            let seen = harness.prompter.seen();
            assert_eq!(seen.len(), 2, "both forms must reach a window");
            assert_eq!(
                seen[0].operations, seen[1].operations,
                "a patch and the contents it produces are one request by the time a window opens"
            );
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                before,
                "two denials must leave the file exactly as it was"
            );
        }

        #[tokio::test]
        async fn an_approved_patch_writes_what_it_produced_and_the_log_says_it_was_a_patch() {
            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\nkeep\n").unwrap();

            let result = within(harness.daemon.batch(
                patch_of(&target, "@@ -1,2 +1,2 @@\n-before\n+after\n keep\n"),
                Caller::quiet(),
            ))
            .await;

            assert_ne!(result.is_error, Some(true), "{}", result_text(&result));
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "after\nkeep\n");
            let record = harness.only_record();
            assert_eq!(record["verdict"], "approve");
            assert_eq!(record["form"], "patch", "the log records how the request arrived: {record}");
            assert_eq!(record["bytes"], 11, "the bytes that landed, not the bytes that were sent");
        }

        #[tokio::test]
        async fn a_patch_that_does_not_apply_is_refused_before_anybody_is_asked() {
            // No window is scripted, so opening one would panic: the point of
            // the refusal is that the person is never interrupted for a
            // request hatch already knows it cannot honour.
            let harness = Harness::new(Vec::new());
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"one\ntwo\n").unwrap();

            let result = within(harness.daemon.batch(
                patch_of(&target, "@@ -2 +2 @@\n-three\n+THREE\n"),
                Caller::quiet(),
            ))
            .await;

            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            for needle in ["hunk 1", "line 2", "`three`", "`two`", "never searches"] {
                assert!(text.contains(needle), "the agent cannot fix this without {needle}: {text}");
            }
            assert!(
                text.contains("Nothing was rendered") && text.contains("not a decision by the user"),
                "a refusal must not read as a person saying no: {text}"
            );
            assert!(harness.prompter.seen().is_empty(), "a refused patch cost somebody a window");
            assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "one\ntwo\n");
        }

        #[tokio::test]
        async fn a_call_with_both_forms_or_with_neither_is_refused_at_the_boundary() {
            // Refused before the call is a request at all, which is why there
            // is no record: nothing was rendered, and the log would have
            // nothing to say about a file nobody was asked to write.
            let cases = [
                (Some("x\n"), Some("@@ -1 +1 @@\n-a\n+x\n"), "both"),
                (None, None, "neither"),
            ];
            for (content, patch, needle) in cases {
                let harness = Harness::new(Vec::new());
                let elsewhere = tempfile::tempdir().unwrap();
                let target = elsewhere.path().join("target.conf");
                std::fs::write(&target, b"a\n").unwrap();
                let params = write_of(&target, content, patch, false);

                let result = within(harness.daemon.batch(params, Caller::quiet())).await;

                assert_eq!(result.is_error, Some(true), "{needle}");
                let text = result_text(&result);
                assert!(text.contains(needle), "the refusal must say which mistake: {text}");
                assert!(text.contains("nothing ran"), "{text}");
                assert!(harness.prompter.seen().is_empty(), "{needle} reached a window");
                assert!(harness.logged().is_empty(), "{needle} was logged as a request: {text}");
                assert_eq!(std::fs::read_to_string(&target).unwrap(), "a\n");
            }
        }

        // --- what writing a file on this host guarantees, through `batch` ------
        //
        // These were properties of `swap_file`, and not one of them was about
        // the tool: each is a property of writing a file on this host, so each
        // is asked of the tool that now writes files. The module tests in
        // `swap.rs`, `patch.rs` and `tests/swap_apply.rs` pin the mechanisms;
        // these pin that the tool an agent calls still reaches them.

        #[tokio::test]
        async fn a_write_through_a_symlink_is_refused_before_anybody_is_asked() {
            // No window is scripted, so opening one would panic.
            let harness = Harness::new(Vec::new());
            let elsewhere = tempfile::tempdir().unwrap();
            let real = elsewhere.path().join("real.conf");
            std::fs::write(&real, b"before\n").unwrap();
            let link = elsewhere.path().join("link.conf");
            std::os::unix::fs::symlink(&real, &link).unwrap();

            let result = within(harness.daemon.batch(swap_of(&link, "after\n", false), Caller::quiet()))
                .await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("symbolic link"), "the refusal does not say why: {text}");
            assert!(text.contains("not a decision by the user"), "{text}");
            assert!(harness.prompter.seen().is_empty(), "a symlinked target reached a window");
            assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
            assert_eq!(std::fs::read_to_string(&real).unwrap(), "before\n");
        }

        #[tokio::test]
        async fn a_protected_file_reached_through_a_symlinked_directory_is_still_refused() {
            // `.../link/secret.toml` is not lexically inside the protected
            // directory, and it is the same file. The canonicalised-parent
            // check is what sees that, and this is that check reached through
            // the tool with the daemon's own denylist rather than one built by
            // hand.
            let protected = tempfile::tempdir().unwrap();
            let canonical = std::fs::canonicalize(protected.path()).unwrap();
            let harness = Harness::configured(Vec::new(), |config| {
                config.denylist_extra = vec![canonical.display().to_string()];
            });
            let secret = protected.path().join("secret.toml");
            std::fs::write(&secret, b"token = 1\n").unwrap();
            let elsewhere = tempfile::tempdir().unwrap();
            let link = elsewhere.path().join("link");
            std::os::unix::fs::symlink(protected.path(), &link).unwrap();

            for target in [link.join("secret.toml"), link.join("brand-new.toml")] {
                let result =
                    within(harness.daemon.batch(swap_of(&target, "x\n", false), Caller::quiet()))
                        .await;
                let text = result_text(&result);
                assert_eq!(result.is_error, Some(true), "{text}");
                assert!(text.contains("hatch protects this path"), "{target:?}: {text}");
            }
            assert!(harness.prompter.seen().is_empty(), "a protected path reached a window");
            assert_eq!(std::fs::read_to_string(&secret).unwrap(), "token = 1\n");
            assert!(!protected.path().join("brand-new.toml").exists());
        }

        #[tokio::test]
        async fn a_replacement_lands_at_the_mode_and_owner_the_file_already_had() {
            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
            let owner = std::fs::metadata(&target).unwrap();

            let result =
                within(harness.daemon.batch(swap_of(&target, "after\n", false), Caller::quiet()))
                    .await;

            let text = result_text(&result);
            assert_ne!(result.is_error, Some(true), "{text}");
            let Payload::Swap { plan, .. } = &harness.prompter.seen()[0].operations[0] else {
                panic!("a write opened a window that is not a write's");
            };
            assert_eq!(plan.landing_mode, 0o640, "the window did not state the inherited mode");
            let landed = std::fs::metadata(&target).unwrap();
            assert_eq!(landed.mode() & 0o7777, 0o640, "the mode the window stated did not land");
            assert_eq!((landed.uid(), landed.gid()), (owner.uid(), owner.gid()));
            assert!(text.contains("mode 0640"), "{text}");
            let record = harness.only_record();
            assert_eq!(record["mode"], "0640", "{record}");
            assert_eq!(
                record["owner"],
                format!("{}:{}", plan.landing_owner, plan.landing_group),
                "{record}"
            );
        }

        #[tokio::test]
        async fn a_create_whose_file_appeared_under_review_leaves_what_appeared() {
            // The window drew a create, against nothing. Somebody puts a file
            // there while it is being read. The write must not replace it:
            // the re-check refuses it as drift, and `RENAME_NOREPLACE` is what
            // holds the same line for the instant after the re-check -- a
            // window this test cannot hit on purpose, and `swap.rs` pins.
            let harness = Harness::new(vec![approve().after(Duration::from_millis(300))]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("new.conf");

            let appearing = target.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(80)).await;
                std::fs::write(&appearing, b"theirs\n").unwrap();
            });
            let result =
                within(harness.daemon.batch(swap_of(&target, "ours\n", false), Caller::quiet()))
                    .await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("the write did not happen"), "{text}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "theirs\n", "a create destroyed a file");
            assert_eq!(
                std::fs::read_dir(elsewhere.path()).unwrap().count(),
                1,
                "the refused write left a temporary file behind"
            );
            assert_eq!(harness.verdict(), "approve", "the user did approve it");
        }

        #[tokio::test]
        async fn every_way_a_patch_is_refused_reaches_the_agent_before_anybody_is_asked() {
            // `patch.rs` has the whole list; these are the four that are about
            // what an agent sends rather than about the arithmetic of a hunk,
            // and each has to arrive through the tool as a refusal the agent
            // can act on -- with no window, and a file left alone.
            let cases: [(&str, &str, &str); 4] = [
                ("one\ntwo\n", "--- a/f\n+++ b/f\n", "no `@@` hunk"),
                ("one\ntwo\n", "Here is the patch:\n@@ -1 +1 @@\n-one\n+ONE\n", "Here is the patch:"),
                (
                    "one\ntwo\n",
                    "@@ -1 +1 @@\n-one\n+ONE\n--- a/other\n+++ b/other\n@@ -1 +1 @@\n-x\n+X\n",
                    "second file",
                ),
                ("one\ntwo\n", "@@ -2 +2 @@\n-three\n+THREE\n", "never searches"),
            ];
            for (before, patch, needle) in cases {
                let harness = Harness::new(Vec::new());
                let elsewhere = tempfile::tempdir().unwrap();
                let target = elsewhere.path().join("target.conf");
                std::fs::write(&target, before).unwrap();

                let result =
                    within(harness.daemon.batch(patch_of(&target, patch), Caller::quiet())).await;

                let text = result_text(&result);
                assert_eq!(result.is_error, Some(true), "{needle}: {text}");
                assert!(
                    text.to_lowercase().contains(&needle.to_lowercase()),
                    "the refusal does not say {needle:?}: {text}"
                );
                assert!(text.contains("not a decision by the user"), "{text}");
                assert!(harness.prompter.seen().is_empty(), "{needle}: a refused patch cost a window");
                assert_eq!(harness.verdict(), LogVerdict::Refused.as_str());
                assert_eq!(std::fs::read_to_string(&target).unwrap(), before);
            }

            // And the one refusal that is about the result rather than the
            // patch: a few bytes of hunk that would produce a file past the
            // cap on what a person can be asked to read.
            let harness = Harness::new(Vec::new());
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, "a\n").unwrap();
            let huge = "y".repeat(MAX_CONTENT_BYTES);
            let patch = format!("@@ -1 +1,2 @@\n a\n+{huge}\n");
            let result = within(harness.daemon.batch(patch_of(&target, &patch), Caller::quiet())).await;
            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains(&format!("{MAX_CONTENT_BYTES}-byte")), "{text}");
            assert!(harness.prompter.seen().is_empty());
        }

        // --- the alias ---------------------------------------------------------

        #[tokio::test]
        async fn run_command_and_a_batch_of_one_command_are_the_same_request_end_to_end() {
            // The window, the answer and the log, compared between the two
            // tools for the same command. The preview test holds the window to
            // both for every sample; this holds what comes after the approval
            // -- the result text and every field of the record -- because an
            // alias that opened the same window and then ran a second path
            // would pass that one.
            let command = "echo to out; echo to err >&2; exit 3";
            let harness = Harness::new(vec![approve(), approve()]);
            let aliased =
                within(harness.daemon.run_command(run_of(command), Caller::quiet())).await;
            let batched = within(harness.daemon.batch(
                BatchParams {
                    title: "a test".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        command: Some(command.to_string()),
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            let seen = harness.prompter.seen();
            assert_eq!(seen[0].operations, seen[1].operations, "the two tools opened different windows");
            assert_eq!(seen[0].stop_on_failure, seen[1].stop_on_failure);

            // Everything but the one line that is a measurement.
            let without_duration = |result: &CallToolResult| {
                result_text(result)
                    .lines()
                    .filter(|line| !line.starts_with("duration: "))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            assert_eq!(aliased.is_error, batched.is_error);
            assert_eq!(without_duration(&aliased), without_duration(&batched));
            assert!(without_duration(&aliased).starts_with("exit code: 3"), "{aliased:?}");

            let mut records = harness.logged();
            assert_eq!(records.len(), 2, "{records:?}");
            for record in &mut records {
                let object = record.as_object_mut().expect("a record is an object");
                for measured in ["ts", "number", "duration_ms"] {
                    object.remove(measured);
                }
            }
            assert_eq!(records[0], records[1], "the two tools wrote different records");
            assert_eq!(records[0]["tool"], "command");
            assert_eq!(records[0]["operations"], 1);
        }

        // --- a batch of several, behind the cap ----------------------------------
        //
        // The tool refuses these today, and the day it stops refusing them the
        // path they take must not be one that has never run. So they are handed
        // to `Daemon::serve` directly, with every operation first put through
        // the boundary on its own -- which is everything `Batch::of` does
        // except count. From there on it is the real flow: the queue, the
        // window, the verdict, the execution loop, the report and the log.

        /// Whether `path` exists, for a command that leaves a mark.
        fn marked(path: &Path) -> bool {
            path.exists()
        }

        /// A batch of one command, for `several`.
        fn command_of(command: &str) -> BatchParams {
            BatchParams::from(run_of(command))
        }

        #[tokio::test]
        async fn a_batch_over_the_cap_is_recorded_line_by_line_and_nothing_else_happens() {
            // The probe: whether agents would group operations if they could.
            // Nobody is asked and nothing runs, exactly as when a long list
            // was turned away at the boundary -- but the log now says what the
            // agent tried to put together, one line per operation.
            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let marker = elsewhere.path().join("ran");
            let target = elsewhere.path().join("unit.conf");
            let mut params = command_of(&format!("touch {}", marker.display()));
            params.operations.extend(swap_of(&target, "after\n", false).operations);
            params.operations.extend(command_of("true").operations);

            let result = within(harness.daemon.batch(params, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true));
            assert!(text.contains("carries 3 operations"), "{text}");
            assert!(text.contains("temporary"), "{text}");
            assert!(harness.prompter.seen().is_empty(), "somebody was asked");
            assert!(!marked(&marker), "an operation over the cap ran");
            assert!(!target.exists(), "a write over the cap landed");

            let records = harness.logged();
            assert_eq!(records.len(), 3, "{records:?}");
            for (index, record) in records.iter().enumerate() {
                assert_eq!(record["verdict"], "refused", "{records:?}");
                assert_eq!(record["operation"], index + 1, "{records:?}");
                assert_eq!(record["operations"], 3, "{records:?}");
                assert!(record.get("number").is_none_or(|n| n.is_null()), "{records:?}");
            }
            // What was tried is on the line, which is the point of writing it.
            let logged = serde_json::to_string(&records).unwrap();
            assert!(logged.contains("touch"), "{logged}");
            assert!(logged.contains("unit.conf"), "{logged}");
        }

        #[tokio::test]
        async fn several_operations_run_in_the_order_they_were_listed_and_all_are_reported() {
            let harness = Harness::new(vec![approve()]);
            let elsewhere = tempfile::tempdir().unwrap();
            let journal = elsewhere.path().join("journal");
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            // The third operation reads what the second wrote, so the journal
            // can only come out this way if the order held.
            let batch = several(
                false,
                vec![
                    command_of(&format!("echo first >> {}", journal.display())),
                    swap_of(&target, "second\n", false),
                    command_of(&format!("cat {} >> {}", target.display(), journal.display())),
                ],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert_ne!(result.is_error, Some(true), "{text}");
            assert_eq!(std::fs::read_to_string(&journal).unwrap(), "first\nsecond\n");
            for heading in [
                "3 operations, carried out in the order given",
                "carry on past any operation that failed",
                "operation 1 of 3, a command: done",
                &format!("operation 2 of 3, a write to {}: done", target.display()),
                "operation 3 of 3, a command: done",
            ] {
                assert!(text.contains(heading), "the report does not say {heading:?}: {text}");
            }

            // The window was shown all three, in order, and the policy.
            let shown = &harness.prompter.seen()[0];
            assert!(matches!(
                shown.operations.as_slice(),
                [Payload::Command { .. }, Payload::Swap { .. }, Payload::Command { .. }]
            ));
            assert!(!shown.stop_on_failure);

            // One line per operation, sharing everything the decision owns.
            let records = harness.logged();
            assert_eq!(records.len(), 3, "{records:?}");
            for (index, record) in records.iter().enumerate() {
                assert_eq!(record["operation"], index + 1, "{record}");
                assert_eq!(record["operations"], 3, "{record}");
                assert_eq!(record["stop_on_failure"], false, "{record}");
                assert_eq!(record["verdict"], "approve", "{record}");
                assert_eq!(record["number"], records[0]["number"], "{record}");
                assert_eq!(record["ts"], records[0]["ts"], "one decision, one moment: {record}");
            }
            assert_eq!(
                records.iter().map(|r| r["tool"].as_str().unwrap()).collect::<Vec<_>>(),
                ["command", "write", "command"]
            );
            assert_eq!(records[1]["path"], target.display().to_string());
        }

        #[tokio::test]
        async fn by_default_a_failed_operation_does_not_stop_the_ones_after_it() {
            // `exit 1` stands for every command whose status is an answer:
            // under the default the batch goes on, the failure is reported as
            // one, and the call is not an error, because everything approved
            // was carried out.
            let harness = Harness::new(vec![approve()]);
            let marker = harness.dir.path().join("ran");
            let batch = several(
                false,
                vec![command_of("exit 1"), command_of(&format!("touch {}", marker.display()))],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert!(marked(&marker), "the operation after a failure did not run: {text}");
            assert!(text.contains("operation 1 of 2, a command: failed\nexit code: 1"), "{text}");
            assert!(text.contains("operation 2 of 2, a command: done"), "{text}");
            assert_ne!(result.is_error, Some(true), "{text}");
            let verdicts: Vec<_> =
                harness.logged().iter().map(|r| r["verdict"].as_str().unwrap().to_string()).collect();
            assert_eq!(verdicts, ["approve", "approve"]);
        }

        #[tokio::test]
        async fn asked_to_stop_a_batch_stops_at_the_first_failure_and_says_what_it_did_not_do() {
            let harness = Harness::new(vec![approve()]);
            let marker = harness.dir.path().join("ran");
            let batch = several(
                true,
                vec![command_of("exit 1"), command_of(&format!("touch {}", marker.display()))],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert!(!marked(&marker), "an operation ran past a failure it was told to stop at");
            assert!(text.contains("stop at the first operation that failed"), "{text}");
            assert!(text.contains("operation 1 of 2, a command: failed"), "{text}");
            assert!(
                text.contains(
                    "operation 2 of 2, a command: not attempted, because operation 1 failed and \
                     this batch was set to stop at the first failure"
                ),
                "{text}"
            );
            assert_eq!(result.is_error, Some(true), "approved work was left undone: {text}");
            assert!(harness.prompter.seen()[0].stop_on_failure, "the window was not told");

            let records = harness.logged();
            assert_eq!(records[0]["verdict"], "approve");
            assert_eq!(records[1]["verdict"], "not_attempted", "{records:?}");
            assert!(records[1].get("exit_code").is_none(), "{records:?}");
            assert!(records.iter().all(|r| r["stop_on_failure"] == true), "{records:?}");
        }

        #[tokio::test]
        async fn a_write_refused_for_drift_is_a_failure_the_policy_decides_about() {
            // "Write the config, then reload": the example the window has to
            // let a reader picture. Under the default the reload runs against
            // the file somebody else wrote; asked to stop, it does not.
            for stop_on_failure in [false, true] {
                let harness = Harness::new(vec![approve().after(Duration::from_millis(300))]);
                let elsewhere = tempfile::tempdir().unwrap();
                let target = elsewhere.path().join("target.conf");
                std::fs::write(&target, b"before\n").unwrap();
                let marker = elsewhere.path().join("reloaded");

                let drifting = target.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    std::fs::write(&drifting, b"somebody else got there first\n").unwrap();
                });
                let batch = several(
                    stop_on_failure,
                    vec![
                        swap_of(&target, "after\n", false),
                        command_of(&format!("touch {}", marker.display())),
                    ],
                );
                let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

                let text = result_text(&result);
                assert!(text.contains("a write to") && text.contains(": failed"), "{text}");
                assert!(text.contains("changed between hatch reading it and going to write it"), "{text}");
                assert_eq!(result.is_error, Some(true), "a write that did not happen is an error");
                assert_eq!(
                    std::fs::read_to_string(&target).unwrap(),
                    "somebody else got there first\n"
                );
                assert_eq!(
                    marked(&marker),
                    !stop_on_failure,
                    "stop_on_failure {stop_on_failure}: {text}"
                );
            }
        }

        #[tokio::test]
        async fn a_command_the_person_killed_ends_the_batch_whatever_it_asked_for() {
            // A Kill is a person intervening. Running the next operation past
            // it would overrule them, so the default does not reach this.
            let harness =
                Harness::new(vec![approve().then_kills_after(Duration::from_millis(150))]);
            let marker = harness.dir.path().join("ran");
            let batch = several(
                false,
                vec![command_of("sleep 30"), command_of(&format!("touch {}", marker.display()))],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert!(!marked(&marker), "an operation ran past a Kill: {text}");
            assert!(text.contains("killed: the user pressed Kill"), "{text}");
            assert!(text.contains("operation 1 was cut short"), "{text}");
            assert!(text.contains("whichever way the batch was set"), "{text}");
            assert_eq!(result.is_error, Some(true), "{text}");
            let records = harness.logged();
            assert_eq!(records[0]["killed_by_user"], true, "{records:?}");
            assert_eq!(records[1]["verdict"], "not_attempted", "{records:?}");
        }

        #[tokio::test]
        async fn a_command_cut_off_at_the_execution_deadline_ends_the_batch_too() {
            let harness = Harness::configured(vec![approve()], |config| {
                config.exec_timeout_secs = 1;
            });
            let marker = harness.dir.path().join("ran");
            let batch = several(
                false,
                vec![command_of("sleep 5"), command_of(&format!("touch {}", marker.display()))],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert!(!marked(&marker), "an operation ran past a timed-out one: {text}");
            assert!(text.contains("timed out"), "{text}");
            assert!(text.contains("not attempted"), "{text}");
            assert_eq!(harness.logged()[0]["timed_out"], true);
        }

        #[tokio::test]
        async fn an_elevation_hatch_cannot_read_ends_the_batch_and_a_dismissed_one_does_not() {
            // The two elevation endings sit on either side of the line the
            // policy cannot move. A dismissed password dialog ran nothing: a
            // failure with a known state, and the default carries on past it.
            // An unclear one may have run anything, and nothing follows it.
            for (outcome, carries_on) in [
                (RootOutcome::Denied, true),
                (
                    RootOutcome::Unclear {
                        exit: Some(1),
                        message: "hatch cannot read this mechanism's diagnostics".to_string(),
                    },
                    false,
                ),
            ] {
                let harness = rooted(vec![approve()], Arc::new(Rehearsed::recording(outcome.clone())));
                let marker = harness.dir.path().join("ran");
                let mut first = command_of("true");
                first.operations[0].root = true;
                let batch =
                    several(false, vec![first, command_of(&format!("touch {}", marker.display()))]);
                let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

                let text = result_text(&result);
                assert_eq!(marked(&marker), carries_on, "{outcome:?}: {text}");
                let second = harness.logged()[1]["verdict"].as_str().unwrap().to_string();
                assert_eq!(second == "not_attempted", !carries_on, "{outcome:?}: {second}");
            }
        }

        #[tokio::test]
        async fn a_window_that_dies_between_two_operations_does_not_stop_the_second() {
            // Invariant 3, for a batch: the second operation was approved with
            // the first, and a window that goes away costs the Kill button and
            // the live view and nothing else.
            let harness = Harness::new(vec![approve().then_dies()]);
            let (one, two) = (harness.dir.path().join("one"), harness.dir.path().join("two"));
            let batch = several(
                false,
                vec![
                    command_of(&format!("sleep 0.3; touch {}", one.display())),
                    command_of(&format!("touch {}", two.display())),
                ],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            assert!(marked(&one) && marked(&two), "{}", result_text(&result));
            let records = harness.logged();
            assert!(records.iter().all(|r| r["verdict"] == "approve"), "{records:?}");
            assert_eq!(records[1]["prompt"], "died", "{records:?}");
        }

        #[tokio::test]
        async fn one_refused_operation_refuses_the_batch_and_every_refusal_is_named() {
            // No window is scripted. A sequence with a hole in it is not a
            // thing anybody can approve, and both holes are reported at once,
            // because the second would otherwise cost the next call.
            let harness = Harness::new(Vec::new());
            let protected = harness.paths.config_file();
            let mut elsewhere = command_of("true");
            elsewhere.operations[0].cwd = Some("/no/such/directory/anywhere".to_string());
            let batch = several(
                false,
                vec![swap_of(&protected, "x", false), command_of("true"), elsewhere],
            );
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert_eq!(result.is_error, Some(true), "{text}");
            assert!(text.contains("operation 1 of 3: hatch refused"), "{text}");
            assert!(text.contains("operation 3 of 3: hatch refused"), "{text}");
            assert!(!text.contains("operation 2 of 3"), "a sound operation was reported as refused: {text}");
            assert!(harness.prompter.seen().is_empty(), "a refused batch reached a window");
            let records = harness.logged();
            assert_eq!(records.len(), 3, "{records:?}");
            assert!(records.iter().all(|r| r["verdict"] == "refused"), "{records:?}");
            assert!(records.iter().all(|r| r.get("number").is_none()), "{records:?}");
        }

        #[tokio::test]
        async fn a_denial_is_one_decision_and_every_operation_carries_it() {
            let harness =
                Harness::new(vec![Reply::verdict(Verdict::Deny { note: "not both".to_string() })]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();
            let batch =
                several(true, vec![swap_of(&target, "after\n", false), command_of("true")]);
            let result = within(harness.daemon.serve(batch, None, Caller::quiet())).await;

            let text = result_text(&result);
            assert!(text.contains("denied by user: not both"), "{text}");
            assert!(!text.contains("operation 1"), "a denial was reported operation by operation: {text}");
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "before\n");
            let records = harness.logged();
            assert_eq!(records.len(), 2, "{records:?}");
            for record in &records {
                assert_eq!(record["verdict"], "deny", "{record}");
                assert_eq!(record["note"], "not both", "{record}");
                assert_eq!(record["number"], 1, "{record}");
            }
        }

        #[test]
        fn a_report_of_one_operation_is_that_operations_own_answer() {
            // With one operation the heading would say twice what the text
            // below it already says, and change the answer every existing
            // `run_command` caller reads.
            let result = CallToolResult::success(vec![ContentBlock::text("exit code: 3\n".to_string())]);
            let reported = report(
                vec![Reached::Ran {
                    label: "a command".to_string(),
                    status: Status::Failed(Failure::Settled),
                    result: result.clone(),
                }],
                true,
            );
            assert_eq!(reported, result);
        }

        #[test]
        fn a_failure_that_left_a_known_state_is_the_policys_and_one_that_did_not_is_not() {
            let step = |status| Step {
                verdict: LogVerdict::Approve,
                result: CallToolResult::success(Vec::new()),
                windup: Windup::Close,
                status,
            };
            for stop_on_failure in [false, true] {
                assert!(!step(Status::Done).ends_the_run(stop_on_failure));
                assert!(step(Status::Failed(Failure::Unsettled)).ends_the_run(stop_on_failure));
                assert_eq!(
                    step(Status::Failed(Failure::Settled)).ends_the_run(stop_on_failure),
                    stop_on_failure
                );
            }

            // And which of the two each ending of a command is.
            let ended = |exit_code, timed_out, killed_by_user| Output {
                stdout: String::new(),
                stderr: String::new(),
                exit_code,
                signal: None,
                timed_out,
                killed_by_user,
                stdout_truncated: false,
                stderr_truncated: false,
                transcript: None,
                transcript_truncated: false,
            };
            assert_eq!(run_status(&ended(Some(0), false, false), Some(0)), Status::Done);
            assert_eq!(
                run_status(&ended(Some(1), false, false), Some(1)),
                Status::Failed(Failure::Settled),
                "a non-zero status may be an answer, so it is the policy's"
            );
            assert_eq!(
                run_status(&ended(None, false, false), None),
                Status::Failed(Failure::Settled),
                "a crash is the command ending on its own terms"
            );
            assert_eq!(
                run_status(&ended(Some(0), true, false), Some(0)),
                Status::Failed(Failure::Unsettled),
                "a run hatch cut off is not done whatever status it died with"
            );
            assert_eq!(
                run_status(&ended(None, false, true), None),
                Status::Failed(Failure::Unsettled)
            );
            assert_eq!(elevation_status(&RootOutcome::Denied), Status::Failed(Failure::Settled));
            assert_eq!(
                elevation_status(&RootOutcome::Failed { message: String::new() }),
                Status::Failed(Failure::Settled)
            );
            assert_eq!(
                elevation_status(&RootOutcome::Unclear { exit: None, message: String::new() }),
                Status::Failed(Failure::Unsettled)
            );
        }

        // --- the live view ----------------------------------------------------

        #[tokio::test]
        async fn transport_disconnect_is_logged_separately_from_cancellation() {
            // Two distinct forms of client abandonment. Both deny; the log
            // must still tell them apart, or `LogVerdict::Disconnected` is a
            // variant nothing can reach.
            //
            // This one has to go over a real socket. A dropped connection is
            // not something the handler can be told about in process: rmcp
            // spawns handlers detached, so the future is not dropped, the
            // injected token does not fire, and even a progress notification
            // into the dead stream reports success. What the daemon watches
            // instead is the response stream itself — see `Hangup`.
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.token = "test-token".to_string();
            // Long, so that nothing but the disconnect can end this request.
            config.timeout_secs = 600;
            let prompter = Arc::new(StubPrompter::new(vec![Reply::silent()]));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));

            let listener = bind(0).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let served = app(Arc::clone(&daemon));
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, served).await;
            });

            let (headers, _) = rpc(
                addr,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" },
                    },
                }),
            )
            .await;
            let session = headers
                .get("mcp-session-id")
                .expect("a session")
                .to_str()
                .unwrap()
                .to_string();
            rpc(
                addr,
                Some(&session),
                serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;

            // A raw socket, so that dropping it is unambiguously a dropped
            // connection rather than a client library returning it to a pool.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "run_command", "arguments": {
                    "title": "a test", "command": "true", "reason": "because a test asked"
                }},
            })
            .to_string();
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(
                    format!(
                        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer \
                         test-token\r\nMcp-Session-Id: {session}\r\nContent-Type: \
                         application/json\r\nAccept: application/json, \
                         text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut buffer = [0u8; 256];
            let _ = tokio::time::timeout(CEILING, socket.read(&mut buffer)).await;

            // The window is on screen and nobody has answered it.
            let waited = tokio::time::Instant::now();
            while prompter.seen().is_empty() && waited.elapsed() < CEILING {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(prompter.seen().len(), 1, "the request must reach a window first");

            drop(socket);

            let log = AuditLog::new(&paths.log_dir()).current_path();
            let waited = tokio::time::Instant::now();
            let record = loop {
                assert!(waited.elapsed() < CEILING, "no record was written for the lost client");
                if let Ok(text) = std::fs::read_to_string(&log)
                    && let Some(line) = text.lines().next()
                {
                    break serde_json::from_str::<serde_json::Value>(line).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            assert_eq!(
                record["verdict"], "disconnected",
                "a dropped connection is not a cancellation: {record}"
            );
            task.abort();
        }

        #[tokio::test]
        async fn a_denial_arrives_over_the_wire_as_a_tool_error_not_a_protocol_error() {
            // The whole point of the verdict mapping, checked where the agent
            // actually reads it: `result.isError`, never a JSON-RPC `error`.
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.token = "test-token".to_string();
            let prompter = Arc::new(StubPrompter::new(vec![Reply::verdict(Verdict::Deny {
                note: "wrong host".to_string(),
            })]));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));

            let listener = bind(0).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let served = app(daemon);
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, served).await;
            });

            let (headers, _) = rpc(
                addr,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" },
                    },
                }),
            )
            .await;
            let session =
                headers.get("mcp-session-id").unwrap().to_str().unwrap().to_string();
            rpc(
                addr,
                Some(&session),
                serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;

            let (_, answered) = rpc(
                addr,
                Some(&session),
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": { "name": "run_command", "arguments": {
                        "title": "a test", "command": "true",
                        "reason": "because a test asked"
                    }},
                }),
            )
            .await;
            let answered = answered.expect("the call must answer");
            assert!(
                answered.get("error").is_none(),
                "a denial must not look like a broken server: {answered}"
            );
            assert_eq!(answered["result"]["isError"], true, "{answered}");
            assert!(
                answered["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("denied by user: wrong host"),
                "{answered}"
            );
            task.abort();
        }

        #[tokio::test]
        async fn progress_covers_the_approval_wait_and_not_only_the_queue() {
            // The longest silence in a request is the ninety seconds a person
            // spends reading, so a client that hears nothing during it gives
            // up on a window somebody is still looking at.
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.token = "test-token".to_string();
            config.timeout_secs = 600;
            let prompter = Arc::new(StubPrompter::new(vec![Reply::silent()]));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));

            let listener = bind(0).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let served = app(daemon);
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, served).await;
            });

            let (headers, _) = rpc(
                addr,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" },
                    },
                }),
            )
            .await;
            let session =
                headers.get("mcp-session-id").unwrap().to_str().unwrap().to_string();
            rpc(
                addr,
                Some(&session),
                serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;

            // The stream stays open while the window waits, so the body is
            // read incrementally rather than to completion.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let body = serde_json::json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {
                    "name": "run_command",
                    "arguments": {
                        "title": "a test", "command": "true",
                        "reason": "because a test asked"
                    },
                    "_meta": { "progressToken": 7 },
                },
            })
            .to_string();
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(
                    format!(
                        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer \
                         test-token\r\nMcp-Session-Id: {session}\r\nContent-Type: \
                         application/json\r\nAccept: application/json, \
                         text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            let mut seen = String::new();
            let waited = tokio::time::Instant::now();
            while !seen.contains("notifications/progress") && waited.elapsed() < CEILING {
                let mut buffer = [0u8; 4096];
                let read = tokio::time::timeout(CEILING, socket.read(&mut buffer)).await;
                match read {
                    Ok(Ok(0)) | Err(_) => break,
                    Ok(Ok(n)) => seen.push_str(&String::from_utf8_lossy(&buffer[..n])),
                    Ok(Err(_)) => break,
                }
            }
            assert!(
                seen.contains("notifications/progress"),
                "the client heard nothing while the window was open: {seen}"
            );
            assert!(
                seen.contains("awaiting the user") || seen.contains("queued"),
                "the progress frame must say which wait this is: {seen}"
            );
            drop(socket);
            task.abort();
        }

        #[test]
        fn every_phase_has_its_own_message() {
            let messages: Vec<&str> = [
                Phase::Queued,
                Phase::AwaitingApproval,
                Phase::Executing,
                Phase::Elevating,
                Phase::Reviewing,
            ]
                .into_iter()
                .map(Phase::message)
                .collect();
            let mut unique = messages.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), messages.len(), "a phase that reads as another one: {messages:?}");
            for (index, message) in messages.iter().enumerate() {
                assert_eq!(
                    Phase::of(u8::try_from(index).unwrap()).message(),
                    *message,
                    "the phase a ticker reads back is not the one that was stored"
                );
            }
        }

        #[tokio::test]
        async fn the_ticker_stops_when_the_request_ends() {
            // Its `Drop` is the whole reason it is a value: "stopped at the
            // end" then holds on every path out, including the early ones.
            let progress = Progress::start(&Caller::quiet());
            let stop = progress.stop.clone();
            assert!(!stop.is_cancelled());
            progress.enter(Phase::Executing);
            assert_eq!(Phase::of(progress.phase.load(Ordering::Relaxed)), Phase::Executing);
            drop(progress);
            assert!(stop.is_cancelled(), "a ticker outlived the request it was ticking for");
        }

        /// The daemon, served on a loopback port, with the session already
        /// handshaken. Everything the over-the-wire tests need and nothing
        /// they have to repeat.
        struct Served {
            addr: std::net::SocketAddr,
            session: String,
            task: tokio::task::JoinHandle<()>,
        }

        async fn serve(daemon: Arc<Daemon>) -> Served {
            let listener = bind(0).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let served = app(daemon);
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, served).await;
            });

            let (headers, initialized) = rpc(
                addr,
                None,
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "test", "version": "0" },
                    },
                }),
            )
            .await;
            initialized.expect("initialize must answer");
            let session =
                headers.get("mcp-session-id").expect("a session").to_str().unwrap().to_string();
            rpc(
                addr,
                Some(&session),
                serde_json::json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;
            Served { addr, session, task }
        }

        /// A daemon whose token is the one `rpc` presents, over a temporary
        /// hatch directory, answering with `script`.
        fn wired(timeout_secs: u64, script: Vec<Reply>) -> (Harness, Arc<StubPrompter>) {
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.token = "test-token".to_string();
            config.timeout_secs = timeout_secs;
            let prompter = Arc::new(StubPrompter::new(script));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));
            (Harness { dir, paths, daemon, prompter: Arc::clone(&prompter) }, prompter)
        }

        /// One raw HTTP POST whose connection the caller keeps, so the request
        /// can be left in flight or dropped mid-call.
        async fn raw_call(
            served: &Served,
            body: &serde_json::Value,
        ) -> tokio::net::TcpStream {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let body = body.to_string();
            let mut socket = tokio::net::TcpStream::connect(served.addr).await.unwrap();
            socket
                .write_all(
                    format!(
                        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer \
                         test-token\r\nMcp-Session-Id: {}\r\nContent-Type: \
                         application/json\r\nAccept: application/json, \
                         text/event-stream\r\nContent-Length: {}\r\n\r\n{body}",
                        served.session,
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let mut buffer = [0u8; 256];
            let _ = tokio::time::timeout(CEILING, socket.read(&mut buffer)).await;
            socket
        }

        fn call_of(id: u32, name: &str, arguments: serde_json::Value) -> serde_json::Value {
            serde_json::json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": { "name": name, "arguments": arguments },
            })
        }

        /// Wait for the first audit record, or say that none was written.
        async fn first_record(paths: &Paths) -> serde_json::Value {
            let log = AuditLog::new(&paths.log_dir()).current_path();
            let waited = tokio::time::Instant::now();
            loop {
                assert!(waited.elapsed() < CEILING, "no audit record was ever written");
                if let Ok(text) = std::fs::read_to_string(&log)
                    && let Some(line) = text.lines().next()
                {
                    return serde_json::from_str(line).unwrap();
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        #[tokio::test]
        async fn a_cancellation_notification_over_the_wire_cancels_the_call() {
            // The other half of the abandonment story, end to end: a client
            // that hits its own tool timeout usually cancels and keeps the
            // session open, which is not the same event as its process dying.
            let (harness, prompter) = wired(600, vec![Reply::silent()]);
            let served = serve(Arc::clone(&harness.daemon)).await;

            let socket = raw_call(
                &served,
                &call_of(
                    2,
                    "run_command",
                    serde_json::json!({
                        "title": "a test", "command": "true",
                        "reason": "because a test asked"
                    }),
                ),
            )
            .await;

            let waited = tokio::time::Instant::now();
            while prompter.seen().is_empty() && waited.elapsed() < CEILING {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(prompter.seen().len(), 1, "the window must be open to be cancelled");

            rpc(
                served.addr,
                Some(&served.session),
                serde_json::json!({
                    "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": { "requestId": 2, "reason": "the client gave up" },
                }),
            )
            .await;

            let record = first_record(&harness.paths).await;
            assert_eq!(
                record["verdict"], "cancelled",
                "a cancellation the client sent is not a lost connection: {record}"
            );
            drop(socket);
            served.task.abort();
        }

        #[tokio::test]
        async fn both_tools_are_reachable_over_the_wire() {
            // `batch` has a body of its own in the router, and a body that
            // answers with nothing at all would still leave every unit test
            // green. The call is a write, spelled as JSON the way an agent
            // spells one, so the wire's own reading of an operation is what
            // is under test and not a Rust value built beside it.
            let (harness, _) = wired(60, vec![approve()]);
            let served = serve(Arc::clone(&harness.daemon)).await;
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("written.conf");

            let (_, answered) = rpc(
                served.addr,
                Some(&served.session),
                call_of(
                    2,
                    "batch",
                    serde_json::json!({
                        "title": "write it", "reason": "because a test asked",
                        "operations": [
                            { "path": target.display().to_string(), "content": "hello\n" }
                        ]
                    }),
                ),
            )
            .await;
            let answered = answered.expect("the call must answer");
            assert!(answered.get("error").is_none(), "{answered}");
            assert_ne!(answered["result"]["isError"], true, "{answered}");
            assert!(
                answered["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap()
                    .contains("written.conf"),
                "{answered}"
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello\n");
            served.task.abort();
        }

        #[tokio::test]
        async fn a_session_that_was_never_opened_is_not_served() {
            // The session id is what ties a call to its connection, so a
            // server that answered for one it never issued would be answering
            // for a call it cannot watch.
            let (harness, _) = wired(60, Vec::new());
            let served = serve(Arc::clone(&harness.daemon)).await;

            let response = reqwest::Client::new()
                .post(format!("http://{}/mcp", served.addr))
                .header("Authorization", "Bearer test-token")
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("Mcp-Session-Id", "not-a-session-anyone-issued")
                .body(serde_json::json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" })
                    .to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 404);
            served.task.abort();
        }

        #[tokio::test]
        async fn a_deleted_session_stops_being_served() {
            let (harness, _) = wired(60, Vec::new());
            let served = serve(Arc::clone(&harness.daemon)).await;
            let client = reqwest::Client::new();
            let url = format!("http://{}/mcp", served.addr);

            let deleted = client
                .delete(&url)
                .header("Authorization", "Bearer test-token")
                .header("Mcp-Session-Id", &served.session)
                .send()
                .await
                .unwrap();
            assert!(deleted.status().is_success(), "{:?}", deleted.status());

            let after = client
                .post(&url)
                .header("Authorization", "Bearer test-token")
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("Mcp-Session-Id", &served.session)
                .body(serde_json::json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list" })
                    .to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(after.status(), 404, "a closed session must stop answering");
            served.task.abort();
        }

        #[tokio::test]
        async fn the_deadline_starts_at_the_window_and_not_at_the_queue() {
            // A request that waited its turn still gets a whole window. The
            // discriminator is the queue wait: measured from when the second
            // request arrived, its deadline has to be a full timeout *plus*
            // however long it spent waiting.
            let dir = tempfile::tempdir().unwrap();
            let paths = Paths::scratch(dir.path());
            let mut config = quick(&paths);
            config.timeout_secs = 90;
            let prompter = Arc::new(StubPrompter::new(vec![
                approve().after(Duration::from_secs(1)),
                Reply::silent(),
            ]));
            let daemon =
                Arc::new(Daemon::new(&paths, config, Arc::clone(&prompter) as Arc<_>));

            let holder = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move {
                    daemon.run_command(run_of("true"), Caller::quiet()).await
                })
            };
            while prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let arrived = Utc::now();
            let cancelled = CancellationToken::new();
            let caller = Caller {
                cancelled: cancelled.clone(),
                hangup: None,
                progress: None,
                call_id: None,
            };
            let queued = {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move { daemon.run_command(run_of("true"), caller).await })
            };

            let waited = tokio::time::Instant::now();
            while prompter.seen().len() < 2 && waited.elapsed() < CEILING {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(prompter.seen().len(), 2, "the second window never opened");

            let from_arrival =
                (prompter.seen()[1].deadline - arrived).num_milliseconds();
            assert!(
                from_arrival > 90_500,
                "the second window's clock started while it was queued: {from_arrival}ms"
            );
            assert!(
                from_arrival < 95_000,
                "the deadline is not a full timeout from the window: {from_arrival}ms"
            );

            cancelled.cancel();
            within(queued).await.unwrap();
            within(holder).await.unwrap();
        }

        #[tokio::test]
        async fn the_window_and_the_log_carry_the_agents_own_words_defanged() {
            // The title frames the whole decision, and a bidi override in it
            // would reorder everything the reader sees — including the command
            // underneath it.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Deny {
                note: "no".to_string(),
            })]);
            let mut params = run_of("true");
            params.title = "Install \u{202E}gnp.exe".to_string();
            params.reason = "the build needs it".to_string();
            within(harness.daemon.run_command(params, Caller::quiet())).await;

            let shown = &harness.prompter.seen()[0];
            assert!(shown.title.starts_with("Install "), "{:?}", shown.title);
            assert!(
                shown.title.contains("[RLO]"),
                "the override must be drawn, not obeyed: {:?}",
                shown.title
            );
            assert!(!shown.title.contains('\u{202E}'), "{:?}", shown.title);
            assert_eq!(shown.reason, "the build needs it");

            let record = harness.only_record();
            assert_eq!(record["title"], shown.title, "the log and the window agree: {record}");
            assert_eq!(record["reason"], "the build needs it", "{record}");
        }

        #[tokio::test]
        async fn every_window_is_numbered_and_the_log_says_the_same_number() {
            // The number exists so a person can point at one of two
            // identical-looking windows, which is only worth anything if the
            // number in the title bar and the number in the file are the same
            // number. Two requests through one daemon, in order, so the
            // second is visibly not the first.
            let harness = Harness::new(vec![
                Reply::verdict(Verdict::Deny { note: "no".to_string() }),
                Reply::verdict(Verdict::Deny { note: "still no".to_string() }),
            ]);
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;
            within(harness.daemon.run_command(run_of("false"), Caller::quiet())).await;

            let shown = harness.prompter.seen();
            assert_eq!(
                shown.iter().map(|request| request.number).collect::<Vec<_>>(),
                vec![Some(1), Some(2)],
                "the windows are not numbered in the order they opened"
            );
            let logged = harness.logged();
            assert_eq!(
                logged.iter().map(|record| record["number"].as_u64()).collect::<Vec<_>>(),
                vec![Some(1), Some(2)],
                "the log does not agree with the windows: {logged:?}"
            );
        }

        #[tokio::test]
        async fn a_request_refused_before_anybody_was_asked_has_no_number() {
            // Nothing was shown, so there is nothing for a number to name.
            // The counter is not spent either: the next window to open is #1.
            let harness = Harness::new(vec![approve()]);
            let mut refused = run_of("true");
            refused.cwd = Some("/no/such/directory/anywhere".to_string());
            within(harness.daemon.run_command(refused, Caller::quiet())).await;
            within(harness.daemon.run_command(run_of("true"), Caller::quiet())).await;

            let logged = harness.logged();
            assert_eq!(logged.len(), 2, "{logged:?}");
            assert_eq!(logged[0]["verdict"], LogVerdict::Refused.as_str(), "{logged:?}");
            assert_eq!(logged[0].get("number"), None, "a request nobody saw was numbered");
            assert_eq!(
                logged[1]["number"].as_u64(),
                Some(1),
                "a refusal spent the number the first window should have had: {logged:?}"
            );
        }

        #[tokio::test]
        async fn a_write_that_did_not_happen_says_so_and_leaves_the_file_alone() {
            // Drift: the file moved between the diff the user read and the
            // write. Every `ApplyError` guarantees the file is untouched, so
            // the answer has to say that reading and asking again is safe.
            let harness = Harness::new(vec![approve().after(Duration::from_millis(300))]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            let call = {
                let daemon = Arc::clone(&harness.daemon);
                let params = swap_of(&target, "after\n", false);
                tokio::spawn(async move { daemon.batch(params, Caller::quiet()).await })
            };
            while harness.prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            std::fs::write(&target, b"somebody else got there first\n").unwrap();

            let result = within(call).await.unwrap();
            assert_eq!(result.is_error, Some(true));
            let text = result_text(&result);
            assert!(text.contains("changed between hatch reading it and going to write it"), "{text}");
            assert!(text.contains("asking again is safe"), "{text}");
            // The file moved while the window was up, before anybody answered.
            // Told it moved after the approval, an agent would go looking for
            // whoever edited the file after the person said yes.
            assert!(!text.contains("after the request was approved"), "{text}");
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                "somebody else got there first\n",
                "a refused write must not touch the file"
            );
            // In words, and the words the agent was given: an exit code of 1
            // is a command's vocabulary, and "failed" alone is not something
            // the person who approved the write can act on. Once the window
            // is done with its channel: it stays to show this, so the request
            // returning is not the moment its last frame was taken.
            harness.prompter.settled().await;
            let sent = &harness.prompter.recorded()[0].sent;
            let told = sent.iter().find_map(|frame| match frame {
                crate::protocol::DaemonMsg::Finished(protocol::Outcome::Failed { message }) => {
                    Some(message.clone())
                }
                _ => None,
            });
            let told = told.unwrap_or_else(|| panic!("the window was not told it did not land: {sent:?}"));
            assert!(told.contains("changed between hatch reading it and going to write it"), "{told}");
            assert!(text.contains(&told), "the window and the agent were told different things");
            // Still one record, and still an approval: the user did approve.
            assert_eq!(harness.verdict(), "approve");
        }

        #[tokio::test]
        async fn approved_output_reaches_the_window_when_streaming_was_ticked() {
            let harness =
                Harness::new(vec![Reply::verdict(approved(true))]);
            within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await;
            // A streamed run detaches its window rather than closing it, so
            // the request returning is no longer the moment the pipe is
            // drained. See `StubPrompter::settled`.
            harness.prompter.settled().await;

            let recorded = harness.prompter.recorded();
            let sent = &recorded[0].sent;
            let of = |want: exec::Stream| -> String {
                sent.iter()
                    .filter_map(|msg| match msg {
                        crate::protocol::DaemonMsg::Output { stream, text } if *stream == want => {
                            Some(text.clone())
                        }
                        _ => None,
                    })
                    .collect()
            };
            assert_eq!(of(exec::Stream::Stdout), "hello\n", "{sent:?}");
            assert_eq!(of(exec::Stream::Stderr), "", "{sent:?}");
            assert!(
                !sent.iter().any(|msg| matches!(
                    msg,
                    crate::protocol::DaemonMsg::Output { text, .. } if text.is_empty()
                )),
                "a stream with nothing left over must not send an empty frame: {sent:?}"
            );
            assert!(
                sent.iter().any(|msg| matches!(
                    msg,
                    crate::protocol::DaemonMsg::Finished(protocol::Outcome::Exit { code: 0 })
                )),
                "the window is told how it ended: {sent:?}"
            );
        }

        // --- what becomes of the window ------------------------------------

        /// Which of the two things the daemon did with the window, once its
        /// channel has finished.
        async fn windup_of(harness: &Harness) -> bool {
            harness.prompter.settled().await;
            harness.prompter.recorded()[0].detached
        }

        #[tokio::test]
        async fn a_run_the_reader_asked_to_watch_leaves_its_window_with_them() {
            // The window outlives the request on purpose: it is showing the
            // output to the person who ticked the box, and the agent's result
            // must not wait for them to finish reading it.
            let harness = Harness::new(vec![Reply::verdict(approved(true))]);
            let result =
                within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(false), "{result:?}");
            assert!(
                windup_of(&harness).await,
                "the window was killed at the moment it had something to show"
            );
            assert_eq!(harness.verdict(), "approve");
        }

        #[tokio::test]
        async fn a_run_nobody_asked_to_watch_has_its_window_ended_as_before() {
            let harness = Harness::new(vec![approve()]);
            within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await;

            assert!(!windup_of(&harness).await, "a headless run left a window behind");
        }

        #[tokio::test]
        async fn a_swap_has_its_window_ended_whatever_the_stream_box_said() {
            // A swap writes a file and prints nothing, so there is nothing to
            // linger over. The checkbox is not even offered for one, and a
            // window that stayed anyway would be an empty viewer.
            let harness = Harness::new(vec![Reply::verdict(approved(true))]);
            let target = harness.dir.path().join("swapped");
            within(harness.daemon.batch(
                BatchParams {
                    title: "write a file".to_string(),
                    reason: "because a test asked".to_string(),
                    operations: vec![OperationParams {
                        path: Some(target.display().to_string()),
                        content: Some("hello\n".to_string()),
                        root: false,
                        ..a_write()
                    }],
                    stop_on_failure: false,
                },
                Caller::quiet(),
            ))
            .await;

            assert!(!windup_of(&harness).await, "a swap left a window behind");
        }

        #[tokio::test]
        async fn a_command_that_could_not_be_started_tells_its_window_so_and_leaves_it_with_the_reader() {
            // There used to be no outcome frame on this path, because the wire
            // could only say "exited" or "was signalled" and both would have
            // been a lie about a command that never started. So the window
            // went on drawing "it is running" until it was killed. It is told
            // now, in words, and it is news whether or not anybody asked to
            // watch: the reader approved a command and nothing ran. So the
            // window stays, and is left with them. Unwatched, because that is
            // the case the news alone has to carry.
            let harness = Harness::new(vec![approve()]);
            let mut params = run_of("echo hello");
            // A working directory that is one, so it passes validation, and
            // that cannot be entered, so the spawn fails. Nothing ran and
            // nobody decided anything.
            let shut = harness.dir.path().join("shut");
            std::fs::create_dir_all(&shut).unwrap();
            std::fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o000))
                .unwrap();
            params.cwd = Some(shut.display().to_string());
            let result = within(harness.daemon.run_command(params, Caller::quiet())).await;
            // Put it back, or the temporary directory cannot be cleaned up.
            std::fs::set_permissions(&shut, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();

            assert_eq!(result.is_error, Some(true), "{result:?}");
            assert!(windup_of(&harness).await, "the window was killed over what it was told");
            let sent = &harness.prompter.recorded()[0].sent;
            assert!(
                sent.iter().any(|frame| matches!(
                    frame,
                    crate::protocol::DaemonMsg::Finished(protocol::Outcome::Failed { message })
                        if message.contains("could not start it, so nothing ran")
                )),
                "the window was not told the command never started: {sent:?}"
            );
        }

        #[tokio::test]
        async fn a_run_nobody_watched_that_answered_with_a_failing_status_still_has_its_window_ended() {
            // A non-zero exit is so often the answer — grep finding nothing,
            // diff finding a difference — that a window staying up for one
            // would teach its reader that a staying window means nothing.
            let harness = Harness::new(vec![approve()]);
            let result = within(harness.daemon.run_command(run_of("exit 1"), Caller::quiet())).await;

            assert_eq!(result.is_error, Some(false), "{result:?}");
            assert!(!windup_of(&harness).await, "a window stayed up over a command's own answer");
        }

        #[tokio::test]
        async fn a_run_nobody_watched_that_was_cut_short_leaves_its_window_with_the_reader() {
            // A signal is something that happened to the command rather than
            // something it said, and the window stays to show it. The daemon
            // has to let go of that window, or it kills it half a second into
            // what it stayed to say — which is the flash all over again.
            let harness = Harness::new(vec![approve()]);
            within(harness.daemon.run_command(run_of("kill -9 $$"), Caller::quiet())).await;

            assert!(windup_of(&harness).await, "the window was killed over what it stayed to show");
            let sent = &harness.prompter.recorded()[0].sent;
            assert!(
                sent.contains(&crate::protocol::DaemonMsg::Finished(protocol::Outcome::Signal {
                    signal: 9
                })),
                "{sent:?}"
            );
        }

        #[tokio::test]
        async fn a_write_that_did_not_land_leaves_its_window_with_the_reader() {
            // The one ending of a write its reader did not already see. Its
            // window stays to say so, and the daemon lets it.
            let harness = Harness::new(vec![approve().after(Duration::from_millis(300))]);
            let elsewhere = tempfile::tempdir().unwrap();
            let target = elsewhere.path().join("target.conf");
            std::fs::write(&target, b"before\n").unwrap();

            let call = {
                let daemon = Arc::clone(&harness.daemon);
                let params = swap_of(&target, "after\n", false);
                tokio::spawn(async move { daemon.batch(params, Caller::quiet()).await })
            };
            while harness.prompter.seen().is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            std::fs::write(&target, b"somebody else got there first\n").unwrap();
            let result = within(call).await.unwrap();

            assert_eq!(result.is_error, Some(true));
            assert!(windup_of(&harness).await, "a refused write had its window killed");
        }

        #[tokio::test]
        async fn a_window_that_closed_on_its_verdict_is_never_handed_over() {
            // Even for news. The frame it sent said it was going, and handing
            // over a window that has gone would leave a process that nothing
            // is watching and nothing will reap.
            let harness = Harness::new(vec![Reply::verdict(Verdict::Approve {
                stream: false,
                terminal: false,
                closing: true,
                review: false,
                note: String::new(),
            })]);
            within(harness.daemon.run_command(run_of("kill -9 $$"), Caller::quiet())).await;

            assert!(!windup_of(&harness).await, "a window that said it was going was handed over");
        }

        // --- a run whose reader asked to review its output -------------------

        /// An approval that asks to see the output first, and nothing else.
        fn reviewed() -> Reply {
            Reply::verdict(Verdict::Approve {
                stream: false,
                terminal: false,
                closing: false,
                review: true,
                note: String::new(),
            })
        }

        /// A reader who sends whatever this makes of each section.
        fn shaped(review: &protocol::Review, shape: impl Fn(&str) -> String) -> Sections<String> {
            review.output.map(|_, captured| shape(&captured.text))
        }

        fn sends_everything(review: &protocol::Review) -> Release {
            Release::Send { output: shaped(review, str::to_string), kept: Vec::new(), note: String::new() }
        }

        fn keeps_errors(review: &protocol::Review) -> Release {
            let keep = Matcher::new(&["error"]).unwrap();
            Release::Send {
                output: shaped(review, |text| crate::review::filter(text, &keep, &Matcher::none())),
                kept: vec!["error".to_string()], note: String::new()
            }
        }

        fn drops_tokens(review: &protocol::Review) -> Release {
            let drop = Matcher::new(&["token"]).unwrap();
            Release::Send {
                output: shaped(review, |text| crate::review::filter(text, &Matcher::none(), &drop)),
                kept: Vec::new(), note: String::new()
            }
        }

        fn redacts_by_hand(review: &protocol::Review) -> Release {
            Release::Send {
                output: shaped(review, |text| text.replace("hunter2", "[gone]")),
                kept: Vec::new(), note: String::new()
            }
        }

        fn withholds(_: &protocol::Review) -> Release {
            Release::Withhold { note: String::new() }
        }

        /// A reader who sends nothing and says why.
        fn withholds_with_a_reason(_: &protocol::Review) -> Release {
            Release::Withhold { note: "it is all secrets, ask me for what you need".to_string() }
        }

        /// A reader who sends the output and says what they did to it.
        fn sends_with_a_reason(review: &protocol::Review) -> Release {
            let drop = Matcher::new(&["token"]).unwrap();
            Release::Send {
                output: shaped(review, |text| crate::review::filter(text, &Matcher::none(), &drop)),
                kept: Vec::new(),
                note: "I took the tokens out, the rest is as it ran".to_string(),
            }
        }

        #[tokio::test]
        async fn a_reader_who_sends_nothing_can_still_say_why() {
            // The arm the note matters most on. Without it the agent is told
            // to stop asking and to ask the person instead, and given
            // nothing to ask about.
            let harness =
                Harness::new(vec![reviewed().reviewing(Reviewer::Answers(withholds_with_a_reason))]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(text.contains("chose to release none of it"), "{text}");
            assert!(text.contains("it is all secrets, ask me for what you need"), "{text}");
            // Named as the person's, and named as written at the review. An
            // agent that read this as hatch's own account of the output
            // would be taking an instruction from the wrong party.
            assert!(text.contains(REVIEW_NOTE_PREFIX), "the note is unattributed: {text}");
            // And none of the output still means none of the output. A note
            // is not a crack in the withholding.
            assert!(!text.contains("hunter2"), "{text}");
        }

        #[tokio::test]
        async fn a_note_written_at_the_review_is_told_apart_from_one_written_at_the_verdict() {
            // Both are "the user's note" and they are about different
            // moments: one was typed before anybody knew what the command
            // would print, the other while reading it. One label over two
            // blocks would be a person apparently saying two things at once.
            let harness =
                Harness::new(vec![reviewed().reviewing(Reviewer::Answers(sends_with_a_reason))]);
            let text = result_text(
                &within(harness.daemon.run_command(
                    run_of("echo kept; echo token=hunter2"),
                    Caller::quiet(),
                ))
                .await,
            );

            assert!(text.contains("I took the tokens out"), "{text}");
            assert!(text.contains(REVIEW_NOTE_PREFIX), "{text}");
            // The note ends the result, after the output it is about. A note
            // with a line break in it above the sections could be read as a
            // heading over them.
            let at = text.find(REVIEW_NOTE_PREFIX).unwrap();
            assert!(at > text.find("stdout").unwrap(), "the note came before the output: {text}");
            assert!(!text.contains("hunter2"), "{text}");
        }

        fn answers_some_other_review(_: &protocol::Review) -> Release {
            Release::Send {
                output: Sections::Transcript { transcript: "invented\n".to_string() },
                kept: Vec::new(),
                note: String::new(),
            }
        }

        /// A file with a secret in it, and the command that prints it beside
        /// two ordinary lines and a diagnostic. The secret is in the file and
        /// not in the command, because the command is what the audit log
        /// records and a test about the log keeping the secret out of it has
        /// to start from a log that never had it for another reason.
        fn a_secret_to_print(harness: &Harness) -> String {
            let file = harness.dir.path().join("notes");
            std::fs::write(&file, "ok: one\ntoken=hunter2\nerror: two\n").unwrap();
            format!("cat {}; echo 'error: on stderr' >&2", file.display())
        }

        /// The one audit line, as it was written to the file.
        fn logged_line(harness: &Harness) -> String {
            let path = AuditLog::new(&harness.paths.log_dir()).current_path();
            std::fs::read_to_string(path).unwrap()
        }

        #[tokio::test]
        async fn a_reviewed_run_is_held_until_its_reader_answers_and_then_says_it_was_read() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(sends_everything))]);
            let command = a_secret_to_print(&harness);
            let result = within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await;
            let text = result_text(&result);

            assert_eq!(result.is_error, Some(false), "{text}");
            assert!(text.contains("reviewed: the user read this output"), "{text}");
            assert!(text.contains("released all of it"), "{text}");
            assert!(text.contains("\nstdout:\nok: one\ntoken=hunter2\nerror: two\n"), "{text}");
            assert!(text.contains("\nstderr:\nerror: on stderr\n"), "{text}");
            assert!(!text.contains("trimmed"), "{text}");

            // The output went to the window before the ending, whole, and the
            // window was ended rather than handed over once it had answered.
            let sent = &harness.prompter.recorded()[0].sent;
            let review = sent.iter().position(|m| matches!(m, protocol::DaemonMsg::Review(_)));
            let finished = sent.iter().position(|m| matches!(m, protocol::DaemonMsg::Finished(_)));
            assert!(review.is_some() && review < finished, "{sent:?}");
            assert!(!windup_of(&harness).await, "a reviewed window was handed over");

            let record = harness.only_record();
            assert_eq!(record["review"], "released");
            assert_eq!(record["prompt"], "held", "a window that answered was filed as a death");
        }

        #[tokio::test]
        async fn the_review_box_as_it_was_left_while_the_command_ran_decides() {
            // The report: a reader watching the output stream wanted to drop
            // the review they had asked for, as it ran.
            let unticked = reviewed().reviewing(Reviewer::Answers(sends_everything));
            let harness = Harness::new(vec![unticked.changing_review_to(false)]);
            let command = a_secret_to_print(&harness);
            let result = within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await;
            let text = result_text(&result);
            assert!(!text.contains("reviewed:"), "{text}");
            assert!(text.contains("token=hunter2"), "{text}");
            let sent = &harness.prompter.recorded()[0].sent;
            assert!(!sent.iter().any(|m| matches!(m, protocol::DaemonMsg::Review(_))), "{sent:?}");

            // And the other way: ticked as it ran, held as if asked for.
            let approved = Verdict::Approve {
                stream: true,
                terminal: false,
                closing: false,
                review: false,
                note: String::new(),
            };
            let ticked = Reply::verdict(approved).reviewing(Reviewer::Answers(sends_everything));
            let harness = Harness::new(vec![ticked.changing_review_to(true)]);
            let command = a_secret_to_print(&harness);
            let result = within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await;
            let text = result_text(&result);
            assert!(text.contains("reviewed: the user read this output"), "{text}");
            assert_eq!(harness.only_record()["review"], "released");
        }

        #[tokio::test]
        async fn a_keep_filter_is_named_to_the_agent_and_the_two_pipes_stay_apart() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(keeps_errors))]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(text.contains("trimmed it, so what follows is not everything"), "{text}");
            assert!(
                text.contains(
                    "\nstdout (trimmed by the user: only lines containing \"error\", ignoring \
                     case, are shown; the other lines were removed):\nerror: two\n"
                ),
                "{text}"
            );
            // Every stderr line contained the pattern, so nothing was taken
            // from it, and it says nothing about having been trimmed.
            assert!(text.contains("\nstderr:\nerror: on stderr\n"), "{text}");
            assert!(!text.contains("hunter2") && !text.contains("ok: one"), "{text}");
            assert_eq!(harness.only_record()["review"], "filtered");
        }

        #[tokio::test]
        async fn a_drop_filter_says_lines_were_removed_and_never_what_they_said() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(drops_tokens))]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(text.contains("\nstdout (trimmed by the user: lines were removed):\n"), "{text}");
            assert!(text.contains("ok: one\nerror: two\n"), "{text}");
            // Neither the line nor the word that found it. Saying which lines
            // went would announce the very thing the reader removed.
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains("token"), "the drop pattern reached the agent: {text}");

            let line = logged_line(&harness);
            assert!(line.contains("\"review\":\"filtered\""), "{line}");
            assert!(!line.contains("hunter2") && !line.contains("token"), "{line}");
        }

        #[tokio::test]
        async fn a_hand_edit_says_the_output_was_edited_and_not_what_changed() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(redacts_by_hand))]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(
                text.contains("\nstdout (trimmed by the user: the text was edited, so lines may be missing or changed):\n"),
                "{text}"
            );
            assert!(text.contains("token=[gone]"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert_eq!(harness.only_record()["review"], "edited");
        }

        #[tokio::test]
        async fn a_review_nobody_answers_withholds_the_output_at_its_deadline() {
            // The reader asked to see it first and then did not. Sending it
            // anyway would override that choice in exactly the case it is for.
            let harness = Harness::new(vec![reviewed()]);
            let command = a_secret_to_print(&harness);
            let started = tokio::time::Instant::now();
            let result = within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await;
            let text = result_text(&result);

            assert!(started.elapsed() >= Duration::from_secs(1), "it did not wait for the reader");
            assert!(text.contains("exit code: 0"), "the agent was not told the command ran: {text}");
            assert!(text.contains("output withheld: the command ran"), "{text}");
            assert!(text.contains("did not do so within 1s"), "{text}");
            for leaked in ["hunter2", "ok: one", "error: two", "stdout", "stderr"] {
                assert!(!text.contains(leaked), "{leaked} reached the agent unreviewed: {text}");
            }
            assert!(!windup_of(&harness).await, "an expired review was left on screen");
            assert_eq!(harness.verdict(), "approve", "the command was approved and ran");
            assert_eq!(harness.only_record()["review"], "unreviewed");
        }

        #[tokio::test]
        async fn a_window_that_goes_during_a_review_withholds_the_output_too() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Dies)]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(text.contains("the window closed before they released any of it"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert_eq!(harness.only_record()["review"], "unreviewed");
        }

        #[tokio::test]
        async fn a_reader_who_sends_nothing_is_reported_as_having_chosen_to() {
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(withholds))]);
            let command = a_secret_to_print(&harness);
            let text = result_text(
                &within(harness.daemon.run_command(run_of(&command), Caller::quiet())).await,
            );

            assert!(text.contains("chose to release none of it"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            assert_eq!(harness.only_record()["review"], "withheld");
        }

        #[tokio::test]
        async fn an_answer_shaped_for_some_other_output_releases_nothing() {
            let harness =
                Harness::new(vec![reviewed().reviewing(Reviewer::Answers(answers_some_other_review))]);
            let text = result_text(
                &within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await,
            );

            assert!(text.contains("hatch could not read what they chose to release"), "{text}");
            assert!(!text.contains("invented") && !text.contains("hello"), "{text}");
        }

        #[tokio::test]
        async fn a_terminal_transcript_is_reviewed_like_any_other_output() {
            // A transcript can hold what the person typed into the terminal,
            // which is the strongest case there is for reading it first.
            let harness = Harness::new(vec![reviewed().reviewing(Reviewer::Answers(drops_tokens))]);
            let params = RunCommandParams {
                interactive: true,
                ..run_of("echo kept; echo token=hunter2")
            };
            let text = result_text(&within(harness.daemon.run_command(params, Caller::quiet())).await);

            assert!(text.contains("transcript (trimmed by the user: lines were removed):"), "{text}");
            assert!(text.contains("kept"), "{text}");
            assert!(!text.contains("hunter2"), "{text}");
            let sent = &harness.prompter.recorded()[0].sent;
            assert!(
                sent.iter().any(|m| matches!(
                    m,
                    protocol::DaemonMsg::Review(protocol::Review { output: Sections::Transcript { .. }, .. })
                )),
                "the window was not shown the transcript: {sent:?}"
            );
        }

        #[tokio::test]
        async fn a_root_run_hatch_cannot_account_for_is_still_reviewed_before_its_output_goes() {
            // The one elevation ending whose result carries the output, as
            // evidence. It is also the one where a reader who asked to see a
            // root command's output first would most mind it going without
            // them.
            let harness = rooted(
                vec![reviewed().reviewing(Reviewer::Answers(drops_tokens))],
                Arc::new(Rehearsed::running(RootOutcome::Unclear {
                    exit: Some(1),
                    message: "hatch cannot read this mechanism's diagnostics".to_string(),
                })),
            );
            let text = result_text(
                &within(
                    harness.daemon.run_command(root_run("echo out; echo token=hunter2; exit 1"), Caller::quiet()),
                )
                .await,
            );

            assert!(text.contains("cannot say whether it ran"), "{text}");
            assert!(text.contains("lines were removed"), "{text}");
            assert!(text.contains("out") && !text.contains("hunter2"), "{text}");
            assert_eq!(harness.only_record()["review"], "filtered");
        }

        #[tokio::test]
        async fn a_run_nobody_asked_to_review_is_never_held_and_says_nothing_about_it() {
            let harness = Harness::new(vec![approve()]);
            let text = result_text(
                &within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await,
            );

            assert!(!text.contains("reviewed") && !text.contains("withheld"), "{text}");
            assert!(
                !harness.prompter.recorded()[0]
                    .sent
                    .iter()
                    .any(|m| matches!(m, protocol::DaemonMsg::Review(_))),
                "output went to a window that did not ask to review it"
            );
            assert!(harness.only_record().get("review").is_none());
        }

        #[tokio::test]
        async fn a_command_that_could_not_start_has_no_output_to_hold() {
            // Nothing ran and nothing was printed, so there is nothing to
            // review and no deadline to wait out: the agent hears at once that
            // nothing happened, as it would have without the box.
            let harness = Harness::configured(vec![reviewed()], |config| {
                config.terminal = vec!["no-such-terminal-anywhere".to_string()];
            });
            let params = RunCommandParams { interactive: true, ..run_of("echo never") };
            let result = within(harness.daemon.run_command(params, Caller::quiet())).await;

            assert_eq!(result.is_error, Some(true));
            assert!(result_text(&result).contains("nothing ran"));
            assert!(harness.only_record().get("review").is_none());
        }

        #[tokio::test]
        async fn a_character_left_unfinished_is_flushed_to_the_stream_it_came_from() {
            // Two bytes of a three-byte character on stdout and nothing after
            // them: the pump holds them waiting for a third byte that never
            // arrives, and the final flush has to draw them as what they are —
            // on the stream they were written to, not the other one.
            let harness =
                Harness::new(vec![Reply::verdict(approved(true))]);
            within(harness.daemon.run_command(
                run_of("printf '\\342\\202' ; printf 'e' 1>&2"),
                Caller::quiet(),
            ))
            .await;

            let outputs: Vec<(exec::Stream, String)> = harness.prompter.recorded()[0]
                .sent
                .iter()
                .filter_map(|msg| match msg {
                    crate::protocol::DaemonMsg::Output { stream, text } => {
                        Some((*stream, text.clone()))
                    }
                    _ => None,
                })
                .collect();
            assert!(
                outputs.contains(&(exec::Stream::Stdout, "\u{fffd}".to_string())),
                "the unfinished character belongs to stdout: {outputs:?}"
            );
            assert!(
                outputs.contains(&(exec::Stream::Stderr, "e".to_string())),
                "and stderr keeps its own byte: {outputs:?}"
            );
        }

        #[tokio::test]
        async fn output_is_not_streamed_when_the_box_was_not_ticked() {
            let harness = Harness::new(vec![approve()]);
            within(harness.daemon.run_command(run_of("echo hello"), Caller::quiet())).await;

            let sent = &harness.prompter.recorded()[0].sent;
            assert!(
                !sent
                    .iter()
                    .any(|msg| matches!(msg, crate::protocol::DaemonMsg::Output { .. })),
                "streaming is a display preference, and it was off: {sent:?}"
            );
        }
    }

    // --- the calls the transport is watching ---------------------------------

    #[test]
    fn a_call_is_watched_until_its_stream_ends_and_then_forgotten() {
        // The registry exists only so a cancellation arriving on another
        // connection can find the call it names. An entry that outlived its
        // stream would be a slow leak in a daemon that runs for weeks.
        let calls = Arc::new(Calls::default());
        let id = RequestId::Number(7);
        let hangup = calls.begin(id.clone());
        assert_eq!(calls.open(), 1);
        assert!(!hangup.gone().is_cancelled());
        assert!(!hangup.was_cancelled());

        calls.note_cancelled(&id);
        assert!(hangup.was_cancelled(), "the flag must reach the handle the flow holds");

        let end = StreamEnd { id: id.clone(), hangup: hangup.clone(), calls: Arc::clone(&calls) };
        drop(end);
        assert!(hangup.gone().is_cancelled(), "the end of the stream is the end of the call");
        assert_eq!(calls.open(), 0, "the entry outlived the stream it belonged to");

        // A notification for a call nobody is watching is not a panic.
        calls.note_cancelled(&id);
    }

    #[test]
    fn a_call_that_was_never_cancelled_reads_as_a_disconnect() {
        let caller = Caller {
            cancelled: CancellationToken::new(),
            hangup: Some(Hangup::new()),
            progress: None,
            call_id: None,
        };
        assert_eq!(caller.abandonment(), LogVerdict::Disconnected);

        let hangup = Hangup::new();
        hangup.note_cancelled();
        let flagged = Caller {
            cancelled: CancellationToken::new(),
            hangup: Some(hangup),
            progress: None,
            call_id: None,
        };
        assert_eq!(flagged.abandonment(), LogVerdict::Cancelled);

        let token = CancellationToken::new();
        token.cancel();
        let told = Caller { cancelled: token, hangup: None, progress: None, call_id: None };
        assert_eq!(told.abandonment(), LogVerdict::Cancelled);
    }

    // --- what each outcome says ---------------------------------------------

    /// Every verdict that refuses, which is every verdict but the one that
    /// runs something.
    ///
    /// Off [`crate::protocol::every_verdict`] rather than written out, so a
    /// verdict added to the protocol is a verdict these tests start asking
    /// about on their own.
    fn refusing_verdicts() -> Vec<crate::protocol::Verdict> {
        crate::protocol::every_verdict()
            .into_iter()
            .filter(|verdict| !matches!(verdict, crate::protocol::Verdict::Approve { .. }))
            .collect()
    }

    /// What the agent must be told, and what the log must say, for one
    /// refusing verdict.
    ///
    /// The match is exhaustive on purpose: a new verdict does not compile
    /// until somebody has decided what it says to an agent, which is the one
    /// thing about it that must not be arrived at by accident.
    fn expected_of(verdict: &crate::protocol::Verdict) -> (&'static str, LogVerdict) {
        use crate::protocol::{ReviseKind, Verdict};
        match verdict {
            Verdict::Deny { .. } => ("denied by user", LogVerdict::Deny),
            Verdict::Revise { kind: ReviseKind::Explain, .. } => {
                ("asks you to explain", LogVerdict::Explain)
            }
            Verdict::Revise { kind: ReviseKind::Simplify, .. } => {
                ("more legible form", LogVerdict::Simplify)
            }
            Verdict::SelfRun { .. } => ("will run this themselves", LogVerdict::SelfRun),
            Verdict::StopAndSync { .. } => ("stopped to sync with you", LogVerdict::StopAndSync),
            // `refusing_verdicts` filters it out, and `declined` refuses to
            // treat it as a refusal at all.
            Verdict::Approve { .. } => unreachable!("an approval is not a refusal"),
        }
    }

    fn a_run_detail() -> LogDetail {
        LogDetail::RunCommand(RunDetail {
            command: "true".to_string(),
            root: false,
            cwd: "/".to_string(),
            interactive: None,
            exit_code: None,
            duration_ms: None,
            killed_by_user: None,
            timed_out: None,
            prompt: None,
            review: None,
        })
    }

    #[test]
    fn the_users_own_words_are_labelled_as_theirs_and_hatchs_are_left_alone() {
        // A result is hatch's account of what happened with one person's
        // sentence at the end of it, and an agent reading them as one voice
        // is wrong in both directions at once.
        let hatchs = "wrote /etc/hosts: 42 bytes, mode 0644, owner root:root\n\
                      hatch could not re-examine the file to confirm this";
        let plain = CallToolResult::success(vec![ContentBlock::text(hatchs.to_string())]);

        let labelled = result_text(&with_note(plain.clone(), "put the old one back after"));
        assert!(labelled.starts_with(hatchs), "hatch's own report was rewritten: {labelled}");
        assert_eq!(
            labelled,
            format!("{hatchs}\n\nthe user's note: put the old one back after"),
            "the label goes on the person's text and on nothing else"
        );
        assert!(
            labelled[hatchs.len()..].contains(USER_NOTE_PREFIX),
            "the prefix must sit between the two voices, not inside hatch's"
        );

        // Nothing typed, nothing said -- not a label over an empty line.
        for silence in ["", "   ", "\n"] {
            assert_eq!(
                result_text(&with_note(plain.clone(), silence)),
                hatchs,
                "{silence:?} was reported as something the person said"
            );
        }

        // An approval whose operation failed still carries it: the person
        // spoke to the agent, not to the exit status.
        let failed = CallToolResult::error(vec![ContentBlock::text("the write failed".to_string())]);
        let failed = with_note(failed, "leave it, I will look");
        assert_eq!(failed.is_error, Some(true), "a note must not turn a failure into a success");
        assert!(result_text(&failed).contains("the user's note: leave it, I will look"));
    }

    #[test]
    fn each_verdict_maps_to_its_own_sentence_and_its_own_log_line() {
        use crate::protocol::Verdict;

        let refusing = refusing_verdicts();
        let mut sentences = Vec::new();
        for verdict in &refusing {
            let (needle, logged) = expected_of(verdict);
            let outcome = declined(verdict.clone(), vec![a_run_detail()]);
            assert_eq!(outcome.effects[0].verdict, logged, "{verdict:?}");
            assert_eq!(outcome.result.is_error, Some(true), "{verdict:?}");
            let text = result_text(&outcome.result);
            assert!(text.contains(needle), "{verdict:?} said {text}");
            // The user's own words, wherever the sentence puts them.
            let note = match verdict {
                Verdict::Deny { note }
                | Verdict::Revise { note, .. }
                | Verdict::SelfRun { note }
                | Verdict::StopAndSync { note } => note.as_str(),
                Verdict::Approve { .. } => unreachable!("an approval is not a refusal"),
            };
            assert!(text.contains(note), "{verdict:?} dropped the note: {text}");
            sentences.push(text);
        }
        sentences.sort();
        sentences.dedup();
        assert_eq!(
            sentences.len(),
            refusing.len(),
            "two verdicts that read the same are one verdict"
        );

        // An approval must never be reported as a refusal. It cannot arrive
        // here, and if it ever did the answer says so rather than inventing a
        // denial nobody made.
        let stray = declined(crate::protocol::approved(false), vec![a_run_detail()]);
        assert_eq!(stray.result.is_error, Some(true));
        assert!(result_text(&stray.result).contains("mishandled"));
    }

    #[test]
    fn taking_over_is_worded_for_what_is_taken_over() {
        use crate::protocol::Verdict;

        let a_write_detail = || {
            LogDetail::SwapFile(SwapDetail {
                path: "/tmp/conf.toml".to_string(),
                root: false,
                form: SwapForm::Content,
                hash_before: None,
                hash_after: None,
                mode: None,
                owner: None,
                bytes: None,
            })
        };
        let said = |details: Vec<LogDetail>| {
            let outcome = declined(Verdict::SelfRun { note: "mine".to_string() }, details);
            assert!(outcome.effects.iter().all(|effect| effect.verdict == LogVerdict::SelfRun));
            result_text(&outcome.result)
        };

        let write = said(vec![a_write_detail(), a_write_detail()]);
        assert!(write.contains("not written — the user will make this change themselves"), "{write}");
        assert!(!write.contains("output"), "{write}");

        let command = said(vec![a_run_detail()]);
        assert!(command.contains("will run this themselves"), "{command}");
        assert!(command.contains("ask them for the output"), "{command}");

        // A command anywhere in it has output the agent may need, so the
        // command's sentence is the one that leaves nothing out.
        let mixed = said(vec![a_write_detail(), a_run_detail()]);
        assert_eq!(mixed, command, "a request with a command in it lost the output");
    }

    #[test]
    fn a_lost_client_and_a_cancelled_call_read_differently() {
        use crate::audit::LogVerdict;
        let cancelled = abandoned(LogVerdict::Cancelled, vec![a_run_detail()]);
        let dropped = abandoned(LogVerdict::Disconnected, vec![a_run_detail()]);
        assert_eq!(cancelled.effects[0].verdict, LogVerdict::Cancelled);
        assert_eq!(dropped.effects[0].verdict, LogVerdict::Disconnected);
        assert_eq!(cancelled.result.is_error, Some(true));
        assert_eq!(dropped.result.is_error, Some(true));
        assert!(result_text(&cancelled.result).contains("cancelled"));
        assert!(result_text(&dropped.result).contains("connection"));
        for outcome in [&cancelled, &dropped] {
            assert!(
                result_text(&outcome.result).contains("Nobody refused this"),
                "an abandonment is not a decision anybody made"
            );
        }
    }

    #[test]
    fn a_run_that_was_cut_short_never_reads_as_a_complete_one() {
        let full = Output {
            stdout: "hello\n".to_string(),
            stderr: String::new(),
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            killed_by_user: false,
            stdout_truncated: false,
            stderr_truncated: false,
            transcript: None,
            transcript_truncated: false,
        };
        let text = describe_run(&full, Duration::from_millis(12), None);
        assert!(text.contains("exit code: 0"), "{text}");
        assert!(text.contains("12ms"), "{text}");
        assert!(
            text.contains("stdout:\nhello\n\nstderr:"),
            "a stream that already ends in a newline must not gain another: {text}"
        );
        assert!(!text.contains("timed out"), "{text}");
        assert!(!text.contains("killed"), "{text}");
        assert!(text.contains("stderr:\n(empty)"), "an empty stream says so: {text}");

        let cut = Output {
            stdout: "part".to_string(),
            stderr: "noise".to_string(),
            exit_code: None,
            signal: Some(9),
            timed_out: true,
            killed_by_user: true,
            stdout_truncated: true,
            stderr_truncated: true,
            transcript: None,
            transcript_truncated: false,
        };
        let text = describe_run(&cut, Duration::from_secs(1), None);
        assert!(text.contains("signal 9"), "{text}");
        assert!(text.contains("timed out"), "{text}");
        assert!(text.contains("killed"), "{text}");
        assert_eq!(text.matches("truncated").count(), 2, "each stream reports for itself: {text}");
    }

    #[test]
    fn the_window_is_only_told_something_that_is_true() {
        let exited = Output {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: Some(7),
            signal: None,
            timed_out: false,
            killed_by_user: false,
            stdout_truncated: false,
            stderr_truncated: false,
            transcript: None,
            transcript_truncated: false,
        };
        assert_eq!(finished_frame(&exited), Some(protocol::Outcome::Exit { code: 7 }));

        let signalled = Output { exit_code: None, signal: Some(9), ..exited.clone() };
        assert_eq!(finished_frame(&signalled), Some(protocol::Outcome::Signal { signal: 9 }));

        // Neither: nothing true can be said about how it ended, so nothing is
        // said. An invented exit code is exactly the plausible-looking lie
        // this project refuses everywhere else.
        let neither = Output { exit_code: None, signal: None, ..exited };
        assert_eq!(finished_frame(&neither), None);
    }

    #[test]
    fn a_write_that_did_not_happen_says_the_file_is_untouched() {
        // Every `ApplyError` guarantees it, so saying so is the difference
        // between an agent that re-reads and asks again and one that gives up.
        let text = describe_apply(&ApplyError::Collision);
        assert!(text.contains("the write did not happen"), "{text}");
        assert!(text.contains("exactly as it was"), "{text}");
        assert!(text.contains("asking again is safe"), "{text}");
        assert!(
            text.contains(&ApplyError::Collision.to_string()),
            "the reason itself must survive: {text}"
        );
    }

    #[test]
    fn the_recorded_hash_is_the_hash_of_the_bytes() {
        // `sha256sum` prints this form, so a user can check the log line
        // against the file by eye.
        assert_eq!(
            sha256_hex(b"hello\n"),
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        );
        assert_eq!(sha256_hex(b"").len(), 64);
    }

    #[test]
    fn an_unsupported_request_is_worded_as_a_limit_and_not_as_a_decision() {
        for text in [
            not_yet("do the thing", "Try the other thing."),
            refusal_text("this path is protected"),
        ] {
            assert!(text.contains("nothing ran"), "{text}");
            assert!(text.contains("not a decision by the user"), "{text}");
            assert!(text.contains("nobody was asked"), "{text}");
        }
    }

    // --- decoding across chunk boundaries -----------------------------------

    #[test]
    fn a_character_split_across_chunks_is_held_until_it_is_whole() {
        let mut buffer = Vec::new();
        // The first two bytes of a three-byte character.
        buffer.extend_from_slice("ok\u{20ac}".as_bytes()[..4].as_ref());
        assert_eq!(take_decodable(&mut buffer).as_deref(), Some("ok"));
        assert_eq!(buffer.len(), 2, "the unfinished character stays");

        buffer.extend_from_slice(&"\u{20ac}".as_bytes()[2..]);
        assert_eq!(take_decodable(&mut buffer).as_deref(), Some("\u{20ac}"));
        assert!(buffer.is_empty());
    }

    #[test]
    fn a_sequence_that_can_never_be_valid_is_not_held_forever() {
        let mut buffer = vec![b'a', 0xff, b'b'];
        let taken = take_decodable(&mut buffer).unwrap();
        assert!(taken.starts_with('a'), "{taken:?}");
        assert!(taken.contains('\u{fffd}'), "the bad byte is drawn as what it is: {taken:?}");
        assert!(buffer.is_empty() || buffer == b"b");
    }

    #[test]
    fn nothing_decodable_yet_sends_nothing() {
        let mut buffer = vec![0xe2];
        assert_eq!(take_decodable(&mut buffer), None);
        assert_eq!(buffer, vec![0xe2]);
        assert_eq!(take_decodable(&mut Vec::new()), None);
    }
}
