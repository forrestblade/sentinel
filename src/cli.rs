use crate::{
    config::load_config,
    crypto::{generate_keypair, load_private_key, load_public_key},
    receipt::ReceiptChain,
};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::{
    fs,
    io::{Read, Write},
    net::TcpStream,
    path::PathBuf,
};

const EXAMPLE_CONFIG: &str = r#"server:
  host: "127.0.0.1"
  port: 9800
  data_dir: "~/.config/sentinel/data"

fsm:
  initial_state: "idle"

  states:
    idle:
      description: "No active workflow"
      allowed_tools: [".*"]

    thinking:
      description: "Agent is thinking through the task"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    planning:
      description: "Read-only planning and exploration"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    reading:
      description: "Inspecting files or project state"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    writing:
      description: "Editing files or making local changes"
      allowed_tools: [".*"]

    testing:
      description: "Running tests or test-like checks"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    committing:
      description: "Creating commits"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    pushing:
      description: "Pushing commits to a remote"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

    developing:
      description: "General full-access development"
      allowed_tools: [".*"]

    reviewing:
      description: "Read-only review"
      allowed_tools: ["read", "bash", "multi_tool_use\\.parallel"]

  transitions:
    - { from: "*", to: thinking, trigger: manual }
    - { from: "*", to: planning, trigger: manual }
    - { from: "*", to: reading, trigger: manual }
    - { from: "*", to: writing, trigger: manual }
    - { from: "*", to: testing, trigger: manual }
    - { from: "*", to: committing, trigger: manual }
    - { from: "*", to: pushing, trigger: manual }
    - { from: "*", to: developing, trigger: manual }
    - { from: "*", to: reviewing, trigger: manual }
    - { from: "*", to: idle, trigger: manual }
"#;

#[derive(Debug, Parser)]
#[command(
    name = "sentinel",
    about = "Sentinel: State-based tool gating & cryptographic receipts for pi."
)]
pub struct Args {
    #[arg(long, default_value_os_t = default_config_path())]
    config: PathBuf,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Init {
        #[arg(long, default_value_os_t = default_data_dir())]
        data_dir: PathBuf,
    },
    Start {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
    },
    Stop,
    Status,
    State,
    Verify,
    Transition {
        state_name: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    Audit {
        #[arg(long = "tool")]
        tool_name: Option<String>,
        #[arg(long = "state")]
        state_filter: Option<String>,
        #[arg(long)]
        event: Option<String>,
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
    },
}

pub fn run() -> i32 {
    match run_result(Args::parse()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

fn run_result(args: Args) -> Result<(), String> {
    match args.command {
        Command::Init { data_dir } => init(args.config, data_dir),
        Command::Start { host, port } => start(args.config, host, port),
        Command::Stop => stop(args.config),
        Command::Status => status(args.config),
        Command::State => state(args.config),
        Command::Verify => verify(args.config),
        Command::Transition { state_name, reason } => transition(args.config, state_name, reason),
        Command::Audit {
            tool_name,
            state_filter,
            event,
            limit,
        } => audit(args.config, tool_name, state_filter, event, limit),
    }
}

fn init(config_path: PathBuf, data_dir: PathBuf) -> Result<(), String> {
    if let Some(parent) = config_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| format!("Failed to create config dir: {error}"))?;
    }

    if config_path.exists() {
        println!("Config already exists: {}", config_path.display());
    } else {
        fs::write(&config_path, EXAMPLE_CONFIG)
            .map_err(|error| format!("Failed to write config: {error}"))?;
        println!("Created config: {}", config_path.display());
    }

    let key_dir = data_dir.join("keys");
    if key_dir.join("sentinel.key").exists() {
        println!("Keys already exist: {}", key_dir.display());
    } else {
        generate_keypair(&key_dir)
            .map_err(|error| format!("Failed to generate keypair: {error}"))?;
        println!("Generated Ed25519 keypair: {}", key_dir.display());
    }

    fs::create_dir_all(&data_dir).map_err(|error| format!("Failed to create data dir: {error}"))?;
    println!("Data directory: {}", data_dir.display());
    println!("\nSentinel initialized. Run 'sentinel start' to begin.");
    Ok(())
}

fn start(config_path: PathBuf, host: Option<String>, port: Option<u16>) -> Result<(), String> {
    if !config_path.exists() {
        return Err(format!(
            "Config not found: {}\nRun 'sentinel init' first.",
            config_path.display()
        ));
    }

    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let bind_host = host.unwrap_or_else(|| config.server.host.clone());
    let bind_port = port.unwrap_or(config.server.port);
    let data_dir = PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).map_err(|error| error.to_string())?;
    let pid_path = data_dir.join("sentinel.pid");
    if let Some(pid) = read_pid(&pid_path) {
        match server_check(pid, &pid_path) {
            ServerCheck::Sentinel => return Err(format!("Sentinel already running (PID {pid})")),
            // It may be a server whose binary has another name: touch nothing.
            ServerCheck::Other(program) => {
                return Err(format!(
                    "Sentinel may already be running: PID {pid} {}. Left it and the PID file \
                     alone; delete {} if no Sentinel server is running, then start again.",
                    describe(&program),
                    pid_path.display()
                ));
            }
            ServerCheck::Gone => {}
        }
    }
    fs::write(&pid_path, std::process::id().to_string()).map_err(|error| error.to_string())?;

    let result = serve(config, &bind_host, bind_port);
    remove_own_pid_file(&pid_path);
    result
}

/// How long requests in flight may take to finish after SIGTERM or SIGINT.
/// A client that never finishes its request is not waited for longer, and a
/// second signal ends the wait at once.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Loads the keys, state and chain, then serves until the server stops.
fn serve(config: crate::config::SentinelConfig, host: &str, port: u16) -> Result<(), String> {
    let app = crate::server::create_app(config).map_err(|error| error.to_string())?;
    let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
    runtime.block_on(async move {
        let listener = tokio::net::TcpListener::bind((host, port))
            .await
            .map_err(|error| error.to_string())?;
        let mut signals = ShutdownSignals::new();
        // The graceful shutdown hands the signal streams back once it starts,
        // so the same streams see the second signal.
        let (signalled, on_signal) = tokio::sync::oneshot::channel::<ShutdownSignals>();
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            signals.next().await;
            let _ = signalled.send(signals);
        });
        tokio::select! {
            result = server => result.map_err(|error| error.to_string()),
            () = async {
                let Ok(mut signals) = on_signal.await else {
                    return std::future::pending::<()>().await;
                };
                tokio::select! {
                    () = tokio::time::sleep(SHUTDOWN_GRACE) => {}
                    () = signals.next() => {}
                }
            } => Ok(()),
        }
    })
}

/// SIGTERM (kill, logout) and SIGINT (Ctrl+C), so the server stops serving
/// and `start` removes its PID file instead of dying with it in place. If a
/// handler cannot be installed, that signal keeps its default action and
/// kills the process as before.
struct ShutdownSignals {
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    fn new() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            ShutdownSignals {
                terminate: signal(SignalKind::terminate()).ok(),
                interrupt: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            ShutdownSignals {}
        }
    }

    /// Resolves on the next signal.
    async fn next(&mut self) {
        #[cfg(unix)]
        {
            async fn recv(stream: Option<&mut tokio::signal::unix::Signal>) {
                match stream {
                    Some(stream) => {
                        stream.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }
            tokio::select! {
                () = recv(self.terminate.as_mut()) => {}
                () = recv(self.interrupt.as_mut()) => {}
            }
        }
        #[cfg(not(unix))]
        {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }
}

/// Removes the PID file if it still holds this process's PID; another start
/// may have written its own since.
fn remove_own_pid_file(pid_path: &std::path::Path) {
    if read_pid(pid_path).and_then(|pid| u32::try_from(pid).ok()) == Some(std::process::id()) {
        let _ = fs::remove_file(pid_path);
    }
}

fn stop(config_path: PathBuf) -> Result<(), String> {
    if !config_path.exists() {
        return Err("Config not found.".to_string());
    }

    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let data_dir = PathBuf::from(&config.server.data_dir);
    let pid_path = data_dir.join("sentinel.pid");
    let Some(text) = read_pid_file(&pid_path).map_err(|error| error.to_string())? else {
        println!("Sentinel is not running (no PID file).");
        return Ok(());
    };
    let Some(pid) = parse_pid(&text) else {
        remove_unless_gone(&pid_path).map_err(|error| error.to_string())?;
        return Err(format!(
            "Invalid PID in PID file: \"{text}\" (removed the file)"
        ));
    };
    let stopped = match server_check(pid, &pid_path) {
        // It may be a server whose binary has another name: touch nothing.
        ServerCheck::Other(program) => {
            println!(
                "Sentinel may still be running: PID {pid} {}. Left it and the PID file alone; \
                 delete {} if no Sentinel server is running.",
                describe(&program),
                pid_path.display()
            );
            return Ok(());
        }
        ServerCheck::Sentinel => match terminate_process(pid) {
            Ok(()) => true,
            // Still there: not ours to signal (another user's server), or
            // no taskkill on Windows. Nothing was stopped; keep the file.
            Err(_) if is_process_running(pid) => {
                return Err(format!(
                    "Sentinel (PID {pid}) is running but stop could not signal it; it may be \
                     another user's. Left the PID file."
                ));
            }
            Err(_) => false,
        },
        ServerCheck::Gone => false,
    };
    if stopped && !wait_until_gone(pid, &pid_path) {
        return Err(format!(
            "Sentinel (PID {pid}) is still running {} s after SIGTERM; left the PID file. \
             Run stop again to signal it once more.",
            STOP_WAIT.as_secs()
        ));
    }
    // The server removes its own file on SIGTERM, perhaps right now; a start
    // since then may have written its own.
    if read_pid(&pid_path) == Some(pid) {
        remove_unless_gone(&pid_path).map_err(|error| error.to_string())?;
    }
    if stopped {
        println!("Sentinel stopped (PID {pid}).");
    } else {
        println!("Sentinel was not running (stale PID file).");
    }
    Ok(())
}

/// Removes a file that may already be gone: the server removes its own PID
/// file as it exits, which can happen between `stop`'s read and this call.
fn remove_unless_gone(path: &std::path::Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// How long `stop` waits for the server to exit after SIGTERM: the server's
/// own grace for requests in flight, and some time to spare.
const STOP_WAIT: std::time::Duration =
    SHUTDOWN_GRACE.saturating_add(std::time::Duration::from_secs(5));

/// Waits until the server has removed its PID file or the PID is gone, as
/// long as `STOP_WAIT`. False if it is still running then.
fn wait_until_gone(pid: i32, pid_path: &std::path::Path) -> bool {
    let deadline = std::time::Instant::now() + STOP_WAIT;
    loop {
        // The file first: the server removes it as it exits, and that needs
        // no `kill -0`.
        if read_pid(pid_path) != Some(pid) || !is_process_running(pid) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The PID in the PID file, or None if it is not a positive integer.
fn read_pid(pid_path: &std::path::Path) -> Option<i32> {
    parse_pid(&read_pid_file(pid_path).ok()??)
}

/// The PID file's text, or None when there is no PID file. A file that goes
/// between a check that it exists and this read counts as none: the server
/// removes its own file as it exits, at any moment.
fn read_pid_file(pid_path: &std::path::Path) -> std::io::Result<Option<String>> {
    match fs::read(pid_path) {
        Ok(bytes) => Ok(Some(pid_text(&bytes))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The PID file's text without the whitespace Python's `str.strip` removes:
/// Rust's `trim` plus \x1c-\x1f, which Python counts as whitespace too.
fn pid_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c))
        .to_string()
}

/// A PID from the PID file's text, or None unless it is a positive pid_t.
/// `kill` treats 0 as the process group and negative numbers as groups or
/// every process; Linux `kill` turns 4294967295 into -1, so a number that
/// fits u32 but not i32 is refused too. At most ten digits and nothing
/// else, as in Python's `_read_pid`: Rust's parse alone would take "+5" and
/// "00000000005" for 5.
fn parse_pid(text: &str) -> Option<i32> {
    if text.len() > 10 || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse::<i32>().ok().filter(|pid| *pid > 0)
}

/// What holds a PID from the PID file. After a reboot the PID can belong to
/// any program, so only a process run as `sentinel ... start` (or Python's
/// `sentinel.cli ... start`) counts as the server.
enum ServerCheck {
    /// No process has the PID (one we may not signal, another user's, still
    /// counts as there), or the process started after the PID file was
    /// written, so it did not write it.
    Gone,
    Sentinel,
    /// A process that does not look like Sentinel, or one the check could
    /// not see. It may still be a renamed server.
    Other(Program),
}

/// What the server check saw of a process that is not plainly Sentinel's.
#[derive(Debug, PartialEq)]
enum Program {
    /// Its program, by name.
    Named(String),
    /// A process is there, but its command line could not be read.
    Unreadable,
    /// The check itself failed (tasklist on Windows): there may be no
    /// process at all.
    Unchecked,
}

fn server_check(pid: i32, pid_path: &std::path::Path) -> ServerCheck {
    if cfg!(windows) {
        // One tasklist run answers whether the PID is alive and what runs it
        // (no command line, only the image name); two could disagree. Windows
        // tells no start time, so there is no started_after_written check.
        return windows_server_check(windows_process(pid));
    }
    if !is_process_running(pid) || started_after_written(pid, pid_path) {
        return ServerCheck::Gone;
    }
    match process_args(pid) {
        Some(args) if is_server_command(&args) => ServerCheck::Sentinel,
        Some(args) => ServerCheck::Other(match args.first() {
            Some(arg) => Program::Named(program_name(arg).to_string()),
            None => Program::Unreadable,
        }),
        None => ServerCheck::Other(Program::Unreadable),
    }
}

/// How much later than the PID file's mtime a process must have started to
/// count as another program. The server writes its file after it starts, so
/// its own start is never later; the slack covers file times that are a
/// second or two coarse (HFS+, FAT) and Linux's whole-second boot time.
const START_SLACK: std::time::Duration = std::time::Duration::from_secs(2);

/// Whether the process started clearly after the PID file was written: then
/// it is not the server that wrote it (the PID was reused, as after a
/// reboot or a kill that left the file). False when either time is unknown.
fn started_after_written(pid: i32, pid_path: &std::path::Path) -> bool {
    let Ok(written) = fs::metadata(pid_path).and_then(|meta| meta.modified()) else {
        return false;
    };
    process_start_time(pid).is_some_and(|started| started > written + START_SLACK)
}

#[cfg(target_os = "macos")]
fn process_start_time(pid: i32) -> Option<std::time::SystemTime> {
    macos::start_time(pid)
}

/// From /proc/<pid>/stat (in clock ticks after boot) and the boot time in
/// /proc/stat.
#[cfg(target_os = "linux")]
fn process_start_time(pid: i32) -> Option<std::time::SystemTime> {
    unsafe extern "C" {
        fn sysconf(name: std::ffi::c_int) -> std::ffi::c_long;
    }
    const SC_CLK_TCK: std::ffi::c_int = 2;
    // SAFETY: sysconf takes any name and returns -1 for an unknown one.
    let ticks = u64::try_from(unsafe { sysconf(SC_CLK_TCK) }).ok()?;
    linux_start_time(
        &fs::read_to_string(format!("/proc/{pid}/stat")).ok()?,
        &fs::read_to_string("/proc/stat").ok()?,
        ticks,
    )
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn process_start_time(_pid: i32) -> Option<std::time::SystemTime> {
    None
}

/// The start time from a /proc/<pid>/stat line (field 22, after the
/// command name in parentheses, which may itself hold spaces and
/// parentheses) and the `btime` line of /proc/stat.
#[cfg(any(target_os = "linux", test))]
fn linux_start_time(stat: &str, proc_stat: &str, ticks: u64) -> Option<std::time::SystemTime> {
    let after_name = &stat[stat.rfind(')')? + 1..];
    let start_ticks: u64 = after_name.split_whitespace().nth(19)?.parse().ok()?;
    let boot: u64 = proc_stat
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    if ticks == 0 {
        return None;
    }
    let after_boot = std::time::Duration::from_secs(start_ticks / ticks)
        + std::time::Duration::from_nanos((start_ticks % ticks) * 1_000_000_000 / ticks);
    Some(std::time::UNIX_EPOCH + std::time::Duration::from_secs(boot) + after_boot)
}

/// What stop, start and status say after "PID <pid> ".
fn describe(program: &Program) -> String {
    match program {
        Program::Named(name) => {
            format!("is \"{name}\", which does not look like a Sentinel server")
        }
        Program::Unreadable => "is a program whose command line could not be read, which does \
                                not look like a Sentinel server"
            .to_string(),
        Program::Unchecked => {
            "could not be checked (tasklist failed), so it may be a Sentinel server".to_string()
        }
    }
}

/// The command line of a process, argument by argument: /proc on Linux,
/// sysctl KERN_PROCARGS2 on macOS. Elsewhere `ps` output split on spaces:
/// an argument holding a space comes out in pieces, which can only make
/// `is_server_command` miss a server (then stop touches nothing), not take
/// another program for one.
fn process_args(pid: i32) -> Option<Vec<String>> {
    if let Ok(bytes) = fs::read(format!("/proc/{pid}/cmdline")) {
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(&bytes);
        let args: Vec<String> = bytes
            .split(|byte| *byte == 0)
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect();
        return (!bytes.is_empty()).then_some(args);
    }
    args_without_proc(pid)
}

#[cfg(target_os = "macos")]
fn args_without_proc(pid: i32) -> Option<Vec<String>> {
    macos::process_args(pid)
}

#[cfg(not(target_os = "macos"))]
fn args_without_proc(pid: i32) -> Option<Vec<String>> {
    let output = std::process::Command::new("ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let args: Vec<String> = text.split_whitespace().map(str::to_string).collect();
    (output.status.success() && !args.is_empty()).then_some(args)
}

fn program_name(arg: &str) -> &str {
    arg.rsplit(['/', '\\']).next().unwrap_or(arg)
}

/// `sentinel ... start` (Rust), `python .../sentinel ... start` (Python's
/// console script, run by its interpreter) or `python -m sentinel.cli ...
/// start` (Python's --daemon). Only argv[0], or argv[1] after a Python
/// interpreter, names the program: `sh -c '... sentinel start'` is not it.
fn is_server_command(args: &[String]) -> bool {
    let is_sentinel = |arg: &String| matches!(program_name(arg), "sentinel" | "sentinel.exe");
    let rest = match args {
        [program, rest @ ..] if is_sentinel(program) => rest,
        [python, script, rest @ ..] if is_python(python) && is_sentinel(script) => rest,
        [python, flag, module, rest @ ..]
            if is_python(python) && flag == "-m" && module == "sentinel.cli" =>
        {
            rest
        }
        _ => return false,
    };
    rest.iter().any(|arg| arg == "start")
}

/// `python`, `python3`, `python3.13`, `Python` (macOS framework builds),
/// with or without a path or `.exe`.
fn is_python(arg: &str) -> bool {
    let name = program_name(arg).to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    name.strip_prefix("python")
        .is_some_and(|version| version.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// The arguments of a process from sysctl KERN_PROCARGS2: macOS's `ps`
/// prints them joined with spaces, so they cannot be told apart there.
#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{c_int, c_uint, c_void};

    const CTL_KERN: c_int = 1;
    const KERN_ARGMAX: c_int = 8;
    const KERN_PROC: c_int = 14;
    const KERN_PROC_PID: c_int = 1;
    const KERN_PROCARGS2: c_int = 49;

    unsafe extern "C" {
        fn sysctl(
            name: *const c_int,
            namelen: c_uint,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> c_int;
    }

    pub(super) fn process_args(pid: i32) -> Option<Vec<String>> {
        let mut argmax: c_int = 0;
        let mut size = std::mem::size_of::<c_int>();
        let mib = [CTL_KERN, KERN_ARGMAX];
        // SAFETY: the buffer is a c_int and `size` holds its length.
        let status = unsafe {
            sysctl(
                mib.as_ptr(),
                2,
                (&raw mut argmax).cast(),
                &mut size,
                std::ptr::null(),
                0,
            )
        };
        if status != 0 {
            return None;
        }
        let mut buffer = vec![0u8; usize::try_from(argmax).ok()?];
        let mut size = buffer.len();
        let mib = [CTL_KERN, KERN_PROCARGS2, pid];
        // SAFETY: the buffer is `size` bytes long; the kernel writes at most that.
        let status = unsafe {
            sysctl(
                mib.as_ptr(),
                3,
                buffer.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null(),
                0,
            )
        };
        if status != 0 {
            return None;
        }
        super::parse_procargs2(buffer.get(..size)?)
    }

    /// When the process started, from sysctl KERN_PROC_PID: a kinfo_proc
    /// (648 bytes on 64-bit macOS) that begins with p_starttime, a timeval.
    /// Unlike proc_pidinfo this also answers for other users' processes.
    pub(super) fn start_time(pid: i32) -> Option<std::time::SystemTime> {
        let mut buffer = [0u8; 1024];
        let mut size = buffer.len();
        let mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid];
        // SAFETY: the buffer is `size` bytes long; the kernel writes at most that.
        let status = unsafe {
            sysctl(
                mib.as_ptr(),
                4,
                buffer.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null(),
                0,
            )
        };
        // No such process leaves size at 0.
        if status != 0 || size < 648 {
            return None;
        }
        let secs = i64::from_ne_bytes(buffer[..8].try_into().ok()?);
        let micros = i32::from_ne_bytes(buffer[8..12].try_into().ok()?);
        let secs = u64::try_from(secs).ok().filter(|secs| *secs > 0)?;
        let micros = u64::try_from(micros)
            .ok()
            .filter(|micros| *micros < 1_000_000)?;
        Some(
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(secs)
                + std::time::Duration::from_micros(micros),
        )
    }
}

/// KERN_PROCARGS2's layout: argc as a native int, the executable's path,
/// NUL padding, then argc NUL-terminated arguments (the environment after).
#[cfg(any(target_os = "macos", test))]
fn parse_procargs2(bytes: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc).ok().filter(|argc| *argc > 0)?;
    let rest = &bytes[4..];
    let rest = &rest[rest.iter().position(|byte| *byte == 0)?..];
    let rest = &rest[rest.iter().position(|byte| *byte != 0)?..];
    let args: Vec<String> = rest
        .split(|byte| *byte == 0)
        .take(argc)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    (args.len() == argc).then_some(args)
}

/// What `tasklist` says about a PID on Windows.
#[derive(Debug, PartialEq)]
enum WindowsProcess {
    /// tasklist ran and does not list it.
    NoProcess,
    /// The image name (`sentinel.exe`) of the process with the PID.
    Image(String),
    /// tasklist could not be run or failed: the process may be there.
    Unknown,
}

fn windows_process(pid: i32) -> WindowsProcess {
    let pid = pid.to_string();
    let output = std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH", "/FI", &format!("PID eq {pid}")])
        .output()
        .ok()
        .map(|output| {
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            (output.status.success(), stdout)
        });
    tasklist_answer(output, &pid)
}

/// The answer in tasklist's exit status and output (None: it could not be
/// run). Only a run that succeeds without listing the PID says it is gone.
fn tasklist_answer(output: Option<(bool, String)>, pid: &str) -> WindowsProcess {
    match output {
        Some((true, stdout)) => match tasklist_image(&stdout, pid) {
            Some(image) => WindowsProcess::Image(image),
            None => WindowsProcess::NoProcess,
        },
        _ => WindowsProcess::Unknown,
    }
}

fn windows_server_check(process: WindowsProcess) -> ServerCheck {
    match process {
        WindowsProcess::NoProcess => ServerCheck::Gone,
        WindowsProcess::Image(image) if is_server_image(&image) => ServerCheck::Sentinel,
        WindowsProcess::Image(image) => ServerCheck::Other(Program::Named(image)),
        WindowsProcess::Unknown => ServerCheck::Other(Program::Unchecked),
    }
}

/// The image name on the line of `tasklist /FO CSV /NH` output whose PID
/// column is `pid`. Other output ("INFO: No tasks...", in the system's
/// language) has no such line.
fn tasklist_image(output: &str, pid: &str) -> Option<String> {
    output.lines().find_map(|line| {
        let mut fields = line.trim().strip_prefix('"')?.split("\",\"");
        let image = fields.next()?;
        (fields.next()? == pid).then(|| image.to_string())
    })
}

/// Sentinel's own binary or a Python interpreter, the images a server runs
/// as on Windows.
fn is_server_image(image: &str) -> bool {
    matches!(
        image.to_ascii_lowercase().as_str(),
        "sentinel.exe" | "sentinel"
    ) || is_python(image)
}

/// Whether tasklist's answer leaves a process with the PID: only a run that
/// succeeds without listing it says there is none.
fn windows_process_running(process: &WindowsProcess) -> bool {
    *process != WindowsProcess::NoProcess
}

/// Whether a process with this PID exists, as the Python CLI checks it.
fn is_process_running(pid: i32) -> bool {
    if cfg!(windows) {
        return windows_process_running(&windows_process(pid));
    }
    let pid = pid.to_string();
    let output = std::process::Command::new("kill")
        .args(["-0", pid.as_str()])
        .output();
    match output {
        Ok(output) if output.status.success() => true,
        // `kill -0` exits 1 both for no such process and for another
        // user's (EPERM); kill(2) tells them apart.
        #[cfg(unix)]
        Ok(_) => signal_without_program(&pid, 0) == Signalled::NotPermitted,
        #[cfg(unix)]
        Err(_) => signal_without_program(&pid, 0) != Signalled::NoProcess,
        #[cfg(not(unix))]
        _ => false,
    }
}

/// What kill(2) did.
#[cfg(unix)]
#[derive(Debug, PartialEq)]
enum Signalled {
    Sent,
    /// The process exists, but we may not signal it: another user's (EPERM).
    NotPermitted,
    /// No such process, or a PID we refuse to pass on.
    NoProcess,
}

/// kill(2) itself, for a system with no `kill` program we can run: it comes
/// with procps, which minimal Linux images (Debian slim, for one) leave out,
/// and one without its execute bit or on a noexec mount fails the same. The
/// program stays first so tests can put a fake one on PATH. Signal 0 only
/// asks whether the process exists.
#[cfg(unix)]
fn signal_without_program(pid: &str, signal: std::ffi::c_int) -> Signalled {
    unsafe extern "C" {
        fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
    }
    const EPERM: i32 = 1;
    // 0 or a negative PID would signal a whole process group or every process.
    let Some(pid) = pid.parse::<std::ffi::c_int>().ok().filter(|pid| *pid > 0) else {
        return Signalled::NoProcess;
    };
    // SAFETY: kill takes two integers and touches none of our memory.
    if unsafe { kill(pid, signal) } == 0 {
        Signalled::Sent
    } else if std::io::Error::last_os_error().raw_os_error() == Some(EPERM) {
        Signalled::NotPermitted
    } else {
        Signalled::NoProcess
    }
}

fn terminate_process(pid: i32) -> Result<(), String> {
    let pid = pid.to_string();
    let mut command = if cfg!(windows) {
        let mut command = std::process::Command::new("taskkill");
        command.args(["/PID", pid.as_str(), "/T", "/F"]);
        command
    } else {
        let mut command = std::process::Command::new("kill");
        command.args(["-TERM", pid.as_str()]);
        command
    };
    let status = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    #[cfg(unix)]
    if status.is_err() {
        const SIGTERM: std::ffi::c_int = 15;
        return if signal_without_program(&pid, SIGTERM) == Signalled::Sent {
            Ok(())
        } else {
            Err(format!("Could not terminate PID {pid}"))
        };
    }
    let status = status.map_err(|error| error.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("Could not terminate PID {pid}"))
    }
}

fn status(config_path: PathBuf) -> Result<(), String> {
    if !config_path.exists() {
        return Err("Not initialized. Run 'sentinel init'.".to_string());
    }

    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let data_dir = PathBuf::from(&config.server.data_dir);

    let pid_path = data_dir.join("sentinel.pid");
    match read_pid_file(&pid_path) {
        Ok(None) => println!("Server: not running"),
        Ok(Some(text)) => match parse_pid(&text).map(|pid| (pid, server_check(pid, &pid_path))) {
            None => println!("Server: not running (invalid PID file)"),
            Some((pid, ServerCheck::Sentinel)) => println!(
                "Server: running (PID {pid}) on {}:{}",
                config.server.host, config.server.port
            ),
            Some((pid, ServerCheck::Other(program))) => {
                println!("Server: unknown (PID {pid} {})", describe(&program))
            }
            Some((_, ServerCheck::Gone)) => println!("Server: not running (stale PID)"),
        },
        // As before: a PID file that cannot be read holds no valid PID.
        Err(_) => println!("Server: not running (invalid PID file)"),
    }

    let state_path = data_dir.join("state.json");
    if state_path.exists() {
        let state: Value = serde_json::from_str(
            &fs::read_to_string(&state_path).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
        println!("State:  {}", state["current"].as_str().unwrap_or("unknown"));
        if let Some(previous) = state["previous"].as_str() {
            println!("  Previous: {previous}");
        }
        println!(
            "  Transitions: {}",
            state["transition_count"].as_u64().unwrap_or(0)
        );
    } else {
        println!("State:  not initialized");
    }

    let chain_path = data_dir.join("receipts.jsonl");
    if chain_path.exists() {
        let count = fs::read_to_string(chain_path)
            .map_err(|error| error.to_string())?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .count();
        println!("Chain:  {count} receipts");
    } else {
        println!("Chain:  empty");
    }
    Ok(())
}

fn state(config_path: PathBuf) -> Result<(), String> {
    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let data_dir = PathBuf::from(&config.server.data_dir);
    let state_path = data_dir.join("state.json");
    if !state_path.exists() {
        println!("FSM not initialized.");
        return Ok(());
    }

    let fsm_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).map_err(|error| error.to_string())?)
            .map_err(|error| error.to_string())?;
    let current = fsm_state["current"].as_str().unwrap_or("unknown");
    println!("Current state: {current}");
    if let Some(state_config) = config.fsm.states.get(current) {
        println!("Description:   {}", state_config.description);
        println!("Allowed tools: {}", state_config.allowed_tools.join(", "));
    }
    println!(
        "Previous:      {}",
        fsm_state["previous"].as_str().unwrap_or("None")
    );
    println!(
        "Transitions:   {}",
        fsm_state["transition_count"].as_u64().unwrap_or(0)
    );

    let available = config
        .fsm
        .transitions
        .iter()
        .filter(|transition| transition.from_state == "*" || transition.from_state == current)
        .collect::<Vec<_>>();
    if !available.is_empty() {
        println!("\nAvailable transitions:");
        for transition in available {
            let guard_info = if transition.guards.is_empty() {
                String::new()
            } else {
                let guards = transition
                    .guards
                    .iter()
                    .map(|guard| format!("{}~{}", guard.field, guard.pattern))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(" (guards: {guards})")
            };
            println!(
                "  -> {} [trigger: {}]{}",
                transition.to_state, transition.trigger, guard_info
            );
        }
    }
    Ok(())
}

fn verify(config_path: PathBuf) -> Result<(), String> {
    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let data_dir = PathBuf::from(&config.server.data_dir);
    let chain_path = data_dir.join("receipts.jsonl");
    if !chain_path.exists() {
        println!("No receipt chain found.");
        return Ok(());
    }

    let key_dir = data_dir.join("keys");
    let private_key =
        load_private_key(&key_dir.join("sentinel.key")).map_err(|error| error.to_string())?;
    let public_key =
        load_public_key(&key_dir.join("sentinel.pub")).map_err(|error| error.to_string())?;
    let chain = ReceiptChain::new(chain_path, private_key, public_key)
        .map_err(|error| error.to_string())?;
    let check = chain.check_chain();
    if check.valid {
        println!("Chain valid: {} receipts verified", check.checked);
        Ok(())
    } else {
        Err(format!(
            "CHAIN BROKEN at seq {}: {}",
            check.last_seq + 1,
            check.message
        ))
    }
}

fn transition(config_path: PathBuf, state_name: String, reason: String) -> Result<(), String> {
    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let body = serde_json::json!({ "to_state": state_name, "reason": reason });
    let response = post_json_to_server(
        &config.server.host,
        config.server.port,
        "/transition",
        &body,
    )?;

    if !response.status_ok {
        return Err(format!(
            "Failed to transition (server returned {}): {}",
            response.status_code, response.body
        ));
    }

    let data: Value = serde_json::from_str(&response.body).map_err(|error| error.to_string())?;
    println!(
        "{} -> {}",
        data["previous"].as_str().unwrap_or("unknown"),
        data["current"].as_str().unwrap_or("unknown")
    );
    Ok(())
}

struct HttpResponse {
    status_code: u16,
    status_ok: bool,
    body: String,
}

fn post_json_to_server(
    host: &str,
    port: u16,
    path: &str,
    body: &Value,
) -> Result<HttpResponse, String> {
    let body = serde_json::to_string(body).map_err(|error| error.to_string())?;
    let mut stream = TcpStream::connect((host, port))
        .map_err(|error| format!("Failed to transition (is server running?): {error}"))?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;

    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .map_err(|error| error.to_string())?;
    let status_line = response.lines().next().unwrap_or_default();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_string())
        .unwrap_or_default();

    Ok(HttpResponse {
        status_code,
        status_ok: (200..300).contains(&status_code),
        body,
    })
}

fn audit(
    config_path: PathBuf,
    tool_name: Option<String>,
    state_filter: Option<String>,
    event: Option<String>,
    limit: usize,
) -> Result<(), String> {
    let config = load_config(&config_path).map_err(|error| error.to_string())?;
    let data_dir = PathBuf::from(&config.server.data_dir);
    let chain_path = data_dir.join("receipts.jsonl");
    if !chain_path.exists() {
        println!("No receipts.");
        return Ok(());
    }

    let key_dir = data_dir.join("keys");
    let private_key =
        load_private_key(&key_dir.join("sentinel.key")).map_err(|error| error.to_string())?;
    let public_key =
        load_public_key(&key_dir.join("sentinel.pub")).map_err(|error| error.to_string())?;
    let chain = ReceiptChain::new(chain_path, private_key, public_key)
        .map_err(|error| error.to_string())?;
    let receipts = chain.get_receipts(
        tool_name.as_deref(),
        state_filter.as_deref(),
        event.as_deref(),
        Some(limit),
    );

    if receipts.is_empty() {
        println!("No matching receipts.");
        return Ok(());
    }

    for receipt in receipts {
        let sig_short = format!(
            "{}...",
            receipt.signature.chars().take(12).collect::<String>()
        );
        println!(
            "[{seq:04}] {id}  {event:<14} {tool:<20} state={state:<12} sig={sig}",
            seq = receipt.seq,
            id = receipt.id,
            event = receipt.event,
            tool = receipt.tool_name,
            state = receipt.state,
            sig = sig_short,
        );
    }
    Ok(())
}

fn default_config_path() -> PathBuf {
    default_config_dir().join("sentinel.yaml")
}

fn default_data_dir() -> PathBuf {
    default_config_dir().join("data")
}

fn default_config_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("sentinel")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use std::time::SystemTime;
    use std::time::{Duration, UNIX_EPOCH};

    /// Signal 0 through kill(2): this process exists, a PID past the limit
    /// does not, PID 1 is another user's (EPERM) unless we are root, and 0
    /// and negative PIDs are refused before kill(2) sees them.
    #[cfg(unix)]
    #[test]
    fn signal_without_program_tells_live_pids_from_gone_ones() {
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        // SAFETY: geteuid takes nothing and cannot fail.
        let root = unsafe { geteuid() } == 0;
        let own = std::process::id().to_string();
        assert_eq!(signal_without_program(&own, 0), Signalled::Sent);
        let init = if root {
            Signalled::Sent
        } else {
            Signalled::NotPermitted
        };
        assert_eq!(signal_without_program("1", 0), init);
        for pid in ["2147483647", "0", "-1", "x"] {
            assert_eq!(
                signal_without_program(pid, 0),
                Signalled::NoProcess,
                "{pid}"
            );
        }
    }

    /// Another user's process (PID 1 unless we are root) exists, with or
    /// without the `kill` program, which exits 1 for it as for no process.
    #[cfg(unix)]
    #[test]
    fn is_process_running_finds_another_users_process() {
        assert!(is_process_running(1));
        assert!(!is_process_running(i32::MAX));
    }

    /// stop's race: the server removed its PID file between stop's read and
    /// its removal. That is success; other errors are not.
    #[test]
    fn remove_unless_gone_accepts_a_file_already_gone() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("sentinel.pid");
        remove_unless_gone(&path).unwrap();

        fs::write(&path, "42\n").unwrap();
        remove_unless_gone(&path).unwrap();
        assert!(!path.exists());

        // A directory cannot be removed as a file: that error comes back.
        let error = remove_unless_gone(dir.path()).unwrap_err();
        assert_ne!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(dir.path().exists());
    }

    /// stop's other race: the PID file goes between a check that it exists
    /// and its read. A missing file is no PID file, not an error; others
    /// still are.
    #[test]
    fn read_pid_file_takes_a_missing_file_for_none() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("sentinel.pid");
        assert_eq!(read_pid_file(&path).unwrap(), None);
        fs::write(&path, " 42\n").unwrap();
        assert_eq!(read_pid_file(&path).unwrap(), Some("42".to_string()));
        assert!(read_pid_file(dir.path()).is_err());
    }

    /// `tasklist /FO CSV /NH` lines: the image name of the line whose PID
    /// column is the PID, not of a line that merely contains its digits.
    #[test]
    fn tasklist_image_reads_the_pid_column() {
        let output = "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\
                      \"sentinel.exe\",\"1234\",\"Console\",\"1\",\"12,000 K\"\r\n\
                      \"notepad.exe\",\"123\",\"Console\",\"1\",\"1,234 K\"\r\n";
        assert_eq!(
            tasklist_image(output, "1234").as_deref(),
            Some("sentinel.exe")
        );
        assert_eq!(
            tasklist_image(output, "123").as_deref(),
            Some("notepad.exe")
        );
        assert_eq!(tasklist_image(output, "12"), None);
        assert_eq!(tasklist_image(output, "000"), None);
        let none = "INFO: No tasks are running which match the specified criteria.\r\n";
        assert_eq!(tasklist_image(none, "1234"), None);
        assert_eq!(tasklist_image("", "1234"), None);
    }

    /// One `tasklist` run answers both questions on Windows, whether the PID
    /// is alive and what runs it: two runs could disagree when the server
    /// exits between them. A run that fails or cannot start tells nothing,
    /// so the PID counts as alive with an unreadable image, never as gone.
    #[test]
    fn tasklist_answer_counts_only_a_listing_without_the_pid_as_gone() {
        let listed = "\"sentinel.exe\",\"1234\",\"Console\",\"1\",\"12,000 K\"\r\n";
        let none = "INFO: No tasks are running which match the specified criteria.\r\n";
        assert_eq!(
            tasklist_answer(Some((true, listed.to_string())), "1234"),
            WindowsProcess::Image("sentinel.exe".to_string())
        );
        assert_eq!(
            tasklist_answer(Some((true, none.to_string())), "1234"),
            WindowsProcess::NoProcess
        );
        assert_eq!(
            tasklist_answer(Some((false, listed.to_string())), "1234"),
            WindowsProcess::Unknown
        );
        assert_eq!(
            tasklist_answer(Some((false, String::new())), "1234"),
            WindowsProcess::Unknown
        );
        assert_eq!(tasklist_answer(None, "1234"), WindowsProcess::Unknown);
    }

    #[test]
    fn windows_server_check_follows_the_one_answer() {
        assert!(matches!(
            windows_server_check(WindowsProcess::NoProcess),
            ServerCheck::Gone
        ));
        assert!(matches!(
            windows_server_check(WindowsProcess::Image("sentinel.exe".to_string())),
            ServerCheck::Sentinel
        ));
        assert!(matches!(
            windows_server_check(WindowsProcess::Image("python.exe".to_string())),
            ServerCheck::Sentinel
        ));
        assert!(matches!(
            windows_server_check(WindowsProcess::Image("notepad.exe".to_string())),
            ServerCheck::Other(Program::Named(ref image)) if image == "notepad.exe"
        ));
        assert!(matches!(
            windows_server_check(WindowsProcess::Unknown),
            ServerCheck::Other(Program::Unchecked)
        ));
    }

    /// is_process_running on Windows: only a tasklist run that succeeds
    /// without listing the PID says no process has it.
    #[test]
    fn windows_process_running_counts_only_no_process_as_gone() {
        assert!(!windows_process_running(&WindowsProcess::NoProcess));
        assert!(windows_process_running(&WindowsProcess::Image(
            "notepad.exe".to_string()
        )));
        assert!(windows_process_running(&WindowsProcess::Unknown));
    }

    /// What stop, start and status say about a PID that is not Sentinel's.
    /// When tasklist fails there may be no process at all: no talk of a
    /// command line.
    #[test]
    fn describe_says_what_was_and_was_not_seen() {
        assert_eq!(
            describe(&Program::Named("notepad.exe".to_string())),
            "is \"notepad.exe\", which does not look like a Sentinel server"
        );
        assert_eq!(
            describe(&Program::Unreadable),
            "is a program whose command line could not be read, which does not look like \
             a Sentinel server"
        );
        assert_eq!(
            describe(&Program::Unchecked),
            "could not be checked (tasklist failed), so it may be a Sentinel server"
        );
    }

    /// The images a server runs as on Windows: the Rust binary, or Python's
    /// interpreter (the console script's launcher starts one, and --daemon
    /// runs it directly).
    #[test]
    fn server_images() {
        for image in [
            "sentinel.exe",
            "SENTINEL.EXE",
            "python.exe",
            "python3.13.exe",
        ] {
            assert!(is_server_image(image), "{image}");
        }
        for image in [
            "notepad.exe",
            "svchost.exe",
            "pythonw.exe",
            "sentinel-server.exe",
            "",
        ] {
            assert!(!is_server_image(image), "{image}");
        }
    }

    fn args(line: &[&str]) -> Vec<String> {
        line.iter().map(|arg| arg.to_string()).collect()
    }

    /// Field 22 counts from the line's start; the command name may hold
    /// spaces and a ')' of its own.
    #[test]
    fn linux_start_time_reads_field_22_after_the_name() {
        let stat = "4242 (a) b (c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 \
                    12345 1000 50 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 3 0 0";
        let proc_stat = "cpu  1 2 3\nbtime 1700000000\nprocesses 9\n";
        assert_eq!(
            linux_start_time(stat, proc_stat, 100),
            Some(UNIX_EPOCH + Duration::from_secs(1_700_000_123) + Duration::from_millis(450))
        );
        assert_eq!(linux_start_time(stat, proc_stat, 0), None);
        assert_eq!(linux_start_time(stat, "cpu 1 2 3\n", 100), None);
        assert_eq!(linux_start_time("4242 (a b c", proc_stat, 100), None);
        assert_eq!(linux_start_time("4242 (a) S 1 2", proc_stat, 100), None);
    }

    /// A process that started after its PID file was written is stale; one
    /// that started before, or within the slack, is not. A PID file that
    /// does not exist decides nothing.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn started_after_written_compares_with_the_pid_file_mtime() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("sentinel.pid");
        let pid = i32::try_from(std::process::id()).unwrap();
        let started = process_start_time(pid).unwrap();
        let set = |when: SystemTime| {
            fs::write(&path, "1").unwrap();
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(when)
                .unwrap();
        };
        set(started - Duration::from_secs(3));
        assert!(started_after_written(pid, &path));
        set(started - Duration::from_secs(1));
        assert!(!started_after_written(pid, &path));
        set(SystemTime::now());
        assert!(!started_after_written(pid, &path));
        assert!(!started_after_written(pid, &dir.path().join("none")));
    }

    /// The start time of this test process is a moment ago; that of PID 1,
    /// another user's process, can be read too; a PID no process has gives
    /// nothing.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn process_start_time_of_this_process_pid_1_and_none() {
        let own = process_start_time(i32::try_from(std::process::id()).unwrap()).unwrap();
        let age = SystemTime::now().duration_since(own).unwrap();
        assert!(age < Duration::from_secs(600), "{age:?}");
        let init = process_start_time(1).unwrap();
        assert!(init <= own);
        assert_eq!(process_start_time(i32::MAX), None);
    }

    #[test]
    fn server_commands() {
        for line in [
            &["sentinel", "start"][..],
            &["/usr/local/bin/sentinel", "--config", "a b.yaml", "start"],
            &[
                "/v/bin/python3",
                "/v/bin/sentinel",
                "--config",
                "a",
                "start",
            ],
            &["python", "-m", "sentinel.cli", "--config", "a", "start"],
            &[
                "/Library/Frameworks/Python.framework/Python",
                "/v/sentinel",
                "start",
            ],
            &["C:\\x\\sentinel.exe", "start"],
            &["python3.13.exe", "C:\\v\\sentinel", "start"],
        ] {
            assert!(is_server_command(&args(line)), "{line:?}");
        }
    }

    #[test]
    fn other_commands() {
        for line in [
            &[][..],
            &["sleep", "60"],
            &["sentinel", "stop"],
            &["start", "sentinel"],
            &["redis-sentinel", "start"],
            &["vim", "sentinel.yaml", "start"],
            &["bash", "-c", "sleep 1; sentinel start"],
            &["sh", "-c", "x", "sentinel", "start"],
            &["sh", "/v/bin/sentinel", "start"],
            &["python3", "-c", "x", "sentinel", "start"],
            &["python3", "-c", "x", "-m", "sentinel.cli", "start"],
            &["python3", "x.py", "-m", "sentinel.cli", "start"],
            &["pythonista", "/v/sentinel", "start"],
            &["python3", "-m", "http.server", "start"],
            &["python3", "-X", "sentinel.cli", "start"],
            &["uv", "run", "sentinel", "start"],
        ] {
            assert!(!is_server_command(&args(line)), "{line:?}");
        }
    }

    #[test]
    fn procargs2_gives_the_arguments_whole() {
        let mut bytes = 3i32.to_ne_bytes().to_vec();
        bytes.extend_from_slice(b"/bin/sh\0\0\0\0sh\0-c\0a b; c\0HOME=/x\0");
        assert_eq!(parse_procargs2(&bytes), Some(args(&["sh", "-c", "a b; c"])));
        assert_eq!(parse_procargs2(&bytes[..2]), None);
        assert_eq!(parse_procargs2(&bytes[..14]), None);
        for argc in [0i32, -1] {
            let mut bytes = argc.to_ne_bytes().to_vec();
            bytes.extend_from_slice(b"/bin/sh\0\0sh\0");
            assert_eq!(parse_procargs2(&bytes), None, "argc {argc}");
        }
        // The same edges as Python's test_procargs2_edges.
        let one = |rest: &[u8]| [&1i32.to_ne_bytes()[..], rest].concat();
        assert_eq!(parse_procargs2(&one(b"/bin/sh")), None);
        assert_eq!(parse_procargs2(&one(b"/bin/sh\0\0\0")), None);
        assert_eq!(parse_procargs2(&one(b"\0\0sh\0")), Some(args(&["sh"])));
        let mut two = 2i32.to_ne_bytes().to_vec();
        two.extend_from_slice(b"/bin/sh\0sh\0\xff\0");
        assert_eq!(parse_procargs2(&two), Some(args(&["sh", "\u{fffd}"])));
    }

    /// A start on its way out removes the PID file only while it still
    /// holds its own PID: another start may have written the file since.
    #[test]
    fn remove_own_pid_file_keeps_another_pid() {
        let dir = std::env::temp_dir().join(format!("sentinel-own-pid-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let pid_path = dir.join("sentinel.pid");
        let own = std::process::id().to_string();

        fs::write(&pid_path, "12345").unwrap();
        remove_own_pid_file(&pid_path);
        assert_eq!(fs::read_to_string(&pid_path).unwrap(), "12345");

        fs::write(&pid_path, format!("{own}\n")).unwrap();
        remove_own_pid_file(&pid_path);
        assert!(!pid_path.exists());

        remove_own_pid_file(&pid_path);
        fs::remove_dir(&dir).unwrap();
    }

    /// The check only asks whether the process exists: `kill -0` sends no
    /// signal. Any other signal number would stop or kill the server
    /// `status` asks about.
    #[cfg(unix)]
    #[test]
    fn is_process_running_sends_no_signal() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let running = is_process_running(i32::try_from(child.id()).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(200));
        let exited = child.try_wait().unwrap();
        let _ = child.kill();
        let _ = child.wait();
        assert!(running);
        assert_eq!(exited, None, "the check signalled the process");
    }

    /// A live PID whose command line cannot be read (here a zombie: it
    /// answers `kill -0`, but its arguments are gone) may be a server, so
    /// it is not taken for a stale PID.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn unreadable_command_line_is_not_gone() {
        use std::ffi::{c_int, c_uint, c_void};
        unsafe extern "C" {
            fn waitid(idtype: c_int, id: c_uint, infop: *mut c_void, options: c_int) -> c_int;
        }
        const P_PID: c_int = 1;
        const WEXITED: c_int = 4;
        #[cfg(target_os = "linux")]
        const WNOWAIT: c_int = 0x0100_0000;
        #[cfg(target_os = "macos")]
        const WNOWAIT: c_int = 0x20;

        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = i32::try_from(child.id()).unwrap();
        // Waits until it has exited but leaves it a zombie (WNOWAIT). Polling
        // for an unreadable command line instead could stop too early: right
        // after exec Linux's /proc cmdline reads empty for a moment.
        let mut info = [0u64; 32]; // larger than siginfo_t on both systems
        // SAFETY: info is a writable buffer larger than a siginfo_t.
        let waited = unsafe {
            waitid(
                P_PID,
                child.id(),
                info.as_mut_ptr().cast(),
                WEXITED | WNOWAIT,
            )
        };
        assert_eq!(waited, 0, "{}", std::io::Error::last_os_error());
        let check = server_check(pid, std::path::Path::new("/nonexistent/sentinel.pid"));
        let _ = child.wait();
        assert!(matches!(check, ServerCheck::Other(Program::Unreadable)));
    }

    /// The arguments of a live process come back whole, spaces and all;
    /// macOS's `ps` joins them with spaces.
    #[cfg(unix)]
    #[test]
    fn process_args_keeps_spaces_inside_arguments() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30; : a b", "x", "c d"])
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let read = process_args(i32::try_from(child.id()).unwrap());
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(
            read,
            Some(args(&["/bin/sh", "-c", "sleep 30; : a b", "x", "c d"]))
        );
    }
}
