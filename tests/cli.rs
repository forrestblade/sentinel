use assert_cmd::Command;
use predicates::prelude::*;
use sentinel::{
    config::load_config,
    crypto::{generate_keypair, sha256_hex, sign},
    fsm::SentinelFsm,
    receipt::{Receipt, ReceiptChain},
};
use serde_json::json;
use std::{
    fs,
    io::{Read, Write},
};
use tempfile::TempDir;

fn bin() -> Command {
    Command::cargo_bin("sentinel").unwrap()
}

/// A PATH whose first directory holds a `kill` that only writes its
/// arguments to `kill.log` in `dir` and fails, as for a missing process. A
/// test of a bad PID file then never signals a real process, whatever a
/// broken binary would pass to `kill`.
#[cfg(unix)]
fn path_with_fake_kill(dir: &TempDir) -> (std::ffi::OsString, std::path::PathBuf) {
    path_with_fake_kill_exiting(dir, "exit 1")
}

/// As `path_with_fake_kill`, with `exit` as the script's last line.
#[cfg(unix)]
fn path_with_fake_kill_exiting(
    dir: &TempDir,
    exit: &str,
) -> (std::ffi::OsString, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let bin_dir = dir.path().join("fake-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let log = dir.path().join("kill.log");
    let script = bin_dir.join("kill");
    fs::write(
        &script,
        format!("#!/bin/sh\necho \"$@\" >> '{}'\n{exit}\n", log.display()),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let mut paths = vec![bin_dir];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    (std::env::join_paths(paths).unwrap(), log)
}

/// As `path_with_fake_kill`, but the fake `kill` reports every process alive
/// and on `-TERM` removes the PID file in `dir`'s data folder (the one
/// `write_config` names), as a server does when it exits.
#[cfg(unix)]
fn path_with_fake_kill_like_a_server(dir: &TempDir) -> (std::ffi::OsString, std::path::PathBuf) {
    let pid_path = dir.path().join("data").join("sentinel.pid");
    path_with_fake_kill_exiting(
        dir,
        &format!(
            "[ \"$1\" = -TERM ] && rm -f '{}'\nexit 0",
            pid_path.display()
        ),
    )
}

/// A live process that is not Sentinel, as after a reboot hands the PID in
/// a stale PID file to another program. Killed when dropped.
#[cfg(unix)]
struct Bystander(std::process::Child);

/// A shell script that runs until killed.
#[cfg(unix)]
const LOOP: &str = "while :; do sleep 1; done";

/// The line `stop` prints when the PID belongs to a program that does not
/// look like Sentinel: it may be a renamed server, so nothing is touched.
#[cfg(unix)]
fn left_alone(pid: &str, program: &str, pid_path: &std::path::Path) -> String {
    format!(
        "Sentinel may still be running: PID {pid} is {program}, which does not look like a \
         Sentinel server. Left it and the PID file alone; delete {} if no Sentinel server is \
         running.\n",
        pid_path.display()
    )
}

#[cfg(unix)]
impl Bystander {
    fn sleep() -> Self {
        Bystander(
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap(),
        )
    }

    /// A shell run as `sentinel ... start`: what a server's command line
    /// looks like, without serving anything.
    fn fake_server() -> Self {
        Self::posing_as("sentinel", &["-c", LOOP, "--config", "x.yaml", "start"])
    }

    /// `/bin/sh` with `arg0` as its argv[0] and `args` after it, so the
    /// process's command line is exactly `arg0 args...`.
    fn posing_as(arg0: &str, args: &[&str]) -> Self {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .arg0(arg0)
            .args(args)
            .spawn()
            .unwrap();
        // Until the shell has started, the command line is not yet its own.
        std::thread::sleep(std::time::Duration::from_millis(300));
        Bystander(child)
    }

    fn pid(&self) -> String {
        self.0.id().to_string()
    }

    fn alive(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }
}

#[cfg(unix)]
impl Drop for Bystander {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_config(dir: &TempDir) -> std::path::PathBuf {
    write_config_with_port(dir, 9800)
}

fn write_config_with_port(dir: &TempDir, port: u16) -> std::path::PathBuf {
    let data_dir = dir.path().join("data").to_string_lossy().replace('\\', "/");
    let path = dir.path().join("sentinel.yaml");
    fs::write(
        &path,
        format!(
            r#"
server:
  host: "127.0.0.1"
  port: {port}
  data_dir: "{data_dir}"
fsm:
  initial_state: "idle"
  states:
    idle:
      description: "No active workflow"
      allowed_tools: [".*"]
    developing:
      description: "Full tool access"
      allowed_tools: [".*"]
  transitions:
    - {{ from: "idle", to: "developing", trigger: "manual" }}
    - {{ from: "*", to: "idle", trigger: "manual" }}
"#
        ),
    )
    .unwrap();
    path
}

#[test]
fn init_creates_config_keys_and_data_dir() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("sentinel.yaml");
    let data_dir = dir.path().join("data");

    bin()
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "init",
            "--data-dir",
            data_dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Sentinel initialized"));

    assert!(config_path.exists());
    assert!(data_dir.join("keys/sentinel.key").exists());
    assert!(data_dir.join("keys/sentinel.pub").exists());
}

#[test]
fn status_not_initialized_exits_nonzero() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("missing.yaml");

    bin()
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Not initialized"));
}

#[test]
fn status_reports_state_and_chain_length() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(data_dir.join("keys")).unwrap();
    let (private_key, public_key) = generate_keypair(&data_dir.join("keys")).unwrap();
    SentinelFsm::new(config.fsm, data_dir.join("state.json")).unwrap();
    let mut chain =
        ReceiptChain::new(data_dir.join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({"a": 1}), None, "idle", "gate_allow")
        .unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Server: not running"))
        .stdout(predicate::str::contains("State:  idle"))
        .stdout(predicate::str::contains("Chain:  1 receipts"));
}

#[test]
fn verify_reports_valid_chain() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(data_dir.join("keys")).unwrap();
    let (private_key, public_key) = generate_keypair(&data_dir.join("keys")).unwrap();
    let mut chain =
        ReceiptChain::new(data_dir.join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({"a": 1}), None, "idle", "gate_allow")
        .unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "verify"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Chain valid: 1 receipts verified"));
}

/// The count is the number of receipts checked, not the last seq plus one.
#[test]
fn verify_counts_receipts_checked_not_last_seq() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(data_dir.join("keys")).unwrap();
    let (private_key, _) = generate_keypair(&data_dir.join("keys")).unwrap();
    let mut prev_hash = sha256_hex(b"sentinel:genesis");
    let mut text = String::new();
    for seq in [5, 40] {
        let mut receipt = Receipt {
            id: format!("id-{seq}"),
            seq,
            timestamp: 1.0,
            tool_name: "read".to_string(),
            tool_input_hash: "00".to_string(),
            tool_output_hash: None,
            state: "idle".to_string(),
            prev_hash: prev_hash.clone(),
            event: "gate_allow".to_string(),
            signature: String::new(),
        };
        receipt.signature = sign(&private_key, &receipt.canonical_bytes());
        prev_hash = sha256_hex(&receipt.canonical_bytes());
        text += &format!("{}\n", serde_json::to_string(&receipt).unwrap());
    }
    fs::write(data_dir.join("receipts.jsonl"), text).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "verify"])
        .assert()
        .success()
        .stdout("Chain valid: 2 receipts verified\n");
}

#[test]
fn state_reports_current_state_details() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    SentinelFsm::new(config.fsm, data_dir.join("state.json")).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "state"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Current state: idle"))
        .stdout(predicate::str::contains("Available transitions"));
}

#[test]
fn audit_reports_receipts_most_recent_first() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(data_dir.join("keys")).unwrap();
    let (private_key, public_key) = generate_keypair(&data_dir.join("keys")).unwrap();
    let mut chain =
        ReceiptChain::new(data_dir.join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({"a": 1}), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("write", &json!({"b": 2}), None, "developing", "gate_deny")
        .unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "audit"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[0001]"))
        .stdout(predicate::str::contains("gate_deny"))
        .stdout(predicate::str::contains("write"));
}

#[test]
fn audit_filters_by_tool_and_limit() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(data_dir.join("keys")).unwrap();
    let (private_key, public_key) = generate_keypair(&data_dir.join("keys")).unwrap();
    let mut chain =
        ReceiptChain::new(data_dir.join("receipts.jsonl"), private_key, public_key).unwrap();
    chain
        .append("read", &json!({"a": 1}), None, "idle", "gate_allow")
        .unwrap();
    chain
        .append("write", &json!({"b": 2}), None, "developing", "gate_deny")
        .unwrap();
    chain
        .append("read", &json!({"c": 3}), None, "idle", "gate_allow")
        .unwrap();

    bin()
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "audit",
            "--tool",
            "read",
            "--limit",
            "1",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("[0002]"))
        .stdout(predicate::str::contains("read"))
        .stdout(predicate::str::contains("write").not());
}

#[test]
fn audit_no_receipts_message() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);

    bin()
        .args(["--config", config_path.to_str().unwrap(), "audit"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No receipts."));
}

#[test]
fn start_missing_config_exits_nonzero() {
    let dir = TempDir::new().unwrap();
    let config_path = dir.path().join("missing.yaml");

    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Config not found"));
}

/// Polls `ready` every 100 ms for up to 30 s. Generous, because a slow or
/// emulated runner can take seconds to start the server; a healthy one is
/// ready on the first tries and the wait ends there.
/// A real `sentinel start`, killed and reaped when it goes out of scope, so a
/// test that panics halfway does not leave the server running.
struct Server(std::process::Child);

impl Server {
    fn start(config_path: &std::path::Path) -> Self {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("sentinel"));
        command.args(["--config", config_path.to_str().unwrap(), "start"]);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // A suite started under nohup passes "ignore SIGHUP" on to its
            // children; the server must start with the default, or the
            // signal tests below wait for a server that never ends.
            unsafe extern "C" {
                fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
            }
            // SAFETY: runs between fork and exec; signal(2) only sets a
            // disposition and allocates nothing. SIGHUP is 1 and SIG_DFL 0.
            unsafe {
                command.pre_exec(|| {
                    signal(1, 0);
                    Ok(())
                });
            }
        }
        Server(command.spawn().unwrap())
    }

    fn exited(&mut self) -> bool {
        self.0.try_wait().unwrap().is_some()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

#[test]
fn start_serves_health_endpoint() {
    let dir = TempDir::new().unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    drop(std_listener);

    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    // A stale PID file, as Ctrl+C leaves it, does not stop the start.
    fs::write(data_dir.join("sentinel.pid"), "99999999").unwrap();

    let _server = Server::start(&config_path);

    let mut response = String::new();
    wait_until(|| {
        response.clear();
        let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
            return false;
        };
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        let _ = stream.read_to_string(&mut response);
        response.contains("\"status\":\"ok\"")
    });

    assert!(response.contains("\"status\":\"ok\""), "{response}");
}

/// A started server with keys, and one client stuck halfway through a
/// request (headers sent, body short), so a graceful shutdown cannot finish.
/// Returns the server, the PID file's path, the stuck client and the dir.
#[cfg(unix)]
fn server_with_a_half_sent_request() -> (
    Server,
    std::path::PathBuf,
    std::net::TcpStream,
    std::path::PathBuf,
    TempDir,
) {
    let dir = TempDir::new().unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    drop(std_listener);
    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();

    let server = Server::start(&config_path);
    let pid_path = data_dir.join("sentinel.pid");
    assert!(wait_until(|| {
        pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    }));
    let mut half = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    half.write_all(
        b"POST /session HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
          Content-Length: 100\r\n\r\n{\"agent\":",
    )
    .unwrap();
    // Let the server start reading the body before any signal.
    std::thread::sleep(std::time::Duration::from_millis(300));
    (server, pid_path, half, config_path, dir)
}

/// A client that sends only part of a request does not keep a server that
/// got SIGTERM alive: the graceful shutdown waits a few seconds, not until
/// the client leaves, and the PID file is still removed.
#[cfg(unix)]
#[test]
fn server_stops_soon_after_sigterm_despite_a_half_sent_request() {
    let (mut server, pid_path, half, _config, _dir) = server_with_a_half_sent_request();
    send_signal(server.0.id(), SIGTERM);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !server.exited() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(server.exited(), "server still running 15 s after SIGTERM");
    assert!(!pid_path.exists(), "PID file left after SIGTERM");
    drop(half);
}

/// A second SIGTERM (or Ctrl+C) ends a server that is waiting for a stuck
/// client at once, without the rest of the grace period.
#[cfg(unix)]
#[test]
fn a_second_sigterm_ends_the_graceful_shutdown_at_once() {
    let (mut server, pid_path, half, _config, _dir) = server_with_a_half_sent_request();
    let pid = server.0.id();
    let term = || send_signal(pid, SIGTERM);
    term();
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        !server.exited(),
        "the first SIGTERM did not wait for the client"
    );
    term();
    let sent = std::time::Instant::now();
    while !server.exited() && sent.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let took = sent.elapsed();
    assert!(
        server.exited(),
        "server still running 10 s after a second SIGTERM"
    );
    assert!(
        took < std::time::Duration::from_millis(2500),
        "server took {took:?} to exit after the second SIGTERM"
    );
    assert!(!pid_path.exists(), "PID file left after the second SIGTERM");
    drop(half);
}

/// `stop` says "stopped", and the PID file is gone, only once the server
/// has exited: a server waiting for a stuck client is still running.
#[cfg(unix)]
#[test]
fn stop_returns_once_the_server_has_exited() {
    let (mut server, pid_path, half, config_path, _dir) = server_with_a_half_sent_request();
    let pid = server.0.id();
    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(format!("Sentinel stopped (PID {pid}).\n"));
    let returned = std::time::Instant::now();
    while !server.exited() && returned.elapsed() < std::time::Duration::from_secs(1) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(
        server.exited(),
        "stop said stopped while the server still ran"
    );
    assert!(!pid_path.exists());
    drop(half);
}

/// A server that outlives the wait after SIGTERM is reported as still
/// running, and its PID file is kept, not removed under it.
#[cfg(unix)]
#[test]
fn stop_keeps_the_pid_file_of_a_server_that_does_not_exit() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let script = format!("trap '' TERM; {LOOP}");
    let mut server =
        Bystander::posing_as("sentinel", &["-c", &script, "--config", "x.yaml", "start"]);
    let pid = server.pid();
    let pid_path = data_dir.join("sentinel.pid");
    fs::write(&pid_path, &pid).unwrap();

    let output = bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "Sentinel (PID {pid}) is still running 10 s after SIGTERM; left the PID file. \
             Run stop again to signal it once more.\n"
        )
    );
    assert!(server.alive());
    assert_eq!(fs::read_to_string(&pid_path).unwrap(), pid);
}

#[test]
fn stop_without_pid_reports_not_running() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);

    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Sentinel is not running"));
}

#[test]
fn stop_with_stale_pid_reports_not_running_and_removes_pid_file() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    // Above the PID limit on Linux, macOS and Windows, so no process has it.
    fs::write(&pid_path, "99999999").unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stale PID file"));
    assert!(!pid_path.exists());
}

/// `status` says whether the PID in the PID file is alive, as the Python CLI
/// does; after Ctrl+C on a foreground server the file is left behind.
#[test]
#[cfg(unix)]
fn status_tells_a_live_pid_from_a_stale_or_invalid_one() {
    let server = Bystander::fake_server();
    let bystander = Bystander::sleep();
    let (live, other) = (server.pid(), bystander.pid());
    for (pid, expected) in [
        (live.as_str(), format!("Server: running (PID {live})")),
        (
            other.as_str(),
            format!(
                "Server: unknown (PID {other} is \"sleep\", which does not look like a Sentinel \
                 server)"
            ),
        ),
        ("99999999", "Server: not running (stale PID)".to_string()),
        ("abc", "Server: not running (invalid PID file)".to_string()),
    ] {
        let dir = TempDir::new().unwrap();
        let config_path = write_config(&dir);
        let config = load_config(&config_path).unwrap();
        let data_dir = std::path::PathBuf::from(&config.server.data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(data_dir.join("sentinel.pid"), pid).unwrap();

        bin()
            .args(["--config", config_path.to_str().unwrap(), "status"])
            .assert()
            .success()
            .stdout(predicate::str::contains(expected));
    }
}

/// A second `start` on the same data dir is refused, as in Python, and leaves
/// the running server's PID file alone; before, it wrote its own PID over it
/// and, when the port was taken, deleted the file on its way out.
#[cfg(unix)]
#[test]
fn start_refuses_while_the_pid_file_names_a_live_process() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let server = Bystander::fake_server();
    let own = server.pid();
    fs::write(&pid_path, &own).unwrap();

    // Without the check the server would start and serve until killed.
    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "Sentinel already running (PID {own})"
        )));
    assert_eq!(fs::read_to_string(&pid_path).unwrap(), own);
}

/// After a reboot the PID in a stale PID file can belong to another program,
/// but a server whose binary has another name looks the same. `start` used
/// to write its own PID over the file and, when the port was taken, delete it
/// on the way out; now it refuses and leaves both alone, as `stop` does.
#[cfg(unix)]
#[test]
fn start_refuses_a_pid_file_naming_another_program() {
    let dir = TempDir::new().unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let mut bystander = Bystander::sleep();
    let pid = bystander.pid();
    fs::write(&pid_path, &pid).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(format!(
            "Sentinel may already be running: PID {pid} is \"sleep\", which does not look like \
             a Sentinel server. Left it and the PID file alone; delete {} if no Sentinel server \
             is running, then start again.\n",
            pid_path.display()
        ));
    assert!(bystander.alive());
    assert_eq!(fs::read_to_string(&pid_path).unwrap(), pid);
}

/// A stale PID file whose process is gone is replaced, and a start that
/// fails at the bind removes the file it wrote.
#[cfg(unix)]
#[test]
fn start_replaces_a_stale_pid_file_and_removes_its_own_on_failure() {
    let dir = TempDir::new().unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let mut gone = std::process::Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    fs::write(&pid_path, gone.id().to_string()).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains("already running").not());
    assert!(!pid_path.exists());
}

/// A start that fails before serving, here because there are no keys, does
/// not leave its own PID file behind for the next start to puzzle over.
#[test]
fn start_without_keys_removes_its_pid_file() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();
    assert!(!data_dir.join("sentinel.pid").exists());
}

/// Sets the PID file's mtime `secs` seconds into the past.
#[cfg(unix)]
fn written_ago(pid_path: &std::path::Path, secs: u64) {
    fs::File::options()
        .write(true)
        .open(pid_path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(secs))
        .unwrap();
}

/// A PID file older than the process now holding its PID was not written
/// by that process: the server writes its file after it starts. After a
/// reboot or a kill that left the file, start, stop and status treat it as
/// stale instead of refusing; the other program is not signalled.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn a_pid_file_older_than_its_process_is_stale() {
    let dir = TempDir::new().unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let mut bystander = Bystander::sleep();
    let pid = bystander.pid();
    let config = config_path.to_str().unwrap();

    fs::write(&pid_path, &pid).unwrap();
    written_ago(&pid_path, 3600);
    bin()
        .args(["--config", config, "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Server: not running (stale PID)"));

    // The port is taken, so start gets past the PID check, fails at the bind
    // and removes the file it wrote.
    bin()
        .args(["--config", config, "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains("already running").not());
    assert!(!pid_path.exists());

    fs::write(&pid_path, &pid).unwrap();
    written_ago(&pid_path, 3600);
    bin()
        .args(["--config", config, "stop"])
        .assert()
        .success()
        .stdout("Sentinel was not running (stale PID file).\n");
    assert!(!pid_path.exists());
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(bystander.alive(), "another program was signalled");
}

/// File times can be a second or two coarse, so a process that started
/// only a moment after the file was written still counts as a program that
/// may be a renamed server: stop leaves it and the file alone.
#[cfg(unix)]
#[test]
fn a_pid_file_written_just_before_its_process_is_left_alone() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let mut bystander = Bystander::sleep();
    let pid = bystander.pid();
    fs::write(&pid_path, &pid).unwrap();
    written_ago(&pid_path, 1);

    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(left_alone(&pid, "\"sleep\"", &pid_path));
    assert!(bystander.alive());
    assert!(pid_path.exists());
}

/// `stop` signals only a Sentinel server. A PID that now belongs to another
/// program (after a reboot, say) is left alone. So is the PID file: from the
/// command line alone, another program and a renamed server look the same.
#[cfg(unix)]
#[test]
fn stop_leaves_another_program_with_the_pid_alone() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let mut bystander = Bystander::sleep();
    let pid = bystander.pid();
    fs::write(&pid_path, &pid).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(left_alone(&pid, "\"sleep\"", &pid_path));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(bystander.alive(), "stop signalled another program");
    assert!(pid_path.exists());
}

/// `stop` with the PID file naming `pid`, run with a fake `kill` that reports
/// every process alive, logs its calls and removes the PID file on `-TERM`,
/// so nothing real is signalled.
/// Returns stop's output, the `kill` calls and whether the file is left.
#[cfg(unix)]
fn stop_with_pid(pid: &str) -> (String, String, bool, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill_like_a_server(&dir);
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    fs::write(&pid_path, pid).unwrap();
    let output = bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    (
        String::from_utf8(output.stdout).unwrap(),
        fs::read_to_string(&kill_log).unwrap_or_default(),
        pid_path.exists(),
        pid_path,
    )
}

/// A shell whose script mentions `sentinel start` is not the server: only
/// argv[0], or the script after a Python interpreter, names the program.
/// `ps` output split on spaces used to pass it.
#[cfg(unix)]
#[test]
fn stop_leaves_a_shell_mentioning_sentinel_start_alone() {
    for (arg0, script) in [
        ("sh", "while :; do sleep 1; done; : sentinel start"),
        ("python3", LOOP),
    ] {
        // As python3, the shell sees `-c LOOP sentinel start`: Python's
        // `python3 -c '...' sentinel start`.
        let other = Bystander::posing_as(arg0, &["-c", script, "sentinel", "start"]);
        let pid = other.pid();
        let (stdout, kills, kept, pid_path) = stop_with_pid(&pid);
        assert_eq!(stdout, left_alone(&pid, &format!("\"{arg0}\""), &pid_path));
        assert_eq!(kills, format!("-0 {pid}\n"), "stop signalled {arg0}");
        assert!(kept);
    }
}

/// A server whose binary is not named `sentinel` cannot be told from another
/// program, so `stop` neither signals it nor deletes its PID file.
#[cfg(unix)]
#[test]
fn stop_keeps_the_pid_file_of_a_renamed_server() {
    let renamed = Bystander::posing_as(
        "/opt/bin/sentinel-server",
        &["-c", LOOP, "--config", "x.yaml", "start"],
    );
    let pid = renamed.pid();
    let (stdout, kills, kept, pid_path) = stop_with_pid(&pid);
    assert_eq!(stdout, left_alone(&pid, "\"sentinel-server\"", &pid_path));
    assert_eq!(kills, format!("-0 {pid}\n"));
    assert!(kept, "stop deleted the PID file of a live server");
}

/// The Python CLI's server runs as `python3 .../bin/sentinel start`, and its
/// paths may hold spaces (`Application Support`). On macOS the arguments are
/// read whole, not from `ps` output split on spaces.
#[cfg(unix)]
#[test]
fn stop_signals_a_python_server_whose_paths_hold_spaces() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("my venv").join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let script = bin_dir.join("sentinel");
    fs::write(&script, format!("{LOOP}\n")).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let python = bin_dir.join("python3");
    let server = Bystander::posing_as(
        python.to_str().unwrap(),
        &[script.to_str().unwrap(), "--config", "a b.yaml", "start"],
    );
    let pid = server.pid();
    let (stdout, kills, kept, _) = stop_with_pid(&pid);
    assert_eq!(stdout, format!("Sentinel stopped (PID {pid}).\n"));
    assert_eq!(kills, format!("-0 {pid}\n-TERM {pid}\n"));
    assert!(!kept);
}

/// A process run as `sentinel ... start` is taken for the server and gets
/// SIGTERM, through a fake `kill` (that reports every process alive and
/// removes the PID file on `-TERM`, as the server would) so nothing real is
/// signalled.
#[cfg(unix)]
#[test]
fn stop_signals_a_process_run_as_sentinel_start() {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill_like_a_server(&dir);
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server();
    let pid = server.pid();
    fs::write(data_dir.join("sentinel.pid"), &pid).unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(format!("Sentinel stopped (PID {pid}).\n"));
    assert_eq!(
        fs::read_to_string(&kill_log).unwrap(),
        format!("-0 {pid}\n-TERM {pid}\n")
    );
}

/// A server that exits between the check and the SIGTERM (the fake `kill`
/// finds it with `-0`, fails `-TERM`, and finds nothing after that) was not
/// running: stop says so, not "stopped", and removes the stale PID file.
#[cfg(unix)]
#[test]
fn stop_reports_a_server_gone_before_the_sigterm_as_stale() {
    let dir = TempDir::new().unwrap();
    let gone = dir.path().join("gone");
    let (path, kill_log) = path_with_fake_kill_exiting(
        &dir,
        &format!(
            "[ \"$1\" = -TERM ] && touch '{0}' && exit 1\n[ ! -e '{0}' ]",
            gone.display()
        ),
    );
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server();
    let pid = server.pid();
    let pid_path = data_dir.join("sentinel.pid");
    fs::write(&pid_path, &pid).unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout("Sentinel was not running (stale PID file).\n");
    assert_eq!(
        fs::read_to_string(&kill_log).unwrap(),
        format!("-0 {pid}\n-TERM {pid}\n-0 {pid}\n")
    );
    assert!(!pid_path.exists());
}

/// A SIGTERM that fails while the process is still there (another user's
/// server, which `kill` may not signal) stopped nothing: stop says so,
/// exits 1 and keeps the PID file.
#[cfg(unix)]
#[test]
fn stop_keeps_the_pid_file_when_sigterm_fails_and_the_server_lives() {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill_exiting(&dir, "[ \"$1\" = -0 ]");
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server();
    let pid = server.pid();
    let pid_path = data_dir.join("sentinel.pid");
    fs::write(&pid_path, &pid).unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(format!(
            "Sentinel (PID {pid}) is running but stop could not signal it"
        )));
    assert_eq!(
        fs::read_to_string(&kill_log).unwrap(),
        format!("-0 {pid}\n-TERM {pid}\n-0 {pid}\n")
    );
    assert!(pid_path.exists());
}

/// A start that wrote its own PID file after the stopped server removed its
/// one keeps it: stop removes the file only while it holds the stopped PID.
#[cfg(unix)]
#[test]
fn stop_keeps_a_pid_file_a_new_start_wrote_meanwhile() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    // On -TERM the fake `kill` writes another PID, as the server's exit and a
    // new start would; every process is alive to it.
    let (path, _) = path_with_fake_kill_exiting(
        &dir,
        &format!(
            "[ \"$1\" = -TERM ] && echo 99999 > '{}'\nexit 0",
            pid_path.display()
        ),
    );
    let server = Bystander::fake_server();
    let pid = server.pid();
    fs::write(&pid_path, &pid).unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(format!("Sentinel stopped (PID {pid}).\n"));
    assert_eq!(fs::read_to_string(&pid_path).unwrap(), "99999\n");
}

/// A PID file that does not hold a positive integer is reported, not taken
/// for a stale one. PID 0 must never reach `kill`: `kill -TERM 0` signals the
/// whole process group, the test runner's included. A fake `kill` stands in,
/// so a broken binary fails the test instead of signalling anything.
#[cfg(unix)]
#[test]
fn stop_refuses_an_invalid_pid_and_removes_the_pid_file() {
    // 4294967295 and 4294967294 are -1 and -2 as a pid_t: Linux `kill`
    // would signal every process the user owns, or process group 2.
    for pid in [
        "abc",
        "0",
        "-5",
        "",
        "1.5",
        "+5",
        "2147483648",
        "4294967294",
        "4294967295",
        "00000000005",
    ] {
        let dir = TempDir::new().unwrap();
        let (path, kill_log) = path_with_fake_kill(&dir);
        let config_path = write_config(&dir);
        let config = load_config(&config_path).unwrap();
        let data_dir = std::path::PathBuf::from(&config.server.data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        let pid_path = data_dir.join("sentinel.pid");
        fs::write(&pid_path, format!("{pid}\n")).unwrap();

        bin()
            .env("PATH", path)
            .args(["--config", config_path.to_str().unwrap(), "stop"])
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "Invalid PID in PID file: \"{pid}\""
            )));
        assert!(!pid_path.exists(), "{pid}");
        assert!(!kill_log.exists(), "{pid}: kill was called");
    }
}

/// The largest PID a pid_t holds still goes to `kill -0`; the fake one
/// fails, so it reads as a stale file and is never sent SIGTERM.
#[cfg(unix)]
#[test]
fn stop_passes_the_largest_pid_to_kill() {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill(&dir);
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("sentinel.pid"), "2147483647\n").unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stale PID file"));
    assert_eq!(fs::read_to_string(&kill_log).unwrap(), "-0 2147483647\n");
}

/// Python's `str.strip` also takes \x1c-\x1f for whitespace, so a PID
/// between them is read, not refused, as in the Python CLI.
#[cfg(unix)]
#[test]
fn stop_strips_the_whitespace_python_strips() {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill(&dir);
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        data_dir.join("sentinel.pid"),
        "\x1c\x1d 2147483647\x1e\x1f\u{a0}\n",
    )
    .unwrap();

    bin()
        .env("PATH", path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(predicate::str::contains("stale PID file"));
    assert_eq!(fs::read_to_string(&kill_log).unwrap(), "-0 2147483647\n");
}

/// `status` reads the PID file the same way as `stop` (and `start`): a
/// number outside pid_t is invalid and never reaches `kill -0`.
#[cfg(unix)]
#[test]
fn status_treats_an_out_of_range_pid_as_invalid() {
    for pid in ["2147483648", "4294967295"] {
        let dir = TempDir::new().unwrap();
        let (path, kill_log) = path_with_fake_kill(&dir);
        let config_path = write_config(&dir);
        let config = load_config(&config_path).unwrap();
        let data_dir = std::path::PathBuf::from(&config.server.data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(data_dir.join("sentinel.pid"), pid).unwrap();

        bin()
            .env("PATH", path)
            .args(["--config", config_path.to_str().unwrap(), "status"])
            .assert()
            .success()
            .stdout(predicate::str::contains(
                "Server: not running (invalid PID file)",
            ));
        assert!(!kill_log.exists(), "{pid}: kill was called");
    }
}

#[test]
fn stop_terminates_running_server() {
    let dir = TempDir::new().unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    drop(std_listener);

    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();

    let mut server = Server::start(&config_path);

    let pid_path = data_dir.join("sentinel.pid");
    wait_until(|| pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());

    // status sees the live server first: through tasklist on Windows,
    // where this is the one test of status against a real server.
    bin()
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Server: running (PID {})",
            server.0.id()
        )));

    let stop = bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .output()
        .unwrap();

    let exited = wait_until(|| server.exited());
    assert!(stop.status.success(), "{stop:?}");
    assert!(
        String::from_utf8_lossy(&stop.stdout).contains("Sentinel stopped"),
        "{stop:?}"
    );
    assert!(exited, "server process still running after `sentinel stop`");
    assert!(!pid_path.exists());
}

/// Minimal Linux images (Debian slim, for one) have no `kill` program: it
/// comes with procps. `status` still sees a live server there.
#[cfg(unix)]
#[test]
fn status_sees_a_live_server_without_a_kill_program() {
    let dir = TempDir::new().unwrap();
    let empty_path = dir.path().join("empty-bin");
    fs::create_dir_all(&empty_path).unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server();
    let pid = server.pid();
    fs::write(data_dir.join("sentinel.pid"), &pid).unwrap();

    bin()
        .env("PATH", &empty_path)
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Server: running (PID {pid})"
        )));
}

/// As above, for `stop`: with no `kill` program it still stops the server.
#[cfg(unix)]
#[test]
fn stop_terminates_a_server_without_a_kill_program() {
    let dir = TempDir::new().unwrap();
    let empty_path = dir.path().join("empty-bin");
    fs::create_dir_all(&empty_path).unwrap();
    stop_terminates_a_server_with_path(&dir, &empty_path);
}

/// And with a `kill` it cannot run (no execute bit). Root cannot run it
/// either: execve wants at least one execute bit, also for root.
#[cfg(unix)]
#[test]
fn stop_terminates_a_server_when_kill_cannot_run() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(bin_dir.join("kill"), "#!/bin/sh\nexit 1\n").unwrap();
    stop_terminates_a_server_with_path(&dir, &bin_dir);
}

#[cfg(unix)]
fn stop_terminates_a_server_with_path(dir: &TempDir, empty_path: &std::path::Path) {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    drop(std_listener);
    let config_path = write_config_with_port(dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let mut server = Server::start(&config_path);
    let pid_path = data_dir.join("sentinel.pid");
    wait_until(|| pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());

    let stop = bin()
        .env("PATH", empty_path)
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .output()
        .unwrap();

    let exited = wait_until(|| server.exited());
    assert!(stop.status.success(), "{stop:?}");
    assert!(
        String::from_utf8_lossy(&stop.stdout).contains("Sentinel stopped"),
        "{stop:?}"
    );
    assert!(exited, "server process still running after `sentinel stop`");
    assert!(!pid_path.exists());
}

/// A `kill` on PATH that cannot be run (no execute bit, a noexec mount)
/// counts as no `kill` at all: `status` still sees the live server rather
/// than calling it stale.
#[cfg(unix)]
#[test]
fn status_sees_a_live_server_when_kill_cannot_run() {
    let dir = TempDir::new().unwrap();
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::write(bin_dir.join("kill"), "#!/bin/sh\nexit 1\n").unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server();
    let pid = server.pid();
    fs::write(data_dir.join("sentinel.pid"), &pid).unwrap();

    bin()
        .env("PATH", &bin_dir)
        .args(["--config", config_path.to_str().unwrap(), "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains(format!(
            "Server: running (PID {pid})"
        )));
}

#[cfg(unix)]
const SIGINT: std::ffi::c_int = 2;
#[cfg(unix)]
const SIGTERM: std::ffi::c_int = 15;

/// Sends a signal through kill(2), not the `kill` program, which systems
/// without procps (Debian slim) do not have.
#[cfg(unix)]
fn send_signal(pid: u32, signal: std::ffi::c_int) {
    unsafe extern "C" {
        fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
    }
    let pid = std::ffi::c_int::try_from(pid).unwrap();
    assert!(pid > 0);
    // SAFETY: kill takes two integers and touches none of our memory.
    assert_eq!(unsafe { kill(pid, signal) }, 0, "kill({pid}, {signal})");
}

/// Whether the tests run as root, for whom PID 1 is not another user's.
#[cfg(unix)]
fn is_root() -> bool {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes nothing and cannot fail.
    unsafe { geteuid() == 0 }
}

/// A PID file naming another user's live process (PID 1 here) gets the
/// same answer with and without a `kill` program: the process exists
/// (EPERM), it does not look like a server, so status and stop leave it
/// and the PID file alone. Never signals PID 1: the check is signal 0, and
/// the test does not run as root.
#[cfg(unix)]
#[test]
fn a_pid_of_another_user_reads_the_same_without_a_kill_program() {
    if is_root() {
        eprintln!("skipped: PID 1 is root's own process");
        return;
    }
    let dir = TempDir::new().unwrap();
    let empty_path = dir.path().join("empty-bin");
    fs::create_dir_all(&empty_path).unwrap();
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let pid_path = data_dir.join("sentinel.pid");
    let real_path = std::env::var_os("PATH").unwrap_or_default();
    for path in [real_path.as_os_str(), empty_path.as_os_str()] {
        fs::write(&pid_path, "1\n").unwrap();
        bin()
            .env("PATH", path)
            .args(["--config", config_path.to_str().unwrap(), "status"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Server: unknown (PID 1 is "));
        bin()
            .env("PATH", path)
            .args(["--config", config_path.to_str().unwrap(), "stop"])
            .assert()
            .success()
            .stdout(predicate::str::starts_with(
                "Sentinel may still be running: PID 1 is ",
            ));
        assert!(pid_path.exists(), "{path:?}");
    }
}

/// A server killed with SIGTERM or SIGINT (kill, Ctrl+C, logout) removes
/// its own PID file, so the next start does not find a dead one.
#[cfg(unix)]
#[test]
fn server_removes_its_pid_file_on_sigterm_and_sigint() {
    for (signal, name) in [(SIGTERM, "SIGTERM"), (SIGINT, "SIGINT")] {
        let dir = TempDir::new().unwrap();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = std_listener.local_addr().unwrap().port();
        drop(std_listener);
        let config_path = write_config_with_port(&dir, port);
        let config = load_config(&config_path).unwrap();
        let data_dir = std::path::PathBuf::from(&config.server.data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        generate_keypair(&data_dir.join("keys")).unwrap();

        let mut server = Server::start(&config_path);
        let pid_path = data_dir.join("sentinel.pid");
        wait_until(|| {
            pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        // Clients the shutdown must not wait for: an idle keep-alive
        // connection, as pi's fetch keeps one, and one that never sends.
        let mut idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        idle.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        idle.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut first = [0u8; 12];
        idle.read_exact(&mut first).unwrap();
        let _silent = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();

        send_signal(server.0.id(), signal);
        let exited = wait_until(|| server.exited());
        assert!(exited, "server still running after {name}");
        assert!(!pid_path.exists(), "PID file left after {name}");
    }
}

/// Every other signal that ends a process by default ends the server on
/// the spot: SIGHUP when its terminal closes, SIGKILL, and on macOS SIGEMT,
/// a signal Node cannot handle at all (target-profile-scripts documents it).
/// The PID file stays behind; status calls it stale and the next start
/// replaces it.
#[cfg(unix)]
#[test]
fn a_server_ended_by_a_signal_it_does_not_handle_leaves_a_stale_pid_file() {
    use std::os::unix::process::ExitStatusExt;
    let mut signals = vec![(1, "SIGHUP"), (9, "SIGKILL")];
    // 7 is SIGEMT on macOS and SIGBUS on Linux.
    if cfg!(target_os = "macos") {
        signals.push((7, "SIGEMT"));
    }
    for (signal, name) in signals {
        let dir = TempDir::new().unwrap();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = std_listener.local_addr().unwrap().port();
        drop(std_listener);
        let config_path = write_config_with_port(&dir, port);
        let config = load_config(&config_path).unwrap();
        let data_dir = std::path::PathBuf::from(&config.server.data_dir);
        fs::create_dir_all(&data_dir).unwrap();
        generate_keypair(&data_dir.join("keys")).unwrap();
        let pid_path = data_dir.join("sentinel.pid");
        let config = config_path.to_str().unwrap();

        let mut server = Server::start(&config_path);
        let pid = server.0.id();
        assert!(wait_until(|| {
            pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
        }));
        send_signal(pid, signal);
        assert!(
            wait_until(|| server.exited()),
            "server still running after {name}"
        );
        let status = server.0.wait().unwrap();
        assert_eq!(status.signal(), Some(signal), "{name}: {status:?}");
        assert_eq!(
            fs::read_to_string(&pid_path).unwrap().trim(),
            pid.to_string(),
            "{name}: the server removed its PID file; if it handles {name} now, \
             test it with SIGTERM and SIGINT above"
        );

        bin()
            .args(["--config", config, "status"])
            .assert()
            .success()
            .stdout(predicate::str::contains("Server: not running (stale PID)"));
        let _next = Server::start(&config_path);
        assert!(
            wait_until(|| fs::read_to_string(&pid_path)
                .is_ok_and(|text| text.trim() != pid.to_string())
                && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()),
            "{name}: the next start did not replace the PID file and serve"
        );
    }
}

#[test]
fn transition_posts_to_running_server() {
    let dir = TempDir::new().unwrap();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let app = sentinel::server::create_app(config).unwrap();

    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });
    std::thread::sleep(std::time::Duration::from_millis(100));

    bin()
        .args([
            "--config",
            config_path.to_str().unwrap(),
            "transition",
            "developing",
            "--reason",
            "starting work",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("idle -> developing"));
}
