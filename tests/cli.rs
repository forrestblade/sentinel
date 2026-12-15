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

/// A live process that is not Sentinel, as after a reboot hands the PID in
/// a stale PID file to another program. Killed when dropped.
#[cfg(unix)]
struct Bystander(std::process::Child);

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

    /// A shell script named `sentinel`, run as `sentinel start`: what a
    /// server's command line looks like, without serving anything.
    fn fake_server(dir: &TempDir) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let bin_dir = dir.path().join("fake-server");
        fs::create_dir_all(&bin_dir).unwrap();
        let script = bin_dir.join("sentinel");
        fs::write(&script, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let child = std::process::Command::new(&script)
            .args(["--config", "x.yaml", "start"])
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

    let exe = assert_cmd::cargo::cargo_bin("sentinel");
    let mut child = std::process::Command::new(exe)
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .spawn()
        .unwrap();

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

    let _ = child.kill();
    let _ = child.wait();
    assert!(response.contains("\"status\":\"ok\""), "{response}");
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
    let server_dir = TempDir::new().unwrap();
    let server = Bystander::fake_server(&server_dir);
    let bystander = Bystander::sleep();
    let (live, other) = (server.pid(), bystander.pid());
    for (pid, expected) in [
        (live.as_str(), format!("Server: running (PID {live})")),
        (
            other.as_str(),
            format!("Server: not running (stale PID; PID {other} is now \"sleep\")"),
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
    let server = Bystander::fake_server(&dir);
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

/// After a reboot the PID in a stale PID file can belong to another program;
/// `start` takes the file for stale instead of refusing. The port is taken,
/// so the server stops at the bind instead of serving.
#[cfg(unix)]
#[test]
fn start_replaces_a_pid_file_naming_another_program() {
    let dir = TempDir::new().unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let config_path = write_config_with_port(&dir, port);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    generate_keypair(&data_dir.join("keys")).unwrap();
    let mut bystander = Bystander::sleep();
    fs::write(data_dir.join("sentinel.pid"), bystander.pid()).unwrap();

    bin()
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure()
        .stderr(predicate::str::contains("already running").not());
    assert!(bystander.alive());
}

/// `stop` signals only a Sentinel server. A PID that now belongs to another
/// program (after a reboot, say) is left alone and the stale file removed.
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
        .stdout(format!(
            "Sentinel was not running (stale PID file; PID {pid} is now \"sleep\", left alone).\n"
        ));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(bystander.alive(), "stop signalled another program");
    assert!(!pid_path.exists());
}

/// A process run as `sentinel ... start` is taken for the server and gets
/// SIGTERM, through a fake `kill` (that reports every process alive) so
/// nothing real is signalled.
#[cfg(unix)]
#[test]
fn stop_signals_a_process_run_as_sentinel_start() {
    let dir = TempDir::new().unwrap();
    let (path, kill_log) = path_with_fake_kill_exiting(&dir, "exit 0");
    let config_path = write_config(&dir);
    let config = load_config(&config_path).unwrap();
    let data_dir = std::path::PathBuf::from(&config.server.data_dir);
    fs::create_dir_all(&data_dir).unwrap();
    let server = Bystander::fake_server(&dir);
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
        "2147483648",
        "4294967294",
        "4294967295",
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

    let exe = assert_cmd::cargo::cargo_bin("sentinel");
    let mut child = std::process::Command::new(exe)
        .args(["--config", config_path.to_str().unwrap(), "start"])
        .spawn()
        .unwrap();

    let pid_path = data_dir.join("sentinel.pid");
    wait_until(|| pid_path.exists() && std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());

    bin()
        .args(["--config", config_path.to_str().unwrap(), "stop"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Sentinel stopped"));

    let exited = wait_until(|| child.try_wait().unwrap().is_some());
    if !exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    assert!(exited, "server process still running after `sentinel stop`");
    assert!(!pid_path.exists());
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
