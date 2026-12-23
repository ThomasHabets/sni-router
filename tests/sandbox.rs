//! Check that the running binaries leave no thread outside the sandbox.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn assert_all_threads_restricted(binary: &str) {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("router.conf");
    std::fs::write(&config, "default: < backend: < null: <> > >").unwrap();
    let mut child = KillOnDrop(
        Command::new(binary)
            .args(["--listen", "127.0.0.1:0", "--config"])
            .arg(&config)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    // The config is loaded after the runtime has started its workers.
    let mut log = String::new();
    let mut stderr = BufReader::new(child.0.stderr.take().unwrap());
    while !log.contains("Loaded config") {
        assert_ne!(stderr.read_line(&mut log).unwrap(), 0, "exited: {log}");
    }

    let mut workers = 0;
    for task in std::fs::read_dir(format!("/proc/{}/task", child.0.id())).unwrap() {
        let status = std::fs::read_to_string(task.unwrap().path().join("status")).unwrap();
        let field = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .unwrap()
                .trim()
        };
        let name = field("Name:");
        workers += usize::from(name.starts_with("tokio"));
        // Set along with Landlock, and visible even when not run as root.
        assert_eq!(field("NoNewPrivs:"), "1", "thread {name} is unrestricted");
        for set in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
            let caps = u64::from_str_radix(field(set), 16).unwrap();
            assert_eq!(caps, 0, "thread {name} has {set}");
        }
    }
    assert_ne!(workers, 0, "no Tokio worker threads found");
}

#[test]
fn tcp_router_restricts_all_threads() {
    assert_all_threads_restricted(env!("CARGO_BIN_EXE_sni-router"));
}

#[test]
fn h3_router_restricts_all_threads() {
    assert_all_threads_restricted(env!("CARGO_BIN_EXE_sni-router-h3"));
}
