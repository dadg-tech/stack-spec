//! Runs a verification command with a deadline and bounded output excerpts.

use crate::error::Result;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const EXCERPT_HEAD_BYTES: usize = 512;
const EXCERPT_TAIL_BYTES: usize = 1472;
const TIMEOUT_EXIT_CODE: i32 = 124;
/// How long to wait for output still in the pipes after killing a command.
const DRAIN_AFTER_KILL: Duration = Duration::from_secs(1);

pub(super) struct CommandRun {
    pub exit_code: i32,
    pub duration_ms: i64,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
}

/// Keep the start and the end of long output. Test runners print the summary
/// and most failure details last.
fn excerpt(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    if text.len() <= EXCERPT_HEAD_BYTES + EXCERPT_TAIL_BYTES {
        return text.into_owned();
    }
    let mut head = EXCERPT_HEAD_BYTES;
    while !text.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = text.len() - EXCERPT_TAIL_BYTES;
    while !text.is_char_boundary(tail) {
        tail += 1;
    }
    format!(
        "{}\n[... {} bytes omitted ...]\n{}",
        &text[..head],
        tail - head,
        &text[tail..]
    )
}

fn shell(command: &str) -> Command {
    #[cfg(windows)]
    {
        let mut shell = Command::new("cmd");
        shell.arg("/C").arg(command);
        shell
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::process::CommandExt as _;
        let mut shell = Command::new("sh");
        // A separate process group lets a timeout reach grandchildren too.
        shell.arg("-c").arg(command).process_group(0);
        shell
    }
}

fn kill_tree(child: &mut Child) {
    #[cfg(not(windows))]
    {
        let _ = Command::new("kill")
            .args(["-KILL", "--", &format!("-{}", child.id())])
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        // Must run while the shell is alive, or its children can't be found.
        let _ = Command::new("taskkill")
            .args(["/T", "/F", "/PID", &child.id().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

/// Run `command` in `workspace`. When it, or a process it left holding its
/// output, is still going at the deadline, everything is killed and the run
/// fails with exit code 124.
pub(super) fn run_command(
    command: &str,
    workspace: &Path,
    timeout: Duration,
) -> Result<CommandRun> {
    let start = Instant::now();
    let mut child = shell(command)
        .current_dir(workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Drain both pipes in the background so a full pipe can't block the child.
    let (sender, receiver) = mpsc::channel();
    let pipes: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|pipe| Box::new(pipe) as _),
        child.stderr.take().map(|pipe| Box::new(pipe) as _),
    ];
    for (index, pipe) in pipes.into_iter().enumerate() {
        let sender = sender.clone();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            let _ = sender.send((index, bytes));
        });
    }
    drop(sender);

    let mut output = [Vec::new(), Vec::new()];
    let mut pending = output.len();
    let mut status = None;
    while start.elapsed() < timeout {
        if pending > 0 {
            let remaining = timeout.saturating_sub(start.elapsed());
            if let Ok((index, bytes)) = receiver.recv_timeout(remaining) {
                output[index] = bytes;
                pending -= 1;
            }
        } else if let Some(exited) = child.try_wait()? {
            status = Some(exited);
            break;
        } else {
            thread::sleep(Duration::from_millis(5));
        }
    }

    let exit_code = match status {
        Some(status) => status.code().unwrap_or(-1),
        None => {
            kill_tree(&mut child);
            child.wait()?;
            while let Ok((index, bytes)) = receiver.recv_timeout(DRAIN_AFTER_KILL) {
                output[index] = bytes;
            }
            output[1].extend_from_slice(
                format!("\n[stack-spec: timed out after {}s]", timeout.as_secs()).as_bytes(),
            );
            TIMEOUT_EXIT_CODE
        }
    };
    Ok(CommandRun {
        exit_code,
        duration_ms: i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX),
        stdout_excerpt: excerpt(&output[0]),
        stderr_excerpt: excerpt(&output[1]),
    })
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn timeout_kills_grandchildren() {
        let run = run_command(
            "echo partial& ping -n 60 127.0.0.1",
            Path::new("."),
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(run.exit_code, TIMEOUT_EXIT_CODE);
        // Output only arrives once every process holding the pipe is gone.
        assert!(run.stdout_excerpt.contains("partial"), "{}", run.stdout_excerpt);
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn run(command: &str, timeout: Duration) -> CommandRun {
        run_command(command, Path::new("."), timeout).unwrap()
    }

    #[test]
    fn reports_exit_code_and_both_streams() {
        let run = run("echo out; echo err >&2; exit 3", Duration::from_secs(30));
        assert_eq!(run.exit_code, 3);
        assert_eq!(run.stdout_excerpt, "out\n");
        assert_eq!(run.stderr_excerpt, "err\n");
    }

    #[test]
    fn timeout_kills_grandchildren_and_keeps_partial_output() {
        let started = Instant::now();
        // The backgrounded sleep outlives the shell and holds its stdout open.
        for command in ["echo partial; sleep 30", "echo partial; sleep 30 &"] {
            let run = run(command, Duration::from_millis(300));
            assert_eq!(run.exit_code, TIMEOUT_EXIT_CODE, "{command}");
            assert_eq!(run.stdout_excerpt, "partial\n", "{command}");
            assert!(run.stderr_excerpt.contains("timed out"), "{command}");
        }
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn excerpt_keeps_the_start_and_the_end() {
        let text = format!("first line {} final summary", "é".repeat(5000));
        let excerpt = excerpt(text.as_bytes());
        assert!(excerpt.len() <= 2048);
        assert!(excerpt.starts_with("first line"));
        assert!(excerpt.ends_with("final summary"));
        assert!(excerpt.contains("bytes omitted"));
    }
}
