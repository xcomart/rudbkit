//! A trial run of the JVM options, in a process of their own.
//!
//! HotSpot answers some mistakes in its options by ending the process rather
//! than by failing `JNI_CreateJavaVM`: two garbage collectors at once, an
//! initial heap above the maximum, a heap the machine cannot reserve. It prints
//! the reason and calls `exit`, and in an application that carries the VM in its
//! own process that is the application gone, with the reason on a stderr nobody
//! sees. The `java` launcher of the same runtime fails the same way without
//! taking anyone along, so options a user had a say in are shown to it first.

use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a trial may take before it is given up on.
///
/// A trial ends in a fraction of a second. What does not end is a VM told to
/// wait for something, a debugger above all (`suspend=y`), and that is a
/// request to be honored rather than a mistake to be reported.
const LIMIT: Duration = Duration::from_secs(15);

/// How much of a trial's output is kept. The reason is in its first lines, and
/// options like `-Xlog` or `-verbose:class` can print megabytes after them.
const KEPT: usize = 8 * 1024;

/// What a trial run found out.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Trial {
    /// The runtime started and stopped with these options.
    Accepted,
    /// The runtime would not start, for this reason.
    Refused(String),
    /// There is no telling, because the trial itself did not work out.
    Unknown(String),
}

/// Starts `java` with `options` and nothing to run.
pub(crate) fn run(java: &Path, options: &[String]) -> Trial {
    run_within(java, options, LIMIT)
}

fn run_within(java: &Path, options: &[String], limit: Duration) -> Trial {
    let mut command = Command::new(java);
    command
        .args(options)
        .arg("-version")
        // Only the launcher reads this one, so what it adds would be tried here
        // and be missing from the VM the options are meant for.
        .env_remove("JDK_JAVA_OPTIONS")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        /// Keeps a console window from flashing up beside the application.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return Trial::Unknown(format!("cannot run {}: {error}", java.display())),
    };
    // The VM reports on stdout and the launcher on stderr. Both are read while
    // the process runs, so that neither can fill its pipe and block it.
    let stdout = child.stdout.take().map(drain);
    let stderr = child.stderr.take().map(drain);
    let status = match wait(&mut child, limit) {
        Ok(Some(status)) => status,
        Ok(None) => {
            return Trial::Unknown(format!("no answer within {} s", limit.as_secs()));
        }
        Err(error) => return Trial::Unknown(format!("cannot wait for the runtime: {error}")),
    };
    if status.success() {
        return Trial::Accepted;
    }
    let output = [stdout, stderr]
        .into_iter()
        .flatten()
        .map(|reader| reader.join().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    Trial::Refused(reason(&output).unwrap_or_else(|| status.to_string()))
}

/// Waits for `child`, ending it once `limit` is over. `None` is that case.
fn wait(child: &mut Child, limit: Duration) -> std::io::Result<Option<std::process::ExitStatus>> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Reads `source` to its end on a thread, keeping the first [`KEPT`] bytes.
fn drain(mut source: impl Read + Send + 'static) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut buffer = [0u8; 4096];
        while let Ok(read) = source.read(&mut buffer) {
            if read == 0 {
                break;
            }
            let room = KEPT.saturating_sub(kept.len());
            kept.extend(buffer.iter().take(read.min(room)));
        }
        String::from_utf8_lossy(&kept).into_owned()
    })
}

/// The lines of `output` that say what is wrong, on one line.
fn reason(output: &str) -> Option<String> {
    /// What surrounds the reason, and says nothing that the error built from it
    /// does not say already.
    const FRAME: [&str; 4] = [
        "Error occurred during initialization of VM",
        "Error: Could not create the Java Virtual Machine.",
        "Error: A fatal exception has occurred. Program will exit.",
        "Picked up ",
    ];
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !FRAME.iter().any(|frame| line.starts_with(frame)))
        .take(4)
        .collect();
    (!lines.is_empty()).then(|| lines.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reason_is_what_the_vm_said_without_its_frame() {
        assert_eq!(
            reason(
                "Error occurred during initialization of VM\n\
                 Multiple garbage collectors selected\n\n"
            )
            .as_deref(),
            Some("Multiple garbage collectors selected")
        );
        assert_eq!(
            reason(
                "Picked up JAVA_TOOL_OPTIONS: -Dfoo=bar\r\n\
                 Unrecognized VM option 'Nope'\r\n\
                 Error: Could not create the Java Virtual Machine.\r\n\
                 Error: A fatal exception has occurred. Program will exit.\r\n"
            )
            .as_deref(),
            Some("Unrecognized VM option 'Nope'")
        );
        assert_eq!(reason("\n  \n"), None);
    }

    #[test]
    fn a_launcher_that_is_not_there_says_nothing_about_the_options() {
        let trial = run(Path::new("/definitely/missing/java"), &[]);
        assert!(matches!(trial, Trial::Unknown(_)), "{trial:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_trial_that_does_not_end_is_given_up_on() {
        // `sh -c` takes what follows its script, the `-version` of every trial,
        // for the script's own arguments.
        let started = Instant::now();
        let trial = run_within(
            Path::new("/bin/sh"),
            &["-c".into(), "exec sleep 30".into()],
            Duration::from_millis(100),
        );
        assert!(matches!(trial, Trial::Unknown(_)), "{trial:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[test]
    fn output_past_the_kept_part_does_not_block_the_trial() {
        let script = "i=0; while [ $i -lt 4000 ]; do \
                      echo 'a line that adds up to far more than a pipe holds'; \
                      i=$((i+1)); done";
        let trial = run(Path::new("/bin/sh"), &["-c".into(), script.into()]);
        assert_eq!(trial, Trial::Accepted);
    }
}
