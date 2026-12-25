//! A bridge of the tests' own, and the JDK to build and run it with.

use std::path::{Path, PathBuf};
use std::process::Command;

use rudbkit_jdbc::RuntimeIdentity;

/// The identity that goes with [`BRIDGE_SOURCE`].
pub const IDENTITY: RuntimeIdentity = RuntimeIdentity {
    name: "rudbkit-jdbc-test",
    bridge_class: "ThrowingBridge",
    java_home_env: "RUDBKIT_TEST_JAVA_HOME",
};

/// What a test says when it cannot run.
pub const NO_JDK: &str =
    "skipped: no JDK with javac and jar found (set RUDBKIT_TEST_JAVA_HOME or JAVA_HOME)";

/// `op` 1 throws with a message, 2 throws without one, anything else echoes
/// the request (or answers `[42]` when there is none).
const BRIDGE_SOURCE: &str = r#"
public final class ThrowingBridge {
    private ThrowingBridge() {}

    public static byte[] call(int op, long handle, long arg, byte[] request) {
        if (op == 1) {
            throw new IllegalStateException("bridge exploded");
        }
        if (op == 2) {
            throw new NullPointerException();
        }
        return request == null ? new byte[] {42} : request;
    }
}
"#;

/// One of the JDK's command line tools, under the name this platform gives it.
fn tool(home: &Path, name: &str) -> PathBuf {
    home.join("bin")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

/// The JDK to build and run with, if one can be found.
pub fn java_home() -> Option<PathBuf> {
    let from_env = ["RUDBKIT_TEST_JAVA_HOME", "JAVA_HOME"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from);
    // Otherwise the JDK `javac` on `PATH` belongs to: `<home>/bin/javac`.
    let from_path = Command::new("which")
        .arg("javac")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            let path = String::from_utf8(output.stdout).ok()?;
            let javac = std::fs::canonicalize(path.trim()).ok()?;
            Some(javac.parent()?.parent()?.to_path_buf())
        });
    from_env
        .chain(from_path)
        .find(|home| tool(home, "javac").is_file() && tool(home, "jar").is_file())
}

/// Compiles [`BRIDGE_SOURCE`] into a JAR under `dir` and returns its path.
pub fn build_bridge(home: &Path, dir: &Path) -> PathBuf {
    let classes = dir.join("classes");
    std::fs::create_dir_all(&classes).expect("creating the class directory");
    let source = dir.join("ThrowingBridge.java");
    std::fs::write(&source, BRIDGE_SOURCE).expect("writing the bridge source");

    let status = Command::new(tool(home, "javac"))
        .args(["--release", "17", "-d"])
        .arg(&classes)
        .arg(&source)
        .status()
        .expect("running javac");
    assert!(status.success(), "javac failed");

    let jar = dir.join("throwing-bridge.jar");
    let status = Command::new(tool(home, "jar"))
        .arg("--create")
        .arg("--file")
        .arg(&jar)
        .arg("-C")
        .arg(&classes)
        .arg(".")
        .status()
        .expect("running jar");
    assert!(status.success(), "jar failed");
    jar
}
