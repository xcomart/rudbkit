//! Extra JVM arguments the runtime would end the process over, against a real
//! JVM.
//!
//! HotSpot does not fail `JNI_CreateJavaVM` for these: it prints the reason and
//! calls `exit`, so without the trial run in front of it this whole test binary
//! disappears at its first case instead of failing.
//!
//! Needs a JDK the way `java_exception.rs` does, and passes without one. One
//! test function only, for the same reason as there: a process gets one VM.

mod common;

use std::path::Path;

use common::{IDENTITY, NO_JDK, build_bridge, java_home};
use rudbkit_jdbc::{Error, Jvm, JvmConfig};

#[test]
fn options_the_runtime_refuses_are_an_error_and_leave_the_process_alive() {
    let Some(home) = java_home() else {
        eprintln!("{NO_JDK}");
        return;
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("jvm-options");
    let jar = build_bridge(&home, &dir);
    let config = |args: &[&str]| {
        JvmConfig::new(&jar, IDENTITY)
            .with_java_home(&home)
            .with_heap_mb(256)
            .with_extra_args(args.iter().map(|arg| arg.to_string()))
    };

    for (args, reason) in [
        (&["-Xms512m"][..], "Initial heap size"),
        (
            &["-XX:+UseG1GC", "-XX:+UseParallelGC"][..],
            "Multiple garbage collectors selected",
        ),
        (&["-XX:+NoSuchOption"][..], "NoSuchOption"),
    ] {
        match Jvm::start(&config(args)) {
            Err(Error::JvmStart(message)) => {
                assert!(message.contains(reason), "{args:?}: {message}");
            }
            Err(other) => panic!("{args:?}: expected a start-up error, got {other:?}"),
            Ok(_) => panic!("{args:?}: the JVM started"),
        }
    }

    // A refusal leaves nothing behind, so corrected options start the VM in the
    // same process, with the collector they name in place of the default one.
    let jvm = Jvm::start(&config(&["-XX:+UseG1GC", "-Xms128m"])).expect("the JVM starts");
    assert_eq!(
        jvm.call_detached(0, 0, 0, Some(b"ping"))
            .expect("the bridge answers"),
        b"ping"
    );
}
