//! A Java exception crossing the JNI boundary, against a real JVM.
//!
//! The bridge catches every `Throwable` and answers with an ERROR envelope, so
//! the only way to get an exception through [`Jvm::call_attached`] is a bridge
//! that does not. This test compiles one — `ThrowingBridge`, with the same
//! `call(int, long, long, byte[])` entry point — into a JAR with the local JDK,
//! starts the VM on it, and checks that a thrown exception comes back named and
//! *cleared*: before that was done, it stayed pending, and every later call on
//! the same attached thread failed with a bare "Java exception was thrown".
//!
//! Needs `javac` and `jar` from a JDK 17 or later. Without one the test says so
//! on stderr and passes, since this repository cannot provide a JDK; point
//! `RUDBKIT_TEST_JAVA_HOME` or `JAVA_HOME` at one to make sure it runs.
//!
//! One test function only: JNI allows one VM per process, and this binary is
//! that process.

mod common;

use std::path::Path;

use common::{IDENTITY, NO_JDK, build_bridge, java_home};
use rudbkit_jdbc::{Error, Jvm, JvmConfig};

/// The message of an [`Error::Jni`], failing the test on anything else.
fn jni_message(result: rudbkit_jdbc::Result<Vec<u8>>) -> String {
    match result {
        Err(Error::Jni(message)) => message,
        other => panic!("expected a JNI error, got {other:?}"),
    }
}

#[test]
fn a_java_exception_is_named_and_cleared_so_the_thread_keeps_working() {
    let Some(home) = java_home() else {
        eprintln!("{NO_JDK}");
        return;
    };
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("java-exception");
    let jar = build_bridge(&home, &dir);
    let config = JvmConfig::new(&jar, IDENTITY).with_java_home(&home);
    let jvm = Jvm::start(&config).expect("the JVM starts");

    jvm.vm()
        .attach_current_thread(|env| -> rudbkit_jdbc::Result<()> {
            assert_eq!(jvm.call_attached(env, 0, 0, 0, Some(b"ping"))?, b"ping");

            let message = jni_message(jvm.call_attached(env, 1, 0, 0, None));
            assert!(
                message.contains("java.lang.IllegalStateException: bridge exploded"),
                "the error must name the exception and its message: {message}"
            );
            assert!(!env.exception_check(), "the exception is still pending");

            // The regression: with the exception left pending, this call — and
            // every one after it on this thread — failed at its first JNI step.
            assert_eq!(jvm.call_attached(env, 0, 0, 0, Some(b"again"))?, b"again");

            // An exception without a message is named by its class alone.
            assert_eq!(
                jni_message(jvm.call_attached(env, 2, 0, 0, None)),
                "java.lang.NullPointerException"
            );
            assert_eq!(jvm.call_attached(env, 0, 0, 0, None)?, [42]);
            Ok(())
        })
        .expect("the attached calls succeed");

    // The detaching path goes through the same frame, so it clears too.
    std::thread::spawn(move || {
        let message = jni_message(jvm.call_detached(1, 0, 0, None));
        assert!(message.contains("IllegalStateException"), "{message}");
        assert_eq!(
            jvm.call_detached(0, 0, 0, Some(b"detached"))
                .expect("a detached call after an exception succeeds"),
            b"detached"
        );
    })
    .join()
    .expect("the detached thread did not panic");
}
