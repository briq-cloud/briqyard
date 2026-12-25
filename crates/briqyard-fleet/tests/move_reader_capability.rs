use std::process::Command;

#[test]
fn the_command_prints_the_shared_capability_and_nothing_else() {
    let output = Command::new(env!("CARGO_BIN_EXE_briqyard-fleet"))
        .arg("stopped-move-reader-capability")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        output.stdout,
        format!("{}\n", briqyard_api::move_reader::CAPABILITY).into_bytes()
    );
    let unknown = Command::new(env!("CARGO_BIN_EXE_briqyard-fleet"))
        .arg("stopped-move-reader-capability-v2")
        .output()
        .unwrap();
    assert!(!unknown.status.success());
}
