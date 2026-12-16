//! `briqyard-fleet journal`: what an operator and a script do with an execution journal
//! directory (ADR 0175). Each verb prints one JSON object on stdout.
use crate::{api::execution::admission as journal, JournalCmd};
use anyhow::{Context, Result};
use std::path::Path;

pub(super) fn run(command: &JournalCmd) -> Result<()> {
    match command {
        JournalCmd::Read { directory } => print(
            &journal::read_directory(directory)
                .with_context(|| format!("read journal {}", directory.display()))?,
        ),
        JournalCmd::RepairTail { directory } => repair_tail(directory),
        JournalCmd::Fold { directory } => {
            let folded = journal::fold_directory(directory)
                .with_context(|| format!("fold journal {}", directory.display()))?;
            print(&serde_json::json!({ "folded": folded }))
        }
    }
}

fn repair_tail(directory: &Path) -> Result<()> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let report = journal::repair_tail(directory, stamp)
        .with_context(|| format!("repair the tail of journal {}", directory.display()))?
        .with_context(|| format!("journal {} has no incomplete tail", directory.display()))?;
    print(&report)
}

fn print(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}
