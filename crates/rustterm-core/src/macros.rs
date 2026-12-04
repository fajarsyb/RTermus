//! Macro recorder & SEND/WAIT/DELAY execution sequencer with variable expansion (FR-305).

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use tokio::time::timeout;

#[derive(Debug, Error)]
pub enum MacroError {
    #[error("timed out waiting for prompt pattern '{0}'")]
    WaitTimeout(String),
    #[error("target terminal channel closed during macro execution")]
    ChannelClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MacroStep {
    Send { payload: String },
    WaitFor { pattern: String, timeout_ms: u64 },
    Delay { ms: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroDefinition {
    pub id: String,
    pub name: String,
    pub hotkey: Option<String>,
    pub inter_step_delay_ms: u64,
    pub steps: Vec<MacroStep>,
}

/// Expands `${VAR}` placeholders and `<ENTER>` / `<TAB>` special tokens in a macro payload.
pub fn expand_macro_payload(template: &str, vars: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("${{{k}}}"), v);
    }
    out.replace("<ENTER>", "\r").replace("<TAB>", "\t")
}

/// Executes a sequence of `SEND` / `WAIT` / `DELAY` steps against a bidirectional terminal stream.
pub async fn run_macro(
    def: &MacroDefinition,
    vars: &HashMap<String, String>,
    input_tx: &mpsc::UnboundedSender<Vec<u8>>,
    output_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
) -> Result<(), MacroError> {
    let mut output_acc = String::new();

    for step in &def.steps {
        match step {
            MacroStep::Send { payload } => {
                let expanded = expand_macro_payload(payload, vars);
                input_tx
                    .send(expanded.into_bytes())
                    .map_err(|_| MacroError::ChannelClosed)?;
                if def.inter_step_delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(def.inter_step_delay_ms)).await;
                }
            }
            MacroStep::WaitFor { pattern, timeout_ms } => {
                let wait_fut = async {
                    while !output_acc.contains(pattern.as_str()) {
                        let Some(chunk) = output_rx.recv().await else {
                            return Err(MacroError::ChannelClosed);
                        };
                        output_acc.push_str(&String::from_utf8_lossy(&chunk));
                    }
                    // Consume buffer up to matched pattern so subsequent WaitFor steps match fresh output
                    if let Some(pos) = output_acc.find(pattern.as_str()) {
                        output_acc = output_acc[pos + pattern.len()..].to_string();
                    }
                    Ok(())
                };
                timeout(Duration::from_millis(*timeout_ms), wait_fut)
                    .await
                    .map_err(|_| MacroError::WaitTimeout(pattern.clone()))??;
            }
            MacroStep::Delay { ms } => {
                tokio::time::sleep(Duration::from_millis(*ms)).await;
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn executes_cisco_tftp_backup_send_wait_macro_end_to_end() {
        let def = MacroDefinition {
            id: "m-backup".into(),
            name: "Backup Running-Config to TFTP".into(),
            hotkey: Some("Cmd+Shift+1".into()),
            inter_step_delay_ms: 5,
            steps: vec![
                MacroStep::Send {
                    payload: "copy running-config tftp://10.0.0.50/<ENTER>".into(),
                },
                MacroStep::WaitFor {
                    pattern: "Destination filename?".into(),
                    timeout_ms: 1000,
                },
                MacroStep::Send {
                    payload: "${HOSTNAME}-backup.cfg<ENTER>".into(),
                },
            ],
        };

        let mut vars = HashMap::new();
        vars.insert("HOSTNAME".into(), "SW-Core-01".into());

        let (in_tx, mut in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = mpsc::unbounded_channel();

        // Simulated Cisco IOS responder
        let responder = tokio::spawn(async move {
            let first = in_rx.recv().await.unwrap();
            assert_eq!(first, b"copy running-config tftp://10.0.0.50/\r");
            out_tx.send(b"Destination filename? [sw-confg] ".to_vec()).unwrap();
            let second = in_rx.recv().await.unwrap();
            assert_eq!(second, b"SW-Core-01-backup.cfg\r");
        });

        run_macro(&def, &vars, &in_tx, &mut out_rx).await.unwrap();
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn wait_for_times_out_cleanly_when_prompt_never_arrives() {
        let def = MacroDefinition {
            id: "m-to".into(),
            name: "Timeout test".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::WaitFor {
                pattern: "NEVER_SEEN".into(),
                timeout_ms: 40,
            }],
        };
        let (in_tx, _in_rx) = mpsc::unbounded_channel();
        let (_out_tx, mut out_rx) = mpsc::unbounded_channel();
        let res = run_macro(&def, &HashMap::new(), &in_tx, &mut out_rx).await;
        assert!(matches!(res, Err(MacroError::WaitTimeout(_))));
    }
}
