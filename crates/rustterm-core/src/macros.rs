//! Macro recorder & SEND/WAIT/DELAY execution sequencer with variable expansion (FR-305).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{broadcast, mpsc};
use tokio::time::timeout;

use crate::highlighter::strip_ansi;

const MAX_WAIT_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum MacroError {
    #[error("timed out waiting for prompt pattern '{0}'")]
    WaitTimeout(String),
    #[error("target terminal channel closed during macro execution")]
    ChannelClosed,
    #[error("macro execution cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MacroStep {
    Send { payload: String },
    WaitFor { pattern: String, timeout_ms: u64 },
    Delay { ms: u64 },
}

fn default_macro_category() -> String {
    "General".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroDefinition {
    pub id: String,
    pub name: String,
    #[serde(default = "default_macro_category")]
    pub category: String,
    pub hotkey: Option<String>,
    pub inter_step_delay_ms: u64,
    pub steps: Vec<MacroStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacroStepProgress {
    pub step_index: usize,
    pub total_steps: usize,
    pub step_kind: String,
    pub detail: String,
    pub status: String,
}

fn expand_vars_only(template: &str, vars: &HashMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in vars {
        out = out.replace(&format!("${{{k}}}"), v);
    }
    out
}

/// Expands `${VAR}` placeholders and `<ENTER>` / `<TAB>` / `<CTRL+C>` / `<CTRL+D>` / `<ESC>` tokens.
pub fn expand_macro_payload(template: &str, vars: &HashMap<String, String>) -> String {
    expand_vars_only(template, vars)
        .replace("<ENTER>", "\r")
        .replace("<TAB>", "\t")
        .replace("<CTRL+C>", "\x03")
        .replace("<CTRL+D>", "\x04")
        .replace("<ESC>", "\x1b")
}

fn scan_var_names(text: &str, seen: &mut HashSet<String>, out: &mut Vec<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'$' && bytes[i + 1] == b'{' {
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() && bytes[end] != b'}' {
                end += 1;
            }
            if end < bytes.len() && end > start {
                let candidate = &text[start..end];
                if candidate
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    let name = candidate.to_string();
                    if seen.insert(name.clone()) {
                        out.push(name);
                    }
                    i = end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

/// Extracts unique `${VAR}` variable names in order of first appearance across all steps.
pub fn extract_macro_variables(def: &MacroDefinition) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for step in &def.steps {
        match step {
            MacroStep::Send { payload } => scan_var_names(payload, &mut seen, &mut out),
            MacroStep::WaitFor { pattern, .. } => scan_var_names(pattern, &mut seen, &mut out),
            MacroStep::Delay { .. } => {}
        }
    }
    out
}

fn trim_rolling_tail(buf: &mut String, max_bytes: usize) {
    if buf.len() <= max_bytes {
        return;
    }
    let mut cut = buf.len() - max_bytes;
    while cut < buf.len() && !buf.is_char_boundary(cut) {
        cut += 1;
    }
    buf.drain(..cut);
}

async fn sleep_cancellable(ms: u64, cancel: &AtomicBool) -> Result<(), MacroError> {
    let mut remaining = ms;
    while remaining > 0 {
        if cancel.load(Ordering::SeqCst) {
            return Err(MacroError::Cancelled);
        }
        let slice = remaining.min(50);
        tokio::time::sleep(Duration::from_millis(slice)).await;
        remaining -= slice;
    }
    if cancel.load(Ordering::SeqCst) {
        return Err(MacroError::Cancelled);
    }
    Ok(())
}

/// Executes a macro against a broadcast terminal output stream with ANSI-safe `WaitFor`,
/// cancellation, lag recovery, and per-step progress reporting. Returns completed step count.
pub async fn run_macro_with_progress(
    def: &MacroDefinition,
    vars: &HashMap<String, String>,
    input_tx: &mpsc::UnboundedSender<Vec<u8>>,
    output_rx: &mut broadcast::Receiver<Vec<u8>>,
    cancel: Arc<AtomicBool>,
    mut on_progress: impl FnMut(MacroStepProgress),
) -> Result<usize, MacroError> {
    let mut output_acc = String::new();
    let total_steps = def.steps.len();
    let mut completed = 0usize;

    for (idx, step) in def.steps.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return Err(MacroError::Cancelled);
        }

        let (step_kind, detail) = match step {
            MacroStep::Send { payload } => ("send", payload.clone()),
            MacroStep::WaitFor { pattern, .. } => ("wait_for", expand_vars_only(pattern, vars)),
            MacroStep::Delay { ms } => ("delay", format!("{ms} ms")),
        };

        on_progress(MacroStepProgress {
            step_index: idx,
            total_steps,
            step_kind: step_kind.into(),
            detail: detail.clone(),
            status: "running".into(),
        });

        match step {
            MacroStep::Send { payload } => {
                let expanded = expand_macro_payload(payload, vars);
                input_tx
                    .send(expanded.into_bytes())
                    .map_err(|_| MacroError::ChannelClosed)?;
                if def.inter_step_delay_ms > 0 {
                    sleep_cancellable(def.inter_step_delay_ms, &cancel).await?;
                }
            }
            MacroStep::WaitFor { pattern, timeout_ms } => {
                let expected = expand_vars_only(pattern, vars);
                let match_raw = expected.contains('\x1b');
                let wait_fut = async {
                    let mut cancel_tick = tokio::time::interval(Duration::from_millis(50));
                    cancel_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        if cancel.load(Ordering::SeqCst) {
                            return Err(MacroError::Cancelled);
                        }
                        if match_raw {
                            if let Some(pos) = output_acc.find(expected.as_str()) {
                                output_acc = output_acc[pos + expected.len()..].to_string();
                                return Ok(());
                            }
                        } else {
                            let clean = strip_ansi(&output_acc);
                            if let Some(pos) = clean.find(expected.as_str()) {
                                output_acc = clean[pos + expected.len()..].to_string();
                                return Ok(());
                            }
                        }

                        tokio::select! {
                            recv_res = output_rx.recv() => {
                                match recv_res {
                                    Ok(chunk) => {
                                        output_acc.push_str(&String::from_utf8_lossy(&chunk));
                                        trim_rolling_tail(&mut output_acc, MAX_WAIT_BUFFER_BYTES);
                                    }
                                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                                    Err(broadcast::error::RecvError::Closed) => {
                                        return Err(MacroError::ChannelClosed);
                                    }
                                }
                            }
                            _ = cancel_tick.tick() => {
                                if cancel.load(Ordering::SeqCst) {
                                    return Err(MacroError::Cancelled);
                                }
                            }
                        }
                    }
                };
                timeout(Duration::from_millis(*timeout_ms), wait_fut)
                    .await
                    .map_err(|_| MacroError::WaitTimeout(expected.clone()))??;
            }
            MacroStep::Delay { ms } => {
                sleep_cancellable(*ms, &cancel).await?;
            }
        }

        completed += 1;
        on_progress(MacroStepProgress {
            step_index: idx,
            total_steps,
            step_kind: step_kind.into(),
            detail,
            status: "done".into(),
        });
    }

    Ok(completed)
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
            category: "Cisco".into(),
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
            category: "General".into(),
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

    #[test]
    fn extracts_variables_and_expands_control_tokens() {
        let def = MacroDefinition {
            id: "m-vars".into(),
            name: "Vars Test".into(),
            category: "Network".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![
                MacroStep::Send {
                    payload: "ping ${HOST} ${FILE}<ENTER>".into(),
                },
                MacroStep::WaitFor {
                    pattern: "${HOST}#".into(),
                    timeout_ms: 500,
                },
                MacroStep::Send {
                    payload: "copy ${FILE} ${HOST}<ENTER>".into(),
                },
            ],
        };
        assert_eq!(extract_macro_variables(&def), vec!["HOST", "FILE"]);

        let mut vars = HashMap::new();
        vars.insert("HOST".into(), "10.0.0.1".into());
        assert_eq!(
            expand_macro_payload("ping ${HOST}<ENTER><CTRL+C><CTRL+D><ESC><TAB>", &vars),
            "ping 10.0.0.1\r\x03\x04\x1b\t"
        );
    }

    #[tokio::test]
    async fn run_macro_with_progress_matches_ansi_recovers_lag_and_cancels() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::Instant;
        use tokio::sync::broadcast;

        let def = MacroDefinition {
            id: "m-ansi".into(),
            name: "ANSI Prompt Wait".into(),
            category: "Network".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![
                MacroStep::WaitFor {
                    pattern: "${HOST}#".into(),
                    timeout_ms: 1500,
                },
                MacroStep::Send {
                    payload: "show ver<ENTER>".into(),
                },
            ],
        };
        let mut vars = HashMap::new();
        vars.insert("HOST".into(), "SW-Core".into());

        let (in_tx, mut in_rx) = mpsc::unbounded_channel();
        let (out_tx, mut out_rx) = broadcast::channel::<Vec<u8>>(4);
        // Trigger RecvError::Lagged with 10 noisy chunks before the ANSI-colored prompt
        for i in 0..10 {
            let _ = out_tx.send(format!("noise line {i}\r\n").into_bytes());
        }
        let _ = out_tx.send(b"\x1b[1;32mSW-Core#\x1b[0m ".to_vec());

        let cancel = Arc::new(AtomicBool::new(false));
        let mut progress_events = Vec::new();
        let completed = run_macro_with_progress(
            &def,
            &vars,
            &in_tx,
            &mut out_rx,
            Arc::clone(&cancel),
            |ev| progress_events.push(ev),
        )
        .await
        .unwrap();
        assert_eq!(completed, 2);
        assert!(!progress_events.is_empty());
        assert_eq!(in_rx.recv().await.unwrap(), b"show ver\r");

        // Cancel mid-WaitFor
        let wait_def = MacroDefinition {
            id: "m-cancel-wait".into(),
            name: "Cancel Wait".into(),
            category: "General".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::WaitFor {
                pattern: "NEVER".into(),
                timeout_ms: 5000,
            }],
        };
        let (_out_tx2, mut out_rx2) = broadcast::channel::<Vec<u8>>(4);
        let cancel2 = Arc::new(AtomicBool::new(false));
        let cancel2_bg = Arc::clone(&cancel2);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel2_bg.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        let res = run_macro_with_progress(&wait_def, &HashMap::new(), &in_tx, &mut out_rx2, cancel2, |_| {}).await;
        assert!(matches!(res, Err(MacroError::Cancelled)));
        assert!(started.elapsed() < Duration::from_millis(300));

        // Cancel mid-Delay
        let delay_def = MacroDefinition {
            id: "m-cancel-delay".into(),
            name: "Cancel Delay".into(),
            category: "General".into(),
            hotkey: None,
            inter_step_delay_ms: 0,
            steps: vec![MacroStep::Delay { ms: 5000 }],
        };
        let (_out_tx3, mut out_rx3) = broadcast::channel::<Vec<u8>>(4);
        let cancel3 = Arc::new(AtomicBool::new(false));
        let cancel3_bg = Arc::clone(&cancel3);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel3_bg.store(true, Ordering::SeqCst);
        });
        let started2 = Instant::now();
        let res2 = run_macro_with_progress(&delay_def, &HashMap::new(), &in_tx, &mut out_rx3, cancel3, |_| {}).await;
        assert!(matches!(res2, Err(MacroError::Cancelled)));
        assert!(started2.elapsed() < Duration::from_millis(300));
    }
}
