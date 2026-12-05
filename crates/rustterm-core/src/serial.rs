//! Cross-platform Serial Console (RS232 / USB-to-Serial) engine for Cisco/network gear (FR-301).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serialport::{DataBits, FlowControl, Parity, SerialPort, StopBits};
use thiserror::Error;
use tokio::sync::mpsc;

#[derive(Debug, Error)]
pub enum SerialError {
    #[error("invalid serial configuration: {0}")]
    InvalidConfig(String),
    #[error("failed to open serial port '{device}': {reason}")]
    OpenFailed { device: String, reason: String },
    #[error("serial write failed: {0}")]
    WriteFailed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialPortInfo {
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialParity {
    None,
    Odd,
    Even,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SerialFlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerialConfig {
    pub device: String,
    pub baud_rate: u32,
    pub data_bits: u8,
    pub parity: SerialParity,
    pub stop_bits: u8,
    pub flow_control: SerialFlowControl,
}

impl Default for SerialConfig {
    fn default() -> Self {
        Self {
            device: String::new(),
            baud_rate: 9600, // Cisco console default
            data_bits: 8,
            parity: SerialParity::None,
            stop_bits: 1,
            flow_control: SerialFlowControl::None,
        }
    }
}

impl SerialConfig {
    pub fn validate(&self) -> Result<(DataBits, Parity, StopBits, FlowControl), SerialError> {
        if self.device.trim().is_empty() {
            return Err(SerialError::InvalidConfig("serial device path is empty".into()));
        }
        if self.baud_rate == 0 {
            return Err(SerialError::InvalidConfig("baud_rate must be > 0".into()));
        }
        let db = match self.data_bits {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            8 => DataBits::Eight,
            other => return Err(SerialError::InvalidConfig(format!("invalid data_bits: {other}"))),
        };
        let par = match self.parity {
            SerialParity::None => Parity::None,
            SerialParity::Odd => Parity::Odd,
            SerialParity::Even => Parity::Even,
        };
        let sb = match self.stop_bits {
            1 => StopBits::One,
            2 => StopBits::Two,
            other => return Err(SerialError::InvalidConfig(format!("invalid stop_bits: {other}"))),
        };
        let fc = match self.flow_control {
            SerialFlowControl::None => FlowControl::None,
            SerialFlowControl::Software => FlowControl::Software,
            SerialFlowControl::Hardware => FlowControl::Hardware,
        };
        Ok((db, par, sb, fc))
    }
}

/// Discovers active serial ports on macOS (`/dev/cu.*`), Windows (`COMx`), and Linux (`/dev/ttyUSB*`).
pub fn list_serial_ports() -> Vec<SerialPortInfo> {
    serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .map(|p| {
            let desc = match p.port_type {
                serialport::SerialPortType::UsbPort(u) => {
                    u.product.or(u.manufacturer).unwrap_or_else(|| "USB Serial".into())
                }
                serialport::SerialPortType::BluetoothPort => "Bluetooth Serial".into(),
                serialport::SerialPortType::PciPort => "PCI Serial".into(),
                serialport::SerialPortType::Unknown => "Serial Port".into(),
            };
            SerialPortInfo {
                name: p.port_name,
                description: desc,
            }
        })
        .collect()
}

pub struct SerialHandle {
    writer: Arc<Mutex<Box<dyn SerialPort>>>,
    stop: Arc<AtomicBool>,
}

impl SerialHandle {
    pub fn clone_writer(&self) -> Arc<Mutex<Box<dyn SerialPort>>> {
        Arc::clone(&self.writer)
    }

    pub fn write_input(&self, data: &[u8]) -> Result<(), SerialError> {
        let mut w = self
            .writer
            .lock()
            .map_err(|e| SerialError::WriteFailed(e.to_string()))?;
        w.write_all(data)
            .and_then(|_| w.flush())
            .map_err(|e| SerialError::WriteFailed(e.to_string()))
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for SerialHandle {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn open_serial(
    cfg: SerialConfig,
    on_output: mpsc::UnboundedSender<Vec<u8>>,
) -> Result<SerialHandle, SerialError> {
    let (data_bits, parity, stop_bits, flow_control) = cfg.validate()?;
    let port = serialport::new(&cfg.device, cfg.baud_rate)
        .data_bits(data_bits)
        .parity(parity)
        .stop_bits(stop_bits)
        .flow_control(flow_control)
        .timeout(Duration::from_millis(100))
        .open()
        .map_err(|e| SerialError::OpenFailed {
            device: cfg.device.clone(),
            reason: e.to_string(),
        })?;

    let mut reader = port.try_clone().map_err(|e| SerialError::OpenFailed {
        device: cfg.device.clone(),
        reason: e.to_string(),
    })?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    std::thread::Builder::new()
        .name("rustterm-serial-reader".into())
        .spawn(move || {
            let mut buf = [0u8; 1024];
            while !stop_bg.load(Ordering::Relaxed) {
                match reader.read(&mut buf) {
                    Ok(n) if n > 0 => {
                        if on_output.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| SerialError::OpenFailed {
            device: cfg.device,
            reason: e.to_string(),
        })?;

    Ok(SerialHandle {
        writer: Arc::new(Mutex::new(port)),
        stop,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cisco_8n1_config_and_rejects_bad_values() {
        let ok = SerialConfig {
            device: "/dev/tty.usbserial-1410".into(),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());

        let bad_bits = SerialConfig {
            device: "COM3".into(),
            data_bits: 9,
            ..Default::default()
        };
        assert!(matches!(bad_bits.validate(), Err(SerialError::InvalidConfig(_))));

        // Should never panic when listing system ports
        let _ports = list_serial_ports();
    }
}
