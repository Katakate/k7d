//! Virtio device setup: virtiofs, virtio-net, vsock, serial.

use std::io;
use std::sync::{Arc, Mutex};

use vm_superio::serial::{NoEvents, SerialState};
use vm_superio::{Serial, Trigger};

/// Serial interrupt trigger backed by an eventfd.
/// When the serial device needs attention, it writes to the eventfd
/// which can be connected to a KVM irqfd for guest interrupt delivery.
#[derive(Debug, Clone)]
pub struct SerialTrigger {
    evt: Option<Arc<vmm_sys_util::eventfd::EventFd>>,
}

impl SerialTrigger {
    /// Create a trigger with no IRQ delivery (polling mode).
    #[must_use]
    pub fn noop() -> Self {
        Self { evt: None }
    }

    /// Create a trigger backed by an eventfd.
    #[must_use]
    pub fn with_eventfd(evt: Arc<vmm_sys_util::eventfd::EventFd>) -> Self {
        Self { evt: Some(evt) }
    }
}

impl Trigger for SerialTrigger {
    type E = io::Error;

    fn trigger(&self) -> io::Result<()> {
        if let Some(ref evt) = self.evt {
            evt.write(1).map_err(io::Error::other)?;
        }
        Ok(())
    }
}

/// Thread-safe wrapper around the serial device and its output buffer.
#[derive(Debug)]
pub struct SerialDevice {
    pub serial: Serial<SerialTrigger, NoEvents, Vec<u8>>,
}

impl Default for SerialDevice {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialDevice {
    /// Create a new serial device writing to an in-memory buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::with_trigger(SerialTrigger::noop())
    }

    /// Create a serial device that raises its interrupt through
    /// `trigger` (wire it to an irqfd on [`SERIAL_IRQ`]).
    ///
    /// The trigger is load-bearing for guest USERSPACE console writes:
    /// kernel printk polls LSR, but the 8250 tty path drains its 4 KiB
    /// xmit buffer on THRE interrupts. With a no-op trigger those never
    /// fire, so any guest process that logs more than 4 KiB to
    /// `/dev/console` blocks in `write(2)` forever — for the k7-agent
    /// (guest PID 1) that wedged its vsock accept loop and took the
    /// whole agent down under exec-heavy load.
    #[must_use]
    pub fn with_trigger(trigger: SerialTrigger) -> Self {
        let serial = Serial::with_events(trigger, NoEvents, Vec::new());
        Self { serial }
    }

    /// Create the console of a restored guest: interrupts enabled and one
    /// THRE interrupt raised.
    ///
    /// A snapshot drops the emulator and keeps the guest's 8250 driver.
    /// A driver stopped in the middle of a console write waits for a
    /// THRE interrupt that a fresh UART never raises, and it does not
    /// enable the interrupt again. Its 4 KiB buffer fills, then the
    /// agent blocks in `write(2)`, in this guest and in every fork of
    /// it. A driver with nothing to send ignores the interrupt.
    pub fn restored(trigger: SerialTrigger) -> io::Result<Self> {
        let state = SerialState {
            interrupt_enable: 0x07,         // received data, THRE, line status
            interrupt_identification: 0x02, // THRE pending
            ..SerialState::default()
        };
        let serial = Serial::from_state(&state, trigger, NoEvents, Vec::new())
            .map_err(|e| io::Error::other(format!("restore COM1: {e:?}")))?;
        Ok(Self { serial })
    }

    /// Read one byte at the given offset (guest IN instruction).
    pub fn read(&mut self, offset: u8) -> u8 {
        self.serial.read(offset)
    }

    /// Write one byte at the given offset (guest OUT instruction).
    pub fn write(&mut self, offset: u8, value: u8) {
        self.serial.write(offset, value).ok();
    }

    /// Return all output produced so far.
    #[must_use]
    pub fn output(&self) -> &[u8] {
        self.serial.writer()
    }
}

/// COM1 base I/O port (kernel console).
pub const SERIAL_PORT_BASE: u16 = 0x3f8;
/// COM2 base I/O port (agent communication).
pub const SERIAL2_PORT_BASE: u16 = 0x2f8;
/// i8042 keyboard-controller command port. k7d emulates no keyboard
/// controller; the one command it recognises is the reset pulse
/// (`0xFE`), which Linux's `reboot=k` path sends before it would jump
/// to a BIOS reset vector this VMM does not have.
pub const I8042_COMMAND_PORT: u16 = 0x64;
/// `outb(0xfe, 0x64)`: pulse the CPU reset line.
pub const I8042_RESET_PULSE: u8 = 0xfe;
/// Serial port range size (8 registers).
pub const SERIAL_PORT_SIZE: u16 = 0x8;
/// COM1 IRQ line.
pub const SERIAL_IRQ: u32 = 4;

/// Shared handle to a serial device for use across threads.
pub type SharedSerialDevice = Arc<Mutex<SerialDevice>>;

/// Create a new shared serial device with a real interrupt trigger
/// (see [`SerialDevice::with_trigger`]).
#[must_use]
pub fn create_serial_device_with_trigger(trigger: SerialTrigger) -> SharedSerialDevice {
    Arc::new(Mutex::new(SerialDevice::with_trigger(trigger)))
}

/// Serial device that writes to a pipe for agent communication.
#[derive(Debug)]
pub struct PipeSerialDevice {
    /// The serial emulator.
    pub serial: Serial<SerialTrigger, NoEvents, PipeWriter>,
    /// Read end of the pipe (host reads agent responses from here).
    pub read_fd: std::os::unix::io::RawFd,
}

/// Writer that sends bytes to a pipe.
#[derive(Debug)]
pub struct PipeWriter {
    fd: std::os::unix::io::RawFd,
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        // SAFETY: fd is the pipe write end this writer owns; closed once
        // here (PipeWriter is not Clone).
        unsafe { libc::close(self.fd) };
    }
}

impl std::io::Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: self.fd is a valid pipe write end, buf is a valid byte slice.
        let ret = unsafe { libc::write(self.fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl PipeSerialDevice {
    /// Create a new pipe-backed serial device with optional IRQ trigger.
    /// Returns the device and a raw fd (unused, kept for API compat).
    pub fn new() -> io::Result<(Self, std::os::unix::io::RawFd)> {
        Self::with_trigger(SerialTrigger::noop())
    }

    /// Create with a specific trigger (for IRQ delivery).
    pub fn with_trigger(trigger: SerialTrigger) -> io::Result<(Self, std::os::unix::io::RawFd)> {
        // Pipe for guest output → host (agent responses). CLOEXEC, so a
        // helper the daemon execs later cannot hold the write end open
        // and keep EOF from ever reaching the reader (bug-candidates #28).
        let (read_end, write_end) = crate::fdutil::pipe_cloexec()?;
        let output_read_fd = std::os::fd::IntoRawFd::into_raw_fd(read_end);
        let output_write_fd = std::os::fd::IntoRawFd::into_raw_fd(write_end);

        let writer = PipeWriter {
            fd: output_write_fd,
        };
        let serial = Serial::with_events(trigger, NoEvents, writer);

        Ok((
            Self {
                serial,
                read_fd: output_read_fd,
            },
            0, // unused
        ))
    }

    /// Read one byte at the given offset (guest IN instruction).
    pub fn read(&mut self, offset: u8) -> u8 {
        self.serial.read(offset)
    }

    /// Write one byte at the given offset (guest OUT instruction).
    pub fn write(&mut self, offset: u8, value: u8) {
        self.serial.write(offset, value).ok();
    }

    /// Enqueue a byte into the serial input FIFO (host → guest).
    pub fn enqueue_input(&mut self, byte: u8) {
        self.serial.enqueue_raw_bytes(&[byte]).ok();
    }

    /// Enable the RX interrupt a restored UART has forgotten.
    ///
    /// A snapshot keeps the guest's 8250 driver state and drops the
    /// emulator. The new one comes up with IER 0, and
    /// `enqueue_raw_bytes` only raises IRQ 3 when the received-data
    /// bit is set. The guest already programmed that bit and will
    /// not write it again, so a ping sits in the FIFO and the
    /// helper's read never wakes. Linux enables RLSI with RDI when
    /// it opens the port (`UART_IER_RLSI | UART_IER_RDI`).
    pub fn enable_received_data_irq(&mut self) {
        const IER_OFFSET: u8 = 1;
        const UART_IER_RDI: u8 = 0x01;
        const UART_IER_RLSI: u8 = 0x04;
        self.serial
            .write(IER_OFFSET, UART_IER_RDI | UART_IER_RLSI)
            .ok();
    }
}

impl Drop for PipeSerialDevice {
    fn drop(&mut self) {
        // SAFETY: read_fd is the pipe read end this device owns; consumers
        // (`AgentClient::new`) dup it rather than taking ownership, and the
        // device is not Clone, so this is the single close. Without it every
        // dropped VM leaked the pipe pair — a fork-heavy daemon hit EMFILE
        // after ~500 forks (found by the fork repro loop).
        unsafe { libc::close(self.read_fd) };
    }
}

/// Shared handle to a pipe serial device.
pub type SharedPipeSerialDevice = Arc<Mutex<PipeSerialDevice>>;

#[cfg(test)]
mod tests {
    use super::{PipeSerialDevice, SerialDevice, SerialTrigger};
    use std::sync::Arc;
    use vmm_sys_util::eventfd::{EventFd, EFD_NONBLOCK};

    /// What the 8250 driver does after a restore in the middle of a
    /// console write: it takes the interrupt, reads IIR, sends the next
    /// bytes and waits again. It never writes IER.
    #[test]
    fn restored_console_continues_an_interrupted_write() {
        let evt = Arc::new(crate::fdutil::eventfd_cloexec(libc::EFD_NONBLOCK).unwrap());
        let mut dev =
            SerialDevice::restored(SerialTrigger::with_eventfd(Arc::clone(&evt))).unwrap();
        for byte in *b"abc" {
            assert_eq!(evt.read().expect("a THRE interrupt"), 1);
            assert_eq!(dev.read(2) & 0x0f, 0x02, "IIR names THRE");
            dev.write(0, byte);
        }
        assert_eq!(dev.output(), b"abc");
    }

    #[test]
    fn restored_uart_enables_rx_irq() {
        let (mut dev, _) = PipeSerialDevice::new().unwrap();
        assert_eq!(dev.serial.read(1), 0, "a fresh UART has IER 0");
        dev.enable_received_data_irq();
        assert_eq!(dev.serial.read(1) & 0x05, 0x05);
    }
}
