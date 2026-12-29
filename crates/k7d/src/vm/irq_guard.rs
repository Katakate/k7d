//! Watches for an interrupt that KVM holds but does not deliver.
//!
//! On a host that is itself a VM, a guest in early boot sometimes stops for
//! good: the timer interrupt waits in the PIC, unmasked, and the vCPU is
//! ready for it, but KVM does not look at it again. `HLT` then returns at
//! once, inside the kernel, so `KVM_RUN` never returns and the vCPU uses a
//! full CPU. 2 to 8% of native boots ended this way under nested KVM on AMD.
//!
//! `KVM_SET_VCPU_EVENTS` makes KVM look again. Writing back the events that
//! were just read changes nothing else, so a needless nudge is harmless.

use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use kvm_bindings::{kvm_irqchip, KVM_IRQCHIP_PIC_MASTER};
use kvm_ioctls::{Kvm, VcpuFd, VmFd};

use super::VmError;

const PERIOD: Duration = Duration::from_millis(100);

/// The PIC inputs that wait for delivery with nothing in their way.
fn deliverable(requested: u8, masked: u8, in_service: u8) -> u8 {
    if in_service == 0 {
        requested & !masked
    } else {
        0
    }
}

fn waiting(vm: &VmFd) -> u8 {
    let mut chip = kvm_irqchip {
        chip_id: KVM_IRQCHIP_PIC_MASTER,
        ..Default::default()
    };
    if vm.get_irqchip(&mut chip).is_err() {
        return 0;
    }
    // SAFETY: KVM filled in the PIC state, which `chip_id` selects.
    let pic = unsafe { chip.chip.pic };
    deliverable(pic.irr, pic.imr, pic.isr)
}

/// Make KVM look at pending interrupts again. Runs on the vCPU's thread.
pub(super) fn nudge(vcpu: &VcpuFd) {
    let done = vcpu
        .get_vcpu_events()
        .and_then(|e| vcpu.set_vcpu_events(&e));
    if let Err(e) = done {
        log::warn!("could not make KVM look at pending interrupts: {e}");
    }
}

pub(super) struct IrqGuard {
    pub running: Arc<AtomicBool>,
    pub paused: Arc<AtomicBool>,
    /// Tells vCPU 0, the only one the PIC interrupts, to call [`nudge`].
    pub nudge: Arc<AtomicBool>,
    pub vcpu0: Arc<AtomicU64>,
}

impl IrqGuard {
    pub fn start(self, kvm: &Kvm, vm: &VmFd) -> Result<thread::JoinHandle<()>, VmError> {
        // SAFETY: the caller's `VmFd` keeps the descriptor open for this call.
        let fd = unsafe { BorrowedFd::borrow_raw(vm.as_raw_fd()) }
            .try_clone_to_owned()
            .map_err(VmError::Pipe)?;
        // SAFETY: a VM descriptor whose ownership moves into the new `VmFd`.
        let vm = unsafe { kvm.create_vmfd_from_rawfd(fd.into_raw_fd()) }
            .map_err(VmError::CreateIrqChip)?;
        thread::Builder::new()
            .name("irq-guard".into())
            .spawn(move || self.watch(&vm))
            .map_err(VmError::SpawnVcpuThread)
    }

    fn watch(&self, vm: &VmFd) {
        let (mut before, mut logged) = (0, false);
        while self.running.load(Ordering::SeqCst) {
            thread::park_timeout(PERIOD);
            if self.paused.load(Ordering::SeqCst) {
                before = 0;
                continue;
            }
            let now = waiting(vm);
            if now & before != 0 {
                if !logged {
                    log::info!("interrupts {now:#04x} wait undelivered; nudging KVM");
                    logged = true;
                }
                self.wake_vcpu0();
            }
            before = now;
        }
    }

    fn wake_vcpu0(&self) {
        let tid = self.vcpu0.load(Ordering::SeqCst);
        if tid == 0 {
            return;
        }
        self.nudge.store(true, Ordering::SeqCst);
        // SAFETY: names a thread of this process by its kernel id. If the
        // thread is gone the call fails, and that is fine.
        unsafe {
            libc::syscall(
                libc::SYS_tgkill,
                libc::getpid(),
                tid as libc::pid_t,
                super::vcpu_stop_signal(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::deliverable;

    #[test]
    fn only_an_unmasked_interrupt_with_none_in_service_counts() {
        // As read from a guest that had stopped: timer and IRQ 6 waiting.
        assert_eq!(deliverable(0x41, 0xba, 0), 0x41);
        assert_eq!(deliverable(0x41, 0xff, 0), 0);
        assert_eq!(deliverable(0x41, 0xba, 0x01), 0);
        assert_eq!(deliverable(0, 0, 0), 0);
    }
}
