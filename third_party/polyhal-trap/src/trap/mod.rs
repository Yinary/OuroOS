//! Define and initialize the trap handler.
//!
//! 参考来源：PolyHAL https://github.com/Byte-OS/polyhal polyhal-trap 0.4.0（MIT）。
//! 修改说明：OuroOS vendor 补丁，清单见本目录 README.md。
//!
//!

use core::sync::atomic::{AtomicUsize, Ordering};

use super::trapframe::TrapFrame;
use polyhal::{ctor::CtorType, irq::IRQVector, ph_ctor};

polyhal_macro::define_arch_mods!();

/// 单核惰性用户浮点所有权表：记录当前硬件浮点寄存器归属的线程 TID 与其常驻内核栈上的
/// `TrapFrame` 指针。内核路径不使用浮点指令，跨任务切换无需保存/恢复 32 个浮点寄存器；
/// 仅当新任务实际执行浮点指令触发禁用异常时才按需把旧属主写回并加载新属主现场。
static FP_OWNER_PID: AtomicUsize = AtomicUsize::new(0);
static FP_OWNER_FRAME: AtomicUsize = AtomicUsize::new(0);

/// 返回用户态前按当前硬件浮点归属开启或关闭用户浮点访问权限。
#[inline]
pub fn prepare_user_fp(pid: usize, frame: &mut TrapFrame) {
    let owned = pid != 0 && FP_OWNER_PID.load(Ordering::Relaxed) == pid;
    set_user_fp_enabled(frame, owned);
}

/// 用户态触发浮点禁用（LA64 FPD）或禁用态非法指令（RV64 FS=Off）时按需切换硬件浮点所有权。
/// 若当前任务尚未拥有硬件浮点，则把原属主现场写回其内核栈 `TrapFrame`、载入本任务现场、
/// 使能用户浮点并返回 `true`（调用方直接重执触发指令）；若已拥有则返回 `false`（真正的 SIGILL）。
pub fn fault_enable_user_fp(pid: usize, frame: &mut TrapFrame) -> bool {
    if pid == 0 {
        return false;
    }
    let prev_pid = FP_OWNER_PID.load(Ordering::Relaxed);
    if prev_pid == pid {
        return false;
    }
    let prev_ptr = FP_OWNER_FRAME.load(Ordering::Relaxed);
    if prev_pid != 0 && prev_ptr != 0 {
        // SAFETY: 单核运行且退出/回收路径必先调用 `release_user_fp` 清零指针，
        // 存活任务的 `TrapFrame` 位于全页表共享的内核栈窗口内且地址稳定。
        unsafe { save_user_fp(&mut *(prev_ptr as *mut TrapFrame)) };
    }
    load_user_fp(frame);
    FP_OWNER_PID.store(pid, Ordering::Relaxed);
    FP_OWNER_FRAME.store(frame as *mut TrapFrame as usize, Ordering::Relaxed);
    set_user_fp_enabled(frame, true);
    true
}

/// 在信号建帧前把当前硬件浮点同步回任务 `TrapFrame`（仅当本任务为当前属主时才读写硬件）。
#[inline]
pub fn sync_user_fp(pid: usize, frame: &mut TrapFrame) {
    if pid != 0 && FP_OWNER_PID.load(Ordering::Relaxed) == pid {
        save_user_fp(frame);
    }
}

/// `fork`/`clone` 复制子进程 `TrapFrame` 后，若父进程正持有硬件浮点则把最新硬件值同步给子帧。
#[inline]
pub fn sync_user_fp_to_child(pid: usize, child_frame: &mut TrapFrame) {
    if pid != 0 && FP_OWNER_PID.load(Ordering::Relaxed) == pid {
        save_user_fp(child_frame);
    }
}

/// 放弃指定任务的硬件浮点所有权（`execve`、`rt_sigreturn`、信号清理或任务退出/回收时调用），
/// 使 `FP_OWNER_FRAME` 绝不悬垂且后续仅在实际使用浮点时才按需加载。
#[inline]
pub fn release_user_fp(pid: usize) {
    if pid != 0 && FP_OWNER_PID.load(Ordering::Relaxed) == pid {
        FP_OWNER_PID.store(0, Ordering::Relaxed);
        FP_OWNER_FRAME.store(0, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy)]
pub enum TrapType {
    Breakpoint,
    SysCall,
    Timer,
    /// 事件已在 HAL 内部消化（如 la 非对齐模拟成功），恢复执行，非异常。
    Absorbed,
    /// loongarch64 用户非对齐访问，由 OS 经用户地址空间安全模拟。
    AddressNotAligned(usize),
    /// 未分类异常（loongarch64 为 ecode<<16|esubcode）：用户态→终止任务，内核态→内核 bug。
    Unhandled(usize),
    Unknown,
    SupervisorExternal,
    StorePageFault(usize),
    LoadPageFault(usize),
    InstructionPageFault(usize),
    IllegalInstruction(usize),
    /// 用户态浮点指令禁用异常（loongarch64 FPD），供惰性 FPU 按需切换属主。
    FpDisabled,
    Irq(IRQVector),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeReason {
    NoReason,
    IRQ,
    Timer,
    SysCall,
}

// TODO: Add more trap types as needed
impl From<TrapType> for EscapeReason {
    fn from(value: TrapType) -> Self {
        match value {
            TrapType::SysCall => EscapeReason::SysCall,
            TrapType::Timer => EscapeReason::Timer,
            TrapType::Irq(_) => EscapeReason::IRQ,
            _ => EscapeReason::NoReason,
        }
    }
}

extern "Rust" {
    pub(crate) fn _interrupt_for_arch(ctx: &mut TrapFrame, trap_type: TrapType, token: usize);
}

ph_ctor!(TRAP_INIT, CtorType::Cpu, init);
