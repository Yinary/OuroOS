//! riscv64 信号帧：建帧投递（build_deliver）与 rt_sigreturn 恢复（restore）。
//! 布局依据：Linux arch/riscv/kernel/signal.c 与 include/uapi/asm-generic/ucontext.h。
//! 契约见 docs/ostd-contracts.md §4.5。
#![deny(unsafe_code)]

use polyhal_trap::trapframe::{TrapFrame, TrapFrameArgs};

use crate::mm::{address_space::UserAddressSpace, user_access};
use crate::syscall::signal::{SA_NODEFER, SA_ONSTACK};
use crate::task::signal::{
    AltStack, SigInfoSlot, SignalDisposition, SignalSet, SignalSetExt, SIGKILL, SIGSTOP,
};

use super::{fill_siginfo, frame_addr, FrameError, RestoredStack};

/// ucontext 起点（siginfo 之后）：uc_flags/uc_link 在此连续 16 字节。
const OFF_UCONTEXT: usize = 128;
/// uc_stack（stack_t：ss_sp/ss_flags/ss_size）偏移：uc_flags/uc_link 之后。
const OFF_UC_STACK: usize = 144;
/// uc_sigmask 偏移：ucontext 在帧内 +128，sigset_t 字段在其内 +40。
const OFF_UC_SIGMASK: usize = 168;
/// uc_mcontext（sigcontext）偏移。
const OFF_UC_MCONTEXT: usize = 304;
/// sc_fpregs / sc_extdesc 联合体偏移。
const OFF_SC_UNION: usize = 560;
/// sc_extdesc.reserved 偏移（联合体内 __padding[129] 之后，恒零字段）。
const OFF_SC_RSVD: usize = 1076;
/// sc_extdesc.hdr（ctx_hdr {magic, size}）偏移：扩展链终点校验位。
const OFF_SC_HDR: usize = 1080;
/// 帧内嵌 sigreturn stub 偏移。
const OFF_STUB: usize = 1088;
/// 帧占用量：uc_mcontext 结束于 +1088，stub 再占 8 字节，总计 1096。
const FRAME_SIZE: usize = 1096;

/// 帧内嵌 sigreturn stub：`li a7,139; ecall`。
const SIGRETURN_STUB: [u32; 2] = [0x08b0_0893, 0x0000_0073];

/// 写用户内存，失败折叠为 [`FrameError::Access`]。
fn write(space: &UserAddressSpace, vaddr: usize, src: &[u8]) -> Result<(), FrameError> {
    user_access::copy_to_user(space, vaddr, src).map_err(|_| FrameError::Access)
}

/// 读用户内存，失败折叠为 [`FrameError::Access`]。
fn read(space: &UserAddressSpace, vaddr: usize, dst: &mut [u8]) -> Result<(), FrameError> {
    user_access::copy_from_user(space, vaddr, dst).map_err(|_| FrameError::Access)
}

/// 在用户栈（或备用栈）上构造 rt_sigframe 并改写 `frame` 进入 handler；
/// 写入失败返回 [`FrameError::Access`]。`blocked_now` 为当前屏蔽集合，
/// `save_mask` 写入 uc_sigmask 供 sigreturn 恢复。返回 `(handler 期间屏蔽字, 是否自动解除备用栈)`。
#[allow(clippy::too_many_arguments)] // 建帧需要完整现场、处置与两份掩码。
pub fn build_deliver(
    frame: &mut TrapFrame,
    space: &UserAddressSpace,
    sig: u8,
    slot: &SigInfoSlot,
    d: &SignalDisposition,
    blocked_now: SignalSet,
    save_mask: SignalSet,
    alt: AltStack,
) -> Result<(SignalSet, bool), FrameError> {
    // SA_ONSTACK 且登记了备用栈（且当前不在该备用栈上）时从栈顶落帧，否则从当前用户栈落帧；
    // 再 sp = (sp - framesize) & ~0xF。
    let cur_sp = frame[TrapFrameArgs::SP];
    let use_alt = d.flags & SA_ONSTACK != 0 && alt.enabled && !alt.on_stack(cur_sp);
    let stack_top = if use_alt {
        alt.sp.checked_add(alt.size).ok_or(FrameError::Access)?
    } else {
        cur_sp
    };
    // 帧基址下溢或超出备用栈下界视为用户地址访问失败。
    let base = stack_top
        .checked_sub(FRAME_SIZE)
        .ok_or(FrameError::Access)?
        & !0xF;
    if use_alt && base < alt.sp {
        return Err(FrameError::Access);
    }

    // 在内核栈单块拼装完整 1096 字节 rt_sigframe，仅做 1 次 copy_to_user，避免 8 次重复走页表。
    let (ss_sp, ss_flags, ss_size) = alt.snapshot(cur_sp);
    let mut buf = [0u8; FRAME_SIZE];
    fill_siginfo(&mut buf[0..128], sig, slot);
    // ucontext: uc_flags/uc_link 保持全零；uc_stack 回写投递前的备用栈快照。
    buf[OFF_UC_STACK..OFF_UC_STACK + 8].copy_from_slice(&ss_sp.to_ne_bytes());
    buf[OFF_UC_STACK + 8..OFF_UC_STACK + 12].copy_from_slice(&ss_flags.to_ne_bytes());
    buf[OFF_UC_STACK + 16..OFF_UC_STACK + 24].copy_from_slice(&ss_size.to_ne_bytes());
    // uc_sigmask：存 save_mask，sigreturn 时恢复。
    buf[OFF_UC_SIGMASK..OFF_UC_SIGMASK + 8].copy_from_slice(&save_mask.to_ne_bytes());
    // sc_regs：pc 与 x1..x31，共 256 字节。
    buf[OFF_UC_MCONTEXT..OFF_UC_MCONTEXT + 8]
        .copy_from_slice(&frame[TrapFrameArgs::SEPC].to_ne_bytes());
    for (i, r) in frame.x[1..].iter().enumerate() {
        let off = OFF_UC_MCONTEXT + (i + 1) * 8;
        buf[off..off + 8].copy_from_slice(&r.to_ne_bytes());
    }
    // sc_fpregs：d 态（f[0..32] 位模式 + fcsr 低 32 位）；sc_extdesc 保留与 END 头保持全零。
    for (i, r) in frame.fp.iter().enumerate() {
        let off = OFF_SC_UNION + i * 8;
        buf[off..off + 8].copy_from_slice(&r.to_ne_bytes());
    }
    buf[OFF_SC_UNION + 256..OFF_SC_UNION + 260].copy_from_slice(&(frame.fcsr as u32).to_ne_bytes());
    // 帧内嵌 sigreturn stub，ra 指向它（本内核无 vDSO）。
    buf[OFF_STUB..OFF_STUB + 4].copy_from_slice(&SIGRETURN_STUB[0].to_ne_bytes());
    buf[OFF_STUB + 4..OFF_STUB + 8].copy_from_slice(&SIGRETURN_STUB[1].to_ne_bytes());
    write(space, base, &buf)?;

    // handler 现场寄存器。
    frame[TrapFrameArgs::RA] = frame_addr(base, OFF_STUB)?;
    frame[TrapFrameArgs::SP] = base;
    frame[TrapFrameArgs::ARG0] = sig as usize;
    frame[TrapFrameArgs::ARG1] = base;
    frame[TrapFrameArgs::ARG2] = frame_addr(base, OFF_UCONTEXT)?;
    frame[TrapFrameArgs::SEPC] = d.handler;

    // handler 期间屏蔽：blocked_now | sa_mask，未置 SA_NODEFER 时另加本信号。
    let mut new_blocked = blocked_now | d.mask;
    if d.flags & SA_NODEFER == 0 {
        new_blocked.add(sig);
    }
    Ok((new_blocked, use_alt && alt.autodisarm()))
}

/// rt_sigreturn 本体：从 sp 指向的帧恢复被打断的现场，
/// 返回帧中保存的 `(handler 前 blocked, uc_stack)`；校验失败返回 [`FrameError::BadFrame`]。
pub fn restore(
    frame: &mut TrapFrame,
    space: &UserAddressSpace,
) -> Result<(SignalSet, RestoredStack, Option<i32>), FrameError> {
    let base = frame[TrapFrameArgs::SP];

    // 校验前移：单次 copy_from_user 读出 OFF_UC_STACK..OFF_STUB 全部字段并核验，全部通过才写回现场。
    const READ_LEN: usize = OFF_STUB - OFF_UC_STACK;
    let mut buf = [0u8; READ_LEN];
    read(space, frame_addr(base, OFF_UC_STACK)?, &mut buf)?;

    let restored_stack = RestoredStack {
        sp: usize::from_ne_bytes(buf[0..8].try_into().expect("8 bytes")),
        flags: i32::from_ne_bytes(buf[8..12].try_into().expect("4 bytes")),
        size: usize::from_ne_bytes(buf[16..24].try_into().expect("8 bytes")),
    };

    const REL_SIGMASK: usize = OFF_UC_SIGMASK - OFF_UC_STACK;
    let mut old_blocked = SignalSet::from_ne_bytes(
        buf[REL_SIGMASK..REL_SIGMASK + 8]
            .try_into()
            .expect("8 bytes"),
    );
    old_blocked.del(SIGKILL);
    old_blocked.del(SIGSTOP);

    const REL_RSVD: usize = OFF_SC_RSVD - OFF_UC_STACK;
    if buf[REL_RSVD..REL_RSVD + 4] != [0; 4] {
        return Err(FrameError::BadFrame);
    }
    const REL_HDR: usize = OFF_SC_HDR - OFF_UC_STACK;
    if buf[REL_HDR..REL_HDR + 8] != [0; 8] {
        return Err(FrameError::BadFrame);
    }

    const REL_REGS: usize = OFF_UC_MCONTEXT - OFF_UC_STACK;
    const REL_FP: usize = OFF_SC_UNION - OFF_UC_STACK;
    // 全部校验通过后恢复 pc、x1..x31 与浮点。
    frame[TrapFrameArgs::SEPC] =
        usize::from_ne_bytes(buf[REL_REGS..REL_REGS + 8].try_into().expect("8 bytes"));
    for (i, r) in frame.x[1..].iter_mut().enumerate() {
        let off = REL_REGS + (i + 1) * 8;
        *r = usize::from_ne_bytes(buf[off..off + 8].try_into().expect("8 bytes"));
    }
    for (i, f) in frame.fp.iter_mut().enumerate() {
        let off = REL_FP + i * 8;
        *f = u64::from_ne_bytes(buf[off..off + 8].try_into().expect("8 bytes"));
    }
    frame.fcsr =
        u32::from_ne_bytes(buf[REL_FP + 256..REL_FP + 260].try_into().expect("4 bytes")) as usize;
    Ok((old_blocked, restored_stack, None))
}
