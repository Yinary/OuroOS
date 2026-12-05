//! loongarch64 信号帧：建帧投递（build_deliver）与 rt_sigreturn 恢复（restore）。
//! 布局依据：Linux arch/loongarch/kernel/signal.c 与 uapi asm/{sigcontext,ucontext}.h。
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
/// sc_pc（uc_mcontext 起点）偏移。
const OFF_SC_PC: usize = 304;
/// sc_regs[32] 偏移。
const OFF_SC_REGS: usize = 312;
/// sc_flags 偏移。
const OFF_SC_FLAGS: usize = 568;
/// sc_extcontext 链头偏移（sigcontext 内 16 字节对齐的柔性数组起点）。
const OFF_SC_EXT: usize = 576;
/// FPU 块（sctx_info + fpu_context）长度：16 + 268 后按 16 字节对齐。
const FPU_BLOCK_SIZE: usize = 288;
/// extcontext 链 END 结点偏移。
const OFF_SC_END: usize = 864;
/// 帧内嵌 sigreturn stub 偏移。
const OFF_STUB: usize = 880;
/// 帧占用量：END 结点结束于 +880，stub 再占 8 字节，总计 888。
const FRAME_SIZE: usize = 888;

/// sctx_info 结头 16 字节（magic u32 + size u32 + padding u64）。
const SCTX_INFO_SIZE: usize = 16;
/// fpu_context 有效字段长度（268 字节）。
const FPU_CTX_DATA: usize = 268;
/// FPU 块最小 size（16 + 272）。
const FPU_BLOCK_MIN: usize = SCTX_INFO_SIZE + FPU_CTX_DATA + 4;
/// FPU 块 magic（la-sigcontext.h：FPU_CTX_MAGIC "FPU\x01"）。
const FPU_CTX_MAGIC: u32 = 0x4650_5501;
/// sc_flags 的 SC_USED_FP 位。
const SC_USED_FP: u32 = 1;

/// 帧内嵌 sigreturn stub：`li.w a7,139; syscall 0`。
const SIGRETURN_STUB: [u32; 2] = [0x0382_2c0b, 0x002b_0000];

/// 写用户内存，失败折叠为 [`FrameError::Access`]。
fn write(space: &UserAddressSpace, vaddr: usize, src: &[u8]) -> Result<(), FrameError> {
    user_access::copy_to_user(space, vaddr, src).map_err(|_| FrameError::Access)
}

/// 读用户内存，失败折叠为 [`FrameError::Access`]。
fn read(space: &UserAddressSpace, vaddr: usize, dst: &mut [u8]) -> Result<(), FrameError> {
    user_access::copy_from_user(space, vaddr, dst).map_err(|_| FrameError::Access)
}

/// 在用户栈（或备用栈）上构造 rt_sigframe（含 extcontext 链）并改写
/// `frame` 进入 handler；写入失败返回 [`FrameError::Access`]。
/// `blocked_now` 为当前屏蔽集合，`save_mask` 写入 uc_sigmask 供恢复。
/// 返回 `(handler 期间屏蔽字, 是否自动解除备用栈)`。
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
    // SA_ONSTACK 且登记了备用栈（且当前不在该备用栈上）时从栈顶落帧，否则从当前用户栈落帧。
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

    // 在内核栈单块拼装完整 888 字节 rt_sigframe，仅做 1 次 copy_to_user，避免 8 次重复走页表。
    let (ss_sp, ss_flags, ss_size) = alt.snapshot(cur_sp);
    let mut buf = [0u8; FRAME_SIZE];
    fill_siginfo(&mut buf[0..128], sig, slot);
    // ucontext: uc_flags/uc_link 保持全零；uc_stack 回写投递前的备用栈快照。
    buf[OFF_UC_STACK..OFF_UC_STACK + 8].copy_from_slice(&ss_sp.to_ne_bytes());
    buf[OFF_UC_STACK + 8..OFF_UC_STACK + 12].copy_from_slice(&ss_flags.to_ne_bytes());
    buf[OFF_UC_STACK + 16..OFF_UC_STACK + 24].copy_from_slice(&ss_size.to_ne_bytes());
    // uc_sigmask：存 save_mask，sigreturn 时恢复。
    buf[OFF_UC_SIGMASK..OFF_UC_SIGMASK + 8].copy_from_slice(&save_mask.to_ne_bytes());
    // sigcontext：sc_pc、sc_regs、sc_flags=SC_USED_FP。
    buf[OFF_SC_PC..OFF_SC_PC + 8].copy_from_slice(&frame[TrapFrameArgs::SEPC].to_ne_bytes());
    for (i, r) in frame.regs[1..].iter().enumerate() {
        let off = OFF_SC_REGS + (i + 1) * 8;
        buf[off..off + 8].copy_from_slice(&r.to_ne_bytes());
    }
    buf[OFF_SC_FLAGS..OFF_SC_FLAGS + 4].copy_from_slice(&SC_USED_FP.to_ne_bytes());
    // FPU 块：sctx_info + regs[32] + fcc + fcsr（小端）；END 结点保持全零。
    buf[OFF_SC_EXT..OFF_SC_EXT + 4].copy_from_slice(&FPU_CTX_MAGIC.to_ne_bytes());
    buf[OFF_SC_EXT + 4..OFF_SC_EXT + 8].copy_from_slice(&(FPU_BLOCK_SIZE as u32).to_ne_bytes());
    let fpu_data = OFF_SC_EXT + SCTX_INFO_SIZE;
    for (i, r) in frame.fp.iter().enumerate() {
        let off = fpu_data + i * 8;
        buf[off..off + 8].copy_from_slice(&r.to_ne_bytes());
    }
    let mut fcc = 0u64;
    for (i, b) in frame.fcc.iter().enumerate() {
        fcc |= (*b as u64) << (i * 8);
    }
    buf[fpu_data + 256..fpu_data + 264].copy_from_slice(&fcc.to_ne_bytes());
    buf[fpu_data + 264..fpu_data + 268].copy_from_slice(&frame.fcsr.to_ne_bytes());
    // 进入 handler 时清除 FCSR0 异常 Cause 位，避免旧状态干扰 handler。
    frame.fcsr &= !FPU_CSR_ALL_X;
    // 帧内嵌 sigreturn stub，r1 指向它（本内核无 vDSO）。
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

/// LoongArch FCSR0 Cause 位掩码（bit 24..=28：I/U/O/Z/V）。
const FPU_CSR_ALL_X: u32 = 0x1f00_0000;
/// LoongArch FCSR0 Enable 位掩码（bit 0..=4：I/U/O/Z/V）。
const FPU_CSR_ALL_E: u32 = 0x0000_001f;
const FPU_CSR_INV_X: u32 = 0x1000_0000;
const FPU_CSR_DIV_X: u32 = 0x0800_0000;
const FPU_CSR_OVF_X: u32 = 0x0400_0000;
const FPU_CSR_UDF_X: u32 = 0x0200_0000;
const FPU_CSR_INE_X: u32 = 0x0100_0000;

/// 按 LoongArch FCSR0 挂起异常位映射 SIGFPE 的 `si_code`。
fn fcsr_pending_fpe_code(fcsr: u32) -> Option<i32> {
    let pending = (fcsr & FPU_CSR_ALL_X) & ((fcsr & FPU_CSR_ALL_E) << 24);
    if pending == 0 {
        return None;
    }
    use crate::task::signal::{FPE_FLTDIV, FPE_FLTINV, FPE_FLTOVF, FPE_FLTRES, FPE_FLTUND};
    if pending & FPU_CSR_INV_X != 0 {
        Some(FPE_FLTINV)
    } else if pending & FPU_CSR_DIV_X != 0 {
        Some(FPE_FLTDIV)
    } else if pending & FPU_CSR_OVF_X != 0 {
        Some(FPE_FLTOVF)
    } else if pending & FPU_CSR_UDF_X != 0 {
        Some(FPE_FLTUND)
    } else if pending & FPU_CSR_INE_X != 0 {
        Some(FPE_FLTRES)
    } else {
        None
    }
}

/// rt_sigreturn 本体：从 r3 指向的帧校验并恢复现场，
/// 返回帧中保存的 `(handler 前 blocked, uc_stack, fpe_code)`；校验失败返回 [`FrameError::BadFrame`]。
pub fn restore(
    frame: &mut TrapFrame,
    space: &UserAddressSpace,
) -> Result<(SignalSet, RestoredStack, Option<i32>), FrameError> {
    let base = frame[TrapFrameArgs::SP];

    // 快路径：单次 copy_from_user 读入标准帧 OFF_UC_STACK..OFF_STUB，覆盖标准 FPU+END 链；
    // 若用户构造了超长自定义 extcontext 链，则回退按游标逐块读取。
    const READ_LEN: usize = OFF_STUB - OFF_UC_STACK;
    const REL_SIGMASK: usize = OFF_UC_SIGMASK - OFF_UC_STACK;
    const REL_PC: usize = OFF_SC_PC - OFF_UC_STACK;
    const REL_REGS: usize = OFF_SC_REGS - OFF_UC_STACK;
    const REL_EXT: usize = OFF_SC_EXT - OFF_UC_STACK;
    const REL_END: usize = OFF_SC_END - OFF_UC_STACK;

    let mut fast_buf = [0u8; READ_LEN];
    if read(space, frame_addr(base, OFF_UC_STACK)?, &mut fast_buf).is_ok() {
        let ext_magic =
            u32::from_ne_bytes(fast_buf[REL_EXT..REL_EXT + 4].try_into().expect("4 bytes"));
        let ext_size = u32::from_ne_bytes(
            fast_buf[REL_EXT + 4..REL_EXT + 8]
                .try_into()
                .expect("4 bytes"),
        ) as usize;
        let end_magic =
            u32::from_ne_bytes(fast_buf[REL_END..REL_END + 4].try_into().expect("4 bytes"));
        if ext_magic == FPU_CTX_MAGIC && ext_size == FPU_BLOCK_SIZE && end_magic == 0 {
            let restored_stack = RestoredStack {
                sp: usize::from_ne_bytes(fast_buf[0..8].try_into().expect("8 bytes")),
                flags: i32::from_ne_bytes(fast_buf[8..12].try_into().expect("4 bytes")),
                size: usize::from_ne_bytes(fast_buf[16..24].try_into().expect("8 bytes")),
            };
            let mut old_blocked = SignalSet::from_ne_bytes(
                fast_buf[REL_SIGMASK..REL_SIGMASK + 8]
                    .try_into()
                    .expect("8 bytes"),
            );
            old_blocked.del(SIGKILL);
            old_blocked.del(SIGSTOP);
            frame[TrapFrameArgs::SEPC] =
                usize::from_ne_bytes(fast_buf[REL_PC..REL_PC + 8].try_into().expect("8 bytes"));
            for (i, r) in frame.regs[1..].iter_mut().enumerate() {
                let off = REL_REGS + (i + 1) * 8;
                *r = usize::from_ne_bytes(fast_buf[off..off + 8].try_into().expect("8 bytes"));
            }
            let fpu_off = REL_EXT + SCTX_INFO_SIZE;
            for (i, f) in frame.fp.iter_mut().enumerate() {
                let off = fpu_off + i * 8;
                *f = u64::from_ne_bytes(fast_buf[off..off + 8].try_into().expect("8 bytes"));
            }
            let fcc = u64::from_ne_bytes(
                fast_buf[fpu_off + 256..fpu_off + 264]
                    .try_into()
                    .expect("8 bytes"),
            );
            for (i, b) in frame.fcc.iter_mut().enumerate() {
                *b = ((fcc >> (i * 8)) & 1) as u8;
            }
            let fcsr = u32::from_ne_bytes(
                fast_buf[fpu_off + 264..fpu_off + 268]
                    .try_into()
                    .expect("4 bytes"),
            );
            frame.fcsr = fcsr;
            return Ok((old_blocked, restored_stack, fcsr_pending_fpe_code(fcsr)));
        }
    }

    // 校验前移（回退路径，兼容非标准 extcontext 链或紧贴页尾的极小帧）：整段读出并核验。
    let mut uc_stack = [0u8; 24];
    read(space, frame_addr(base, OFF_UC_STACK)?, &mut uc_stack)?;
    let restored_stack = RestoredStack {
        sp: usize::from_ne_bytes(uc_stack[0..8].try_into().expect("8 bytes")),
        flags: i32::from_ne_bytes(uc_stack[8..12].try_into().expect("4 bytes")),
        size: usize::from_ne_bytes(uc_stack[16..24].try_into().expect("8 bytes")),
    };

    let mut sigmask = [0u8; 8];
    read(space, frame_addr(base, OFF_UC_SIGMASK)?, &mut sigmask)?;
    let mut old_blocked = SignalSet::from_ne_bytes(sigmask);
    old_blocked.del(SIGKILL);
    old_blocked.del(SIGSTOP);

    // sc_flags 仅核验可读性，浮点恒恢复。
    let mut flags = [0u8; 4];
    read(space, frame_addr(base, OFF_SC_FLAGS)?, &mut flags)?;

    // parse_extcontext：必须走到 END；只认 FPU 块，其余 magic 为 badframe。
    // 步数上限 8。
    let mut fpu_base = None;
    let mut cursor = frame_addr(base, OFF_SC_EXT)?;
    let mut saw_end = false;
    for _ in 0..8 {
        let mut hdr = [0u8; SCTX_INFO_SIZE];
        read(space, cursor, &mut hdr)?;
        let magic = u32::from_ne_bytes(hdr[..4].try_into().expect("4 bytes"));
        let size = u32::from_ne_bytes(hdr[4..8].try_into().expect("4 bytes")) as usize;
        match magic {
            0 => {
                // END：不校验 size。
                saw_end = true;
                break;
            }
            m if m == FPU_CTX_MAGIC => {
                if size < FPU_BLOCK_MIN {
                    return Err(FrameError::BadFrame);
                }
                fpu_base = Some(frame_addr(cursor, SCTX_INFO_SIZE)?);
            }
            _ => return Err(FrameError::BadFrame),
        }
        cursor = frame_addr(cursor, size)?;
    }
    // 未遇 END 即链未终止，按坏帧处理。
    if !saw_end {
        return Err(FrameError::BadFrame);
    }

    let mut sc_pc = [0u8; 8];
    read(space, frame_addr(base, OFF_SC_PC)?, &mut sc_pc)?;
    let mut regs = [0u8; 256];
    read(space, frame_addr(base, OFF_SC_REGS)?, &mut regs)?;
    let mut fpu = None;
    if let Some(addr) = fpu_base {
        let mut data = [0u8; FPU_CTX_DATA];
        read(space, addr, &mut data)?;
        fpu = Some(data);
    }

    // 全部校验通过后恢复 sc_pc、sc_regs 与 FPU 现场。
    frame[TrapFrameArgs::SEPC] = usize::from_ne_bytes(sc_pc);
    for (i, r) in frame.regs[1..].iter_mut().enumerate() {
        *r = usize::from_ne_bytes(regs[(i + 1) * 8..(i + 2) * 8].try_into().expect("8 bytes"));
    }
    let mut fpe_code = None;
    if let Some(fpu) = fpu {
        for (i, f) in frame.fp.iter_mut().enumerate() {
            *f = u64::from_ne_bytes(fpu[i * 8..i * 8 + 8].try_into().expect("8 bytes"));
        }
        let fcc = u64::from_ne_bytes(fpu[256..264].try_into().expect("8 bytes"));
        for (i, b) in frame.fcc.iter_mut().enumerate() {
            *b = (fcc >> (i * 8)) as u8;
        }
        let restored_fcsr = u32::from_ne_bytes(fpu[264..268].try_into().expect("4 bytes"));
        fpe_code = fcsr_pending_fpe_code(restored_fcsr);
        frame.fcsr = restored_fcsr & !FPU_CSR_ALL_X;
    }
    Ok((old_blocked, restored_stack, fpe_code))
}
