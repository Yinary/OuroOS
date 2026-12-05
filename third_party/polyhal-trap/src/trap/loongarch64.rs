//! 参考来源：PolyHAL https://github.com/Byte-OS/polyhal polyhal-trap 0.4.0（MIT）。
//! 修改说明：OuroOS vendor 补丁，见本目录 README.md。
#[macro_use]
mod macros;

use super::TrapType;
use crate::trapframe::TrapFrame;
use core::arch::naked_asm;
use loongArch64::register::estat::{self, Exception, Trap};
use loongArch64::register::{
    badv, ecfg, eentry, euen, prmd, pwch, pwcl, stlbps, ticlr, tlbidx, tlbrehi, tlbrentry,
};
use polyhal::irq::{IRQVector, TIMER_IRQ};

#[naked]
pub unsafe extern "C" fn user_vec() {
    naked_asm!(
        includes_trap_macros!(),
        "
            csrrd   $sp,  KSAVE_CTX
            SAVE_REGS

            csrrd   $sp,  KSAVE_KSP
            ld.d    $ra,  $sp, 0*8
            ld.d    $tp,  $sp, 1*8
            ld.d    $r21, $sp, 2*8
            ld.d    $s9,  $sp, 3*8
            ld.d    $s0,  $sp, 4*8
            ld.d    $s1,  $sp, 5*8
            ld.d    $s2,  $sp, 6*8
            ld.d    $s3,  $sp, 7*8
            ld.d    $s4,  $sp, 8*8
            ld.d    $s5,  $sp, 9*8
            ld.d    $s6,  $sp, 10*8
            ld.d    $s7,  $sp, 11*8
            ld.d    $s8,  $sp, 12*8
            addi.d  $sp,  $sp, 14*8
            ret

        ",
    );
}

#[naked]
#[no_mangle]
extern "C" fn user_restore(context: *mut TrapFrame) {
    // SAFETY: 仅由关中断的 run_user_task 调用，context 指向存活的用户现场，
    // 当前内核栈可容纳固定续体与 FP 现场。
    unsafe {
        naked_asm!(
            includes_trap_macros!(),
            r"
                addi.d  $sp,  $sp, -14*8
                st.d    $ra,  $sp, 0*8
                st.d    $tp,  $sp, 1*8
                st.d    $r21, $sp, 2*8
                st.d    $s9,  $sp, 3*8
                st.d    $s0,  $sp, 4*8
                st.d    $s1,  $sp, 5*8
                st.d    $s2,  $sp, 6*8
                st.d    $s3,  $sp, 7*8
                st.d    $s4,  $sp, 8*8
                st.d    $s5,  $sp, 9*8
                st.d    $s6,  $sp, 10*8
                st.d    $s7,  $sp, 11*8
                st.d    $s8,  $sp, 12*8

                csrwr    $sp, KSAVE_KSP   // SAVE kernel_sp to SAVEn(0)
                move     $sp, $a0         // TIPS: csrwr will write the old value to rd
                csrwr    $a0, KSAVE_CTX   // SAVE user context addr to SAVEn(1)

                LOAD_REGS

                ertn
            ",
        )
    }
}

#[allow(dead_code)]
#[inline(always)]
pub fn enable_irq() {
    // crmd::set_ie(true);
    prmd::set_pie(true);
}

#[inline(always)]
pub fn disable_irq() {
    // crmd::set_ie(false);
    prmd::set_pie(false);
}

/// 设置 LoongArch 硬件基础浮点使能位 `EUEN.FPE`（惰性 FPU）。
#[inline]
pub(crate) fn set_user_fp_enabled(_cx: &mut TrapFrame, enabled: bool) {
    euen::set_fpe(enabled);
}

/// 将当前硬件浮点寄存器、`fcc0..7` 与 `fcsr0` 同步保存到 `TrapFrame`（惰性切换/fork/信号建帧前调用）。
pub fn save_user_fp(cx: &mut TrapFrame) {
    euen::set_fpe(true);
    // SAFETY: 已显式开启 EUEN.FPE；cx 指向有效 TrapFrame（fp@272, fcc@528, fcsr@536）。
    unsafe { save_user_fp_raw(cx as *mut TrapFrame) }
}

/// 将 `TrapFrame` 中的浮点寄存器、`fcc0..7` 与 `fcsr0` 载入硬件（惰性切换按需加载）。
pub fn load_user_fp(cx: &TrapFrame) {
    euen::set_fpe(true);
    // SAFETY: 已显式开启 EUEN.FPE；cx 指向有效 TrapFrame（fp@272, fcc@528, fcsr@536）。
    unsafe { load_user_fp_raw(cx as *const TrapFrame) }
}

#[naked]
unsafe extern "C" fn save_user_fp_raw(_cx: *mut TrapFrame) {
    naked_asm!(
        r#"
            fst.d $f0,  $a0, 272
            fst.d $f1,  $a0, 280
            fst.d $f2,  $a0, 288
            fst.d $f3,  $a0, 296
            fst.d $f4,  $a0, 304
            fst.d $f5,  $a0, 312
            fst.d $f6,  $a0, 320
            fst.d $f7,  $a0, 328
            fst.d $f8,  $a0, 336
            fst.d $f9,  $a0, 344
            fst.d $f10, $a0, 352
            fst.d $f11, $a0, 360
            fst.d $f12, $a0, 368
            fst.d $f13, $a0, 376
            fst.d $f14, $a0, 384
            fst.d $f15, $a0, 392
            fst.d $f16, $a0, 400
            fst.d $f17, $a0, 408
            fst.d $f18, $a0, 416
            fst.d $f19, $a0, 424
            fst.d $f20, $a0, 432
            fst.d $f21, $a0, 440
            fst.d $f22, $a0, 448
            fst.d $f23, $a0, 456
            fst.d $f24, $a0, 464
            fst.d $f25, $a0, 472
            fst.d $f26, $a0, 480
            fst.d $f27, $a0, 488
            fst.d $f28, $a0, 496
            fst.d $f29, $a0, 504
            fst.d $f30, $a0, 512
            fst.d $f31, $a0, 520
            movcf2gr $t0, $fcc0
            st.b $t0, $a0, 528
            movcf2gr $t0, $fcc1
            st.b $t0, $a0, 529
            movcf2gr $t0, $fcc2
            st.b $t0, $a0, 530
            movcf2gr $t0, $fcc3
            st.b $t0, $a0, 531
            movcf2gr $t0, $fcc4
            st.b $t0, $a0, 532
            movcf2gr $t0, $fcc5
            st.b $t0, $a0, 533
            movcf2gr $t0, $fcc6
            st.b $t0, $a0, 534
            movcf2gr $t0, $fcc7
            st.b $t0, $a0, 535
            movfcsr2gr $t0, $fcsr0
            st.w $t0, $a0, 536
            jr $ra
        "#
    );
}

#[naked]
unsafe extern "C" fn load_user_fp_raw(_cx: *const TrapFrame) {
    naked_asm!(
        r#"
            ld.w $t0, $a0, 536
            movgr2fcsr $fcsr0, $t0
            ld.bu $t0, $a0, 528
            movgr2cf $fcc0, $t0
            ld.bu $t0, $a0, 529
            movgr2cf $fcc1, $t0
            ld.bu $t0, $a0, 530
            movgr2cf $fcc2, $t0
            ld.bu $t0, $a0, 531
            movgr2cf $fcc3, $t0
            ld.bu $t0, $a0, 532
            movgr2cf $fcc4, $t0
            ld.bu $t0, $a0, 533
            movgr2cf $fcc5, $t0
            ld.bu $t0, $a0, 534
            movgr2cf $fcc6, $t0
            ld.bu $t0, $a0, 535
            movgr2cf $fcc7, $t0
            fld.d $f0,  $a0, 272
            fld.d $f1,  $a0, 280
            fld.d $f2,  $a0, 288
            fld.d $f3,  $a0, 296
            fld.d $f4,  $a0, 304
            fld.d $f5,  $a0, 312
            fld.d $f6,  $a0, 320
            fld.d $f7,  $a0, 328
            fld.d $f8,  $a0, 336
            fld.d $f9,  $a0, 344
            fld.d $f10, $a0, 352
            fld.d $f11, $a0, 360
            fld.d $f12, $a0, 368
            fld.d $f13, $a0, 376
            fld.d $f14, $a0, 384
            fld.d $f15, $a0, 392
            fld.d $f16, $a0, 400
            fld.d $f17, $a0, 408
            fld.d $f18, $a0, 416
            fld.d $f19, $a0, 424
            fld.d $f20, $a0, 432
            fld.d $f21, $a0, 440
            fld.d $f22, $a0, 448
            fld.d $f23, $a0, 456
            fld.d $f24, $a0, 464
            fld.d $f25, $a0, 472
            fld.d $f26, $a0, 480
            fld.d $f27, $a0, 488
            fld.d $f28, $a0, 496
            fld.d $f29, $a0, 504
            fld.d $f30, $a0, 512
            fld.d $f31, $a0, 520
            jr $ra
        "#
    );
}

/// 进用户态至下一陷阱，返回完整 TrapType（OuroOS 补丁 #5）。
pub fn run_user_task(cx: &mut TrapFrame) -> TrapType {
    assert!(
        !polyhal::irq::IRQ::int_enabled(),
        "run_user_task requires IRQ off"
    );
    cx.prepare_user_return();
    user_restore(cx);
    loongarch64_trap_handler(cx)
}

#[naked]
pub unsafe extern "C" fn trap_vector_base() {
    naked_asm!(
        includes_trap_macros!(),
        "
            .balign 4096
            // Check whether it was from user privilege.
            csrwr   $sp, KSAVE_USP
            csrrd   $sp, 0x1
            andi    $sp, $sp, 0x3
            bnez    $sp, {user_vec} 
        
            csrrd   $sp, KSAVE_USP
            addi.d  $sp, $sp, -{trapframe_size} // allocate space
        
            // save the registers.

            SAVE_REGS
        
            move    $a0, $sp
            bl      {trap_handler}
        
            // Load registers from sp, include new sp
            LOAD_REGS
            ertn
        ",
        trapframe_size = const crate::trapframe::TRAPFRAME_SIZE,
        user_vec = sym user_vec,
        trap_handler = sym loongarch64_trap_handler,
    );
}

#[naked]
pub unsafe extern "C" fn tlb_fill() {
    naked_asm!(
        "
        .balign 4096
            csrwr   $t0, LA_CSR_TLBRSAVE
            csrrd   $t0, LA_CSR_PGD
            lddir   $t0, $t0, 3
            lddir   $t0, $t0, 1
            ldpte   $t0, 0
            ldpte   $t0, 1
            tlbfill
            csrrd   $t0, LA_CSR_TLBRSAVE
            ertn
        ",
    );
}

pub const PS_4K: usize = 0x0c;
pub const _PS_16K: usize = 0x0e;
pub const _PS_2M: usize = 0x15;
pub const _PS_1G: usize = 0x1e;

pub const PAGE_SIZE_SHIFT: usize = 12;

pub fn tlb_init(tlbrentry: usize) {
    // // setup PWCTL
    // unsafe {
    // asm!(
    //     "li.d     $r21,  0x4d52c",     // (9 << 15) | (21 << 10) | (9 << 5) | 12
    //     "csrwr    $r21,  0x1c",        // LOONGARCH_CSR_PWCTL0
    //     "li.d     $r21,  0x25e",       // (9 << 6)  | 30
    //     "csrwr    $r21,  0x1d",         //LOONGARCH_CSR_PWCTL1
    //     )
    // }

    tlbidx::set_ps(PS_4K);
    stlbps::set_ps(PS_4K);
    tlbrehi::set_ps(PS_4K);

    // set hardware
    pwcl::set_pte_width(8); // 64-bits
    pwcl::set_ptbase(PAGE_SIZE_SHIFT);
    pwcl::set_ptwidth(PAGE_SIZE_SHIFT - 3);

    pwcl::set_dir1_base(PAGE_SIZE_SHIFT + PAGE_SIZE_SHIFT - 3);
    pwcl::set_dir1_width(PAGE_SIZE_SHIFT - 3);

    pwch::set_dir3_base(PAGE_SIZE_SHIFT + PAGE_SIZE_SHIFT - 3 + PAGE_SIZE_SHIFT - 3);
    pwch::set_dir3_width(PAGE_SIZE_SHIFT - 3);

    tlbrentry::set_tlbrentry(tlbrentry & 0xFFFF_FFFF_FFFF);
    // pgdl::set_base(kernel_pgd_base);
    // pgdh::set_base(kernel_pgd_base);
}

#[inline]
pub fn init() {
    // OuroOS 补丁：内核与用户均允许基础浮点指令。
    euen::set_fpe(true);
    tlb_init(tlb_fill as usize);
    ecfg::set_vs(0);
    eentry::set_eentry(trap_vector_base as usize);
}

fn loongarch64_trap_handler(tf: &mut TrapFrame) -> TrapType {
    let estat = estat::read();
    let trap_type = if estat.ecode() == 0x0f {
        TrapType::FpDisabled
    } else {
        match estat.cause() {
            Trap::Exception(Exception::Breakpoint) => {
                // OuroOS 补丁：用户信号帧保留断点地址；内核自检从下一条指令继续。
                if !tf.from_user() {
                    tf.era += 4;
                }
                TrapType::Breakpoint
            }
            Trap::Exception(Exception::AddressNotAligned) => {
                TrapType::AddressNotAligned(badv::read().vaddr())
            }
            Trap::Interrupt(_) => {
                let irq_num: usize = estat.is().trailing_zeros() as usize;
                match irq_num {
                    // TIMER_IRQ
                    TIMER_IRQ => {
                        ticlr::clear_timer_interrupt();
                        TrapType::Timer
                    }
                    _ => TrapType::Irq(IRQVector::new(irq_num)),
                }
            }
            Trap::Exception(Exception::Syscall) => TrapType::SysCall,
            Trap::Exception(Exception::StorePageFault)
            | Trap::Exception(Exception::PageModifyFault) => {
                TrapType::StorePageFault(badv::read().vaddr())
            }
            Trap::Exception(Exception::PageNonExecutableFault)
            | Trap::Exception(Exception::FetchPageFault) => {
                TrapType::InstructionPageFault(badv::read().vaddr())
            }
            // Load Fault
            Trap::Exception(Exception::LoadPageFault)
            | Trap::Exception(Exception::PageNonReadableFault) => {
                TrapType::LoadPageFault(badv::read().vaddr())
            }
            // OuroOS 补丁：机器错误/未分类不再 panic，改报 Unhandled。
            Trap::MachineError(_) | Trap::Unknown => {
                TrapType::Unhandled((estat.ecode() << 16) | estat.esubcode())
            }
            _ => {
                // OuroOS 补丁（#7）：未分类异常交由 OS 回调决策。
                log::error!(
                    "unclassified trap {:?} @ {:#x} BADV: {:#x}",
                    estat.cause(),
                    tf.era,
                    badv::read().vaddr()
                );
                TrapType::Unhandled((estat.ecode() << 16) | estat.esubcode())
            }
        }
    };
    // info!("return to addr: {:#x}", tf.era);
    // SAFETY: tf 是当前陷阱保存的有效 TrapFrame，回调同步使用。
    unsafe { super::_interrupt_for_arch(tf, trap_type, 0) };
    trap_type
}
