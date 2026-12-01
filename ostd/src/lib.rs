//! 内核最小可信底座（OSTD）：集中承载架构抽象、物理内存/页表原语、同步原语与块/RTC 驱动。
//! 完整安全契约与不变量见 docs/ostd-contracts.md。
#![no_std]
#![feature(allocator_api)]
#![feature(naked_functions)]

extern crate alloc;

pub mod allocator;
pub mod drivers;
pub mod hal;
pub mod mm;
pub mod sync;
