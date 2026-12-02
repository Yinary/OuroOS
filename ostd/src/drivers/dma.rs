//! 连续 DMA 页的所有权、计数和缓存一致平台上的设备内存屏障。
use super::{mmio_address, Error};
use crate::mm::{frame, kstack};
use core::{
    ptr::NonNull,
    sync::atomic::{AtomicUsize, Ordering},
};
use polyhal::{consts::VIRT_ADDR_START, pagetable::PAGE_SIZE, PhysAddr};
use virtio_drivers::{BufferDirection, Hal};

static PAGES: AtomicUsize = AtomicUsize::new(0);
/// 当前由队列或中转缓冲区持有的物理页总数。
pub fn dma_pages() -> usize {
    PAGES.load(Ordering::Relaxed)
}
pub(super) struct DmaPages {
    pa: usize,
    pages: usize,
}
impl DmaPages {
    pub(super) fn try_alloc(pages: usize) -> Result<Self, Error> {
        let pa = frame::frame_alloc(pages).map_err(|_| Error::NoMemory)?;
        pa.clear_len(pages * PAGE_SIZE);
        PAGES.fetch_add(pages, Ordering::Relaxed);
        Ok(Self {
            pa: pa.raw(),
            pages,
        })
    }
    pub(super) fn bytes(&mut self) -> &mut [u8] {
        // SAFETY: 连续帧归本对象独占，切片借用期间禁止向设备提交重叠请求。
        unsafe {
            core::slice::from_raw_parts_mut(
                (self.pa | VIRT_ADDR_START) as *mut u8,
                self.pages * PAGE_SIZE,
            )
        }
    }
}
impl Drop for DmaPages {
    fn drop(&mut self) {
        for i in 0..self.pages {
            // SAFETY: 队列释放或中转缓冲区析构时设备已结束访问，每个页只归还一次。
            unsafe {
                frame::frame_dealloc(PhysAddr::new(self.pa + i * PAGE_SIZE));
            }
        }
        PAGES.fetch_sub(self.pages, Ordering::Relaxed);
    }
}
fn barrier() {
    // SAFETY: 两个平台均为缓存一致的 virt 设备，屏障只排序设备与 CPU 的访问。
    unsafe {
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("fence iorw, iorw", options(nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("dbar 0", options(nostack));
    }
}
pub(super) struct Dma;
// SAFETY: HAL 将队列所有权转交上游并在 dealloc 时收回；请求只提交已验证连续的内核缓冲区。
unsafe impl Hal for Dma {
    fn dma_alloc(pages: usize, _: BufferDirection) -> (usize, NonNull<u8>) {
        match DmaPages::try_alloc(pages) {
            Ok(mut owned) => {
                let ptr = NonNull::from(&mut owned.bytes()[0]);
                let pa = owned.pa;
                core::mem::forget(owned);
                (pa, ptr)
            }
            Err(_) => {
                log::warn!("virtio: DMA allocation failed for {pages} pages");
                // 上游 Dma::new 首先检查物理地址 0，返回 DmaError。
                (0, NonNull::dangling())
            }
        }
    }
    unsafe fn dma_dealloc(pa: usize, va: NonNull<u8>, pages: usize) -> i32 {
        if pa == 0
            || pa % PAGE_SIZE != 0
            || pages == 0
            || va.as_ptr() as usize != (pa | VIRT_ADDR_START)
            || pages
                .checked_mul(PAGE_SIZE)
                .and_then(|n| pa.checked_add(n))
                .is_none()
        {
            return -1;
        }
        drop(DmaPages { pa, pages });
        0
    }
    unsafe fn mmio_phys_to_virt(pa: usize, _: usize) -> NonNull<u8> {
        // SAFETY: 总线只传入已映射的非零设备地址。
        unsafe { NonNull::new_unchecked(mmio_address(pa) as *mut u8) }
    }
    unsafe fn share(buffer: NonNull<[u8]>, _: BufferDirection) -> usize {
        let va = buffer.as_ptr() as *mut u8 as usize;
        let pa =
            kstack::contiguous_dma(va, buffer.len()).expect("driver submitted non-contiguous DMA");
        barrier();
        pa
    }
    unsafe fn unshare(_: usize, _: NonNull<[u8]>, _: BufferDirection) {
        barrier();
    }
}
#[cfg(debug_assertions)]
pub(super) fn self_test(timer_events: fn() -> u64) {
    let baseline = (frame::stats(), dma_pages());
    {
        let mut owned = DmaPages::try_alloc(2).unwrap();
        assert!(owned.bytes().iter().all(|&v| v == 0));
        owned.bytes()[PAGE_SIZE] = 7;
        assert_eq!(owned.bytes()[PAGE_SIZE], 7);
        assert_eq!(dma_pages(), baseline.1 + 2);
    }
    frame::set_test_budget(Some(0));
    let failed = DmaPages::try_alloc(1);
    frame::set_test_budget(None);
    assert!(matches!(failed, Err(Error::NoMemory)));
    assert_eq!((frame::stats(), dma_pages()), baseline);
    if super::disk_count() > 0 {
        let mut expected = [0; 512];
        super::read(0, 0, &mut expected).unwrap();
        kstack::with_fragmented_test_buffer(|out| {
            assert!(kstack::contiguous_dma(out.as_ptr() as usize, out.len()).is_none());
            frame::set_test_budget(Some(0));
            let result = super::read(0, 0, out);
            frame::set_test_budget(None);
            result.unwrap();
            assert_eq!(out, expected);
        });
        assert_eq!((frame::stats(), dma_pages()), baseline);
        log::info!("dma: fragmented sector read passed");
        for id in 0..super::disk_count() {
            super::read(id, 0, &mut expected).unwrap();
            let enabled = polyhal::irq::IRQ::int_enabled();
            polyhal::irq::IRQ::int_enable();
            let start = timer_events();
            while super::irq_count(id) == 0 && timer_events() - start < 3 {
                core::hint::spin_loop();
            }
            if !enabled {
                polyhal::irq::IRQ::int_disable();
            }
            assert!(super::irq_count(id) > 0, "missing block IRQ");
            log::info!("virtio: disk {id} irq completions {}", super::irq_count(id));
        }
    }
    log::info!(
        "dma: ownership and OOM rollback passed, pages={}",
        dma_pages()
    );
}
