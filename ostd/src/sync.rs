//! DebugMutex 的持锁深度、调度切换检查与 lock_debug 运行时锁序环检测（Lockdep）。
//! 模型与锁序见 docs/ostd-contracts.md §5。

#![forbid(unsafe_code)]

use core::{
    cell::Cell,
    fmt,
    ops::{Deref, DerefMut},
};

#[cfg(feature = "lock_debug")]
use core::panic::Location;

use spin::mutex::{Mutex, MutexGuard};

/// 持有者 id：任务时代由调度器在切入时更新（当前任务 pid，无任务为 0）。
#[cfg(feature = "lock_debug")]
#[polyhal::percpu]
static HOLDER_ID: Cell<usize> = Cell::new(0);

/// 当前核持锁深度；调度切换入口必须为 0。
#[polyhal::percpu]
static HELD_DEPTH: Cell<usize> = Cell::new(0);

/// 最近一次获取的锁名与位置，报告用。
#[cfg(feature = "lock_debug")]
#[polyhal::percpu]
static LAST_ACQUIRE: Cell<(&'static str, &'static Location<'static>)> =
    Cell::new(("none", Location::caller()));

#[cfg(feature = "lock_debug")]
mod lockdep {
    use core::fmt::Write;
    use core::panic::Location;
    use spin::Mutex;

    /// 支持追踪的最大锁类数量（与 `u64` 位图宽度一致，零堆分配）。
    const MAX_LOCK_CLASSES: usize = 64;
    /// 允许的最大嵌套持锁深度。
    const MAX_HELD_DEPTH: usize = 16;
    /// 无效父节点哨兵（BFS 路径还原用）。
    const NO_PARENT: u8 = u8::MAX;

    #[derive(Clone, Copy)]
    struct HeldEntry {
        class_id: usize,
        loc: &'static Location<'static>,
    }

    #[derive(Debug)]
    pub(super) enum Violation {
        Reentry {
            class_id: usize,
            prev_loc: &'static Location<'static>,
            cur_loc: &'static Location<'static>,
        },
        Cycle {
            held_class: usize,
            held_loc: &'static Location<'static>,
            new_class: usize,
            new_loc: &'static Location<'static>,
        },
        HeldOverflow {
            new_name: &'static str,
            cur_loc: &'static Location<'static>,
        },
    }

    /// 零堆分配运行时锁序有向图与当前持锁栈。
    /// 维护邻接位图 `edges` 与传递闭包 `reach`：
    /// - 热路径（边已存在）仅做一次位测试，O(1)；
    /// - 仅在首次观察到新边 `u -> v` 时做 O(1) 环判定（`reach[v] & (1 << u)`）并增量更新闭包。
    pub(super) struct LockdepGraph {
        names: [&'static str; MAX_LOCK_CLASSES],
        class_count: usize,
        edges: [u64; MAX_LOCK_CLASSES],
        reach: [u64; MAX_LOCK_CLASSES],
        edge_count: usize,
        held: [Option<HeldEntry>; MAX_HELD_DEPTH],
        held_len: usize,
    }

    impl LockdepGraph {
        pub(super) const fn new() -> Self {
            Self {
                names: [""; MAX_LOCK_CLASSES],
                class_count: 0,
                edges: [0; MAX_LOCK_CLASSES],
                reach: [0; MAX_LOCK_CLASSES],
                edge_count: 0,
                held: [None; MAX_HELD_DEPTH],
                held_len: 0,
            }
        }

        /// 按锁名归并或登记锁类编号。
        pub(super) fn intern(&mut self, name: &'static str) -> usize {
            for i in 0..self.class_count {
                if core::ptr::eq(self.names[i].as_ptr(), name.as_ptr())
                    && self.names[i].len() == name.len()
                {
                    return i;
                }
            }
            for i in 0..self.class_count {
                if self.names[i] == name {
                    return i;
                }
            }
            assert!(
                self.class_count < MAX_LOCK_CLASSES,
                "lockdep: 锁类数量超过上限 {}，无法登记 '{}'",
                MAX_LOCK_CLASSES,
                name
            );
            let id = self.class_count;
            self.names[id] = name;
            self.class_count += 1;
            id
        }

        pub(super) fn name_of(&self, id: usize) -> &'static str {
            self.names[id]
        }

        /// 在不修改图状态的前提下校验获取 `new_class` 是否导致同锁类重入、深度溢出或锁序环。
        pub(super) fn check_acquire(
            &self,
            new_class: usize,
            new_name: &'static str,
            loc: &'static Location<'static>,
        ) -> Result<(), Violation> {
            for i in 0..self.held_len {
                let entry = self.held[i].expect("held_len invariant");
                if entry.class_id == new_class {
                    return Err(Violation::Reentry {
                        class_id: new_class,
                        prev_loc: entry.loc,
                        cur_loc: loc,
                    });
                }
            }
            if self.held_len >= MAX_HELD_DEPTH {
                return Err(Violation::HeldOverflow {
                    new_name,
                    cur_loc: loc,
                });
            }
            let new_bit = 1u64 << new_class;
            for i in 0..self.held_len {
                let entry = self.held[i].expect("held_len invariant");
                let u = entry.class_id;
                if self.edges[u] & new_bit != 0 {
                    continue;
                }
                // 若历史上存在 new_class ->* u，则新增 u -> new_class 必然成环。
                if self.reach[new_class] & (1u64 << u) != 0 {
                    return Err(Violation::Cycle {
                        held_class: u,
                        held_loc: entry.loc,
                        new_class,
                        new_loc: loc,
                    });
                }
            }
            Ok(())
        }

        /// 提交一次已校验通过的获取：记录新边、更新传递闭合并压入持锁栈。
        pub(super) fn commit_acquire(&mut self, new_class: usize, loc: &'static Location<'static>) {
            let new_bit = 1u64 << new_class;
            let v_reach = new_bit | self.reach[new_class];
            for i in 0..self.held_len {
                let u = self.held[i].expect("held_len invariant").class_id;
                if self.edges[u] & new_bit == 0 {
                    self.edges[u] |= new_bit;
                    self.edge_count += 1;
                    let u_bit = 1u64 << u;
                    self.reach[u] |= v_reach;
                    for x in 0..self.class_count {
                        if self.reach[x] & u_bit != 0 {
                            self.reach[x] |= v_reach;
                        }
                    }
                }
            }
            self.held[self.held_len] = Some(HeldEntry {
                class_id: new_class,
                loc,
            });
            self.held_len += 1;
        }

        /// 从持锁栈中移除最近一次匹配的锁类（支持 LIFO 及合法的非 LIFO 交错释放）。
        pub(super) fn release(&mut self, class_id: usize) {
            let mut found = None;
            for i in (0..self.held_len).rev() {
                if self.held[i].expect("held_len invariant").class_id == class_id {
                    found = Some(i);
                    break;
                }
            }
            if let Some(pos) = found {
                for i in pos..self.held_len - 1 {
                    self.held[i] = self.held[i + 1];
                }
                self.held[self.held_len - 1] = None;
                self.held_len -= 1;
            }
        }

        /// 在 `edges` 位图上以 BFS 还原从 `from` 到 `to` 的最短有向路径。
        fn find_shortest_path(
            &self,
            from: usize,
            to: usize,
            out: &mut [usize; MAX_LOCK_CLASSES],
        ) -> usize {
            let mut queue = [0usize; MAX_LOCK_CLASSES];
            let mut parent = [NO_PARENT; MAX_LOCK_CLASSES];
            let mut visited = 1u64 << from;
            let mut head = 0usize;
            let mut tail = 0usize;
            queue[tail] = from;
            tail += 1;

            let mut reached = false;
            while head < tail {
                let cur = queue[head];
                head += 1;
                if cur == to {
                    reached = true;
                    break;
                }
                let mut adj = self.edges[cur] & !visited;
                while adj != 0 {
                    let next = adj.trailing_zeros() as usize;
                    adj &= adj - 1;
                    visited |= 1u64 << next;
                    parent[next] = cur as u8;
                    queue[tail] = next;
                    tail += 1;
                }
            }
            if !reached {
                out[0] = from;
                out[1] = to;
                return 2;
            }
            let mut rev = [0usize; MAX_LOCK_CLASSES];
            let mut len = 0usize;
            let mut cur = to;
            loop {
                rev[len] = cur;
                len += 1;
                if cur == from || len >= MAX_LOCK_CLASSES {
                    break;
                }
                let p = parent[cur];
                if p == NO_PARENT {
                    break;
                }
                cur = p as usize;
            }
            for i in 0..len {
                out[i] = rev[len - 1 - i];
            }
            len
        }

        /// 将当前持锁栈格式化到固定栈缓冲区（零堆分配，供 panic 诊断用）。
        pub(super) fn format_held_stack(&self, buf: &mut FixedBuf<512>) {
            if self.held_len == 0 {
                let _ = write!(buf, "(empty)");
                return;
            }
            for i in 0..self.held_len {
                if i > 0 {
                    let _ = write!(buf, " -> ");
                }
                let e = self.held[i].expect("held_len invariant");
                let _ = write!(
                    buf,
                    "{}({}:{})",
                    self.names[e.class_id],
                    e.loc.file(),
                    e.loc.line()
                );
            }
        }

        pub(super) fn stats(&self) -> (usize, usize) {
            (self.class_count, self.edge_count)
        }

        /// 查询已观测锁序图中是否存在从 `from` 到 `to` 的有向路径（传递可达）。
        pub(super) fn has_path(&self, from: &str, to: &str) -> bool {
            let find = |name: &str| (0..self.class_count).find(|&i| self.names[i] == name);
            match (find(from), find(to)) {
                (Some(u), Some(v)) => self.reach[u] & (1u64 << v) != 0,
                _ => false,
            }
        }
    }

    /// 固定容量栈上字符串缓冲，panic 诊断路径绝不触发堆分配。
    pub(super) struct FixedBuf<const N: usize> {
        bytes: [u8; N],
        len: usize,
    }

    impl<const N: usize> FixedBuf<N> {
        pub(super) const fn new() -> Self {
            Self {
                bytes: [0; N],
                len: 0,
            }
        }

        pub(super) fn as_str(&self) -> &str {
            core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("<utf8-err>")
        }
    }

    impl<const N: usize> core::fmt::Write for FixedBuf<N> {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let avail = N.saturating_sub(self.len);
            let mut take = s.len().min(avail);
            while take > 0 && !s.is_char_boundary(take) {
                take -= 1;
            }
            self.bytes[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
            self.len += take;
            Ok(())
        }
    }

    /// 全局 Lockdep 状态（裸 `spin::Mutex`，永不重入 `DebugMutex`）。
    static LOCKDEP: Mutex<LockdepGraph> = Mutex::new(LockdepGraph::new());

    /// 锁获取前校验：登记锁类并校验是否重入或成环；违规直接 panic 并输出完整环路与持锁栈。
    pub(super) fn pre_acquire(name: &'static str, loc: &'static Location<'static>) -> usize {
        let mut g = LOCKDEP.lock();
        let class_id = g.intern(name);
        if let Err(v) = g.check_acquire(class_id, name, loc) {
            let mut held_str = FixedBuf::<512>::new();
            g.format_held_stack(&mut held_str);
            match v {
                Violation::Reentry {
                    class_id,
                    prev_loc,
                    cur_loc,
                } => {
                    let cname = g.name_of(class_id);
                    drop(g);
                    panic!(
                        "lockdep: 检测到同锁类重入 '{}'！首次获取于 {}:{}，再次获取于 {}:{}；当前持锁栈: [{}]",
                        cname,
                        prev_loc.file(),
                        prev_loc.line(),
                        cur_loc.file(),
                        cur_loc.line(),
                        held_str.as_str()
                    );
                }
                Violation::Cycle {
                    held_class,
                    held_loc,
                    new_class,
                    new_loc,
                } => {
                    let u_name = g.name_of(held_class);
                    let v_name = g.name_of(new_class);
                    let mut path = [0usize; MAX_LOCK_CLASSES];
                    let path_len = g.find_shortest_path(new_class, held_class, &mut path);
                    let mut path_str = FixedBuf::<512>::new();
                    for idx in path.iter().take(path_len) {
                        if path_str.len > 0 {
                            let _ = write!(path_str, " -> ");
                        }
                        let _ = write!(path_str, "{}", g.name_of(*idx));
                    }
                    drop(g);
                    panic!(
                        "lockdep: 检测到锁序环！持有 '{}'({}:{}) 时尝试获取 '{}'({}:{})；\
                         历史已有反向依赖路径: [{} -> {}]；当前持锁栈: [{}]",
                        u_name,
                        held_loc.file(),
                        held_loc.line(),
                        v_name,
                        new_loc.file(),
                        new_loc.line(),
                        path_str.as_str(),
                        v_name,
                        held_str.as_str()
                    );
                }
                Violation::HeldOverflow { new_name, cur_loc } => {
                    drop(g);
                    panic!(
                        "lockdep: 持锁嵌套超过上限 {}，尝试获取 '{}'({}:{})；当前持锁栈: [{}]",
                        MAX_HELD_DEPTH,
                        new_name,
                        cur_loc.file(),
                        cur_loc.line(),
                        held_str.as_str()
                    );
                }
            }
        }
        class_id
    }

    /// 锁获取成功后提交有向边并压入当前持锁栈。
    pub(super) fn post_acquire(class_id: usize, loc: &'static Location<'static>) {
        LOCKDEP.lock().commit_acquire(class_id, loc);
    }

    /// 锁释放时从当前持锁栈移除。
    pub(super) fn on_release(class_id: usize) {
        LOCKDEP.lock().release(class_id);
    }

    /// 格式化当前持锁栈快照，供 `assert_no_held` 诊断输出。
    pub(super) fn snapshot_held_stack() -> FixedBuf<512> {
        let mut buf = FixedBuf::<512>::new();
        LOCKDEP.lock().format_held_stack(&mut buf);
        buf
    }

    /// 返回 `(已观测锁类数, 已记录合法有向边数)`。
    pub(super) fn stats() -> (usize, usize) {
        LOCKDEP.lock().stats()
    }

    /// 查询锁序图中是否存在 `from ->* to` 依赖路径。
    pub(super) fn has_path(from: &str, to: &str) -> bool {
        LOCKDEP.lock().has_path(from, to)
    }

    /// 启动自检：在独立隔离的 `LockdepGraph` 上验证无环放行、二元/三元环检测、
    /// 同锁类重入检测与非 LIFO 交错释放语义（不污染全局真实运行时图）。
    pub(super) fn run_self_test() {
        let loc = Location::caller();
        let mut g = LockdepGraph::new();
        let a = g.intern("TEST_A");
        let b = g.intern("TEST_B");
        let c = g.intern("TEST_C");
        let d = g.intern("TEST_D");

        // 1. 合法链 A -> B -> C 及同锁类重入拦截
        assert!(g.check_acquire(a, "TEST_A", loc).is_ok());
        g.commit_acquire(a, loc);
        assert!(matches!(
            g.check_acquire(a, "TEST_A", loc),
            Err(Violation::Reentry { class_id, .. }) if class_id == a
        ));
        assert!(g.check_acquire(b, "TEST_B", loc).is_ok());
        g.commit_acquire(b, loc);
        assert!(g.check_acquire(c, "TEST_C", loc).is_ok());
        g.commit_acquire(c, loc);
        g.release(c);
        g.release(b);
        g.release(a);

        // 2. 二元反序环 B -> A 必须报错，且不污染图
        assert!(g.check_acquire(b, "TEST_B", loc).is_ok());
        g.commit_acquire(b, loc);
        assert!(matches!(
            g.check_acquire(a, "TEST_A", loc),
            Err(Violation::Cycle {
                held_class,
                new_class,
                ..
            }) if held_class == b && new_class == a
        ));
        let mut path = [0usize; MAX_LOCK_CLASSES];
        assert_eq!(g.find_shortest_path(a, b, &mut path), 2);
        assert_eq!(&path[..2], &[a, b]);
        g.release(b);

        // 3. 三元传递环 C -> A 必须报错并给出最短路径 A -> C
        assert!(g.check_acquire(c, "TEST_C", loc).is_ok());
        g.commit_acquire(c, loc);
        assert!(matches!(
            g.check_acquire(a, "TEST_A", loc),
            Err(Violation::Cycle {
                held_class,
                new_class,
                ..
            }) if held_class == c && new_class == a
        ));
        assert_eq!(g.find_shortest_path(a, c, &mut path), 2);
        assert_eq!(&path[..2], &[a, c]);
        g.release(c);

        // 4. 纯三元链（无直达边）：建 D -> A 后，C -> D 触发 3 步环路径 D -> A -> C
        assert!(g.check_acquire(d, "TEST_D", loc).is_ok());
        g.commit_acquire(d, loc);
        assert!(g.check_acquire(a, "TEST_A", loc).is_ok());
        g.commit_acquire(a, loc);
        g.release(a);
        g.release(d);
        assert!(g.check_acquire(c, "TEST_C", loc).is_ok());
        g.commit_acquire(c, loc);
        assert!(matches!(
            g.check_acquire(d, "TEST_D", loc),
            Err(Violation::Cycle {
                held_class,
                new_class,
                ..
            }) if held_class == c && new_class == d
        ));
        assert_eq!(g.find_shortest_path(d, c, &mut path), 3);
        assert_eq!(&path[..3], &[d, a, c]);
        g.release(c);

        // 5. 非 LIFO 交错释放：lock X -> lock Y -> release X -> lock Z 仅建立 X->Y 与 Y->Z，
        // 绝不误建直达边 X->Z；同时因 X->Y->Z 传递可达，Z->X 与 Z->Y 均必须被判环。
        let x = g.intern("TEST_X");
        let y = g.intern("TEST_Y");
        let z = g.intern("TEST_Z");
        g.commit_acquire(x, loc);
        g.commit_acquire(y, loc);
        g.release(x);
        assert!(g.check_acquire(z, "TEST_Z", loc).is_ok());
        g.commit_acquire(z, loc);
        g.release(y);
        g.release(z);
        assert_eq!(g.edges[x] & (1u64 << z), 0);
        assert_ne!(g.edges[y] & (1u64 << z), 0);
        g.commit_acquire(z, loc);
        assert!(matches!(
            g.check_acquire(y, "TEST_Y", loc),
            Err(Violation::Cycle { .. })
        ));
        assert!(matches!(
            g.check_acquire(x, "TEST_X", loc),
            Err(Violation::Cycle { .. })
        ));
        assert_eq!(g.find_shortest_path(x, z, &mut path), 3);
        assert_eq!(&path[..3], &[x, y, z]);
        g.release(z);

        // 6. 释放后的独立分支：lock P -> lock Q -> release Q -> lock R 后，R -> Q 合法无环
        let p = g.intern("TEST_P");
        let q = g.intern("TEST_Q");
        let r = g.intern("TEST_R");
        g.commit_acquire(p, loc);
        g.commit_acquire(q, loc);
        g.release(q);
        g.commit_acquire(r, loc);
        g.release(r);
        g.release(p);
        g.commit_acquire(r, loc);
        assert!(g.check_acquire(q, "TEST_Q", loc).is_ok());
        g.commit_acquire(q, loc);
        g.release(q);
        g.release(r);

        log::info!("sync: lockdep self-test passed (reentry, 2/3-node cycles, non-LIFO release)");
    }
}

/// 更新当前执行流的持有者 id（调度器切入/切出时调用）。
pub fn set_holder(id: usize) {
    #[cfg(feature = "lock_debug")]
    HOLDER_ID.set(id);
    #[cfg(not(feature = "lock_debug"))]
    let _ = id;
}

/// 运行时锁序检测启动自检（仅 `lock_debug` 档执行）。
pub fn self_test() {
    #[cfg(feature = "lock_debug")]
    lockdep::run_self_test();
}

/// 返回 lockdep 观测统计 `(已登记锁类数, 已观测合法有向边数)`。
#[cfg(feature = "lock_debug")]
pub fn lockdep_stats() -> (usize, usize) {
    lockdep::stats()
}

/// 查询 lockdep 锁序图中是否曾出现从 `from` 到 `to` 的嵌套获取路径（含传递可达）。
#[cfg(feature = "lock_debug")]
pub fn lockdep_has_path(from: &str, to: &str) -> bool {
    lockdep::has_path(from, to)
}

/// 断言当前执行流不持任何调试锁；在调度切换入口调用。
///
/// 非零即"持锁跨切换"：目标任务永远无法唤醒持有者，单核上等价死锁。
pub fn assert_no_held(where_: &str) {
    let depth = HELD_DEPTH.get();
    if depth != 0 {
        #[cfg(feature = "lock_debug")]
        {
            let (name, loc) = LAST_ACQUIRE.get();
            let held_stack = lockdep::snapshot_held_stack();
            panic!(
                "lock-debug: {} 时仍持有 {} 把锁（最近一把 '{}'，获取于 {}:{}；持锁栈: [{}]）——\
             持锁跨 context_switch，单核关中断内核中必然死锁",
                where_,
                depth,
                name,
                loc.file(),
                loc.line(),
                held_stack.as_str()
            );
        }
        #[cfg(not(feature = "lock_debug"))]
        panic!("lock-debug: {} 时仍持有 {} 把 DebugMutex 锁", where_, depth);
    }
}

/// 带切换检查与运行时锁序环检测（`lock_debug`）的互斥锁。
pub struct DebugMutex<T> {
    inner: Mutex<T>,
    name: &'static str,
}

impl<T> DebugMutex<T> {
    /// 创建未锁定实例。锁名必须是 'static（全局锁直接写字面量）。
    pub const fn new(name: &'static str, value: T) -> Self {
        Self {
            inner: Mutex::new(value),
            name,
        }
    }

    /// 加锁。单核关中断内核中 try_lock 失败即 bug，立即报告；
    /// `lock_debug` 档额外执行同锁类重入与运行时锁序环检测。
    #[cfg_attr(feature = "lock_debug", track_caller)]
    pub fn lock(&self) -> DebugGuard<'_, T> {
        // feature 关闭时字段不参与逻辑，显式丢弃避免死字段告警
        let _ = self.name;
        #[cfg(feature = "lock_debug")]
        {
            let loc = Location::caller();
            let class_id = lockdep::pre_acquire(self.name, loc);
            let Some(inner) = self.inner.try_lock() else {
                // 到达这里说明锁被"别人"持有（同线程重入已被 pre_acquire 拦截），
                // 而单核关中断内核中不存在其他执行流——唯一解释是持锁跨越了调度。
                panic!(
                    "lock-debug: 等待 '{}'（获取于 {}:{}，holder={}）——单核关中断内核中不存在合法等待，\
                     疑似持锁跨调度（cf. docs/ostd-contracts.md §5）",
                    self.name,
                    loc.file(),
                    loc.line(),
                    HOLDER_ID.get()
                );
            };
            lockdep::post_acquire(class_id, loc);
            HELD_DEPTH.set(HELD_DEPTH.get() + 1);
            LAST_ACQUIRE.set((self.name, loc));
            DebugGuard {
                inner,
                owner: self,
                class_id,
            }
        }
        #[cfg(not(feature = "lock_debug"))]
        {
            let inner = self.inner.lock();
            HELD_DEPTH.set(HELD_DEPTH.get() + 1);
            DebugGuard { inner, owner: self }
        }
    }

    fn on_release(&self) {
        HELD_DEPTH.set(HELD_DEPTH.get() - 1);
    }
}

/// DebugMutex 的守卫：释放时递减持锁深度并弹出 lockdep 持锁栈。
pub struct DebugGuard<'a, T> {
    inner: MutexGuard<'a, T>,
    owner: &'a DebugMutex<T>,
    #[cfg(feature = "lock_debug")]
    class_id: usize,
}

impl<T> Drop for DebugGuard<'_, T> {
    fn drop(&mut self) {
        #[cfg(feature = "lock_debug")]
        lockdep::on_release(self.class_id);
        self.owner.on_release();
    }
}

impl<T> Deref for DebugGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.inner.deref()
    }
}

impl<T> DerefMut for DebugGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.inner.deref_mut()
    }
}

// spin::Mutex 的 fmt 实现不可用（需要 T: fmt），这里保持透明。
impl<T: fmt::Debug> fmt::Debug for DebugMutex<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}
