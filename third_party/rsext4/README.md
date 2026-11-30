# rsext4 0.8.1

源码来自 [crates.io 发布包](https://crates.io/crates/rsext4/0.8.1)，上游为 [Starry-OS/rsext4](https://github.com/Starry-OS/rsext4)。保留 Apache-2.0 许可证。

OuroOS 随库维护以下补丁。

- 工具链和缓存锁。为仓库固定 nightly 启用所需语言特性，使用 `spin::Mutex` 保护缓存。
- 只读挂载。检查不兼容特性，阻止日志重放和只读卷上的元数据写回。
- 目录和描述符解析。处理哈希目录校验、目录项查找和块组描述符。
- 只读文件访问。跳过访问时间更新，路径回退时同时恢复父目录 inode 编号和内容，经过普通文件时返回 ENOTDIR。
- 按父 inode 创建空普通文件。沿用 inode 分配、元数据写回和目录项插入，仅支持线性目录。
- 按父 inode 创建目录。复用目录块初始化、校验和与链接数更新，保留调用方传入的权限位。
- 父目录扩容分配目录块遇到 ENOSPC 时，回收尚未发布的子 inode 和数据块。
- 单独读取目录块中的目录项字节，供 OuroOS 实现 `getdents64`。
- 普通文件删除。单独移除目录项并更新链接数，由内核在最后一个打开引用释放后回收 inode、已写入和预分配的 extent。回收前丢弃对应的数据块缓存。暂不回收外部扩展属性块或旧式块映射。
- JBD2 同步。自动提交和显式同步使用日志 inode 的物理块映射。挂载时先落盘恢复标志，卸载时先提交并写回日志事务，再清除标志。
- 按父 inode 创建 FIFO 节点。复用目录项插入、链接数更新和删名流程，失败时回滚。

- 按父 inode 创建符号链接。新增 `file::create_symlink_inode`，原样保存目标，目标小于一个块。失败回滚目录项后释放新 inode 与目标数据块。

- 按 inode 创建硬链接。新增 `file::link_entry`，支持普通文件与符号链接。插入或更新失败时撤销名称和链接计数。按 inode 删名接口支持符号链接，并对目录项和 inode 更新使用同一回滚机制。

- 大目录硬链接性能。单卷缓存一个线性大目录的名称指纹，命中后核对原始目录项，最多 131072 个槽位。分配失败回退扫描；插入优先尝试上次成功的逻辑块。满块只读检查；删除保留可核验的候选指纹，重命名、目录 inode 修改和回滚使索引失效。

- 按父目录 inode 移除空目录名。更新父目录链接数和被移除目录的链接数，复用目录块与 inode 回滚，以及无引用时的 inode 回收。
- 按 inode 修改归属。新增 `metadata::chown_inode`，路径和 FD 共用现有属主、属组、ctime 和校验和更新；`clear_setid_bits_for_chown` 保留目录位并在无 `S_IXGRP` 时保留强制锁 `S_ISGID`。
- 按 inode 修改权限位。新增 `metadata::chmod_inode`，使 `fchmod` 真正按 inode 身份更新权限位而不依赖旧路径（支持已删名、已重命名与 FIFO 节点）；新增 `dir::mkdir_in_parent_with_owner` 写入创建者属主/属组并继承父目录 `S_ISGID`。
- 按 inode 更新时间。新增 `metadata::utimens_inode`，复用已有时间字段、校验和与元数据更新流程，供 FD 和符号链接操作使用；双方均 Omit 时不写入，只读卷拒绝实际更新。

- 按父 inode 重命名。新增 `file::rename_entry` 与旧目标延迟回收接口，路径版 rename/mv 复用；替换时不先删除目标，校验类型与空目录，更新父目录链接数及 `..`。失败恢复保存的目录块和 inode，插入失败撤销已发布名称，已扩容空间保留作目录容量；不保证掉电原子性。外部 xattr 或有块的旧式映射目标暂拒绝替换。

- 按 inode 调整长度。`file/io.rs` 使用稀疏扩展，缩短时清零尾块并回收数据和索引块；`extents_tree/parse.rs` 提供包含 unwritten extent 的区间遍历，避免遗漏预分配或按稀疏文件逻辑长度展开。数据块归还后丢弃对应缓存，时间更新先在 inode 副本上完成。旧式映射仅保留直接块清零，外部 xattr 和 HUGE_FILE 编码暂拒绝截断。

Cargo 清单移除了随上游测试程序提供的目标。内核默认启用读写，通过 `rsext4-readonly` 选择只读模式。

可写构建挂载干净的无日志卷或使用经典格式内部 JBD2 的干净卷。它支持在线性目录中创建文件和目录，以及按偏移写入、任意长度截断和删除普通文件。`fsync` 先写回文件的共享页，再同步卷缓存并提交日志事务。外部日志、扩展日志特性和需要重放的镜像会被拒绝。重命名支持普通移动和 NOREPLACE；在用目录由 OuroOS 返回 EBUSY。独立目录删除和日志重放待后续接入。
- JBD2 checksum_v3 写入。挂载时放行 journal 特性 64bit + checksum_v3（crc32c
  类型强制），描述符按 16 字节 v3 tag 写入（64bit 块号、逐块
  crc32c(uuid_seed + be32(seq) + 载荷) 校验、首 tag 后 journal UUID 与后续
  SAME_UUID），描述符块尾与 commit 块整体校验；commit 块落盘前先持久化
  journal 超级块（s_start/s_sequence），保证已提交事务在任意断电时刻可被
  标准工具重放；未支持特性组合仍拒绝。已知上游缺陷：目录块经数据块缓存
  直写 home 块、绕过日志（data=writeback 式），断电窗口可留下指向未分配
  inode 的目录项，标准 e2fsck 会清理。
- 读写热路径优化（`fs/io-cache`）：
  1. `BlockDevice` 新增带默认实现的 `read_slice`/`write_slice`，`BlockDev`、`Jbd2Dev` 与 `DataBlockCache::read_block_slice`/`write_block_slice` 在未命中 32 块小缓存时透传底层块缓存切片直读直写，免除 4 KiB 堆分配、小缓存淘汰抖动与整块搬运；`write_block_static` 整块写回跳过冗余读块；
  2. `file/io.rs` 单块读直接走 `resolve_inode_block` 免除 `Vec<ExtentRun>` 堆分配，新增 `write_regular_inode_data` 合并类型校验与旧长度返回；
  3. `metadata/apply.rs` 采用 Linux `mount(8)` 默认 `relatime` 语义（仅当 `atime <= mtime/ctime` 或超过 24 小时才更新 `atime`）并复用已加载 inode；
  4. `cache/inode_table.rs` 与 `checksum/inode.rs` 优化命中单次 `BTreeMap` 查找，并将元数据校验和计算延迟至 `InodeCache` 落盘编码前统一执行（复用挂载时预计算的超级块校验种子与 256 字节栈缓冲），落盘结果与原逐次重算位级一致。
- 符号链接与硬链接补丁（`fs/link-symlink-sendfile`）：
  1. `file/create.rs` 新增 `create_symlink_inode`，按父 inode 在线性目录创建符号链接，允许相对与悬空目标（不校验目标存在性），同时支持 <60 字节内联快速链接与块存储长链接；
  2. `file/link.rs` 新增 `link_inode`，按目标 inode 与父目录 inode 创建硬链接（拒绝目录返回 `EPERM`，超 `65000` 链接数返回 `EMLINK`，更新链接计数失败时回滚目录项）；
  3. `file/delete.rs` 扩展 `unlink_regular_entry` 放行符号链接，并在 `free_inode` 中跳过内联快速符号链接的 `extent_block_map` 遍历，避免把内联目标文本误作块号释放。
- 命名管道与特殊节点补丁（`fs/fifo-fchdir-splice`）：
  1. `file/create.rs` 新增 `create_special_inode`（`create_regular_inode` 复用该实现），按父 inode 在线性目录创建普通文件（`S_IFREG`）、命名管道（`S_IFIFO`）、字符设备（`S_IFCHR`）、块设备（`S_IFBLK`）与套接字节点（`S_IFSOCK`），非普通节点不置 `EXT4_EXTENTS_FL`，字符/块设备按 Ext4 `old_encode_dev`/`new_encode_dev` 约定将设备号写入 `i_block[0]`/`i_block[1]` 并写入对应 `EXT4_FT_*` 目录项类型；
  2. `file/delete.rs` 扩展 `unlink_regular_entry` 放行命名管道、字符/块设备与套接字节点，并在 `free_inode` 中为无数据块的特殊节点跳过 `extent_block_map` 遍历；
  3. `file/link.rs` 扩展 `link_inode` 按目标 inode 类型写入对应 `EXT4_FT_*` 目录项类型。
- 哈希树目录查找、位图连续分配与大块缓冲补丁：
  1. `hashtree/lookup.rs` 与 `loopfile.rs` 在有效单层哈希树目录（`EXT4_INDEX_FL`、`indirect_levels == 0` 且受支持哈希版本）下直接处理 `"."`/`".."` 与哈希冲突续链块（`hash & 1 != 0`），把权威未命中（`HashTreeError::EntryNotFound`）直接返回 `Ok(None)`，消除每次 `ENOENT` 的两次全目录线性扫描、冗余 CRC32C 校验与 `warn!` 刷屏；
  2. `bmalloc/block.rs` 与 `ext4/alloc.rs` 新增字节级快跳只读探查 `find_contiguous_in_slice`，连续块分配先只读探查再修改位图，避免碎片探测把未修改位图块标脏并仅在单块分配失败时记 `warn!`；
  3. `file/io.rs` 与 `cache/data_block.rs` 将连续块读写暂存缓冲上限收紧至 64 KiB（16 块）并改用可失败 `try_reserve_exact`（返回 `ENOMEM`），块对齐整段读取直接经 `read_run` 写入调用方缓冲免去临时分配、清零与二次拷贝，并修复 `write_dirty_runs` 块数上限单位误用问题。
- 后端审计与容错加固（`fs/rsext4-audit`）：
  1. 目录完整性：`loopfile.rs` 线性目录扫描与 `dir/read.rs`（`getdents64`）在目录块校验和失败时统一返回 `EUCLEAN` 而非继续解析；`entries/iterator.rs` 校验 `rec_len` 4 字节对齐且不小于 `8 + name_len`；
  2. 消除用户可达路径的 `unwrap`/`expect`/`unreachable!`：`dir/mkdir.rs`、`extents_tree/insert.rs`、`jbd2/jbd2.rs` 与 `jbd2/jbdstruct.rs` 改用受控错误返回与边界安全解码；
  3. 统一可失败堆分配：`error/mod.rs` 提供 `try_vec_zeroed`/`try_vec_with_capacity`，收口 `cache/{data_block,bitmap,inode_table}.rs`、`blockdev/traits.rs`、`file/io.rs`、`api/io.rs`、`ext4/alloc.rs`、`extents_tree/parse.rs`、`hashtree/parse.rs` 及 `jbd2/jbd2.rs` 重放连续块缓冲（上限 16 块）的不可失败分配。
- JBD2 日志自动恢复与两阶段重放（`fs/jbd2-recovery`）：
  1. `jbd2/jbd2.rs` 改为两阶段恢复（Pass 1 顺序扫描完整已提交事务并汇总跨事务 `revoke_map`，遇到未落盘 commit 块或 v3 校验不匹配时安全截断于上一已提交事务边界；Pass 2 按 `seq_le` 跳过被后续事务撤销的块，逐块校验 v3 tag crc32c 后恢复 `JOURNAL_ESCAPE` 并写回 home 块、刷盘并清零 `s_start`）；
  2. `ext4/mount.rs` 在重放与干净挂载路径统一校验 journal 超级块结构、crc32c 校验和及特性白名单，重放完成后重新加载元数据并重新持久化当前可写挂载会话的 `EXT4_FEATURE_INCOMPAT_RECOVER` 标志；只读降级路径放行 `INCOMPAT_RECOVER`（不重放）。
- Ext4 落盘扩展属性块与用户标志持久化（`fs/ext4-xattr`）：
  1. 新增 `xattr.rs`，实现标准外部扩展属性块（`i_file_acl`、`EXT4_XATTR_MAGIC=0xEA02_0000`、命名空间索引、条目/块哈希与 `METADATA_CSUM` crc32c 校验、共享块写时复制、`modify_via_journal` 日志写入及 `release_inode_xattr_block` 引用递减回收）；
  2. 解除 `file/delete.rs`、`file/io.rs`（截断保留 `xattr` 扇区记账）与 `file/rename.rs` 对带外部扩展属性块 inode 的拒绝限制，并在 `free_inode` 中回收外部 xattr 块；
  3. 提供 `get_inode_user_flags`/`set_inode_user_flags` 将 `FS_IMMUTABLE_FL`/`FS_APPEND_FL` 持久化至盘上 `inode.i_flags`。
- 扩展重命名原语（`fs/rename-extended`）：`file/rename.rs` 新增 `exchange_entries`（支持同/跨目录原子交换任意类型节点、子树防环、`..` 与父目录链接计数更新及失败回滚），与 `create_special_inode` 配合支撑 `RENAME_EXCHANGE` 与 `RENAME_WHITEOUT`。
