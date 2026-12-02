//! JBD2 transaction commit and replay logic.

use alloc::{collections::BTreeMap, vec::Vec};

use log::{debug, info, warn};

use crate::{
    blockdev::*,
    bmalloc::{AbsoluteBN, InodeNumber},
    checksum::jbd2_update_superblock_checksum,
    config::*,
    crc32c::crc32c::ext4_superblock_has_metadata_csum,
    crc32c::{crc32c_append, crc32c_init},
    disknode::*,
    endian::*,
    error::*,
    ext4::*,
    file::*,
    jbd2::jbdstruct::*,
    loopfile::*,
    metadata::Ext4InodeMetadataUpdate,
};

// OuroOS patch: 分配失败由现有 Ext4Result 返回，禁止在这里触发 OOM panic。
fn commit_buffer() -> Ext4Result<Vec<u8>> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(BLOCK_SIZE)
        .map_err(|_| Ext4Error::new(Errno::ENOMEM))?;
    buffer.resize(BLOCK_SIZE, 0);
    Ok(buffer)
}

#[derive(Debug, Clone, Copy)]
struct ReplayTag {
    block: AbsoluteBN,
    flags: u32,
    checksum: u32,
}

#[derive(Debug, Clone, Copy)]
struct ReplayPayload {
    tag: ReplayTag,
    journal_rel: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayStatus {
    Complete,
    Incomplete,
}

struct ScannedTransaction {
    tid: u32,
    next_rel: u32,
    payloads: Vec<ReplayPayload>,
}

enum ScanStep {
    Committed {
        tx: ScannedTransaction,
        revoked: Vec<AbsoluteBN>,
        records: u32,
    },
    CleanEnd {
        records: u32,
    },
    IoError {
        records: u32,
    },
}

#[inline]
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

struct ReplayRing<'a> {
    blocks: &'a [AbsoluteBN],
    start_block: AbsoluteBN,
    first_rel: u32,
    last_rel: u32,
}

impl<'a> ReplayRing<'a> {
    fn new(system: &JBD2DEVSYSTEM, blocks: &'a [AbsoluteBN]) -> Option<Self> {
        let last_rel = system.last_logical_block(blocks)?;
        Some(Self {
            blocks,
            start_block: system.start_block,
            first_rel: system.jbd2_super_block.s_first,
            last_rel,
        })
    }

    fn phys(&self, rel: u32) -> Ext4Result<AbsoluteBN> {
        if self.blocks.is_empty() {
            return self.start_block.checked_add(rel);
        }

        self.blocks
            .get(rel as usize)
            .copied()
            .ok_or_else(Ext4Error::corrupted)
    }

    fn advance(&self, rel: &mut u32) {
        if *rel >= self.last_rel {
            *rel = self.first_rel;
        } else {
            *rel = rel.saturating_add(1);
        }
    }
}

impl JBD2DEVSYSTEM {
    fn has_incompat_feature(&self, feature: u32) -> bool {
        self.jbd2_super_block.s_feature_incompat & feature != 0
    }

    fn journal_phys_block(
        &self,
        journal_blocks: &[AbsoluteBN],
        logical_block: u32,
    ) -> Ext4Result<AbsoluteBN> {
        if journal_blocks.is_empty() {
            return self.start_block.checked_add(logical_block);
        }

        journal_blocks
            .get(logical_block as usize)
            .copied()
            .ok_or_else(Ext4Error::corrupted)
    }

    fn last_logical_block(&self, journal_blocks: &[AbsoluteBN]) -> Option<u32> {
        let mapped_len = u32::try_from(journal_blocks.len()).ok();
        let total_blocks = match mapped_len {
            Some(0) | None => self.jbd2_super_block.s_maxlen,
            // When s_maxlen from the on-disk journal superblock is smaller than
            // the actual number of journal blocks (e.g. s_maxlen=1 due to an
            // unclean shutdown that corrupted the journal superblock), trust the
            // physical extent mapping rather than the stale s_maxlen.
            Some(len) => {
                let sb_maxlen = self.jbd2_super_block.s_maxlen;
                if sb_maxlen > 0 && sb_maxlen >= self.jbd2_super_block.s_first {
                    sb_maxlen.min(len)
                } else {
                    // s_maxlen is 0 or smaller than s_first — it is corrupted.
                    // Fall back to the physical extent length.
                    warn!(
                        "[JBD2] s_maxlen={} < s_first={}: journal superblock s_maxlen is corrupt, \
                         using physical extent length {} instead",
                        sb_maxlen, self.jbd2_super_block.s_first, len
                    );
                    len
                }
            }
        };

        let last = total_blocks.checked_sub(1)?;
        if last < self.jbd2_super_block.s_first {
            None
        } else {
            Some(last)
        }
    }

    fn use_csum_v3(&self) -> bool {
        self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_CSUM_V3)
            && self.jbd2_super_block.s_checksum_type == JBD2_CRC32C_CHKSUM
    }

    fn csum_seed(&self) -> u32 {
        crc32c_append(crc32c_init(), &self.jbd2_super_block.s_uuid)
    }

    fn verify_descriptor_v3(&self, desc_buf: &[u8; BLOCK_SIZE]) -> bool {
        let tail = BLOCK_SIZE - core::mem::size_of::<Jbd2JournalBlockTail>();
        let stored = Jbd2JournalBlockTail::from_disk_bytes(&desc_buf[tail..BLOCK_SIZE]).t_checksum;
        let mut copy = *desc_buf;
        copy[tail..BLOCK_SIZE].fill(0);
        crc32c_append(self.csum_seed(), &copy) == stored
    }

    fn verify_revoke_v3(&self, revoke_buf: &[u8; BLOCK_SIZE]) -> bool {
        let tail = BLOCK_SIZE - core::mem::size_of::<Jbd2JournalRevokeTail>();
        let stored =
            Jbd2JournalRevokeTail::from_disk_bytes(&revoke_buf[tail..BLOCK_SIZE]).r_checksum;
        let mut copy = *revoke_buf;
        copy[tail..BLOCK_SIZE].fill(0);
        crc32c_append(self.csum_seed(), &copy) == stored
    }

    fn verify_commit_v3(&self, commit_buf: &[u8; BLOCK_SIZE]) -> bool {
        let stored = u32::from_be_bytes([
            commit_buf[16],
            commit_buf[17],
            commit_buf[18],
            commit_buf[19],
        ]);
        let mut copy = *commit_buf;
        copy[12] = 0;
        copy[13] = 0;
        copy[16..20].fill(0);
        crc32c_append(self.csum_seed(), &copy) == stored
    }

    fn verify_payload_v3(&self, tid: u32, payload: &[u8], expected: u32) -> bool {
        let mut csum = crc32c_append(self.csum_seed(), &tid.to_be_bytes());
        csum = crc32c_append(csum, payload);
        csum == expected
    }

    fn parse_replay_tags(&self, desc_buf: &[u8; BLOCK_SIZE], tid: u32) -> Option<Vec<ReplayTag>> {
        let has_csum_v3 = self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_CSUM_V3);
        let has_64bit = self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_64BIT);
        if self.use_csum_v3() && !self.verify_descriptor_v3(desc_buf) {
            warn!("[JBD2 replay] descriptor block v3 checksum mismatch: tid={tid}");
            return None;
        }
        let tag_limit = if has_csum_v3 {
            BLOCK_SIZE - core::mem::size_of::<Jbd2JournalBlockTail>()
        } else {
            BLOCK_SIZE
        };
        let mut tags = Vec::new();
        let mut off = JBD2_DESCRIPTOR_HEADER_SIZE;
        let mut tag_idx = 0usize;

        while off < tag_limit {
            let parsed = if has_csum_v3 {
                if off + JBD2_TAG3_SIZE > tag_limit {
                    debug!("[JBD2 replay] descriptor tag3 truncated: tid={tid} tag_idx={tag_idx}");
                    return None;
                }
                let tag = JournalBlockTag3S::from_disk_bytes(&desc_buf[off..off + JBD2_TAG3_SIZE]);
                let block = (u64::from(tag.t_blocknr_high) << 32) | u64::from(tag.t_blocknr);
                let all_zero = tag.t_blocknr == 0
                    && tag.t_flags == 0
                    && tag.t_blocknr_high == 0
                    && tag.t_checksum == 0;
                off += JBD2_TAG3_SIZE;
                (block, tag.t_flags, tag.t_checksum, all_zero)
            } else {
                if off + JBD2_TAG_SIZE > tag_limit {
                    debug!("[JBD2 replay] descriptor tag truncated: tid={tid} tag_idx={tag_idx}");
                    return None;
                }
                let tag = JournalBlockTagS::from_disk_bytes(&desc_buf[off..off + JBD2_TAG_SIZE]);
                off += JBD2_TAG_SIZE;

                let mut block_high = 0u32;
                if has_64bit {
                    if off + JBD2_TAG_BLOCKNR_HIGH_SIZE > tag_limit {
                        debug!(
                            "[JBD2 replay] descriptor tag high block truncated: tid={tid} \
                             tag_idx={tag_idx}"
                        );
                        return None;
                    }
                    let raw_hi: [u8; 4] = desc_buf[off..off + JBD2_TAG_BLOCKNR_HIGH_SIZE]
                        .try_into()
                        .ok()?;
                    block_high = u32::from_be_bytes(raw_hi);
                    off += JBD2_TAG_BLOCKNR_HIGH_SIZE;
                }

                let block = (u64::from(block_high) << 32) | u64::from(tag.t_blocknr);
                let all_zero = tag.t_blocknr == 0
                    && tag.t_checksum == 0
                    && tag.t_flags == 0
                    && block_high == 0;
                (block, u32::from(tag.t_flags), u32::from(tag.t_checksum), all_zero)
            };

            let (block, flags, checksum, all_zero) = parsed;
            if all_zero && desc_buf[off..tag_limit].iter().all(|b| *b == 0) {
                break;
            }

            debug!(
                "[JBD2 replay] tid={} tag_idx={} block={} flags=0x{:x}",
                tid, tag_idx, block, flags
            );

            let last = (flags & u32::from(JBD2_FLAG_LAST_TAG)) != 0;
            let same_uuid = (flags & u32::from(JBD2_FLAG_SAME_UUID)) != 0;
            tags.try_reserve(1).ok()?;
            tags.push(ReplayTag {
                block: AbsoluteBN::new(block),
                flags,
                checksum,
            });

            if !same_uuid {
                if off + JBD2_UUID_SIZE > tag_limit {
                    debug!(
                        "[JBD2 replay] descriptor uuid truncated: tid={} tag_idx={}",
                        tid, tag_idx
                    );
                    return None;
                }
                off += JBD2_UUID_SIZE;
            }
            tag_idx += 1;

            if last {
                break;
            }
        }

        Some(tags)
    }

    fn parse_revoke_blocks(
        &self,
        revoke_buf: &[u8; BLOCK_SIZE],
        tid: u32,
    ) -> Option<Vec<AbsoluteBN>> {
        if self.use_csum_v3() && !self.verify_revoke_v3(revoke_buf) {
            warn!("[JBD2 replay] revoke block v3 checksum mismatch: tid={tid}");
            return None;
        }
        let max_count = if self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_CSUM_V3) {
            BLOCK_SIZE - core::mem::size_of::<Jbd2JournalRevokeTail>()
        } else {
            BLOCK_SIZE
        };
        let revoke = Jbd2JournalRevokeHeadS::from_disk_bytes(&revoke_buf[0..16]);
        let count = usize::try_from(revoke.r_count).ok()?;
        if !(16..=max_count).contains(&count) {
            debug!("[JBD2 replay] revoke block has invalid count: tid={tid} count={count}");
            return None;
        }

        let entry_size = if self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_64BIT) {
            8
        } else {
            4
        };
        let mut blocks = Vec::new();
        let mut off = 16usize;
        while off < count {
            if off + entry_size > count {
                debug!("[JBD2 replay] revoke entry truncated: tid={tid} off={off} count={count}");
                return None;
            }

            let block = if entry_size == 8 {
                let raw: [u8; 8] = revoke_buf[off..off + 8].try_into().ok()?;
                u64::from_be_bytes(raw)
            } else {
                let raw: [u8; 4] = revoke_buf[off..off + 4].try_into().ok()?;
                u64::from(u32::from_be_bytes(raw))
            };
            blocks.try_reserve(1).ok()?;
            blocks.push(AbsoluteBN::new(block));
            off += entry_size;
        }

        Some(blocks)
    }

    fn write_journal_superblock_with_mapping<B: BlockDevice>(
        &mut self,
        block_dev: &mut B,
        journal_blocks: &[AbsoluteBN],
    ) -> Ext4Result<()> {
        let sb_block = self.journal_phys_block(journal_blocks, 0)?;
        let mut sb_data = [0u8; BLOCK_SIZE];
        block_dev.read(&mut sb_data, sb_block, 1)?;
        jbd2_update_superblock_checksum(&mut self.jbd2_super_block);
        self.jbd2_super_block.to_disk_bytes(&mut sb_data[0..1024]);
        block_dev.write(&sb_data, sb_block, 1)?;
        Ok(())
    }

    /// Returns the next writable journal block, handling wrap-around.
    pub fn set_next_log_block<B: BlockDevice>(
        &mut self,
        block_dev: &mut B,
    ) -> Ext4Result<AbsoluteBN> {
        self.set_next_log_block_with_mapping(block_dev, &[])
    }

    /// Returns the next writable journal block using the journal inode mapping.
    pub(crate) fn set_next_log_block_with_mapping<B: BlockDevice>(
        &mut self,
        block_dev: &mut B,
        journal_blocks: &[AbsoluteBN],
    ) -> Ext4Result<AbsoluteBN> {
        let last_rel = self
            .last_logical_block(journal_blocks)
            .ok_or_else(Ext4Error::corrupted)?;

        // The first commit initializes `s_start` in the journal superblock.
        if self.jbd2_super_block.s_start == 0 {
            let previous_superblock = self.jbd2_super_block;
            self.jbd2_super_block.s_start = self.jbd2_super_block.s_first;
            if let Err(error) =
                self.write_journal_superblock_with_mapping(block_dev, journal_blocks)
            {
                self.jbd2_super_block = previous_superblock;
                return Err(error);
            }
            self.head += 1;
            let mut rel = self
                .jbd2_super_block
                .s_start
                .checked_add(self.head)
                .and_then(|v| v.checked_sub(1))
                .ok_or_else(Ext4Error::invalid_input)?;
            // Wrap when the cursor runs past the end of the journal ring.
            if rel > last_rel {
                self.head = 0;
                rel = self.jbd2_super_block.s_start;
            }
            let target_use = self.journal_phys_block(journal_blocks, rel)?;
            Ok(target_use)
        } else {
            self.head += 1;
            let mut rel = self
                .jbd2_super_block
                .s_start
                .checked_add(self.head)
                .and_then(|v| v.checked_sub(1))
                .ok_or_else(Ext4Error::invalid_input)?;
            if rel > last_rel {
                self.head = 0;
                rel = self.jbd2_super_block.s_start;
            }
            let target_use = self.journal_phys_block(journal_blocks, rel)?;
            Ok(target_use)
        }
    }
    /// Commits the currently queued metadata updates as one transaction.
    pub fn commit_transaction<B: BlockDevice>(&mut self, block_dev: &mut B) -> Ext4Result<bool> {
        self.commit_transaction_with_mapping(block_dev, &[])
    }

    /// Commits the currently queued metadata updates using the journal inode mapping.
    pub(crate) fn commit_transaction_with_mapping<B: BlockDevice>(
        &mut self,
        block_dev: &mut B,
        journal_blocks: &[AbsoluteBN],
    ) -> Ext4Result<bool> {
        let tid = self.sequence;
        debug!(
            "[JBD2 commit] begin: tid={} updates_len={} head={} start_block={} max_len={} \
             seq_in_superblock={} s_start={}",
            tid,
            self.commit_queue.len(),
            self.head,
            self.start_block,
            self.max_len,
            self.jbd2_super_block.s_sequence,
            self.jbd2_super_block.s_start,
        );

        if self.commit_queue.is_empty() {
            warn!("no metadata updates queued for journal commit");
            return Ok(false);
        }

        // OuroOS patch: 提交前可失败分配暂存块，避免块数组叠加占用内核栈。
        let mut desc_buffer = commit_buffer()?;
        let mut payload_buffer = commit_buffer()?;
        let mut commit_buffer = commit_buffer()?;
        // 按盘上 journal 特性选择描述符格式：checksum_v3 用 16 字节 tag3（块尾
        // 带整块 crc32c，无 UUID），否则沿用 classic 8 字节 tag + 首 tag 后 UUID。
        // OuroOS patch: v3 tag 写入支持官方 pre-20250615 盘的 journal 格式。
        let use_v3 = self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_CSUM_V3);
        let has_64bit = self.has_incompat_feature(JBD2_FEATURE_INCOMPAT_64BIT);
        // OuroOS patch: classic(8B)+64bit 高块号扩展组合的写入未实现且恢复
        // 端不兼容；该组合在挂载准入已被拒绝，此处为纵深防御。
        if !use_v3 && has_64bit {
            return Err(Ext4Error::unsupported());
        }
        let tag_size = if use_v3 { JBD2_TAG3_SIZE } else { JBD2_TAG_SIZE };
        // 首个 tag（两种版本）之后都带 16B UUID；v3 另有块尾校验字段
        let fixed_size = JBD2_DESCRIPTOR_HEADER_SIZE
            + JBD2_UUID_SIZE
            + if use_v3 {
                core::mem::size_of::<Jbd2JournalBlockTail>()
            } else {
                0
            };
        let tags_end = self
            .commit_queue
            .len()
            .checked_mul(tag_size)
            .and_then(|n| n.checked_add(fixed_size))
            .ok_or_else(Ext4Error::invalid_input)?;
        if tags_end > BLOCK_SIZE || (use_v3 && self.commit_queue.len() > JBD2_BUFFER_MAX) {
            return Err(Ext4Error::invalid_input());
        }

        // OuroOS patch: v3 tag 校验按 Linux v6.12 fs/jbd2/commit.c 逐块独立
        // 计算：seed = crc32c(~0, journal UUID)，tag csum =
        // crc32c(crc32c(seed, be32(tid)), 转义后载荷)。前块的校验不带入
        // 下一块；恢复端 do_one_pass 按同一公式核对。
        let csum_seed = crc32c_append(crc32c_init(), &self.jbd2_super_block.s_uuid);
        let seq_be = tid.to_be_bytes();
        let mut tag_checksums = [0u32; JBD2_BUFFER_MAX];
        if use_v3 {
            for (idx, update) in self.commit_queue.iter().enumerate() {
                payload_buffer.copy_from_slice(&update.1[..]);
                if payload_buffer[..4] == JBD2_MAGIC.to_be_bytes() {
                    payload_buffer[..4].fill(0);
                }
                let mut csum = crc32c_append(csum_seed, &seq_be);
                csum = crc32c_append(csum, &payload_buffer);
                tag_checksums[idx] = csum;
            }
        }

        // Build the descriptor block in memory first.
        let new_jbd_header = JournalHeaderS {
            h_blocktype: JBD2_BLOCKTYPE_DESCRIPTOR,
            h_sequence: tid,
            ..Default::default()
        };
        new_jbd_header.to_disk_bytes(&mut desc_buffer[0..JournalHeaderS::disk_size()]);

        let mut current_offset = JBD2_DESCRIPTOR_HEADER_SIZE;
        let mut first_tag = true;
        // Emit one tag per metadata block queued for this transaction.
        for (idx, update) in self.commit_queue.iter().enumerate() {
            let is_last = idx == self.commit_queue.len() - 1;
            // OuroOS patch: on-disk JBD2 magic is big-endian.
            let escaped = update.1[..4] == JBD2_MAGIC.to_be_bytes();
            if use_v3 {
                let block = update.0.raw();
                let mut tag = JournalBlockTag3S {
                    t_blocknr: block as u32,
                    // v3 与 classic 共用 UUID 协议（fs/jbd2/commit.c 写循环
                    // 与 recovery.c 的 tagp 推进均不看 csum 版本）：首 tag 后
                    // 跟 16B journal UUID，后续 tag 置 SAME_UUID。
                    t_flags: if !first_tag {
                        u32::from(JBD2_FLAG_SAME_UUID)
                    } else {
                        0
                    },
                    t_blocknr_high: if has_64bit { (block >> 32) as u32 } else { 0 },
                    t_checksum: tag_checksums[idx],
                };
                if escaped {
                    tag.t_flags |= u32::from(JOURNAL_ESCAPE);
                    debug!("[JBD2 commit] escaping metadata block that begins with journal magic");
                }
                if is_last {
                    tag.t_flags |= u32::from(JBD2_FLAG_LAST_TAG);
                }
                debug!(
                    "[JBD2 commit] tid={} tag_idx={} t_blocknr=0x{:x} t_flags=0x{:x} csum=0x{:08x}",
                    tid, idx, block, tag.t_flags, tag.t_checksum,
                );
                tag.to_disk_bytes(&mut desc_buffer[current_offset..current_offset + JBD2_TAG3_SIZE]);
                current_offset += JBD2_TAG3_SIZE;
                if first_tag {
                    desc_buffer[current_offset..current_offset + JBD2_UUID_SIZE]
                        .copy_from_slice(&self.jbd2_super_block.s_uuid);
                    current_offset += JBD2_UUID_SIZE;
                    first_tag = false;
                }
            } else {
                // Metadata blocks that begin with the journal magic must be escaped
                // so replay never mistakes them for journal headers.
                let mut tag = JournalBlockTagS {
                    t_blocknr: update.0.to_u32()?,
                    t_checksum: 0,
                    t_flags: 0,
                };
                if escaped {
                    tag.t_flags |= JOURNAL_ESCAPE;
                    debug!("[JBD2 commit] escaping metadata block that begins with journal magic");
                }
                if is_last {
                    tag.t_flags |= JBD2_FLAG_LAST_TAG;
                }
                if !first_tag {
                    tag.t_flags |= JBD2_FLAG_SAME_UUID;
                }
                debug!(
                    "[JBD2 commit] tid={} tag_idx={} t_blocknr={} t_flags=0x{:x}",
                    tid, idx, tag.t_blocknr, tag.t_flags,
                );
                tag.to_disk_bytes(&mut desc_buffer[current_offset..current_offset + JBD2_TAG_SIZE]);
                current_offset += JBD2_TAG_SIZE;

                if first_tag {
                    desc_buffer[current_offset..current_offset + JBD2_UUID_SIZE]
                        .copy_from_slice(&self.jbd2_super_block.s_uuid);
                    current_offset += JBD2_UUID_SIZE;
                    first_tag = false;
                }
            }
        }

        // v3 描述符块尾 4 字节写整块 crc32c（该字段清零后、从 seed 起计算，
        // 与 Linux jbd2_descriptor_block_csum_set 一致）。
        if use_v3 {
            let tail = BLOCK_SIZE - core::mem::size_of::<Jbd2JournalBlockTail>();
            desc_buffer[tail..BLOCK_SIZE].fill(0);
            let crc = crc32c_append(csum_seed, &desc_buffer);
            desc_buffer[tail..BLOCK_SIZE].copy_from_slice(&crc.to_be_bytes());
        }

        // Persist the descriptor first.
        let block_id = self.set_next_log_block_with_mapping(block_dev, journal_blocks)?;
        debug!("[JBD2 commit] tid={tid} descriptor_block_id={block_id} (absolute)");
        block_dev.write(&desc_buffer, block_id, 1)?;

        // OuroOS patch: 复用单个 payload，原队列保留未转义内容供 checkpoint。
        for idx in 0..self.commit_queue.len() {
            payload_buffer.copy_from_slice(&self.commit_queue[idx].1[..]);
            if payload_buffer[..4] == JBD2_MAGIC.to_be_bytes() {
                payload_buffer[..4].fill(0);
            }
            let block = self.set_next_log_block_with_mapping(block_dev, journal_blocks)?;
            block_dev.write(&payload_buffer, block, 1)?;
        }

        block_dev.flush()?;

        // Write the commit block BEFORE checkpointing so that a crash during
        // checkpoint still leaves a valid committed transaction in the journal
        // for replay on the next mount.

        // OuroOS patch: commit 块落盘前先把 journal 超级块持久化为"本事务
        // 待重放"（s_start=s_first, s_sequence=tid）：否则 commit 与 checkpoint
        // 之间断电时盘上 sb 仍标"日志空"，已提交事务被恢复端跳过；sb 写后
        // commit 前断电则恢复端见描述符无 commit 块，不应用，无部分重放风险。
        self.jbd2_super_block.s_start = self.jbd2_super_block.s_first;
        self.jbd2_super_block.s_sequence = tid;
        self.write_journal_superblock_with_mapping(block_dev, journal_blocks)?;
        block_dev.flush()?;

        let commit_block = CommitHeader {
            h_header: JournalHeaderS {
                h_magic: JBD2_MAGIC,
                h_blocktype: JBD2_BLOCKTYPE_COMMIT,
                h_sequence: tid,
            },
            h_chksum_type: 0,
            h_chksum_size: 0,
            h_padding: [0; 2],
            h_chksum: [0; 8],
            h_commit_sec: 0,
            h_commit_nsec: 0,
        };

        commit_block.to_disk_bytes(&mut commit_buffer);
        // OuroOS patch: v2/v3 的 commit 块整体校验（jbd2_commit_block_csum_set）：
        // h_chksum_type/size/[0] 清零后整块 crc32c(seed, 4096) 写入 h_chksum[0]。
        if use_v3 {
            let crc = crc32c_append(csum_seed, &commit_buffer);
            commit_buffer[16..20].copy_from_slice(&crc.to_be_bytes());
        }
        let commit_block_id = self.set_next_log_block_with_mapping(block_dev, journal_blocks)?;
        debug!("[JBD2 commit] tid={tid} commit_block_id={commit_block_id} (absolute)");
        block_dev.write(&commit_buffer, commit_block_id, 1)?;
        block_dev.flush()?;
        self.sequence = self.sequence.wrapping_add(1);

        // Checkpoint: write metadata back to home blocks now that the commit
        // record is safely on disk. If the system crashes here the journal
        // replay will redo these writes, so partial checkpoints are safe.
        for update in self.commit_queue.iter() {
            debug!("[JBD2 checkpoint] tid={} home_phys_block={}", tid, update.0);
            block_dev.write(&update.1[..], update.0, 1)?;
        }
        block_dev.flush()?;

        self.commit_queue.clear();
        debug!("[JBD2 buffer] commit queue cleared");

        self.jbd2_super_block.s_sequence = self.sequence;
        self.jbd2_super_block.s_start = 0;
        self.head = 0;
        self.write_journal_superblock_with_mapping(block_dev, journal_blocks)?;
        block_dev.flush()?;
        debug!(
            "[JBD2 commit] end: tid={} new_sequence={}",
            tid, self.sequence
        );

        Ok(true)
    }

    /// Pass 1: 扫描并校验单个完整已提交事务（含 v3 描述符/撤销/提交块校验和）。
    fn scan_one_transaction<B: BlockDevice>(
        &self,
        block_dev: &mut B,
        ring: &ReplayRing<'_>,
        start_rel: u32,
        expect_seq: u32,
        remaining_budget: u32,
    ) -> ScanStep {
        let mut record_rel = start_rel;
        let mut payloads: Vec<ReplayPayload> = Vec::new();
        let mut revoked: Vec<AbsoluteBN> = Vec::new();
        let mut records = 0u32;

        while records < remaining_budget {
            records = records.saturating_add(1);
            let record_phys = match ring.phys(record_rel) {
                Ok(block) => block,
                Err(_) => return ScanStep::IoError { records },
            };
            let mut record_buf = [0u8; BLOCK_SIZE];
            if let Err(e) = block_dev.read(&mut record_buf, record_phys, 1) {
                debug!(
                    "[JBD2 replay] read record failed at rel_block={record_rel} \
                     phys_block={record_phys} err={e:?}"
                );
                return ScanStep::IoError { records };
            }

            let hdr = JournalHeaderS::from_disk_bytes(&record_buf[0..JBD2_DESCRIPTOR_HEADER_SIZE]);
            debug!(
                "[JBD2 replay] scan: phys_block={} h_magic=0x{:x} h_blocktype={} h_sequence={} \
                 expect_seq={}",
                record_phys, hdr.h_magic, hdr.h_blocktype, hdr.h_sequence, expect_seq
            );

            if hdr.h_magic != JBD2_MAGIC || hdr.h_sequence != expect_seq {
                return ScanStep::CleanEnd { records };
            }

            match hdr.h_blocktype {
                JBD2_BLOCKTYPE_DESCRIPTOR => {
                    let Some(tags) = self.parse_replay_tags(&record_buf, expect_seq) else {
                        // 描述符截断或 v3 校验失败视为尾事务未完整落盘，停止在上一已提交事务边界。
                        return ScanStep::CleanEnd { records };
                    };

                    for tag in tags {
                        ring.advance(&mut record_rel);
                        records = records.saturating_add(1);
                        if records > remaining_budget || ring.phys(record_rel).is_err() {
                            return ScanStep::CleanEnd { records };
                        }
                        if payloads.try_reserve(1).is_err() {
                            return ScanStep::IoError { records };
                        }
                        payloads.push(ReplayPayload {
                            tag,
                            journal_rel: record_rel,
                        });
                    }
                }
                JBD2_BLOCKTYPE_COMMIT => {
                    if self.use_csum_v3() && !self.verify_commit_v3(&record_buf) {
                        warn!("[JBD2 replay] commit block v3 checksum mismatch: tid={expect_seq}");
                        return ScanStep::CleanEnd { records };
                    }
                    let mut next_rel = record_rel;
                    ring.advance(&mut next_rel);
                    return ScanStep::Committed {
                        tx: ScannedTransaction {
                            tid: expect_seq,
                            next_rel,
                            payloads,
                        },
                        revoked,
                        records,
                    };
                }
                JBD2_BLOCKTYPE_REVOKE => {
                    let Some(blocks) = self.parse_revoke_blocks(&record_buf, expect_seq) else {
                        return ScanStep::CleanEnd { records };
                    };
                    if revoked.try_reserve(blocks.len()).is_err() {
                        return ScanStep::IoError { records };
                    }
                    revoked.extend(blocks);
                }
                _ => {
                    return ScanStep::CleanEnd { records };
                }
            }

            ring.advance(&mut record_rel);
        }

        ScanStep::CleanEnd { records }
    }

    /// Pass 2: 将已提交事务中未被后续 revoke 撤销的载荷校验后写回 home 块。
    fn apply_transaction<B: BlockDevice>(
        &self,
        block_dev: &mut B,
        ring: &ReplayRing<'_>,
        tx: &ScannedTransaction,
        revoke_map: &BTreeMap<AbsoluteBN, u32>,
    ) -> Option<(usize, usize, usize)> {
        let use_v3 = self.use_csum_v3();
        let mut committed: Vec<(usize, ReplayPayload, AbsoluteBN)> = Vec::new();
        for (idx, payload) in tx.payloads.iter().copied().enumerate() {
            let phys = payload.tag.block;
            if revoke_map
                .get(&phys)
                .is_some_and(|&rev_tid| seq_le(tx.tid, rev_tid))
            {
                debug!(
                    "[JBD2 replay] tid={} skip revoked meta_idx={} phys_block={}",
                    tx.tid, idx, phys
                );
                continue;
            }
            let meta_phys = ring.phys(payload.journal_rel).ok()?;
            committed.try_reserve(1).ok()?;
            committed.push((idx, payload, meta_phys));
        }

        let mut applied_payloads = 0usize;
        let mut journal_read_ops = 0usize;
        let mut home_write_ops = 0usize;
        let mut pos = 0usize;
        while pos < committed.len() {
            let run_start = pos;
            let mut run_end = pos + 1;
            const MAX_REPLAY_RUN_BLOCKS: usize = 16;
            while run_end < committed.len()
                && run_end - run_start < MAX_REPLAY_RUN_BLOCKS
                && committed[run_end].2.raw() == committed[run_end - 1].2.raw().saturating_add(1)
            {
                run_end += 1;
            }

            let run_len = run_end - run_start;
            let first_journal = committed[run_start].2;
            let mut data = crate::error::try_vec_zeroed(run_len * BLOCK_SIZE).ok()?;
            block_dev.read(&mut data, first_journal, run_len as u32).ok()?;
            journal_read_ops = journal_read_ops.saturating_add(1);

            if use_v3 {
                for rel_idx in 0..run_len {
                    let (_, payload, _) = committed[run_start + rel_idx];
                    let off = rel_idx * BLOCK_SIZE;
                    if !self.verify_payload_v3(
                        tx.tid,
                        &data[off..off + BLOCK_SIZE],
                        payload.tag.checksum,
                    ) {
                        warn!(
                            "[JBD2 replay] payload v3 checksum mismatch: tid={} block={}",
                            tx.tid, payload.tag.block
                        );
                        return None;
                    }
                }
            }

            let mut write_start = 0usize;
            while write_start < run_len {
                let first = run_start + write_start;
                let first_home = committed[first].1.tag.block;
                let mut write_end = write_start + 1;
                while write_end < run_len {
                    let prev = run_start + write_end - 1;
                    let next = run_start + write_end;
                    let prev_home = committed[prev].1.tag.block.raw();
                    let next_home = committed[next].1.tag.block.raw();
                    if next_home != prev_home.saturating_add(1) {
                        break;
                    }
                    write_end += 1;
                }

                for rel_idx in write_start..write_end {
                    let (idx, payload, _) = committed[run_start + rel_idx];
                    let off = rel_idx * BLOCK_SIZE;
                    if (payload.tag.flags & u32::from(JOURNAL_ESCAPE)) != 0 {
                        data[off..off + 4].copy_from_slice(&JBD2_MAGIC.to_be_bytes());
                    }
                    debug!(
                        "[JBD2 replay] tid={} apply meta_idx={} phys_block={}",
                        tx.tid, idx, payload.tag.block
                    );
                }

                let off = write_start * BLOCK_SIZE;
                let bytes = &data[off..write_end * BLOCK_SIZE];
                let write_count = write_end - write_start;
                block_dev.write(bytes, first_home, write_count as u32).ok()?;
                home_write_ops = home_write_ops.saturating_add(1);
                applied_payloads = applied_payloads.saturating_add(write_count);
                write_start = write_end;
            }

            pos = run_end;
        }

        Some((applied_payloads, journal_read_ops, home_write_ops))
    }

    /// Replays committed transactions using the journal inode logical-block map.
    pub(crate) fn replay_with_mapping<B: BlockDevice>(
        &mut self,
        block_dev: &mut B,
        journal_blocks: &[AbsoluteBN],
    ) -> ReplayStatus {
        let mut journal_rel = self.jbd2_super_block.s_start;
        if journal_rel == 0 {
            return ReplayStatus::Complete;
        }

        if !journal_blocks.is_empty() && journal_rel as usize >= journal_blocks.len() {
            warn!(
                "[JBD2] s_start={} >= journal_blocks.len()={}: invalid journal start",
                journal_rel,
                journal_blocks.len()
            );
            return ReplayStatus::Incomplete;
        }

        let maxlen = self.jbd2_super_block.s_maxlen;
        if maxlen == 0 {
            return ReplayStatus::Incomplete;
        }
        let Some(ring) = ReplayRing::new(self, journal_blocks) else {
            return ReplayStatus::Incomplete;
        };
        if journal_rel < ring.first_rel || journal_rel > ring.last_rel {
            return ReplayStatus::Incomplete;
        }

        let mut expect_seq = self.jbd2_super_block.s_sequence;
        let ring_len = ring.last_rel - ring.first_rel + 1;
        let mut remaining_budget = ring_len;

        debug!(
            "[JBD2 replay] begin: journal_sb_phys={} first_rel={} last_rel={} s_start(rel)={} \
             maxlen={} expect_seq={}",
            self.start_block, ring.first_rel, ring.last_rel, journal_rel, maxlen, expect_seq,
        );

        // Pass 1: 收集所有已提交事务及其跨事务 revoke 表。
        let mut scanned: Vec<ScannedTransaction> = Vec::new();
        let mut revoke_map: BTreeMap<AbsoluteBN, u32> = BTreeMap::new();
        let mut total_records = 0u64;
        let mut scan_failed = false;

        while remaining_budget > 0 {
            match self.scan_one_transaction(
                block_dev,
                &ring,
                journal_rel,
                expect_seq,
                remaining_budget,
            ) {
                ScanStep::Committed {
                    tx,
                    revoked,
                    records,
                } => {
                    total_records = total_records.saturating_add(u64::from(records));
                    remaining_budget = remaining_budget.saturating_sub(records);
                    for blk in revoked {
                        revoke_map.insert(blk, tx.tid);
                    }
                    journal_rel = tx.next_rel;
                    expect_seq = tx.tid.wrapping_add(1);
                    if scanned.try_reserve(1).is_err() {
                        scan_failed = true;
                        break;
                    }
                    scanned.push(tx);
                }
                ScanStep::CleanEnd { records } => {
                    total_records = total_records.saturating_add(u64::from(records));
                    break;
                }
                ScanStep::IoError { records } => {
                    total_records = total_records.saturating_add(u64::from(records));
                    scan_failed = true;
                    break;
                }
            }
        }

        if scan_failed {
            return ReplayStatus::Incomplete;
        }

        // Pass 2: 按提交顺序应用全部非撤销块，并校验 v3 载荷校验和。
        let mut total_transactions = 0usize;
        let mut total_payloads = 0usize;
        let mut total_applied_payloads = 0usize;
        let mut total_journal_read_ops = 0usize;
        let mut total_home_write_ops = 0usize;

        for tx in &scanned {
            let Some((applied, reads, writes)) =
                self.apply_transaction(block_dev, &ring, tx, &revoke_map)
            else {
                return ReplayStatus::Incomplete;
            };
            total_transactions = total_transactions.saturating_add(1);
            total_payloads = total_payloads.saturating_add(tx.payloads.len());
            total_applied_payloads = total_applied_payloads.saturating_add(applied);
            total_journal_read_ops = total_journal_read_ops.saturating_add(reads);
            total_home_write_ops = total_home_write_ops.saturating_add(writes);
            self.jbd2_super_block.s_start = tx.next_rel;
            self.jbd2_super_block.s_sequence = tx.tid.wrapping_add(1);
            self.sequence = self.jbd2_super_block.s_sequence;
        }

        if block_dev.flush().is_err() {
            return ReplayStatus::Incomplete;
        }

        self.jbd2_super_block.s_start = 0;
        self.jbd2_super_block.s_sequence = expect_seq;
        self.sequence = expect_seq;
        self.head = 0;

        let sb_block = self
            .journal_phys_block(journal_blocks, 0)
            .unwrap_or(self.start_block);
        if sb_block.raw() != 0
            && (self
                .write_journal_superblock_with_mapping(block_dev, journal_blocks)
                .is_err()
                || block_dev.flush().is_err())
        {
            return ReplayStatus::Incomplete;
        }

        if total_transactions > 0 {
            info!(
                "[JBD2 replay] recovered {} transaction(s), applied {}/{} blocks (next_seq={})",
                total_transactions,
                total_applied_payloads,
                total_payloads,
                self.jbd2_super_block.s_sequence
            );
        }
        debug!(
            "[JBD2 replay] end: transactions={} records={} payloads={} applied_payloads={} \
             journal_read_ops={} home_write_ops={} final_sequence={} final_s_start={}",
            total_transactions,
            total_records,
            total_payloads,
            total_applied_payloads,
            total_journal_read_ops,
            total_home_write_ops,
            self.jbd2_super_block.s_sequence,
            self.jbd2_super_block.s_start
        );

        ReplayStatus::Complete
    }
}

/// Debug helper that dumps the journal inode and journal superblock.
pub fn dump_journal_inode<B: BlockDevice>(fs: &mut Ext4FileSystem, block_dev: &mut Jbd2Dev<B>) {
    let Ok(journal_ino) = InodeNumber::new(8) else {
        return;
    };
    let Ok(mut indo) = fs.get_inode_by_num(block_dev, journal_ino) else {
        return;
    };
    let Ok(Some(datablock)) = resolve_inode_block(block_dev, &mut indo, 0) else {
        return;
    };
    let Ok(cached) = fs.datablock_cache.get_or_load(block_dev, datablock) else {
        return;
    };
    let sb = JournalSuperBllockS::from_disk_bytes(&cached.data);
    debug!("Journal Superblock:{sb:?}");
    debug!("Journal Inode:{indo:?}");
}

/// Creates the journal inode and writes its initial journal superblock.
pub fn create_journal_entry<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    block_dev: &mut Jbd2Dev<B>,
) -> Ext4Result<()> {
    // Allocate the journal area. Block 0 stores the journal superblock and the
    // remaining blocks hold descriptor/data/commit traffic.
    let journal_inode_num = JOURNAL_FILE_INODE;
    let free_block = fs.alloc_blocks(block_dev, 4096)?;

    // Ensure journal area starts clean: otherwise old image contents could look like valid
    // descriptor/commit blocks and replay would corrupt filesystem metadata.
    let zero = [0u8; BLOCK_SIZE];
    for &b in free_block.iter() {
        block_dev.write_blocks(&zero, b, 1, true)?;
    }
    // Build the journal inode metadata and map the allocated journal blocks.
    let mut jour_inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    jour_inode.i_links_count = 1;
    debug!(
        "When creating journal inode: iblock={:?}",
        jour_inode.i_block
    );
    let inode_size: usize = BLOCK_SIZE * free_block.len();
    jour_inode.i_size_lo = inode_size as u32;
    jour_inode.i_size_high = 0;
    jour_inode.i_blocks_lo = (inode_size / 512) as u32;
    jour_inode.l_i_blocks_high = 0;
    jour_inode.write_extend_header();
    build_file_block_mapping_with_inode_num(
        fs,
        &mut jour_inode,
        InodeNumber::new(journal_inode_num as u32)?,
        &free_block,
        block_dev,
    )?;
    debug!(
        "When creating journal inode: iblock={:?}",
        jour_inode.i_block
    );
    fs.finalize_inode_update(
        block_dev,
        InodeNumber::new(journal_inode_num as u32)?,
        &mut jour_inode,
        Ext4InodeMetadataUpdate::create(Ext4Inode::S_IFREG | 0o600),
    )?;

    let mut jbd2_sb = JournalSuperBllockS::default();

    if ext4_superblock_has_metadata_csum(&fs.superblock) {
        jbd2_sb.s_checksum_type = JBD2_CRC32C_CHKSUM;
    } else {
        jbd2_sb.s_checksum_type = 0;
    }

    // The first allocated block stores the journal superblock itself, so the
    // usable log length excludes that block and starts at relative block 1.
    jbd2_sb.s_maxlen = (free_block.len() - 1) as u32;
    jbd2_sb.s_start = 0;
    jbd2_sb.s_blocksize = BLOCK_SIZE_U32;
    jbd2_sb.s_sequence = 1;
    jbd2_sb.s_first = 1;
    jbd2_sb.s_uuid = fs.superblock.s_uuid;
    jbd2_update_superblock_checksum(&mut jbd2_sb);

    fs.datablock_cache
        .modify_new(block_dev, free_block[0], |data| {
            jbd2_sb.to_disk_bytes(data);
        })?;
    info!("Journal inode created!");
    Ok(())
}
