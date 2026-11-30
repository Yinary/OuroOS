//! Ext2 普通文件和目录项更新。每次操作暂存完整块，失败时恢复旧内容。

#![forbid(unsafe_code)]

use super::{
    directory, le16, le32, put16, put32, Device, Error, Group, Inode, Result, Volume, BLOCK_SIZE,
    DIRECTORY, GROUP_DESC_SIZE, INODE_SIZE, REGULAR, ROOT_INODE, TYPE_MASK,
};
use alloc::vec::Vec;

const DIRECT: usize = 12;
const LINK_MAX: u16 = 32_000;
const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;

struct Edit {
    block: u32,
    old: Vec<u8>,
    new: Vec<u8>,
}

struct Transaction<'a, D> {
    volume: &'a mut Volume<D>,
    edits: Vec<Edit>,
}

impl<'a, D: Device> Transaction<'a, D> {
    fn begin(volume: &'a mut Volume<D>) -> Result<Self> {
        if volume.failed {
            return Err(Error::Io);
        }
        if volume.readonly {
            return Err(Error::ReadOnly);
        }
        Ok(Self {
            volume,
            edits: Vec::new(),
        })
    }

    fn edit(&mut self, block: u32) -> Result<&mut [u8]> {
        if let Some(position) = self.edits.iter().position(|entry| entry.block == block) {
            return Ok(&mut self.edits[position].new);
        }
        let mut old = Vec::new();
        let mut new = Vec::new();
        old.try_reserve_exact(BLOCK_SIZE)
            .map_err(|_| Error::NoMemory)?;
        new.try_reserve_exact(BLOCK_SIZE)
            .map_err(|_| Error::NoMemory)?;
        self.edits.try_reserve(1).map_err(|_| Error::NoMemory)?;
        old.resize(BLOCK_SIZE, 0);
        self.volume.read_block(
            block,
            old.as_mut_slice().try_into().map_err(|_| Error::Invalid)?,
        )?;
        new.extend_from_slice(&old);
        self.edits.push(Edit { block, old, new });
        let last = self.edits.len() - 1;
        Ok(&mut self.edits[last].new)
    }

    fn inode(&mut self, offset: u64) -> Result<&mut [u8]> {
        let (block, start) = split_offset(offset)?;
        self.edit(block)?
            .get_mut(start..start + INODE_SIZE)
            .ok_or(Error::Invalid)
    }

    fn count(&mut self, group: &Group, inode: bool, allocate: bool) -> Result<()> {
        let group_limit = if inode {
            self.volume.geometry.inodes_per_group
        } else {
            self.volume.geometry.blocks_per_group
        };
        let volume_limit = if inode {
            self.volume.geometry.inodes
        } else {
            self.volume.geometry.blocks - self.volume.geometry.first_data_block
        };
        let (block, pos) = split_offset(group.offset)?;
        let desc = self.edit(block)?;
        let field = pos + group_count_offset(inode) as usize;
        let value = u32::from(le16(desc, field));
        put16(
            desc,
            field,
            adjust_count(value, group_limit, allocate)? as u16,
        );
        let sb = self.edit(1)?;
        let field = if inode { 16 } else { 12 };
        let value = le32(sb, field);
        put32(sb, field, adjust_count(value, volume_limit, allocate)?);
        Ok(())
    }

    fn group_free(&mut self, group: &Group, inode: bool) -> Result<u16> {
        let offset = group.offset + group_count_offset(inode);
        let (block, pos) = split_offset(offset)?;
        if let Some(edit) = self.edits.iter().find(|edit| edit.block == block) {
            return Ok(le16(&edit.new, pos));
        }
        let mut raw = [0; 2];
        self.volume.device.read_at(offset, &mut raw)?;
        Ok(u16::from_le_bytes(raw))
    }

    fn bitmap(&mut self, group: &Group, inode: bool, bit: u32, allocate: bool) -> Result<()> {
        let bitmap = if inode {
            group.inode_bitmap
        } else {
            group.block_bitmap
        };
        let bits = self.edit(bitmap)?;
        let byte = bits.get_mut((bit / 8) as usize).ok_or(Error::Invalid)?;
        let mask = 1 << (bit % 8);
        if (*byte & mask == 0) != allocate {
            return Err(Error::Invalid);
        }
        *byte ^= mask;
        self.count(group, inode, allocate)
    }

    fn allocate(&mut self, preferred_group: u32, inode: bool) -> Result<u32> {
        let g = &self.volume.geometry;
        let (groups, first, total, stride) = if inode {
            (g.groups, 1, g.inodes, g.inodes_per_group)
        } else {
            (
                g.groups,
                g.first_data_block,
                g.blocks - g.first_data_block,
                g.blocks_per_group,
            )
        };
        for step in 0..groups {
            let index = ((u64::from(preferred_group) + u64::from(step)) % u64::from(groups)) as u32;
            let group = self.volume.group(index)?;
            if self.group_free(&group, inode)? == 0 {
                continue;
            }
            let base = index.checked_mul(stride).ok_or(Error::Invalid)?;
            let begin = base.checked_add(first).ok_or(Error::Invalid)?;
            let limit = stride.min(total.checked_sub(base).ok_or(Error::Invalid)?);
            let minimum = if inode {
                self.volume.geometry.first_inode.saturating_sub(begin)
            } else {
                0
            };
            let bitmap = if inode {
                group.inode_bitmap
            } else {
                group.block_bitmap
            };
            let bytes = self.edit(bitmap)?;
            let bit = (minimum..limit)
                .find(|&bit| bytes[(bit / 8) as usize] & (1 << (bit % 8)) == 0)
                .ok_or(Error::Invalid)?;
            let id = begin.checked_add(bit).ok_or(Error::Invalid)?;
            if !inode {
                self.volume.check_data_block(id)?;
            }
            self.bitmap(&group, inode, bit, true)?;
            return Ok(id);
        }
        Err(Error::NoSpace)
    }

    fn free_inode(&mut self, ino: u32) -> Result<()> {
        let g = &self.volume.geometry;
        if ino < g.first_inode || ino > g.inodes {
            return Err(Error::Invalid);
        }
        let index = (ino - 1) / g.inodes_per_group;
        let bit = (ino - 1) % g.inodes_per_group;
        let group = self.volume.group(index)?;
        self.bitmap(&group, true, bit, false)
    }

    fn free_block(&mut self, block: u32) -> Result<()> {
        self.volume.check_data_block(block)?;
        let pos = block - self.volume.geometry.first_data_block;
        let stride = self.volume.geometry.blocks_per_group;
        let group = self.volume.group(pos / stride)?;
        self.bitmap(&group, false, pos % stride, false)
    }

    fn read_block_tx(&mut self, block: u32, dst: &mut [u8; BLOCK_SIZE]) -> Result<()> {
        if let Some(edit) = self.edits.iter().find(|entry| entry.block == block) {
            dst.copy_from_slice(&edit.new);
            return Ok(());
        }
        self.volume.read_block(block, dst)
    }

    fn adjust_used_dirs(&mut self, ino: u32, inc: bool) -> Result<()> {
        let index = (ino - 1) / self.volume.geometry.inodes_per_group;
        let group = self.volume.group(index)?;
        let (block, pos) = split_offset(group.offset)?;
        let desc = self.edit(block)?;
        let field = pos + 16;
        let cur = le16(desc, field);
        let next = if inc {
            cur.checked_add(1).ok_or(Error::Invalid)?
        } else {
            cur.checked_sub(1).ok_or(Error::Invalid)?
        };
        put16(desc, field, next);
        Ok(())
    }

    fn commit(self) -> Result<()> {
        for (index, edit) in self.edits.iter().enumerate() {
            if let Err(err) = self
                .volume
                .device
                .write_at(block_offset(edit.block), &edit.new)
            {
                return self.rollback(index + 1, err);
            }
        }
        if let Err(err) = self.volume.device.flush() {
            let written = self.edits.len();
            return self.rollback(written, err);
        }
        Ok(())
    }

    fn rollback(self, attempted: usize, error: Error) -> Result<()> {
        let mut failed = false;
        for edit in self.edits[..attempted].iter().rev() {
            failed |= self
                .volume
                .device
                .write_at(block_offset(edit.block), &edit.old)
                .is_err();
        }
        failed |= self.volume.device.flush().is_err();
        if failed {
            self.volume.failed = true;
            Err(Error::Io)
        } else {
            Err(error)
        }
    }
}

fn group_count_offset(inode: bool) -> u64 {
    if inode {
        14
    } else {
        12
    }
}

fn adjust_count(value: u32, limit: u32, allocate: bool) -> Result<u32> {
    let next = if allocate {
        value.checked_sub(1)
    } else {
        value.checked_add(1)
    };
    next.filter(|&count| count <= limit).ok_or(Error::Invalid)
}

fn split_offset(offset: u64) -> Result<(u32, usize)> {
    Ok((
        (offset / BLOCK_SIZE as u64)
            .try_into()
            .map_err(|_| Error::Invalid)?,
        (offset % BLOCK_SIZE as u64) as usize,
    ))
}

fn block_offset(block: u32) -> u64 {
    u64::from(block) * BLOCK_SIZE as u64
}

fn name_len(name: &[u8]) -> Result<usize> {
    if name.is_empty()
        || name.len() > 255
        || matches!(name, b"." | b"..")
        || name.iter().any(|&b| b == 0 || b == b'/')
    {
        return Err(Error::Invalid);
    }
    Ok(dir_size(name.len()))
}

fn dir_size(name: usize) -> usize {
    (8 + name + 3) & !3
}

struct Slot {
    block: u32,
    offset: usize,
    length: usize,
    split: Option<usize>,
}

struct Hit {
    block: u32,
    offset: usize,
    next: usize,
    previous: Option<usize>,
    ino: u32,
}

fn touch(raw: &mut [u8], now: u32) {
    put32(raw, 12, now);
    put32(raw, 16, now);
}

fn write_entry(
    data: &mut [u8],
    offset: usize,
    length: usize,
    ino: u32,
    file_type: u8,
    name: &[u8],
) {
    let entry = &mut data[offset..offset + length];
    entry.fill(0);
    put32(entry, 0, ino);
    put16(entry, 4, length as u16);
    entry[6] = name.len() as u8;
    entry[7] = file_type;
    entry[8..8 + name.len()].copy_from_slice(name);
}

impl<D: Device> Volume<D> {
    fn data_block_group(&mut self, block: u32) -> Result<(Group, u32)> {
        let g = &self.geometry;
        if block < g.first_data_block || block >= g.blocks {
            return Err(Error::Invalid);
        }
        let index = (block - g.first_data_block) / g.blocks_per_group;
        let bit = block - g.group_bounds(index)?.start;
        let descriptors = g.groups.div_ceil((BLOCK_SIZE / GROUP_DESC_SIZE) as u32);
        let table_blocks = g
            .inodes_per_group
            .div_ceil((BLOCK_SIZE / INODE_SIZE) as u32);
        if g.has_superblock(index) && bit <= descriptors {
            return Err(Error::Invalid);
        }
        let group = self.group(index)?;
        if block == group.block_bitmap
            || block == group.inode_bitmap
            || block
                .checked_sub(group.inode_table)
                .is_some_and(|i| i < table_blocks)
        {
            return Err(Error::Invalid);
        }
        Ok((group, bit))
    }

    fn check_data_block(&mut self, block: u32) -> Result<()> {
        self.data_block_group(block).map(|_| ())
    }

    fn check_allocated_block(&mut self, block: u32) -> Result<()> {
        let (group, bit) = self.data_block_group(block)?;
        let mut byte = [0];
        self.device.read_at(
            block_offset(group.block_bitmap) + u64::from(bit / 8),
            &mut byte,
        )?;
        if byte[0] & (1 << (bit % 8)) == 0 {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    fn inode_offset(&mut self, ino: u32) -> Result<u64> {
        let stride = self.geometry.inodes_per_group;
        let group = self.group((ino - 1) / stride)?;
        Ok(block_offset(group.inode_table) + u64::from((ino - 1) % stride) * INODE_SIZE as u64)
    }

    fn regular(&mut self, ino: u32) -> Result<Inode> {
        let inode = self.read_inode(ino)?;
        if inode.is_dir() {
            return Err(Error::IsDir);
        }
        if inode.mode() & TYPE_MASK != REGULAR || inode.flags() != 0 || inode.links() == 0 {
            return Err(Error::Unsupported);
        }
        Ok(inode)
    }

    fn scan_directory(
        &mut self,
        dir: &Inode,
        name: &[u8],
        want: usize,
    ) -> Result<(Option<Hit>, Option<Slot>)> {
        if !dir.is_dir() {
            return Err(Error::NotDir);
        }
        if dir.flags() != 0 {
            return Err(Error::Unsupported);
        }
        if dir.size() % BLOCK_SIZE as u64 != 0 || dir.size() == 0 {
            return Err(Error::Invalid);
        }
        if dir.size() / BLOCK_SIZE as u64 > u64::from(self.geometry.blocks) {
            return Err(Error::Invalid);
        }
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(BLOCK_SIZE)
            .map_err(|_| Error::NoMemory)?;
        buffer.resize(BLOCK_SIZE, 0);
        let buffer = buffer.first_chunk_mut::<BLOCK_SIZE>().ok_or(Error::Io)?;
        let mut slot = None;
        for logical in 0..dir.size() / BLOCK_SIZE as u64 {
            let block = self.mapped_block(dir, logical)?.ok_or(Error::Invalid)?;
            self.check_allocated_block(block)?;
            self.read_block(block, buffer)?;
            let mut offset = 0;
            let mut previous = None;
            while offset < BLOCK_SIZE {
                let entry = directory::entry_at(buffer, offset)?;
                if entry.ino > self.geometry.inodes {
                    return Err(Error::Invalid);
                }
                let len = entry.next - offset;
                if entry.ino != 0 && entry.name == name {
                    return Ok((
                        Some(Hit {
                            block,
                            offset,
                            next: entry.next,
                            previous,
                            ino: entry.ino,
                        }),
                        slot,
                    ));
                }
                let used = if entry.ino == 0 {
                    0
                } else {
                    dir_size(entry.name.len())
                };
                if slot.is_none() && len - used >= want {
                    slot = Some(Slot {
                        block,
                        offset: offset + used,
                        length: len - used,
                        split: (used != 0).then_some(offset),
                    });
                }
                previous = Some(offset);
                offset = entry.next;
            }
        }
        Ok((None, slot))
    }

    fn insert_slot(&mut self, dir: &Inode, name: &[u8]) -> Result<Slot> {
        let needed = name_len(name)?;
        let (hit, slot) = self.scan_directory(dir, name, needed)?;
        if hit.is_some() {
            return Err(Error::Exists);
        }
        slot.ok_or(Error::Unsupported)
    }

    /// 在现有线性目录块中创建空的普通文件，返回新 inode。
    pub(crate) fn create(
        &mut self,
        parent: u32,
        name: &[u8],
        mode: u16,
        owner: (u32, u32),
        now: u32,
    ) -> Result<u32> {
        let mut tx = Transaction::begin(self)?;
        if !matches!(mode & TYPE_MASK, 0 | REGULAR) {
            return Err(Error::Unsupported);
        }
        let dir = tx.volume.read_inode(parent)?;
        let slot = tx.volume.insert_slot(&dir, name)?;
        let group = (parent - 1) / tx.volume.geometry.inodes_per_group;
        let ino = tx.allocate(group, true)?;
        let offset = tx.volume.inode_offset(ino)?;
        let raw = tx.inode(offset)?;
        raw.fill(0);
        put16(raw, 0, REGULAR | (mode & 0o7777));
        put16(raw, 2, owner.0 as u16);
        put16(raw, 120, (owner.0 >> 16) as u16);
        put16(raw, 24, owner.1 as u16);
        put16(raw, 122, (owner.1 >> 16) as u16);
        put16(raw, 26, 1);
        put32(raw, 8, now);
        touch(raw, now);
        insert(&mut tx, slot, ino, FT_REG_FILE, name)?;
        touch(tx.inode(dir.offset)?, now);
        tx.commit()?;
        Ok(ino)
    }

    /// 在线性目录中创建子目录（自动初始化 `.` / `..` 并递增组目录计数）。
    pub(crate) fn mkdir(
        &mut self,
        parent: u32,
        name: &[u8],
        mode: u16,
        owner: (u32, u32),
        now: u32,
    ) -> Result<u32> {
        let mut tx = Transaction::begin(self)?;
        let dir = tx.volume.read_inode(parent)?;
        if !dir.is_dir() {
            return Err(Error::NotDir);
        }
        if dir.links() >= LINK_MAX {
            return Err(Error::TooManyLinks);
        }
        let slot = insert_slot_or_grow(&mut tx, parent, &dir, name)?;
        let group = (parent - 1) / tx.volume.geometry.inodes_per_group;
        let ino = tx.allocate(group, true)?;
        let data_block = tx.allocate(group, false)?;
        tx.adjust_used_dirs(ino, true)?;

        let blk = tx.edit(data_block)?;
        blk.fill(0);
        write_entry(blk, 0, 12, ino, FT_DIR, b".");
        write_entry(blk, 12, BLOCK_SIZE - 12, parent, FT_DIR, b"..");

        let offset = tx.volume.inode_offset(ino)?;
        let raw = tx.inode(offset)?;
        raw.fill(0);
        put16(raw, 0, DIRECTORY | (mode & 0o7777));
        put16(raw, 2, owner.0 as u16);
        put16(raw, 120, (owner.0 >> 16) as u16);
        put32(raw, 4, BLOCK_SIZE as u32);
        put16(raw, 24, owner.1 as u16);
        put16(raw, 122, (owner.1 >> 16) as u16);
        put16(raw, 26, 2);
        put32(raw, 28, (BLOCK_SIZE / 512) as u32);
        put32(raw, 40, data_block);
        put32(raw, 8, now);
        touch(raw, now);

        insert(&mut tx, slot, ino, FT_DIR, name)?;
        let parent_raw = tx.inode(dir.offset)?;
        put16(parent_raw, 26, dir.links() + 1);
        touch(parent_raw, now);
        tx.commit()?;
        Ok(ino)
    }

    /// 删除空目录，回收其数据块与 inode 并递减父目录链接数与组目录计数。
    pub(crate) fn rmdir(&mut self, parent: u32, name: &[u8], now: u32) -> Result<u32> {
        let mut tx = Transaction::begin(self)?;
        name_len(name)?;
        let dir = tx.volume.read_inode(parent)?;
        let (hit, _) = tx.volume.scan_directory(&dir, name, 0)?;
        let hit = hit.ok_or(Error::NotFound)?;
        if hit.ino == ROOT_INODE {
            return Err(Error::Invalid);
        }
        let target = tx.volume.read_inode(hit.ino)?;
        if !target.is_dir() {
            return Err(Error::NotDir);
        }
        if target.flags() != 0 {
            return Err(Error::Unsupported);
        }
        if !tx.volume.dir_is_empty(&target)? {
            return Err(Error::NotEmpty);
        }
        free_direct_inode(&mut tx, hit.ino, &target, now)?;
        tx.adjust_used_dirs(hit.ino, false)?;
        remove_hit(&mut tx, &hit)?;
        let parent_raw = tx.inode(dir.offset)?;
        put16(parent_raw, 26, dir.links().saturating_sub(1));
        touch(parent_raw, now);
        tx.commit()?;
        Ok(hit.ino)
    }

    /// 调整普通文件长度（支持直接块范围内的缩短释放与稀疏扩展清尾）。
    pub(crate) fn truncate(&mut self, ino: u32, length: u64, now: u32) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        let inode = tx.volume.regular(ino)?;
        if length > (DIRECT * BLOCK_SIZE) as u64
            || (DIRECT..15).any(|index| inode.pointer(index) != 0)
        {
            return Err(Error::Unsupported);
        }
        let old = inode.size();
        if length == old {
            touch(tx.inode(inode.offset)?, now);
            return tx.commit();
        }
        let mut pointers = [0u32; DIRECT];
        for (i, slot) in pointers.iter_mut().enumerate() {
            let block = inode.pointer(i);
            if block != 0 {
                tx.volume.check_allocated_block(block)?;
            }
            *slot = block;
        }
        let mut freed_sectors = 0u32;
        if length > old {
            let old_usize = old as usize;
            if old_usize % BLOCK_SIZE != 0 {
                let block = pointers[old_usize / BLOCK_SIZE];
                if block != 0 {
                    tx.edit(block)?[old_usize % BLOCK_SIZE..BLOCK_SIZE].fill(0);
                }
            }
        } else {
            let new_usize = length as usize;
            let keep_blocks = new_usize.div_ceil(BLOCK_SIZE);
            if new_usize % BLOCK_SIZE != 0 {
                let block = pointers[new_usize / BLOCK_SIZE];
                if block != 0 {
                    tx.edit(block)?[new_usize % BLOCK_SIZE..BLOCK_SIZE].fill(0);
                }
            }
            for block in pointers.iter_mut().skip(keep_blocks) {
                if *block != 0 {
                    tx.free_block(*block)?;
                    *block = 0;
                    freed_sectors += (BLOCK_SIZE / 512) as u32;
                }
            }
        }
        let raw = tx.inode(inode.offset)?;
        for (i, &block) in pointers.iter().enumerate() {
            put32(raw, 40 + 4 * i, block);
        }
        let sectors = le32(raw, 28)
            .checked_sub(freed_sectors)
            .ok_or(Error::Invalid)?;
        put32(raw, 28, sectors);
        put32(raw, 4, length as u32);
        put32(raw, 108, (length >> 32) as u32);
        touch(raw, now);
        tx.commit()
    }

    /// 同卷移动或重命名文件/目录（支持 `no_replace`；若回收了被覆盖的孤立 inode 则返回其编号）。
    pub(crate) fn rename(
        &mut self,
        old_parent: u32,
        old_name: &[u8],
        new_parent: u32,
        new_name: &[u8],
        no_replace: bool,
        now: u32,
    ) -> Result<Option<u32>> {
        let mut tx = Transaction::begin(self)?;
        name_len(old_name)?;
        name_len(new_name)?;
        if old_parent == new_parent && old_name == new_name {
            let dir = tx.volume.read_inode(old_parent)?;
            let (hit, _) = tx.volume.scan_directory(&dir, old_name, 0)?;
            hit.ok_or(Error::NotFound)?;
            return Ok(None);
        }
        let old_dir = tx.volume.read_inode(old_parent)?;
        let new_dir = tx.volume.read_inode(new_parent)?;
        let (src_hit, _) = tx.volume.scan_directory(&old_dir, old_name, 0)?;
        let src_hit = src_hit.ok_or(Error::NotFound)?;
        let src_inode = tx.volume.read_inode(src_hit.ino)?;
        let src_is_dir = src_inode.is_dir();
        let src_ft = if src_is_dir {
            FT_DIR
        } else {
            match src_inode.mode() & TYPE_MASK {
                REGULAR => FT_REG_FILE,
                0xa000 => 7,
                _ => return Err(Error::Unsupported),
            }
        };

        // 禁止将目录移动到自身子树之下。
        if src_is_dir && old_parent != new_parent {
            let mut cur = new_parent;
            let mut steps = 0usize;
            while cur != ROOT_INODE {
                if cur == src_hit.ino {
                    return Err(Error::Invalid);
                }
                cur = tx.volume.lookup(cur, b"..")?;
                steps += 1;
                if steps > 4096 {
                    return Err(Error::Invalid);
                }
            }
            if new_dir.links() >= LINK_MAX {
                return Err(Error::TooManyLinks);
            }
        }

        let (dst_hit, _) = tx.volume.scan_directory(&new_dir, new_name, 0)?;
        let mut reclaimed = None;
        if let Some(ref dh) = dst_hit {
            if no_replace {
                return Err(Error::Exists);
            }
            if dh.ino == src_hit.ino {
                return Ok(None);
            }
            let dst_inode = tx.volume.read_inode(dh.ino)?;
            let dst_is_dir = dst_inode.is_dir();
            if src_is_dir && !dst_is_dir {
                return Err(Error::NotDir);
            }
            if !src_is_dir && dst_is_dir {
                return Err(Error::IsDir);
            }
            if dst_is_dir {
                if dh.ino == ROOT_INODE {
                    return Err(Error::Invalid);
                }
                if !tx.volume.dir_is_empty(&dst_inode)? {
                    return Err(Error::NotEmpty);
                }
                free_direct_inode(&mut tx, dh.ino, &dst_inode, now)?;
                tx.adjust_used_dirs(dh.ino, false)?;
                reclaimed = Some(dh.ino);
            } else if dst_inode.links() == 1 {
                free_direct_inode(&mut tx, dh.ino, &dst_inode, now)?;
                reclaimed = Some(dh.ino);
            } else {
                let raw = tx.inode(dst_inode.offset)?;
                put16(raw, 26, dst_inode.links() - 1);
                put32(raw, 12, now);
            }
            // 原地覆写目标目录项的 inode 与 file_type。
            let dst_blk = tx.edit(dh.block)?;
            put32(dst_blk, dh.offset, src_hit.ino);
            dst_blk[dh.offset + 7] = src_ft;
        }

        // 从源父目录移除旧项（若同目录且已覆写目标项，先移除源项不会影响目标项偏移）。
        remove_hit(&mut tx, &src_hit)?;

        if dst_hit.is_none() {
            // 在目标父目录插入新项（通过 tx-aware 扫描，兼容同目录重命名释放的空间）。
            let slot = insert_slot_or_grow_tx(&mut tx, new_parent, &new_dir, new_name)?;
            insert(&mut tx, slot, src_hit.ino, src_ft, new_name)?;
        }

        // 若移动了目录且跨父目录，更新其 `..` 与两父目录链接数。
        if src_is_dir {
            if old_parent != new_parent {
                let first_blk = src_inode.pointer(0);
                if first_blk == 0 {
                    return Err(Error::Invalid);
                }
                let blk = tx.edit(first_blk)?;
                let mut dotdot_off = None;
                {
                    let blk_arr: &[u8; BLOCK_SIZE] =
                        (&*blk).try_into().map_err(|_| Error::Invalid)?;
                    let mut off = 0;
                    while off < BLOCK_SIZE {
                        let entry = directory::entry_at(blk_arr, off)?;
                        if entry.ino != 0 && entry.name == b".." {
                            dotdot_off = Some(off);
                            break;
                        }
                        off = entry.next;
                    }
                }
                let dotdot_off = dotdot_off.ok_or(Error::Invalid)?;
                put32(blk, dotdot_off, new_parent);
                let old_raw = tx.inode(old_dir.offset)?;
                put16(old_raw, 26, old_dir.links().saturating_sub(1));
                touch(old_raw, now);

                let new_raw = tx.inode(new_dir.offset)?;
                let base_links = le16(new_raw, 26);
                let delta = if dst_hit.is_some() { 0 } else { 1 };
                put16(new_raw, 26, base_links + delta);
                touch(new_raw, now);
            } else if dst_hit.is_some() {
                // 同父目录下用目录覆盖了另一个空目录：父目录链接数减 1。
                let old_raw = tx.inode(old_dir.offset)?;
                let base_links = le16(old_raw, 26);
                put16(old_raw, 26, base_links.saturating_sub(1));
                touch(old_raw, now);
            } else {
                touch(tx.inode(old_dir.offset)?, now);
            }
        } else {
            touch(tx.inode(old_dir.offset)?, now);
            if old_parent != new_parent {
                touch(tx.inode(new_dir.offset)?, now);
            }
        }
        put32(tx.inode(src_inode.offset)?, 12, now);
        tx.commit()?;
        Ok(reclaimed)
    }

    /// 修改 inode 的 07777 权限位并更新 ctime。
    pub(crate) fn chmod(&mut self, ino: u32, mode: u16, now: u32) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        let inode = tx.volume.read_inode(ino)?;
        let raw = tx.inode(inode.offset)?;
        let new_mode = (inode.mode() & TYPE_MASK) | (mode & 0o7777);
        put16(raw, 0, new_mode);
        put32(raw, 12, now);
        tx.commit()
    }

    /// 修改 inode 的属主与属组（None 保留），并按 POSIX 清除普通文件的 set-ID 位。
    pub(crate) fn chown(
        &mut self,
        ino: u32,
        uid: Option<u32>,
        gid: Option<u32>,
        now: u32,
    ) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        let inode = tx.volume.read_inode(ino)?;
        let raw = tx.inode(inode.offset)?;
        if let Some(u) = uid {
            put16(raw, 2, u as u16);
            put16(raw, 120, (u >> 16) as u16);
        }
        if let Some(g) = gid {
            put16(raw, 24, g as u16);
            put16(raw, 122, (g >> 16) as u16);
        }
        if (uid.is_some() || gid.is_some()) && inode.mode() & TYPE_MASK == REGULAR {
            let mut m = inode.mode();
            m &= !0o4000;
            if m & 0o0010 != 0 {
                m &= !0o2000;
            }
            put16(raw, 0, m);
        }
        put32(raw, 12, now);
        tx.commit()
    }

    /// 更新 inode 的 atime/mtime 并刷新 ctime。
    pub(crate) fn utimens(
        &mut self,
        ino: u32,
        atime: Option<u32>,
        mtime: Option<u32>,
        now: u32,
    ) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        let inode = tx.volume.read_inode(ino)?;
        let raw = tx.inode(inode.offset)?;
        if let Some(a) = atime {
            put32(raw, 8, a);
        }
        if let Some(m) = mtime {
            put32(raw, 16, m);
        }
        put32(raw, 12, now);
        tx.commit()
    }

    fn dir_is_empty(&mut self, dir: &Inode) -> Result<bool> {
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(BLOCK_SIZE)
            .map_err(|_| Error::NoMemory)?;
        buffer.resize(BLOCK_SIZE, 0);
        let buffer = buffer.first_chunk_mut::<BLOCK_SIZE>().ok_or(Error::Io)?;
        for logical in 0..dir.size() / BLOCK_SIZE as u64 {
            let block = self.mapped_block(dir, logical)?.ok_or(Error::Invalid)?;
            self.read_block(block, buffer)?;
            let mut offset = 0;
            while offset < BLOCK_SIZE {
                let entry = directory::entry_at(buffer, offset)?;
                if entry.ino != 0 && entry.name != b"." && entry.name != b".." {
                    return Ok(false);
                }
                offset = entry.next;
            }
        }
        Ok(true)
    }

    /// 通过直接块指针写入普通文件，成功返回完整写入量。
    pub(crate) fn write_file(
        &mut self,
        ino: u32,
        offset: u64,
        data: &[u8],
        now: u32,
    ) -> Result<usize> {
        let mut tx = Transaction::begin(self)?;
        let inode = tx.volume.regular(ino)?;
        if data.is_empty() {
            return Ok(0);
        }
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Range)?;
        if end.max(inode.size()) > (DIRECT * BLOCK_SIZE) as u64
            || (DIRECT..15).any(|index| inode.pointer(index) != 0)
        {
            return Err(Error::Unsupported);
        }
        let preferred = (ino - 1) / tx.volume.geometry.inodes_per_group;
        let mut pointers = [0; DIRECT];
        for index in 0..DIRECT {
            let block = inode.pointer(index);
            if block != 0 {
                if pointers[..index].contains(&block) {
                    return Err(Error::Invalid);
                }
                tx.volume.check_allocated_block(block)?;
            }
            pointers[index] = block;
        }
        let old = inode.size() as usize;
        let offset = offset as usize;
        if offset > old && old % BLOCK_SIZE != 0 {
            let block = pointers[old / BLOCK_SIZE];
            if block != 0 {
                let stop = (offset - (old / BLOCK_SIZE) * BLOCK_SIZE).min(BLOCK_SIZE);
                tx.edit(block)?[old % BLOCK_SIZE..stop].fill(0);
            }
        }
        let mut extra_sectors = 0;
        let mut written = 0;
        while written < data.len() {
            let pos = offset + written;
            let logical = pos / BLOCK_SIZE;
            let start = pos % BLOCK_SIZE;
            let count = (BLOCK_SIZE - start).min(data.len() - written);
            let block = &mut pointers[logical];
            if *block == 0 {
                *block = tx.allocate(preferred, false)?;
                tx.edit(*block)?.fill(0);
                extra_sectors += (BLOCK_SIZE / 512) as u32;
            }
            tx.edit(*block)?[start..start + count].copy_from_slice(&data[written..written + count]);
            written += count;
        }
        let raw = tx.inode(inode.offset)?;
        for (i, &block) in pointers.iter().enumerate() {
            put32(raw, 40 + 4 * i, block);
        }
        let sectors = le32(raw, 28)
            .checked_add(extra_sectors)
            .ok_or(Error::Invalid)?;
        put32(raw, 28, sectors);
        put32(raw, 4, inode.size().max(end) as u32);
        touch(raw, now);
        tx.commit()?;
        Ok(written)
    }

    /// 在现有目录块内为普通文件添加硬链接。
    pub(crate) fn link(&mut self, parent: u32, ino: u32, name: &[u8], now: u32) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        let dir = tx.volume.read_inode(parent)?;
        let inode = tx.volume.regular(ino)?;
        let slot = tx.volume.insert_slot(&dir, name)?;
        if inode.links() >= LINK_MAX {
            return Err(Error::TooManyLinks);
        }
        let raw = tx.inode(inode.offset)?;
        put16(raw, 26, inode.links() + 1);
        put32(raw, 12, now);
        insert(&mut tx, slot, ino, FT_REG_FILE, name)?;
        touch(tx.inode(dir.offset)?, now);
        tx.commit()
    }

    /// 删除普通文件名。调用方须保证最后一个链接删除时没有打开引用。
    pub(crate) fn unlink(&mut self, parent: u32, name: &[u8], now: u32) -> Result<()> {
        let mut tx = Transaction::begin(self)?;
        name_len(name)?;
        let dir = tx.volume.read_inode(parent)?;
        let (hit, _) = tx.volume.scan_directory(&dir, name, 0)?;
        let hit = hit.ok_or(Error::NotFound)?;
        let inode = tx.volume.regular(hit.ino)?;
        if inode.links() == 1 {
            free_direct_inode(&mut tx, hit.ino, &inode, now)?;
        } else {
            let raw = tx.inode(inode.offset)?;
            put16(raw, 26, inode.links() - 1);
            put32(raw, 12, now);
        }
        remove_hit(&mut tx, &hit)?;
        touch(tx.inode(dir.offset)?, now);
        tx.commit()
    }
}

fn free_direct_inode<D: Device>(
    tx: &mut Transaction<'_, D>,
    ino: u32,
    inode: &Inode,
    now: u32,
) -> Result<()> {
    if (DIRECT..15).any(|index| inode.pointer(index) != 0) || le32(&inode.raw, 104) != 0 {
        return Err(Error::Unsupported);
    }
    let mut sectors = 0;
    for index in 0..DIRECT {
        let block = inode.pointer(index);
        if block != 0 {
            tx.free_block(block)?;
            sectors += (BLOCK_SIZE / 512) as u32;
        }
    }
    if sectors != le32(&inode.raw, 28) {
        return Err(Error::Invalid);
    }
    tx.free_inode(ino)?;
    let raw = tx.inode(inode.offset)?;
    raw.fill(0);
    put32(raw, 20, now.max(1));
    Ok(())
}

fn remove_hit<D: Device>(tx: &mut Transaction<'_, D>, hit: &Hit) -> Result<()> {
    let data = tx.edit(hit.block)?;
    if let Some(previous) = hit.previous {
        put16(data, previous + 4, (hit.next - previous) as u16);
    } else {
        data[hit.offset..hit.next].fill(0);
        put16(data, hit.offset + 4, (hit.next - hit.offset) as u16);
    }
    Ok(())
}

fn grow_dir_block<D: Device>(
    tx: &mut Transaction<'_, D>,
    parent_ino: u32,
    dir: &Inode,
) -> Result<Slot> {
    let cur_blocks = (dir.size() / BLOCK_SIZE as u64) as usize;
    if cur_blocks >= DIRECT {
        return Err(Error::NoSpace);
    }
    let preferred = (parent_ino - 1) / tx.volume.geometry.inodes_per_group;
    let new_block = tx.allocate(preferred, false)?;
    tx.edit(new_block)?.fill(0);
    let raw = tx.inode(dir.offset)?;
    put32(raw, 40 + cur_blocks * 4, new_block);
    put32(raw, 4, ((cur_blocks + 1) * BLOCK_SIZE) as u32);
    let sectors = le32(raw, 28)
        .checked_add((BLOCK_SIZE / 512) as u32)
        .ok_or(Error::Invalid)?;
    put32(raw, 28, sectors);
    Ok(Slot {
        block: new_block,
        offset: 0,
        length: BLOCK_SIZE,
        split: None,
    })
}

fn insert_slot_or_grow<D: Device>(
    tx: &mut Transaction<'_, D>,
    parent_ino: u32,
    dir: &Inode,
    name: &[u8],
) -> Result<Slot> {
    let needed = name_len(name)?;
    let (hit, slot) = tx.volume.scan_directory(dir, name, needed)?;
    if hit.is_some() {
        return Err(Error::Exists);
    }
    match slot {
        Some(s) => Ok(s),
        None => grow_dir_block(tx, parent_ino, dir),
    }
}

fn insert_slot_or_grow_tx<D: Device>(
    tx: &mut Transaction<'_, D>,
    parent_ino: u32,
    dir: &Inode,
    name: &[u8],
) -> Result<Slot> {
    let needed = name_len(name)?;
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(BLOCK_SIZE)
        .map_err(|_| Error::NoMemory)?;
    buffer.resize(BLOCK_SIZE, 0);
    let buffer = buffer.first_chunk_mut::<BLOCK_SIZE>().ok_or(Error::Io)?;
    let mut slot = None;
    for logical in 0..dir.size() / BLOCK_SIZE as u64 {
        let block = tx
            .volume
            .mapped_block(dir, logical)?
            .ok_or(Error::Invalid)?;
        tx.read_block_tx(block, buffer)?;
        let mut offset = 0;
        while offset < BLOCK_SIZE {
            let entry = directory::entry_at(buffer, offset)?;
            let len = entry.next - offset;
            let used = if entry.ino == 0 {
                0
            } else {
                dir_size(entry.name.len())
            };
            if slot.is_none() && len - used >= needed {
                slot = Some(Slot {
                    block,
                    offset: offset + used,
                    length: len - used,
                    split: (used != 0).then_some(offset),
                });
            }
            offset = entry.next;
        }
    }
    match slot {
        Some(s) => Ok(s),
        None => grow_dir_block(tx, parent_ino, dir),
    }
}

fn insert<D: Device>(
    tx: &mut Transaction<'_, D>,
    slot: Slot,
    ino: u32,
    file_type: u8,
    name: &[u8],
) -> Result<()> {
    let data = tx.edit(slot.block)?;
    if let Some(previous) = slot.split {
        put16(data, previous + 4, (slot.offset - previous) as u16);
    }
    write_entry(data, slot.offset, slot.length, ino, file_type, name);
    Ok(())
}
