// OuroOS patch: on-disk Ext4 external extended attribute block (xattr) support.
//! Ext4 external extended attribute (xattr) block read, write, list, remove, and release.

use alloc::{string::String, vec::Vec};

use crate::{
    blockdev::{BlockDevice, Jbd2Dev},
    bmalloc::{AbsoluteBN, InodeNumber},
    config::BLOCK_SIZE,
    crc32c::{
        crc32c::ext4_superblock_has_metadata_csum, crc32c_append,
        ext4_crc32c_seed_from_superblock,
    },
    disknode::{Ext4Inode, Ext4TimeSpec},
    endian::{read_u16_le, read_u32_le, write_u16_le, write_u32_le},
    error::{Errno, Ext4Error, Ext4Result, try_vec_with_capacity},
    ext4::Ext4FileSystem,
    metadata::{Ext4InodeMetadataUpdate, Ext4MetadataReason},
};

/// On-disk magic number for Ext4 extended attribute blocks (`EXT4_XATTR_MAGIC`).
pub const EXT4_XATTR_MAGIC: u32 = 0xEA02_0000;
/// `XATTR_CREATE`: fail with `EEXIST` if attribute already exists.
pub const XATTR_CREATE: u32 = 0x1;
/// `XATTR_REPLACE`: fail with `ENODATA` if attribute does not exist.
pub const XATTR_REPLACE: u32 = 0x2;

const HEADER_SIZE: usize = 32;
const ENTRY_HEADER_SIZE: usize = 16;
const PAD_ROUND: usize = 4;

const IDX_USER: u8 = 1;
const IDX_POSIX_ACL_ACCESS: u8 = 2;
const IDX_POSIX_ACL_DEFAULT: u8 = 3;
const IDX_TRUSTED: u8 = 4;
const IDX_SECURITY: u8 = 6;
const IDX_SYSTEM: u8 = 7;

#[inline]
fn align4(n: usize) -> usize {
    (n + PAD_ROUND - 1) & !(PAD_ROUND - 1)
}

#[inline]
fn entry_disk_size(name_len: usize) -> usize {
    align4(ENTRY_HEADER_SIZE + name_len)
}

/// Maps a full Linux xattr name to `(e_name_index, suffix_bytes)`.
fn split_xattr_name(name: &str) -> Ext4Result<(u8, &[u8])> {
    if name == "system.posix_acl_access" {
        return Ok((IDX_POSIX_ACL_ACCESS, b""));
    }
    if name == "system.posix_acl_default" {
        return Ok((IDX_POSIX_ACL_DEFAULT, b""));
    }
    let (idx, suffix) = if let Some(rest) = name.strip_prefix("user.") {
        (IDX_USER, rest)
    } else if let Some(rest) = name.strip_prefix("trusted.") {
        (IDX_TRUSTED, rest)
    } else if let Some(rest) = name.strip_prefix("security.") {
        (IDX_SECURITY, rest)
    } else if let Some(rest) = name.strip_prefix("system.") {
        (IDX_SYSTEM, rest)
    } else {
        return Err(Ext4Error::unsupported());
    };
    if suffix.is_empty() || suffix.len() > 255 {
        return Err(Ext4Error::invalid_input());
    }
    Ok((idx, suffix.as_bytes()))
}

fn format_xattr_name(name_index: u8, suffix: &[u8]) -> Ext4Result<Option<String>> {
    let prefix = match name_index {
        IDX_USER => "user.",
        IDX_POSIX_ACL_ACCESS => {
            if !suffix.is_empty() {
                return Ok(None);
            }
            "system.posix_acl_access"
        }
        IDX_POSIX_ACL_DEFAULT => {
            if !suffix.is_empty() {
                return Ok(None);
            }
            "system.posix_acl_default"
        }
        IDX_TRUSTED => "trusted.",
        IDX_SECURITY => "security.",
        IDX_SYSTEM => "system.",
        _ => return Ok(None),
    };
    let Ok(suffix_str) = core::str::from_utf8(suffix) else {
        return Ok(None);
    };
    let mut out = String::new();
    out.try_reserve_exact(prefix.len() + suffix_str.len())
        .map_err(|_| Ext4Error::no_mem())?;
    out.push_str(prefix);
    out.push_str(suffix_str);
    Ok(Some(out))
}

/// Computes Linux `ext4_xattr_hash_entry` for one xattr entry.
fn hash_entry(name_suffix: &[u8], value: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    for &b in name_suffix {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(b);
    }
    if !value.is_empty() {
        let mut off = 0usize;
        while off + 4 <= value.len() {
            let word = u32::from_le_bytes([
                value[off],
                value[off + 1],
                value[off + 2],
                value[off + 3],
            ]);
            hash = (hash << 16) ^ (hash >> 16) ^ word;
            off += 4;
        }
        if off < value.len() {
            let mut tail = [0u8; 4];
            let rem = value.len() - off;
            tail[..rem].copy_from_slice(&value[off..]);
            let word = u32::from_le_bytes(tail);
            hash = (hash << 16) ^ (hash >> 16) ^ word;
        }
    }
    hash
}

fn xattr_block_csum(fs: &Ext4FileSystem, block_nr: AbsoluteBN, data: &[u8; BLOCK_SIZE]) -> u32 {
    let seed = ext4_crc32c_seed_from_superblock(&fs.superblock);
    let mut csum = crc32c_append(seed, &block_nr.raw().to_le_bytes());
    csum = crc32c_append(csum, &data[..16]);
    csum = crc32c_append(csum, &[0u8; 4]);
    crc32c_append(csum, &data[20..])
}

fn verify_xattr_block(fs: &Ext4FileSystem, block_nr: AbsoluteBN, data: &[u8; BLOCK_SIZE]) -> Ext4Result<u32> {
    let magic = read_u32_le(&data[0..4]);
    let refcount = read_u32_le(&data[4..8]);
    let blocks = read_u32_le(&data[8..12]);
    if magic != EXT4_XATTR_MAGIC || refcount == 0 || blocks != 1 {
        return Err(Ext4Error::corrupted());
    }
    if ext4_superblock_has_metadata_csum(&fs.superblock) {
        let stored = read_u32_le(&data[16..20]);
        if stored != xattr_block_csum(fs, block_nr, data) {
            return Err(Ext4Error::checksum());
        }
    }
    Ok(refcount)
}

struct ParsedEntry {
    name_index: u8,
    name: Vec<u8>,
    value: Vec<u8>,
}

fn parse_xattr_block(
    fs: &Ext4FileSystem,
    block_nr: AbsoluteBN,
    data: &[u8; BLOCK_SIZE],
) -> Ext4Result<(u32, Vec<ParsedEntry>)> {
    let refcount = verify_xattr_block(fs, block_nr, data)?;
    let mut entries = Vec::new();
    let mut off = HEADER_SIZE;
    while off + 4 <= BLOCK_SIZE {
        if read_u32_le(&data[off..off + 4]) == 0 {
            break;
        }
        if off + ENTRY_HEADER_SIZE > BLOCK_SIZE {
            return Err(Ext4Error::corrupted());
        }
        let name_len = data[off] as usize;
        let name_index = data[off + 1];
        let value_offs = read_u16_le(&data[off + 2..off + 4]) as usize;
        let value_inum = read_u32_le(&data[off + 4..off + 8]);
        let value_size = read_u32_le(&data[off + 8..off + 12]) as usize;
        let step = entry_disk_size(name_len);
        if off + step > BLOCK_SIZE {
            return Err(Ext4Error::corrupted());
        }
        if value_inum != 0 {
            return Err(Ext4Error::unsupported());
        }
        let mut name = try_vec_with_capacity(name_len)?;
        name.extend_from_slice(&data[off + ENTRY_HEADER_SIZE..off + ENTRY_HEADER_SIZE + name_len]);
        let mut value = try_vec_with_capacity(value_size)?;
        if value_size > 0 {
            let end = value_offs
                .checked_add(value_size)
                .ok_or_else(Ext4Error::corrupted)?;
            if value_offs < off + step || end > BLOCK_SIZE {
                return Err(Ext4Error::corrupted());
            }
            value.extend_from_slice(&data[value_offs..end]);
        }
        entries.try_reserve(1).map_err(|_| Ext4Error::no_mem())?;
        entries.push(ParsedEntry {
            name_index,
            name,
            value,
        });
        off += step;
    }
    Ok((refcount, entries))
}

fn encode_xattr_block(
    fs: &Ext4FileSystem,
    block_nr: AbsoluteBN,
    refcount: u32,
    entries: &mut [ParsedEntry],
    out: &mut [u8; BLOCK_SIZE],
) -> Ext4Result<()> {
    entries.sort_by(|a, b| {
        a.name_index
            .cmp(&b.name_index)
            .then_with(|| a.name.len().cmp(&b.name.len()))
            .then_with(|| a.name.as_slice().cmp(b.name.as_slice()))
    });

    let mut header_end = HEADER_SIZE;
    let mut val_cursor = BLOCK_SIZE;
    for e in entries.iter() {
        header_end = header_end
            .checked_add(entry_disk_size(e.name.len()))
            .ok_or_else(Ext4Error::no_space)?;
        let val_pad = align4(e.value.len());
        val_cursor = val_cursor
            .checked_sub(val_pad)
            .ok_or_else(Ext4Error::no_space)?;
    }
    // 4-byte NUL terminator after entries
    if header_end + 4 > val_cursor {
        return Err(Ext4Error::no_space());
    }

    out.fill(0);
    write_u32_le(EXT4_XATTR_MAGIC, &mut out[0..4]);
    write_u32_le(refcount, &mut out[4..8]);
    write_u32_le(1, &mut out[8..12]);

    let mut off = HEADER_SIZE;
    let mut vpos = BLOCK_SIZE;
    let mut block_hash: u32 = 0;

    for e in entries.iter() {
        let e_hash = hash_entry(&e.name, &e.value);
        if e_hash != 0 {
            block_hash = (block_hash << 16) ^ (block_hash >> 16) ^ e_hash;
        }
        let val_offs = if e.value.is_empty() {
            0u16
        } else {
            vpos -= align4(e.value.len());
            out[vpos..vpos + e.value.len()].copy_from_slice(&e.value);
            vpos as u16
        };
        out[off] = e.name.len() as u8;
        out[off + 1] = e.name_index;
        write_u16_le(val_offs, &mut out[off + 2..off + 4]);
        write_u32_le(0, &mut out[off + 4..off + 8]);
        write_u32_le(e.value.len() as u32, &mut out[off + 8..off + 12]);
        write_u32_le(e_hash, &mut out[off + 12..off + 16]);
        out[off + ENTRY_HEADER_SIZE..off + ENTRY_HEADER_SIZE + e.name.len()]
            .copy_from_slice(&e.name);
        off += entry_disk_size(e.name.len());
    }
    write_u32_le(block_hash, &mut out[12..16]);

    if ext4_superblock_has_metadata_csum(&fs.superblock) {
        let csum = xattr_block_csum(fs, block_nr, out);
        write_u32_le(csum, &mut out[16..20]);
    }
    Ok(())
}

fn load_xattr_block<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    device: &mut Jbd2Dev<B>,
    block_nr: AbsoluteBN,
) -> Ext4Result<[u8; BLOCK_SIZE]> {
    let cached = fs.datablock_cache.get_or_load(device, block_nr)?;
    if cached.data.len() < BLOCK_SIZE {
        return Err(Ext4Error::corrupted());
    }
    let mut buf = [0u8; BLOCK_SIZE];
    buf.copy_from_slice(&cached.data[..BLOCK_SIZE]);
    Ok(buf)
}

fn set_inode_file_acl(inode: &mut Ext4Inode, block: u64) {
    inode.i_file_acl_lo = block as u32;
    inode.l_i_file_acl_high = ((block >> 32) & 0xFFFF) as u16;
}

fn adjust_inode_xattr_sectors(inode: &mut Ext4Inode, add: bool) {
    let delta = (BLOCK_SIZE / 512) as u64;
    let cur = inode.blocks_count();
    let next = if add {
        cur.saturating_add(delta)
    } else {
        cur.saturating_sub(delta)
    };
    inode.i_blocks_lo = next as u32;
    inode.l_i_blocks_high = ((next >> 32) & 0xFFFF) as u16;
}

fn ctime_update() -> Ext4InodeMetadataUpdate {
    Ext4InodeMetadataUpdate {
        reason: Ext4MetadataReason::Flags,
        ctime: Some(Ext4TimeSpec::Now),
        ..Default::default()
    }
}

/// Reads an extended attribute value from an inode's on-disk external xattr block.
pub fn get_xattr<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
    name: &str,
) -> Ext4Result<Vec<u8>> {
    let (idx, suffix) = split_xattr_name(name)?;
    let inode = fs.get_inode_by_num(device, ino)?;
    let acl = inode.file_acl();
    if acl == 0 {
        return Err(Ext4Error::new(Errno::ENODATA));
    }
    let block_nr = AbsoluteBN::new(acl);
    let raw = load_xattr_block(fs, device, block_nr)?;
    let (_, entries) = parse_xattr_block(fs, block_nr, &raw)?;
    for entry in entries {
        if entry.name_index == idx && entry.name.as_slice() == suffix {
            return Ok(entry.value);
        }
    }
    Err(Ext4Error::new(Errno::ENODATA))
}

/// Lists all extended attribute names stored on an inode's on-disk external xattr block.
pub fn list_xattr<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
) -> Ext4Result<Vec<String>> {
    let inode = fs.get_inode_by_num(device, ino)?;
    let acl = inode.file_acl();
    if acl == 0 {
        return Ok(Vec::new());
    }
    let block_nr = AbsoluteBN::new(acl);
    let raw = load_xattr_block(fs, device, block_nr)?;
    let (_, entries) = parse_xattr_block(fs, block_nr, &raw)?;
    let mut names = try_vec_with_capacity(entries.len())?;
    for entry in entries {
        if let Some(full) = format_xattr_name(entry.name_index, &entry.name)? {
            names.push(full);
        }
    }
    Ok(names)
}

/// Sets or replaces an extended attribute on an inode, persisting via JBD2 journal.
pub fn set_xattr<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
    name: &str,
    value: &[u8],
    flags: u32,
) -> Ext4Result<()> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(Ext4Error::invalid_input());
    }
    let (idx, suffix) = split_xattr_name(name)?;
    let mut inode = fs.get_inode_by_num(device, ino)?;
    let old_acl = inode.file_acl();

    let (old_refcount, mut entries) = if old_acl != 0 {
        let block_nr = AbsoluteBN::new(old_acl);
        let raw = load_xattr_block(fs, device, block_nr)?;
        parse_xattr_block(fs, block_nr, &raw)?
    } else {
        (0, Vec::new())
    };

    let existing_pos = entries
        .iter()
        .position(|e| e.name_index == idx && e.name.as_slice() == suffix);
    if flags & XATTR_CREATE != 0 && existing_pos.is_some() {
        return Err(Ext4Error::already_exists());
    }
    if flags & XATTR_REPLACE != 0 && existing_pos.is_none() {
        return Err(Ext4Error::new(Errno::ENODATA));
    }

    let mut owned_val = try_vec_with_capacity(value.len())?;
    owned_val.extend_from_slice(value);
    if let Some(pos) = existing_pos {
        entries[pos].value = owned_val;
    } else {
        let mut owned_name = try_vec_with_capacity(suffix.len())?;
        owned_name.extend_from_slice(suffix);
        entries.try_reserve(1).map_err(|_| Ext4Error::no_mem())?;
        entries.push(ParsedEntry {
            name_index: idx,
            name: owned_name,
            value: owned_val,
        });
    }

    // Validate capacity BEFORE allocating any block on disk.
    let mut encoded = [0u8; BLOCK_SIZE];
    if old_acl != 0 && old_refcount == 1 {
        let block_nr = AbsoluteBN::new(old_acl);
        encode_xattr_block(fs, block_nr, 1, &mut entries, &mut encoded)?;
        fs.datablock_cache
            .modify_via_journal(device, block_nr, |dst| dst.copy_from_slice(&encoded))?;
        fs.finalize_inode_update(device, ino, &mut inode, ctime_update())?;
        return Ok(());
    }

    // Allocate a new exclusive xattr block (either first xattr or CoW of a shared block).
    encode_xattr_block(fs, AbsoluteBN::new(0), 1, &mut entries, &mut encoded)?;
    let new_block = fs.alloc_block(device)?;
    encode_xattr_block(fs, new_block, 1, &mut entries, &mut encoded)?;
    if let Err(err) = fs
        .datablock_cache
        .modify_new_via_journal(device, new_block, |dst| dst.copy_from_slice(&encoded))
    {
        fs.datablock_cache.invalidate(new_block);
        let _ = fs.free_block(device, new_block);
        return Err(err);
    }

    // If copying from a shared xattr block, decrement the old block's refcount.
    if old_acl != 0 && old_refcount > 1 {
        let old_block = AbsoluteBN::new(old_acl);
        let mut old_raw = load_xattr_block(fs, device, old_block)?;
        write_u32_le(old_refcount - 1, &mut old_raw[4..8]);
        if ext4_superblock_has_metadata_csum(&fs.superblock) {
            let csum = xattr_block_csum(fs, old_block, &old_raw);
            write_u32_le(csum, &mut old_raw[16..20]);
        }
        fs.datablock_cache
            .modify_via_journal(device, old_block, |dst| dst.copy_from_slice(&old_raw))?;
    } else if old_acl == 0 {
        adjust_inode_xattr_sectors(&mut inode, true);
    }

    set_inode_file_acl(&mut inode, new_block.raw());
    fs.finalize_inode_update(device, ino, &mut inode, ctime_update())?;
    Ok(())
}

/// Removes an extended attribute from an inode, freeing its xattr block when empty.
pub fn remove_xattr<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
    name: &str,
) -> Ext4Result<()> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    let (idx, suffix) = split_xattr_name(name)?;
    let mut inode = fs.get_inode_by_num(device, ino)?;
    let old_acl = inode.file_acl();
    if old_acl == 0 {
        return Err(Ext4Error::new(Errno::ENODATA));
    }
    let old_block = AbsoluteBN::new(old_acl);
    let old_raw = load_xattr_block(fs, device, old_block)?;
    let (old_refcount, mut entries) = parse_xattr_block(fs, old_block, &old_raw)?;
    let Some(pos) = entries
        .iter()
        .position(|e| e.name_index == idx && e.name.as_slice() == suffix)
    else {
        return Err(Ext4Error::new(Errno::ENODATA));
    };
    entries.remove(pos);

    if entries.is_empty() {
        release_inode_xattr_block(fs, device, &mut inode)?;
        fs.finalize_inode_update(device, ino, &mut inode, ctime_update())?;
        return Ok(());
    }

    let mut encoded = [0u8; BLOCK_SIZE];
    if old_refcount == 1 {
        encode_xattr_block(fs, old_block, 1, &mut entries, &mut encoded)?;
        fs.datablock_cache
            .modify_via_journal(device, old_block, |dst| dst.copy_from_slice(&encoded))?;
        fs.finalize_inode_update(device, ino, &mut inode, ctime_update())?;
        return Ok(());
    }

    // Copy-on-write for shared block with remaining attributes.
    let new_block = fs.alloc_block(device)?;
    encode_xattr_block(fs, new_block, 1, &mut entries, &mut encoded)?;
    if let Err(err) = fs
        .datablock_cache
        .modify_new_via_journal(device, new_block, |dst| dst.copy_from_slice(&encoded))
    {
        fs.datablock_cache.invalidate(new_block);
        let _ = fs.free_block(device, new_block);
        return Err(err);
    }
    let mut dec_raw = old_raw;
    write_u32_le(old_refcount - 1, &mut dec_raw[4..8]);
    if ext4_superblock_has_metadata_csum(&fs.superblock) {
        let csum = xattr_block_csum(fs, old_block, &dec_raw);
        write_u32_le(csum, &mut dec_raw[16..20]);
    }
    fs.datablock_cache
        .modify_via_journal(device, old_block, |dst| dst.copy_from_slice(&dec_raw))?;
    set_inode_file_acl(&mut inode, new_block.raw());
    fs.finalize_inode_update(device, ino, &mut inode, ctime_update())?;
    Ok(())
}

/// Detaches and releases an inode's external xattr block (`h_refcount` decrement / free).
pub(crate) fn release_inode_xattr_block<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    device: &mut Jbd2Dev<B>,
    inode: &mut Ext4Inode,
) -> Ext4Result<()> {
    let acl = inode.file_acl();
    if acl == 0 {
        return Ok(());
    }
    let block_nr = AbsoluteBN::new(acl);
    let mut raw = load_xattr_block(fs, device, block_nr)?;
    let refcount = verify_xattr_block(fs, block_nr, &raw)?;
    if refcount <= 1 {
        fs.datablock_cache.invalidate(block_nr);
        fs.free_block(device, block_nr)?;
    } else {
        write_u32_le(refcount - 1, &mut raw[4..8]);
        if ext4_superblock_has_metadata_csum(&fs.superblock) {
            let csum = xattr_block_csum(fs, block_nr, &raw);
            write_u32_le(csum, &mut raw[16..20]);
        }
        fs.datablock_cache
            .modify_via_journal(device, block_nr, |dst| dst.copy_from_slice(&raw))?;
    }
    set_inode_file_acl(inode, 0);
    adjust_inode_xattr_sectors(inode, false);
    Ok(())
}

/// Reads the persisted immutable/append flag bits (`FS_IMMUTABLE_FL | FS_APPEND_FL`) of an inode.
pub fn get_inode_user_flags<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
) -> Ext4Result<u32> {
    let inode = fs.get_inode_by_num(device, ino)?;
    Ok(inode.i_flags & (Ext4Inode::EXT4_IMMUTABLE_FL | Ext4Inode::EXT4_APPEND_FL))
}

/// Updates the persisted immutable/append flag bits of an inode via JBD2 journal.
pub fn set_inode_user_flags<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    ino: InodeNumber,
    user_flags: u32,
) -> Ext4Result<()> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    let mask = Ext4Inode::EXT4_IMMUTABLE_FL | Ext4Inode::EXT4_APPEND_FL;
    let mut inode = fs.get_inode_by_num(device, ino)?;
    inode.i_flags = (inode.i_flags & !mask) | (user_flags & mask);
    fs.finalize_inode_update(device, ino, &mut inode, ctime_update())
}
