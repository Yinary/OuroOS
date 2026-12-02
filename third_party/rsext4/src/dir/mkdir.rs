//! Directory creation helpers.

use alloc::{string::String, vec::Vec};

use crate::{
    alloc::string::ToString,
    blockdev::*,
    bmalloc::InodeNumber,
    checksum::update_ext4_dirblock_csum32,
    config::*,
    crc32c::ext4_superblock_has_metadata_csum,
    dir::{create_lost_found_directory, get_inode_with_num, insert_dir_entry, no_space_before_insert, normalize_path},
    disknode::*,
    endian::DiskFormat,
    entries::*,
    error::*,
    ext4::*,
    file::*,
    loopfile::*,
    metadata::Ext4InodeMetadataUpdate,
    superblock::Ext4Superblock,
};

/// Creates a directory inode and links it into the namespace.
///
/// The flow normalizes the path, ensures parent directories exist, builds the
/// new `.`/`..` block, persists the child inode, and finally links it into the
/// parent directory.
fn mkdir_internal<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
    existing_ok: bool,
    uid: u32,
    gid: u32,
) -> Ext4Result<Ext4Inode> {
    let norm_path = normalize_path(path);
    // Resolve trivial and already-existing paths before allocating anything.
    if norm_path.is_empty() {
        return Err(Ext4Error::invalid_input());
    }

    if norm_path == "/" {
        let root = fs.get_root(device)?;
        return if existing_ok {
            Ok(root)
        } else {
            Err(Ext4Error::already_exists())
        };
    }

    if let Some((_ino, inode)) = get_file_inode(fs, device, &norm_path)? {
        if existing_ok && inode.is_dir() {
            return Ok(inode);
        }
        return Err(Ext4Error::already_exists());
    }

    let parts: Vec<&str> = norm_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Err(Ext4Error::invalid_input());
    }

    // Materialize missing parent directories from the top down.
    let mut cur_path = String::new();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur_path.push('/');
        cur_path.push_str(part);
        ensure_directory(device, fs, &cur_path, uid, gid)?;
    }

    let child = parts
        .last()
        .ok_or_else(Ext4Error::invalid_input)?
        .to_string();
    let parent = if parts.len() == 1 {
        "/".to_string()
    } else {
        let mut p = String::new();
        for part in parts.iter().take(parts.len() - 1) {
            p.push('/');
            p.push_str(part);
        }
        p
    };

    let (parent_ino_num, parent_inode) =
        get_inode_with_num(fs, device, &parent)?.ok_or(Ext4Error::not_found())?;
    if !parent_inode.is_dir() {
        return Err(Ext4Error::not_dir());
    }

    if parent == "/" && child == "lost+found" {
        create_lost_found_directory(fs, device)?;
        return find_file(fs, device, "/lost+found");
    }

    let ino = create_directory(
        device,
        fs,
        (parent_ino_num, parent_inode),
        &child,
        0o755,
        (uid, gid),
    )?;
    fs.get_inode_by_num(device, ino)
}

// OuroOS patch: create exactly one directory under the resolved parent inode.
/// Creates a directory in an existing linear parent and returns its inode.
pub fn mkdir_in_parent<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
) -> Ext4Result<InodeNumber> {
    mkdir_in_parent_with_owner(device, fs, parent, name, mode, (0, 0))
}

/// 在指定父目录下创建子目录并设置属主/属组（父目录含 S_ISGID 时继承属组与 S_ISGID）。
pub fn mkdir_in_parent_with_owner<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
    (uid, gid): (u32, u32),
) -> Ext4Result<InodeNumber> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\0']) {
        return Err(Ext4Error::invalid_input());
    }
    if name.len() > Ext4DirEntry2::MAX_NAME_LEN as usize {
        return Err(Ext4Error::new(Errno::ENAMETOOLONG));
    }
    let dir = fs.get_inode_by_num(device, parent)?;
    if !dir.is_dir() {
        return Err(Ext4Error::not_dir());
    }
    if dir.i_flags & Ext4Inode::EXT4_INDEX_FL != 0 {
        return Err(Ext4Error::unsupported());
    }
    match find_named_entry_in_parent(fs, device, parent, &dir, name.as_bytes()) {
        Ok(_) => return Err(Ext4Error::already_exists()),
        Err(e) if e.code == Errno::ENOENT => {}
        Err(e) => return Err(e),
    }
    let (child_mode, child_gid) = if dir.i_mode & Ext4Inode::S_ISGID != 0 {
        (mode | Ext4Inode::S_ISGID, dir.gid())
    } else {
        (mode, gid)
    };
    create_directory(device, fs, (parent, dir), name, child_mode, (uid, child_gid))
}

fn create_directory<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    (parent_ino_num, mut parent_inode): (InodeNumber, Ext4Inode),
    child: &str,
    mode: u16,
    (uid, gid): (u32, u32),
) -> Ext4Result<InodeNumber> {
    let has_checksum = ext4_superblock_has_metadata_csum(&fs.superblock);
    let parent_new_links = parent_inode
        .i_links_count
        .checked_add(1)
        .ok_or_else(|| Ext4Error::new(Errno::EMLINK))?;
    // Allocate the child inode and its first directory block only after parent validation.
    let new_dir_ino = fs.alloc_inode(device)?;
    let data_block = match fs.alloc_block(device) {
        Ok(block) => block,
        Err(error) => {
            fs.free_inode(device, new_dir_ino)?;
            return Err(error);
        }
    };
    let initialized = (|| {
        let new_dir_gen = fs.get_inode_by_num(device, new_dir_ino)?.i_generation;

        // Initialize `.` and `..` through modify_new so mutations are persisted
        // in the cache entry rather than on a detached clone.
        // OuroOS patch: 新目录块经日志事务（. .. 入队与 inode/位图同事务）
        fs.datablock_cache.modify_new_via_journal(device, data_block, |data| {
            let dot_name = b".";
            let dot_rec_len = Ext4DirEntry2::entry_len(dot_name.len() as u8);
            let dot = Ext4DirEntry2::new(
                new_dir_ino.raw(),
                dot_rec_len,
                Ext4DirEntry2::EXT4_FT_DIR,
                dot_name,
            );

            let dotdot_name = b"..";
            let dotdot_rec_len = if has_checksum {
                (BLOCK_SIZE as u16)
                    .saturating_sub(dot_rec_len)
                    .saturating_sub(Ext4DirEntryTail::TAIL_LEN)
            } else {
                (BLOCK_SIZE as u16).saturating_sub(dot_rec_len)
            };
            let dotdot = Ext4DirEntry2::new(
                parent_ino_num.raw(),
                dotdot_rec_len,
                Ext4DirEntry2::EXT4_FT_DIR,
                dotdot_name,
            );

            dot.to_disk_bytes(&mut data[0..8]);
            let name_len = dot.name_len as usize;
            data[8..8 + name_len].copy_from_slice(&dot.name[..name_len]);

            let offset = dot_rec_len as usize;
            dotdot.to_disk_bytes(&mut data[offset..offset + 8]);
            let name_len = dotdot.name_len as usize;
            data[offset + 8..offset + 8 + name_len].copy_from_slice(&dotdot.name[..name_len]);

            if has_checksum {
                let tail = Ext4DirEntryTail::new();
                let tail_offset = BLOCK_SIZE - Ext4DirEntryTail::TAIL_LEN as usize;
                tail.to_disk_bytes(
                    &mut data[tail_offset..tail_offset + Ext4DirEntryTail::TAIL_LEN as usize],
                );
                update_ext4_dirblock_csum32(&fs.superblock, new_dir_ino.raw(), new_dir_gen, data);
            }
        })?;

        // Persist the child directory inode through the unified metadata path.
        let (group_idx, _idx) = fs.inode_allocator.global_to_group(new_dir_ino)?;
        let dir_mode = Ext4Inode::S_IFDIR | (mode & 0o7777);
        let mut new_inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
        new_inode.i_generation = new_dir_gen;
        new_inode.i_links_count = 2;
        new_inode.i_size_lo = BLOCK_SIZE as u32;
        new_inode.i_size_high = 0;
        new_inode.i_blocks_lo = (BLOCK_SIZE / 512) as u32;
        new_inode.l_i_blocks_high = 0;
        new_inode.i_flags = Ext4Inode::mask_flags_for_mode(
            dir_mode,
            parent_inode.i_flags & Ext4Inode::EXT4_FL_INHERITED,
        );
        build_file_block_mapping_with_inode_num(
            fs,
            &mut new_inode,
            new_dir_ino,
            &[data_block],
            device,
        )?;
        let mut create_update = Ext4InodeMetadataUpdate::create(dir_mode);
        create_update.uid = Some(uid);
        create_update.gid = Some(gid);
        if fs
            .superblock
            .has_feature_ro_compat(Ext4Superblock::EXT4_FEATURE_RO_COMPAT_PROJECT)
            && parent_inode.i_flags & Ext4Inode::EXT4_PROJINHERIT_FL != 0
        {
            create_update.projid = Some(parent_inode.i_projid);
        }
        fs.finalize_inode_update(device, new_dir_ino, &mut new_inode, create_update)?;
        Ok(group_idx)
    })();
    let group_idx = match initialized {
        Ok(group_idx) => group_idx,
        Err(error) => {
            fs.datablock_cache.invalidate(data_block);
            fs.free_block(device, data_block)?;
            fs.free_inode(device, new_dir_ino)?;
            return Err(error);
        }
    };

    if let Err(error) = insert_dir_entry(
        fs,
        device,
        parent_ino_num,
        &mut parent_inode,
        new_dir_ino,
        child,
        Ext4DirEntry2::EXT4_FT_DIR,
    ) {
        // OuroOS patch: the parent has not acquired a link to this inode.
        if no_space_before_insert(error) {
            let mut inode = fs.get_inode_by_num(device, new_dir_ino)?;
            free_inode(fs, device, new_dir_ino, &mut inode)?;
        }
        return Err(error);
    }
    fs.set_inode_links_count(device, parent_ino_num, parent_new_links)?;

    if let Some(desc) = fs.get_group_desc_mut(group_idx) {
        let newc = desc.used_dirs_count().saturating_add(1);
        desc.bg_used_dirs_count_lo = (newc & 0xFFFF) as u16;
        desc.bg_used_dirs_count_hi = ((newc >> 16) & 0xFFFF) as u16;
    }

    Ok(new_dir_ino)
}

pub(crate) fn ensure_directory<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
    uid: u32,
    gid: u32,
) -> Ext4Result<Ext4Inode> {
    mkdir_internal(device, fs, path, true, uid, gid)
}

/// Creates a directory and any missing parent directories (root-owned).
pub fn mkdir<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
) -> Ext4Result<Ext4Inode> {
    mkdir_internal(device, fs, path, false, 0, 0)
}

/// Creates a directory with explicit uid/gid ownership.
pub fn mkdir_with_owner<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
    uid: u32,
    gid: u32,
) -> Ext4Result<Ext4Inode> {
    mkdir_internal(device, fs, path, false, uid, gid)
}
