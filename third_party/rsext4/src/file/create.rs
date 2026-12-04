//! 文件、特殊节点与符号链接的 inode 分配和目录项发布。
use super::{delete::rollback_entry_insert, *};

// OuroOS patch: create a regular file by parent inode.
/// Creates an empty regular file in an existing, linear directory.
pub fn create_regular_inode<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
) -> Ext4Result<InodeNumber> {
    if mode & Ext4Inode::S_IFMT != Ext4Inode::S_IFREG {
        return Err(Ext4Error::unsupported());
    }
    create_empty_inode(device, fs, parent, name, mode, 0, None)
}

// OuroOS patch: 按父 inode 创建无盘上数据块的 FIFO。
/// 创建命名管道节点，管道数据由内核打开时管理。
pub fn create_fifo_inode<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
    owner: (u32, u32),
) -> Ext4Result<InodeNumber> {
    create_empty_inode(
        device,
        fs,
        parent,
        name,
        Ext4Inode::S_IFIFO | (mode & 0o7777),
        0,
        Some(owner),
    )
}

// OuroOS patch: 特殊节点复用分配、设备号编码与发布回滚。
/// 在父目录中创建普通文件或特殊节点，并保存调用者的文件系统身份。
pub fn create_special_inode<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
    rdev: u64,
    owner: (u32, u32),
) -> Ext4Result<InodeNumber> {
    create_empty_inode(device, fs, parent, name, mode, rdev, Some(owner))
}

fn create_empty_inode<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    parent: InodeNumber,
    name: &str,
    mode: u16,
    rdev: u64,
    owner: Option<(u32, u32)>,
) -> Ext4Result<InodeNumber> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    let ftype = mode & Ext4Inode::S_IFMT;
    let kind = match ftype {
        Ext4Inode::S_IFREG => Ext4DirEntry2::EXT4_FT_REG_FILE,
        Ext4Inode::S_IFIFO => Ext4DirEntry2::EXT4_FT_FIFO,
        Ext4Inode::S_IFCHR => Ext4DirEntry2::EXT4_FT_CHRDEV,
        Ext4Inode::S_IFBLK => Ext4DirEntry2::EXT4_FT_BLKDEV,
        Ext4Inode::S_IFSOCK => Ext4DirEntry2::EXT4_FT_SOCK,
        _ => return Err(Ext4Error::unsupported()),
    };
    let special = ftype != Ext4Inode::S_IFREG;
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\0']) {
        return Err(Ext4Error::invalid_input());
    }
    if name.len() > Ext4DirEntry2::MAX_NAME_LEN as usize {
        return Err(Ext4Error::new(Errno::ENAMETOOLONG));
    }
    let mut dir = fs.get_inode_by_num(device, parent)?;
    if !dir.is_dir() {
        return Err(Ext4Error::not_dir());
    }
    if dir.i_flags & Ext4Inode::EXT4_INDEX_FL != 0 {
        return Err(Ext4Error::unsupported());
    }
    // OuroOS patch: 复用 directory_index 完成 O(1) 重名检查，避免每建一文件全量扫描目录块。
    match find_named_entry_in_parent(fs, device, parent, &dir, name.as_bytes()) {
        Ok(_) => return Err(Ext4Error::already_exists()),
        Err(e) if e.code == Errno::ENOENT => {}
        Err(e) => return Err(e),
    }

    let original = dir;
    let ino = fs.alloc_inode(device)?;
    let mut inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    inode.i_links_count = 1;
    inode.i_flags =
        Ext4Inode::mask_flags_for_mode(mode, dir.i_flags & Ext4Inode::EXT4_FL_INHERITED);
    if !special && fs.superblock.has_extents() {
        inode.i_flags |= Ext4Inode::EXT4_EXTENTS_FL;
        inode.write_extend_header();
    }
    if matches!(ftype, Ext4Inode::S_IFCHR | Ext4Inode::S_IFBLK) {
        let major = ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff);
        let minor = (rdev & 0xff) | ((rdev >> 12) & !0xff);
        if major < 256 && minor < 256 {
            inode.i_block[0] = ((major << 8) | minor) as u32;
        } else {
            inode.i_block[1] = ((minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)) as u32;
        }
    }
    let mut update = Ext4InodeMetadataUpdate::create(mode);
    if let Some((uid, gid)) = owner {
        update.uid = Some(uid);
        update.gid = Some(if dir.i_mode & Ext4Inode::S_ISGID != 0 {
            dir.gid()
        } else {
            gid
        });
    }
    if let Err(error) = fs.finalize_inode_update(device, ino, &mut inode, update) {
        if special {
            discard_new_special(fs, device, ino).map_err(|_| Ext4Error::io())?;
        } else {
            discard_unpublished_inode(fs, device, ino, &[]);
        }
        return Err(error);
    }
    // OuroOS patch: 沿用并增量维护 directory_index，避免连续建文件反复重建索引与全盘扫描。
    let mut index = fs
        .directory_index
        .take()
        .filter(|index| index.parent == parent);
    let hint = index.as_ref().map_or(0, |index| index.insertion);
    match insert_dir_entry_with_hint(fs, device, parent, &mut dir, ino, name, kind, hint) {
        Ok((logical, block)) => {
            if let Some(mut cache) = index.take() {
                if cache.remember(name.as_bytes(), block).is_ok() {
                    cache.inserted(&dir, logical);
                    fs.directory_index = Some(cache);
                }
            }
        }
        Err(error) => {
            if special {
                if !no_space_before_insert(error) {
                    rollback_entry_insert(fs, device, parent, ino, name, &original, &dir)
                        .map_err(|_| Ext4Error::io())?;
                }
                discard_new_special(fs, device, ino).map_err(|_| Ext4Error::io())?;
            } else if no_space_before_insert(error) {
                free_inode(fs, device, ino, &mut inode)?;
            }
            return Err(error);
        }
    }
    Ok(ino)
}

fn discard_new_special<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    dev: &mut Jbd2Dev<B>,
    ino: InodeNumber,
) -> Ext4Result<()> {
    let empty = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    fs.modify_inode(dev, ino, |out| *out = empty)?;
    fs.free_inode(dev, ino)
}

fn discard_unpublished_inode_blocks<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    device: &mut Jbd2Dev<B>,
    data_blocks: &[AbsoluteBN],
) {
    for &blk in data_blocks {
        fs.datablock_cache.invalidate(blk);
        if let Err(e) = fs.free_block(device, blk) {
            warn!("discard unpublished file block failed block={blk} err={e:?} ({e})");
        }
    }
}

fn discard_unpublished_inode<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    device: &mut Jbd2Dev<B>,
    inode_num: InodeNumber,
    data_blocks: &[AbsoluteBN],
) {
    discard_unpublished_inode_blocks(fs, device, data_blocks);
    if let Err(e) = fs.free_inode(device, inode_num) {
        warn!("discard unpublished inode failed ino={inode_num} err={e:?} ({e})");
    }
}

fn store_inline_symlink(inode: &mut Ext4Inode, target: &[u8]) {
    let mut raw = [0; 60];
    raw[..target.len()].copy_from_slice(target);
    for (word, chunk) in inode.i_block.iter_mut().zip(raw.chunks_exact(4)) {
        *word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
}

// OuroOS patch: 按父 inode 创建符号链接，失败时撤销目录项及子 inode 分配。
/// 在父目录下创建符号链接。目标文本直接保存，长度须小于一个文件系统块。
pub fn create_symlink_inode<B: BlockDevice>(
    fs: &mut Ext4FileSystem,
    dev: &mut Jbd2Dev<B>,
    parent: InodeNumber,
    name: &str,
    target: &str,
    uid: u32,
    gid: u32,
) -> Ext4Result<()> {
    if fs.readonly {
        return Err(Ext4Error::read_only());
    }
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\0']) {
        return Err(Ext4Error::invalid_input());
    }
    if target.is_empty() {
        return Err(Ext4Error::not_found());
    }
    if name.len() > Ext4DirEntry2::MAX_NAME_LEN as usize || target.len() >= BLOCK_SIZE {
        return Err(Ext4Error::new(Errno::ENAMETOOLONG));
    }
    let original = fs.get_inode_by_num(dev, parent)?;
    match find_named_entry_in_parent(fs, dev, parent, &original, name.as_bytes()) {
        Ok(_) => return Err(Ext4Error::already_exists()),
        Err(e) if e.code == Errno::ENOENT => {}
        Err(e) => return Err(e),
    }
    if original.i_flags & Ext4Inode::EXT4_IMMUTABLE_FL != 0 {
        return Err(Ext4Error::new(Errno::EPERM));
    }
    if target.len() >= 60 && !fs.superblock.has_extents() {
        return Err(Ext4Error::unsupported());
    }

    let ino = fs.alloc_inode(dev)?;
    let mut inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    inode.i_links_count = 1;
    inode.i_size_lo = target.len() as u32;
    let mode = Ext4Inode::S_IFLNK | 0o777;
    inode.i_flags =
        Ext4Inode::mask_flags_for_mode(mode, original.i_flags & Ext4Inode::EXT4_FL_INHERITED);
    let mut update = Ext4InodeMetadataUpdate::create(mode);
    update.uid = Some(uid);
    update.gid = Some(if original.i_mode & Ext4Inode::S_ISGID != 0 {
        original.gid()
    } else {
        gid
    });
    if fs
        .superblock
        .has_feature_ro_compat(Ext4Superblock::EXT4_FEATURE_RO_COMPAT_PROJECT)
        && original.i_flags & Ext4Inode::EXT4_PROJINHERIT_FL != 0
    {
        update.projid = Some(original.i_projid);
    }
    let mut block = None;
    let prepared = (|| {
        if target.len() < 60 {
            store_inline_symlink(&mut inode, target.as_bytes());
        } else {
            let data_block = fs.alloc_block(dev)?;
            block = Some(data_block);
            fs.datablock_cache
                .modify_new_via_journal(dev, data_block, |data| {
                    data.fill(0);
                    data[..target.len()].copy_from_slice(target.as_bytes());
                })?;
            inode.i_blocks_lo = (BLOCK_SIZE / 512) as u32;
            inode.i_flags |= Ext4Inode::EXT4_EXTENTS_FL;
            inode.write_extend_header();
            ExtentTree::with_checksum(&mut inode, &fs.superblock, ino).insert_extent(
                fs,
                Ext4Extent::new(0, data_block.raw(), 1),
                dev,
            )?;
        }
        fs.finalize_inode_update(dev, ino, &mut inode, update)
    })();
    let failure = match prepared {
        Ok(()) => {
            let mut dir = original;
            let e = match insert_dir_entry(
                fs,
                dev,
                parent,
                &mut dir,
                ino,
                name,
                Ext4DirEntry2::EXT4_FT_SYMLINK,
            ) {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            if !no_space_before_insert(e) {
                rollback_entry_insert(fs, dev, parent, ino, name, &original, &dir)
                    .map_err(|_| Ext4Error::io())?;
            }
            e
        }
        Err(e) => e,
    };
    // 清空已写入的 inode 槽，再归还位图中的 inode 和数据块。
    let empty = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    fs.modify_inode(dev, ino, |out| *out = empty)
        .map_err(|_| Ext4Error::io())?;
    if let Some(block) = block {
        fs.datablock_cache.invalidate(block);
        fs.free_block(dev, block).map_err(|_| Ext4Error::io())?;
    }
    fs.free_inode(dev, ino).map_err(|_| Ext4Error::io())?;
    Err(failure)
}

/// Create a symbolic link (root-owned).
pub fn create_symbol_link<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    src_path: &str,
    dst_path: &str,
) -> Ext4Result<()> {
    create_symbol_link_with_owner(device, fs, src_path, dst_path, 0, 0)
}

/// Create a symbolic link with explicit uid/gid ownership.
pub fn create_symbol_link_with_owner<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    src_path: &str,
    dst_path: &str,
    uid: u32,
    gid: u32,
) -> Ext4Result<()> {
    // Validate the source and destination before allocating the new symlink.
    let src_norm = normalize_path(src_path);
    let dst_norm = normalize_path(dst_path);

    if get_file_inode(fs, device, &src_norm)?.is_none() {
        return Err(Ext4Error::invalid_input());
    }
    if get_file_inode(fs, device, &dst_norm)?.is_some() {
        return Err(Ext4Error::invalid_input());
    }

    // Split the destination into parent directory and entry name.
    let (parent, child) = if let Some(pos) = dst_norm.rfind('/') {
        let p = if pos == 0 {
            "/".to_string()
        } else {
            dst_norm[..pos].to_string()
        };
        let c = dst_norm[pos + 1..].to_string();
        (p, c)
    } else {
        ("/".to_string(), dst_norm)
    };

    let (parent_ino_num, parent_inode) =
        match get_inode_with_num(fs, device, &parent).ok().flatten() {
            Some(v) => v,
            None => return Err(Ext4Error::invalid_input()),
        };
    if !parent_inode.is_dir() {
        return Err(Ext4Error::invalid_input());
    }

    // Allocate and populate the new symlink inode.
    let new_ino = fs.alloc_inode(device)?;

    let target_bytes = src_path.as_bytes();
    let target_len = target_bytes.len();
    let size_lo = (target_len as u64 & 0xffffffff) as u32;
    let size_hi = ((target_len as u64) >> 32) as u32;
    let symlink_mode = Ext4Inode::S_IFLNK | 0o777;

    let mut new_inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    new_inode.i_links_count = 1;
    new_inode.i_size_lo = size_lo;
    new_inode.i_size_high = size_hi;
    new_inode.i_flags = Ext4Inode::mask_flags_for_mode(
        symlink_mode,
        parent_inode.i_flags & Ext4Inode::EXT4_FL_INHERITED,
    );

    if target_len == 0 {
        new_inode.i_blocks_lo = 0;
        new_inode.l_i_blocks_high = 0;
        new_inode.i_block = [0; 15];
    } else if target_len < 60 {
        // Fast symlink: store the target directly inside `i_block`.
        store_inline_symlink(&mut new_inode, target_bytes);
        new_inode.i_blocks_lo = 0;
        new_inode.l_i_blocks_high = 0;
    } else {
        // Long symlink: spill the target path into data blocks.
        let mut data_blocks: Vec<AbsoluteBN> = Vec::new();
        let mut remaining = target_len;
        let mut src_off = 0usize;

        while remaining > 0 {
            if !fs.superblock.has_extents() && data_blocks.len() >= 12 {
                discard_unpublished_inode(fs, device, new_ino, &data_blocks);
                return Err(Ext4Error::unsupported());
            }

            let blk = fs.alloc_block(device)?;
            let write_len = core::cmp::min(remaining, BLOCK_SIZE);
            if let Err(e) = fs.datablock_cache.modify_new(device, blk, |data| {
                for b in data.iter_mut() {
                    *b = 0;
                }
                let end = src_off + write_len;
                data[..write_len].copy_from_slice(&target_bytes[src_off..end]);
            }) {
                fs.datablock_cache.invalidate(blk);
                if let Err(free_err) = fs.free_block(device, blk) {
                    warn!(
                        "discard failed symlink block failed block={blk} err={free_err:?} \
                         ({free_err})"
                    );
                }
                discard_unpublished_inode(fs, device, new_ino, &data_blocks);
                return Err(e);
            }

            data_blocks.push(blk);
            remaining -= write_len;
            src_off += write_len;
        }

        let used_datablocks = data_blocks.len() as u64;
        let iblocks_used = used_datablocks.saturating_mul(BLOCK_SIZE as u64 / 512) as u32;
        new_inode.i_blocks_lo = iblocks_used;
        new_inode.l_i_blocks_high = 0; // iblocks_used is u32, so high part is 0

        build_file_block_mapping_with_inode_num(fs, &mut new_inode, new_ino, &data_blocks, device)?;
    }

    let mut create_update = Ext4InodeMetadataUpdate::create(symlink_mode);
    create_update.uid = Some(uid);
    create_update.gid = Some(gid);
    if fs
        .superblock
        .has_feature_ro_compat(Ext4Superblock::EXT4_FEATURE_RO_COMPAT_PROJECT)
        && parent_inode.i_flags & Ext4Inode::EXT4_PROJINHERIT_FL != 0
    {
        create_update.projid = Some(parent_inode.i_projid);
    }

    fs.finalize_inode_update(device, new_ino, &mut new_inode, create_update)?;

    // Publish the new symlink by inserting its directory entry.
    let mut parent_inode_copy = parent_inode;
    insert_dir_entry(
        fs,
        device,
        parent_ino_num,
        &mut parent_inode_copy,
        new_ino,
        &child,
        Ext4DirEntry2::EXT4_FT_SYMLINK,
    )?;

    Ok(())
}

/// Create a file entry, creating missing parent directories on demand (root-owned).
pub fn mkfile<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
    initial_data: Option<&[u8]>,
    file_type: Option<u8>,
) -> Ext4Result<Ext4Inode> {
    mkfile_with_owner(device, fs, path, initial_data, file_type, 0, 0)
}

/// Create a file entry with explicit uid/gid ownership.
pub fn mkfile_with_owner<B: BlockDevice>(
    device: &mut Jbd2Dev<B>,
    fs: &mut Ext4FileSystem,
    path: &str,
    initial_data: Option<&[u8]>,
    file_type: Option<u8>,
    uid: u32,
    gid: u32,
) -> Ext4Result<Ext4Inode> {
    // Normalize first so all later path splitting uses one canonical form.
    let norm_path = normalize_path(path);
    if norm_path.is_empty() || norm_path == "/" {
        return Err(Ext4Error::invalid_input());
    }

    // Refuse to overwrite an existing entry.
    if get_file_inode(fs, device, &norm_path)?.is_some() {
        return Err(Ext4Error::already_exists());
    }

    // Split the normalized path into parent directory and leaf name.
    let mut valid_path = norm_path;
    let split_point = match valid_path.rfind('/') {
        Some(v) => v,
        None => return Err(Ext4Error::invalid_input()),
    };
    let child = valid_path.split_off(split_point)[1..].to_string();
    if child.is_empty() {
        return Err(Ext4Error::invalid_input());
    }
    let parent = if valid_path.is_empty() {
        "/".to_string()
    } else {
        valid_path
    };

    // Create missing parent directories before allocating the file inode.
    ensure_directory(device, fs, &parent, uid, gid)?;

    // Reload the parent inode after directory creation so we use the final
    // parent metadata and inode number.
    let (parent_ino_num, parent_inode) =
        get_inode_with_num(fs, device, &parent)?.ok_or(Ext4Error::not_found())?;

    // Allocate the inode before writing any initial data blocks.
    let new_file_ino = fs.alloc_inode(device)?;

    // Materialize the initial file payload block by block.
    let mut data_blocks: Vec<AbsoluteBN> = Vec::new();
    let mut total_written: usize = 0;
    if let Some(buf) = initial_data {
        let mut remaining = buf.len();
        let mut src_off = 0usize;

        while remaining > 0 {
            // Non-extent files only support the 12 direct pointers here.
            if !fs.superblock.has_extents() && data_blocks.len() >= 12 {
                discard_unpublished_inode(fs, device, new_file_ino, &data_blocks);
                return Err(Ext4Error::unsupported());
            }

            let blk = match fs.alloc_block(device) {
                Ok(b) => b,
                Err(e) => {
                    error!("mkfile alloc_block failed path={path} err={e:?} ({e})");
                    discard_unpublished_inode(fs, device, new_file_ino, &data_blocks);
                    return Err(e);
                }
            };

            let write_len = core::cmp::min(remaining, BLOCK_SIZE);

            // Zero-fill each new block and copy the live payload prefix into it.
            if let Err(e) = fs.datablock_cache.modify_new(device, blk, |data| {
                for b in data.iter_mut() {
                    *b = 0;
                }
                let end = src_off + write_len;
                data[..write_len].copy_from_slice(&buf[src_off..end]);
            }) {
                fs.datablock_cache.invalidate(blk);
                if let Err(free_err) = fs.free_block(device, blk) {
                    warn!(
                        "discard failed file block failed path={path} block={blk} \
                         err={free_err:?} ({free_err})"
                    );
                }
                discard_unpublished_inode(fs, device, new_file_ino, &data_blocks);
                return Err(e);
            }

            data_blocks.push(blk);
            total_written += write_len;
            remaining -= write_len;
            src_off += write_len;
        }
    }

    // Build the final inode image in memory, then persist it through the
    // unified metadata finalization path.
    let mut new_inode = Ext4Inode::empty_for_reuse(fs.default_inode_extra_isize());
    let imode = if let Some(ft) = file_type {
        match ft {
            Ext4DirEntry2::EXT4_FT_SYMLINK => Ext4Inode::S_IFLNK | 0o777,
            Ext4DirEntry2::EXT4_FT_REG_FILE => Ext4Inode::S_IFREG | 0o644,
            Ext4DirEntry2::EXT4_FT_DIR => Ext4Inode::S_IFDIR | 0o755,
            Ext4DirEntry2::EXT4_FT_BLKDEV => Ext4Inode::S_IFBLK | 0o600,
            Ext4DirEntry2::EXT4_FT_CHRDEV => Ext4Inode::S_IFCHR | 0o600,
            Ext4DirEntry2::EXT4_FT_FIFO => Ext4Inode::S_IFIFO | 0o644,
            Ext4DirEntry2::EXT4_FT_SOCK => Ext4Inode::S_IFSOCK | 0o644,
            _ => Ext4Inode::S_IFREG | 0o644,
        }
    } else {
        Ext4Inode::S_IFREG | 0o644
    };

    new_inode.i_flags =
        Ext4Inode::mask_flags_for_mode(imode, parent_inode.i_flags & Ext4Inode::EXT4_FL_INHERITED);

    // Extent-enabled files start with an embedded extent root.
    if fs.superblock.has_extents() {
        new_inode.write_extend_header();
    }

    new_inode.i_links_count = 1;

    let size_lo = (total_written & 0xffffffff) as u32;
    let size_hi = ((total_written as u64) >> 32) as u32;

    if !data_blocks.is_empty() {
        // File starts with allocated data blocks.
        let used_databyte = data_blocks.len() as u64;
        let iblocks_used = used_databyte.saturating_mul(BLOCK_SIZE as u64 / 512);
        let used_blocks_lo = iblocks_used as u32;
        new_inode.i_size_lo = size_lo;
        new_inode.i_size_high = size_hi;
        new_inode.i_blocks_lo = used_blocks_lo;
        new_inode.l_i_blocks_high = (iblocks_used >> 32) as u16;

        build_file_block_mapping_with_inode_num(
            fs,
            &mut new_inode,
            new_file_ino,
            &data_blocks,
            device,
        )?;
    } else {
        // Empty file starts with no data blocks.
        new_inode.i_size_lo = 0;
        new_inode.i_size_high = 0;
        new_inode.i_blocks_lo = 0;
        new_inode.l_i_blocks_high = 0;
        if fs.superblock.has_extents() {
            new_inode.i_flags |= Ext4Inode::EXT4_EXTENTS_FL;
            new_inode.write_extend_header();
        } else {
            new_inode.i_block = [0; 15];
        }
    }

    let mut create_update = Ext4InodeMetadataUpdate::create(imode);
    create_update.uid = Some(uid);
    create_update.gid = Some(gid);
    if fs
        .superblock
        .has_feature_ro_compat(Ext4Superblock::EXT4_FEATURE_RO_COMPAT_PROJECT)
        && parent_inode.i_flags & Ext4Inode::EXT4_PROJINHERIT_FL != 0
    {
        create_update.projid = Some(parent_inode.i_projid);
    }

    fs.finalize_inode_update(device, new_file_ino, &mut new_inode, create_update)?;

    // Finally publish the file by linking it into the parent directory.
    let file_type = match file_type {
        Some(ft) => ft,
        None => Ext4DirEntry2::EXT4_FT_REG_FILE,
    };

    let mut parent_inode_copy = parent_inode;
    if insert_dir_entry(
        fs,
        device,
        parent_ino_num,
        &mut parent_inode_copy,
        new_file_ino,
        &child,
        file_type,
    )
    .is_err()
    {
        error!(
            "mkfile insert_dir_entry failed path={path} parent_ino={parent_ino_num} child={child} \
             ino={new_file_ino}"
        );
        return Err(Ext4Error::corrupted());
    }

    fs.get_inode_by_num(device, new_file_ino)
}
