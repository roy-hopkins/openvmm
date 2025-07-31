// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use async_trait::async_trait;
use block_crypto::XtsAes256;
use disk_backend::Disk;
use disk_backend::DiskError;
use disk_filter::{DiskFilter, SimpleDiskFilter};
use futures::executor::block_on;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use guid::Guid;
use lru::LruCache;
use openssl::hash::MessageDigest;
use openssl::hash::hash;
use parking_lot::Mutex;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use std::io;
use std::sync::RwLock;
use zerocopy::FromBytes;

struct BlockCacheEntry {
    lba: u64,
    dirty: bool,
    verified: bool,
    buffer: Vec<u8>,
}

struct BlockCache {
    cache_size: usize,
    block_size: usize,
    cache: Option<LruCache<u64, BlockCacheEntry>>,
}

static BLOCK_CACHE: Mutex<BlockCache> = Mutex::new(BlockCache {
    cache_size: 0,
    block_size: 0,
    cache: None,
});
impl BlockCache {
    fn initialize(cache_size: usize, block_size: usize) {
        let mut block_cache = BLOCK_CACHE.lock();
        block_cache.cache_size = cache_size;
        block_cache.block_size = block_size;
        block_cache.cache = Some(LruCache::unbounded());
    }

    async fn fetch(
        disk: &Disk,
        integrity: &IntegrityDisk,
        lba: u64,
        buffer: &mut [u8],
    ) -> io::Result<bool> {
        // Check if the block is already in the cache
        if let Some(entry) = BLOCK_CACHE.lock().cache.as_mut().unwrap().get(&lba) {
            buffer.copy_from_slice(&entry.buffer);
            //tracing::info!("Cache hit: {:#x}", lba);
            return Ok(entry.verified);
        }

        //tracing::info!("Cache miss: {:#x}", lba);

        // If not found in cache, read from disk
        Self::read_lba(disk, integrity, lba, buffer).await?;
        {
            let mut lock = BLOCK_CACHE.lock();
            // Add to cache
            let new_entry = BlockCacheEntry {
                lba,
                dirty: false,
                verified: false,
                buffer: buffer.to_vec(),
            };

            lock.cache.as_mut().unwrap().put(lba, new_entry);
        }
        Self::flush(disk, integrity).await?;

        Ok(false)
    }

    async fn flush(disk: &Disk, integrity: &IntegrityDisk) -> io::Result<()> {
        let mut to_write: Vec<BlockCacheEntry> = Vec::new();

        {
            let mut lock = BLOCK_CACHE.lock();
            let cache_size = lock.cache_size;
            let cache = lock.cache.as_mut().unwrap();
            let mut purge_count = if cache.len() > cache_size {
                cache.len() - cache_size
            } else {
                0
            };
            while purge_count > 0 {
                if let Some((_, entry)) = cache.pop_lru() {
                    if entry.dirty {
                        to_write.push(entry);
                    }
                }
                purge_count -= 1;
            }
        }

        for entry in to_write {
            // Write the dirty blocks back to disk
            Self::write_lba(disk, integrity, entry.lba, &entry.buffer, false).await?;
        }
        Ok(())
    }

    async fn amend(
        disk: &Disk,
        integrity: &IntegrityDisk,
        lba: u64,
        offs: usize,
        buffer: &[u8],
    ) -> io::Result<()> {
        let block_size = {
            let mut lock = BLOCK_CACHE.lock();
            if let Some(entry) = lock.cache.as_mut().unwrap().get_mut(&lba) {
                entry
                    .buffer
                    .splice(offs..(offs + buffer.len()), buffer.iter().cloned());
                entry.dirty = true;
                return Ok(());
            }
            lock.block_size
        };
        // If not found in cache, read from disk.
        // We cannot hold the lock while reading from disk so we'll need to check
        // when the lock is held again to make sure another thread hasn't
        // populated the cache in the meantime.
        let mut block = vec![0; block_size];
        Self::read_lba(disk, integrity, lba, &mut block).await?;

        {
            let mut lock = BLOCK_CACHE.lock();

            // Check the cache again to see if it was populated when the lock was released
            if let Some(entry) = lock.cache.as_mut().unwrap().get_mut(&lba) {
                entry
                    .buffer
                    .splice(offs..(offs + buffer.len()), buffer.iter().cloned());
                entry.dirty = true;
                return Ok(());
            }

            // Make the amendment
            block.splice(offs..(offs + buffer.len()), buffer.iter().cloned());

            // Add to cache as dirty so it will be flushed back to disk
            let new_entry = BlockCacheEntry {
                lba,
                dirty: true,
                verified: false,
                buffer: block.to_vec(),
            };
            lock.cache.as_mut().unwrap().put(lba, new_entry);
        }
        Self::flush(disk, integrity).await?;
        Ok(())
    }

    fn set_verified(lba: u64) {
        {
            let mut lock = BLOCK_CACHE.lock();
            if let Some(entry) = lock.cache.as_mut().unwrap().get_mut(&lba) {
                entry.verified = true;
            }
        };
    }

    async fn read_lba(
        disk: &Disk,
        integrity: &IntegrityDisk,
        lba: u64,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        // Need to read the hash from the disk.
        let guest_mem = GuestMemory::allocate(buffer.len());
        let read_buffers = OwnedRequestBuffers::linear(0, buffer.len() as usize, true);
        let binding = read_buffers.buffer(&guest_mem);

        disk.read_vectored(&binding, lba)
            .await
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })?;
        guest_mem.read_at(0, buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk read error: {}", e),
            )
        })?;

        // See if this LBA is within the encrypted mirror range. If so, we need to
        // decrypt the data.
        if (lba >= integrity.mirror_integrity_range.first_lba)
            && (lba <= integrity.mirror_integrity_range.last_lba)
        {
            let mut ctx = integrity.cipher.decrypt().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })?;
            ctx.cipher(lba as u128, buffer).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })?;
        }

        Ok(())
    }

    async fn write_lba(
        disk: &Disk,
        integrity: &IntegrityDisk,
        lba: u64,
        buffer: &[u8],
        fua: bool,
    ) -> io::Result<()> {
        let guest_mem = GuestMemory::allocate(buffer.len());
        let write_buffers = OwnedRequestBuffers::linear(0, buffer.len() as usize, true);
        let binding = write_buffers.buffer(&guest_mem);

        // See if this LBA is within the encrypted mirror range. If so, we need to
        // encrypt the data before writing it to the disk.
        if (lba >= integrity.mirror_integrity_range.first_lba)
            && (lba <= integrity.mirror_integrity_range.last_lba)
        {
            let mut write_buffer = buffer.to_vec();
            let mut ctx = integrity.cipher.encrypt().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })?;
            ctx.cipher(lba as u128, &mut write_buffer).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk read error: {}", e),
                )
            })?;
            binding.writer().write(&write_buffer).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk write error: {}", e),
                )
            })?;
        } else {
            binding.writer().write(buffer).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk write error: {}", e),
                )
            })?;
        }

        disk.write_vectored(&binding, lba, fua).await.map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk read error: {}", e),
            )
        })
    }
}

const INTEGRITY_PARTITION_GUID: Guid = guid::guid!("D3F1B16A-B3E3-4542-AE7B-E4D57F55CCF2");
const SECTOR_SIZE: usize = 512;
#[repr(C)]
#[derive(FromBytes)]
struct GptPartitionEntry {
    partition_type_guid: Guid,
    unique_partition_guid: Guid,
    first_lba: u64,
    last_lba: u64,
    // ...other fields omitted...
}

#[repr(C)]
#[derive(FromBytes)]
struct GptHeader {
    signature: [u8; 8],
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
    current_lba: u64,
    backup_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: Guid,
    partition_entry_lba: u64,
    num_partition_entries: u32,
    partition_entry_size: u32,
    partition_array_crc32: u32,
}

#[repr(C)]
#[derive(FromBytes)]
struct IntegrityMetadata {
    /// The version of the integrity metadata structure. This should be 1.
    version: u32,
    /// The size of an integrity block. The leaf hashes are always per-sector (512 bytes)
    /// but the higher layers of the merkle tree are grouped into blocks of this size.
    /// The values is in bytes.
    block_size: u32,
    /// The number of blocks that contain all the leaf hashes. The next layer of the tree
    /// immediately follows the leaf hashes at an offset of num_data_blocks * block_size.
    num_data_blocks: u64,
    /// The hashing algorithm used at all levels of the tree. Currently only SHA256 is supported.
    hash_algorithm: u32,
    // The size of the hash in bytes. Currently only SHA256 is supported so the hash size is 32 bytes.
    hash_size_bytes: u32,
    /// The first LBA of the area that is integrity protected.
    first_lba: u64,
    /// The last LBA of the area that is integrity protected.
    last_lba: u64,
    /// The root hash of the integrity tree.
    root_hash: [u8; 32],
}

pub struct PartitionRange {
    first_lba: u64,
    last_lba: u64,
}

pub struct IntegrityDisk {
    /// The LBA range of the integrity partition which contains the metadata and
    /// the integrity tree.
    integrity_partition: PartitionRange,
    metadata: IntegrityMetadata,
    /// The LBA range of the mirror of the integrity protected area. This will contain
    /// redirected sectors that have been written to the integrity protected area,
    /// protected by an ephemeral encryption key.
    mirror_range: PartitionRange,
    /// The LBA range of the integrity area that contains the hashes of the mirror region.
    mirror_integrity_range: PartitionRange,
    /// The in-memory crypt list that tracks which sectors have been written to the
    /// mirror region. Each bit represents a sector.
    crypt_list: RwLock<Vec<u8>>,
    /// The cipher used to encrypt the sectors in the mirror region.
    cipher: XtsAes256,
}

impl IntegrityDisk {
    /// Searches the specified disk for an integrity partition and returns a new
    /// IntegrityDisk instance if found.
    pub fn new(disk: &Disk) -> Option<Self> {
        tracing::info!("Searching for integrity partition on disk");
        let mut buffer = vec![0u8; 512];
        // Read GPT header from LBA 1
        if block_on(Self::read_lba(disk, 1, &mut buffer)).is_err() {
            return None;
        }

        let gpt_header = GptHeader::read_from_prefix(&buffer[..]).ok()?;
        let gpt_header = gpt_header.0;
        if &gpt_header.signature != b"EFI PART" {
            tracing::info!("Could not find integrity partition - not a valid GPT disk");
            return None;
        }

        let partition_entry_size = gpt_header.partition_entry_size as usize;
        let num_entries = gpt_header.num_partition_entries as usize;
        let mut partition_table = vec![0u8; partition_entry_size * num_entries];

        if block_on(Self::read_lba(
            disk,
            gpt_header.partition_entry_lba,
            &mut partition_table,
        ))
        .is_err()
        {
            tracing::info!(
                "Could not find integrity partition - partitions could not be read from GPT disk"
            );
            return None;
        }

        let mut integrity_range: Option<(u64, u64)> = None;

        for i in 0..num_entries {
            let offset = i * partition_entry_size;
            let entry = GptPartitionEntry::read_from_prefix(&partition_table[offset..]).ok()?;
            let entry = entry.0;
            if entry.partition_type_guid == INTEGRITY_PARTITION_GUID {
                tracing::info!(
                    "Found integrity partition: first_lba = {:#x}, last_lba = {:#x}",
                    entry.first_lba,
                    entry.last_lba
                );
                integrity_range = Some((entry.first_lba, entry.last_lba));
            }
        }
        if integrity_range.is_none() {
            tracing::info!("Could not find integrity partition");
            return None;
        }
        let integrity_range = integrity_range.unwrap();

        // Read the metadata from the integrity partition
        if block_on(Self::read_lba(disk, integrity_range.0, &mut buffer)).is_err() {
            return None;
        }
        let metadata = IntegrityMetadata::read_from_prefix(&buffer[..]).ok()?;
        let block_size = metadata.0.block_size as usize;

        // Initialize the block cache
        //let cache_size = (1 * 1024 * 1024) / block_size;
        let cache_size = (1 * 1024 * 1024) / block_size;
        BlockCache::initialize(cache_size, block_size);

        // Metadata checks - only support sha256 and 512 byte block size for now.
        if metadata.0.hash_algorithm != 0x1 {
            tracing::info!("Unsupported integrity partition format");
            return None;
        }

        // The mirror of the data area that contains encrypted data that has been
        // written to the disk. This immediately follows the integrity partition.
        let mirror_range = PartitionRange {
            first_lba: integrity_range.1 + 1,
            last_lba: integrity_range.1 + 1 + (metadata.0.last_lba - metadata.0.first_lba),
        };

        // The mirror integrity area contains the hashes of the mirror region.
        let mirror_integrity_range = PartitionRange {
            first_lba: mirror_range.last_lba + 1,
            last_lba: mirror_range.last_lba + 1 + (integrity_range.1 - integrity_range.0),
        };

        // Allocate an in-memory crypt list for the ephemeral writes. Each bit represents a sector.
        let data_area_size_sectors = metadata.0.last_lba - metadata.0.first_lba + 1;
        let crypt_list_size = (data_area_size_sectors as usize + 7) / 8;
        tracing::info!("Reserving crypt list of size {:#x} bytes", crypt_list_size);
        let crypt_list = RwLock::new(vec![0u8; crypt_list_size]);

        // Create an ephemeral key and cipher for the mirror region.
        let mut key = [0u8; 64];
        getrandom::fill(&mut key).unwrap();
        let cipher = XtsAes256::new(&key, SECTOR_SIZE as u32)
            .map_err(|_| DiskError::IntegrityError)
            .expect("IntegrityDisk cipher creation failed");

        Some(Self {
            integrity_partition: PartitionRange {
                first_lba: integrity_range.0,
                last_lba: integrity_range.1,
            },
            metadata: metadata.0,
            mirror_range,
            mirror_integrity_range,
            crypt_list,
            cipher,
        })
    }

    async fn read_lba(disk: &Disk, lba: u64, buffer: &mut [u8]) -> io::Result<()> {
        // Need to read the hash from the disk.
        let guest_mem = GuestMemory::allocate(buffer.len());
        let read_buffers = OwnedRequestBuffers::linear(0, buffer.len() as usize, true);
        let binding = read_buffers.buffer(&guest_mem);

        let result = disk.read_vectored(&binding, lba).await;
        guest_mem.read_at(0, buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk read error: {}", e),
            )
        })?;
        result.map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk read error: {}", e),
            )
        })
    }

    async fn check_integrity(
        &self,
        disk: &Disk,
        buffer: &[u8],
        lba: u64,
        encrypted: bool,
    ) -> io::Result<()> {
        // Make sure the LBA is within range
        if !encrypted {
            if (lba < self.metadata.first_lba) || (lba > self.metadata.last_lba) {
                return Ok(());
            }
        } else {
            if (lba < self.mirror_range.first_lba) || (lba > self.mirror_range.last_lba) {
                // Encrypted sectors must be within this range
                tracing::error!("Invalid LBA provided for encrypted sector read: {:#x}", lba);
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "Integrity check failed",
                ));
            }
        }
        // Calculate the hash of the data in this sector.
        let sector_digest = hash(MessageDigest::sha256(), buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk sha256 error: {}", e),
            )
        })?;
        // Check the hash against the expected value in the integrity partition.
        let expected_digest = self.get_expected_digest(disk, lba, encrypted).await?;
        if *sector_digest != expected_digest {
            if !encrypted {
                tracing::error!("Integrity check failed for sector {:#x}", lba);
            } else {
                tracing::error!(
                    "Integrity check failed for encrypted sector {:#x} = {:#x}",
                    lba,
                    lba - self.mirror_range.first_lba + self.metadata.first_lba,
                );
            }
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Integrity check failed",
            ));
        }
        Ok(())
    }

    fn hash_block_to_lba(&self, hash_block: u64, encrypted: bool) -> u64 {
        // The LBA of the hash block
        let integrity_first_lba = if !encrypted {
            self.integrity_partition.first_lba
        } else {
            self.mirror_integrity_range.first_lba
        };
        let hash_block_lba = integrity_first_lba
            + 1
            + (hash_block * self.metadata.block_size as u64) / SECTOR_SIZE as u64;
        hash_block_lba
    }

    async fn validate_hash_block(&self, disk: &Disk, hash_block_index: u64) -> io::Result<()> {
        // Number of blocks at the current tree level
        let mut num_blocks = self.metadata.num_data_blocks;
        // First LBA in the integrity partition for the entries for the current tree level
        let mut tree_level_lba = self.hash_block_to_lba(0, false);
        let mut tree_hash_block_index = hash_block_index;
        let mut verified: Vec<u64> = vec![];

        // Calculate the hash of the block which we are verifying
        let mut buffer = vec![0u8; self.metadata.block_size as usize];
        let hash_block_lba = self.hash_block_to_lba(hash_block_index, false);
        if BlockCache::fetch(disk, self, hash_block_lba, &mut buffer).await? {
            // Already verified
            return Ok(());
        }
        let mut current_hash = hash(MessageDigest::sha256(), &buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk sha256 error: {}", e),
            )
        })?;
        verified.push(hash_block_lba);

        while num_blocks > 1 {
            // Calculate the LBA of the first entry and the number of blocks for the next layer up in the tree
            tree_level_lba += (num_blocks * self.metadata.block_size as u64) / SECTOR_SIZE as u64;
            num_blocks = (num_blocks * self.metadata.hash_size_bytes as u64
                + self.metadata.block_size as u64
                - 1)
                / self.metadata.block_size as u64;

            // Find the entry and offset in this tree level
            let hash_block_offset = (tree_hash_block_index * self.metadata.hash_size_bytes as u64)
                % self.metadata.block_size as u64;
            tree_hash_block_index = tree_hash_block_index * self.metadata.hash_size_bytes as u64
                / self.metadata.block_size as u64;

            // Read the block at this level that contains the hash of the child
            if BlockCache::fetch(
                disk,
                self,
                tree_level_lba
                    + (tree_hash_block_index * self.metadata.block_size as u64)
                        / SECTOR_SIZE as u64,
                &mut buffer,
            )
            .await?
            {
                // Already verified
                return Ok(());
            }
            verified.push(tree_level_lba);

            // Read the expected digest from the block or the root hash
            let digest = buffer[hash_block_offset as usize
                ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize]
                .to_vec();

            // Check it matches the hash of the child block
            if digest != *current_hash {
                tracing::error!(
                    "Integrity check failed for hash block {:#x}",
                    tree_hash_block_index
                );
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "Integrity check failed",
                ));
            }
            // Generate the hash of the block at this level for the next time round the loop
            current_hash = hash(MessageDigest::sha256(), &buffer).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("IntegrityDisk sha256 error: {}", e),
                )
            })?;
        }

        // The hash of the final block should match the root hash
        if *current_hash != self.metadata.root_hash {
            tracing::error!("Integrity check failed for root hash");
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Integrity check failed",
            ));
        } else {
            // Mark the blocks as verified to avoid re-verifying them.
            for lba in verified {
                BlockCache::set_verified(lba);
            }
        }
        Ok(())
    }

    async fn get_expected_digest(
        &self,
        disk: &Disk,
        lba: u64,
        encrypted: bool,
    ) -> io::Result<Vec<u8>> {
        if encrypted {
            self.get_encrypted_expected_digest(disk, lba).await
        } else {
            self.get_plain_expected_digest(disk, lba).await
        }
    }

    async fn get_plain_expected_digest(&self, disk: &Disk, lba: u64) -> io::Result<Vec<u8>> {
        if (lba < self.metadata.first_lba) || (lba > self.metadata.last_lba) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IntegrityDisk::get_expected_digest called with invalid LBA",
            ));
        }
        // Index of the hash into the leaf hash array
        let hash_index = lba - self.metadata.first_lba;
        // The index of the block containing the hash index
        let hash_block =
            (hash_index * self.metadata.hash_size_bytes as u64) / self.metadata.block_size as u64;

        /*tracing::info!(
            "Reading integrity block {:#x}, size {:#x}, offset from start lba {:#x}",
            hash_block,
            self.metadata.block_size,
            self.hash_block_to_lba(hash_block, false) - self.integrity_partition.first_lba
        );*/
        let hash_block_lba = self.hash_block_to_lba(hash_block, false);
        if hash_block_lba > self.integrity_partition.last_lba {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IntegrityDisk::get_expected_digest called with invalid LBA",
            ));
        }
        // Read the integrity sector from the block cache.
        let mut buffer = vec![0u8; self.metadata.block_size as usize];
        BlockCache::fetch(disk, self, hash_block_lba, &mut buffer).await?;

        // Validate the integrity block with the root hash
        self.validate_hash_block(disk, hash_block).await?;

        // Extract the 32 bytes of the hash from the integrity sector.
        let hash_block_offset =
            (hash_index * self.metadata.hash_size_bytes as u64) % self.metadata.block_size as u64;

        //tracing::info!("Hash is at offset {:#x}", hash_block_offset);
        let digest = &buffer[hash_block_offset as usize
            ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize];
        Ok(digest.to_vec())
    }

    async fn get_encrypted_expected_digest(&self, disk: &Disk, lba: u64) -> io::Result<Vec<u8>> {
        if (lba < self.mirror_range.first_lba) || (lba > self.mirror_range.last_lba) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IntegrityDisk::get_expected_digest called with invalid encrypted LBA",
            ));
        }
        // Index of the hash into the leaf hash array
        let hash_index = lba - self.mirror_range.first_lba;
        // The index of the block containing the hash index
        let hash_block =
            (hash_index * self.metadata.hash_size_bytes as u64) / self.metadata.block_size as u64;

        /*tracing::info!(
            "Reading integrity block {:#x}, size {:#x}, offset from start lba {:#x}",
            hash_block,
            self.metadata.block_size,
            self.hash_block_to_lba(hash_block, true) - self.integrity_partition.first_lba
        );*/
        let hash_block_lba = self.hash_block_to_lba(hash_block, true);
        if hash_block_lba > self.mirror_integrity_range.last_lba {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IntegrityDisk::get_expected_digest called with invalid LBA",
            ));
        }
        // Read the integrity sector from the block cache
        let mut buffer = vec![0u8; self.metadata.block_size as usize];
        BlockCache::fetch(disk, self, hash_block_lba, &mut buffer).await?;

        // Decrypt the hash block
        // TODO

        // Extract the 32 bytes of the hash from the integrity sector.
        let hash_block_offset =
            (hash_index * self.metadata.hash_size_bytes as u64) % self.metadata.block_size as u64;
        let digest = &buffer[hash_block_offset as usize
            ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize];
        Ok(digest.to_vec())
    }

    fn get_crypt_state_range(&self, lba: u64, sector_count: u64) -> (bool, bool) {
        // Returns a tuple of (is_encrypted, is_plaintext)

        let mut is_encrypted = false;
        let mut is_plaintext = false;
        // Check if any of the sectors in the range are encrypted
        let crypt_list = self.crypt_list.read().unwrap();

        for current_lba in lba..(lba + sector_count) {
            if current_lba < self.metadata.first_lba || current_lba > self.metadata.last_lba {
                is_plaintext = true;
                continue;
            }
            let crypt_list_index = (current_lba - self.metadata.first_lba) / 8;
            let crypt_list_bit = (current_lba - self.metadata.first_lba) % 8;
            if (crypt_list[crypt_list_index as usize] & (1 << crypt_list_bit)) != 0 {
                // The sector is encrypted
                is_encrypted = true;
            } else {
                // The sector is not encrypted
                is_plaintext = true;
            }
        }
        (is_encrypted, is_plaintext)
    }

    fn get_filtered_lba(&self, lba: u64) -> u64 {
        if lba < self.metadata.first_lba || lba > self.metadata.last_lba {
            return lba;
        }

        let crypt_list = self.crypt_list.read().unwrap();
        let crypt_list_index = (lba - self.metadata.first_lba) / 8;
        let crypt_list_bit = (lba - self.metadata.first_lba) % 8;

        if (crypt_list[crypt_list_index as usize] & (1 << crypt_list_bit)) == 0 {
            // The sector is not encrypted, so return the original LBA
            lba
        } else {
            lba - self.metadata.first_lba + self.mirror_range.first_lba
        }
    }

    async fn filter_read_internal(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
        encrypted: bool,
    ) -> Result<(), DiskError> {
        // The caller has ensured that either all no sectors are encrypted or all sectors are encrypted.
        let source_lba = self.get_filtered_lba(lba);
        disk.read_vectored(buffers, source_lba)
            .await
            .map_err(|_| DiskError::IntegrityError)?;

        // Prepare the encryption context if required
        let mut ctx = if encrypted {
            Some(
                self.cipher
                    .decrypt()
                    .map_err(|_| DiskError::IntegrityError)?,
            )
        } else {
            None
        };

        // Read the buffer a block at a time
        let mut filter_buffer = vec![0; SECTOR_SIZE];
        for offs in (0..size).step_by(SECTOR_SIZE as usize) {
            let sector = buffers.subrange(offs, SECTOR_SIZE as usize);
            let mut reader = sector.reader();
            reader.read(&mut filter_buffer).map_err(|e| {
                DiskError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to read sector buffer during integrity check: {}", e),
                ))
            })?;

            // If this is the encrypted region then decrypt the data
            if encrypted {
                let mut writer = sector.writer();
                ctx.as_mut()
                    .unwrap()
                    .cipher(
                        (lba as usize + (offs / SECTOR_SIZE)) as u128,
                        &mut filter_buffer,
                    )
                    .map_err(|_| DiskError::IntegrityError)?;
                writer.write(&filter_buffer).map_err(|e| {
                    DiskError::Io(io::Error::new(
                        io::ErrorKind::Other,
                        format!("Failed to write decrypted buffer: {}", e),
                    ))
                })?;
            }
            // Check the integrity of the sector. This must be calculated on the
            // plaintext data for encrypted sectors.
            self.check_integrity(
                disk,
                &filter_buffer,
                source_lba + offs as u64 / SECTOR_SIZE as u64,
                encrypted,
            )
            .await
            .map_err(|_| DiskError::IntegrityError)?;
        }
        Ok(())
    }

    pub async fn filter_read(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
    ) -> Result<(), DiskError> {
        if (size % SECTOR_SIZE as usize) != 0 {
            return Err(DiskError::InvalidInput);
        }

        // If any sectors in this range are encrypted then read a sector at a time.
        let (any_encrypted, any_plaintext) =
            self.get_crypt_state_range(lba, size as u64 / SECTOR_SIZE as u64);

        // If the state of all sectors is the same then we do not need to read them one at a time.
        if !any_encrypted || !any_plaintext {
            self.filter_read_internal(disk, buffers, lba, size, any_encrypted)
                .await?;
        } else {
            // Process one sector at a time.
            for offs in (0..size).step_by(SECTOR_SIZE as usize) {
                let lba_offs = offs as u64 / SECTOR_SIZE as u64;
                let encrypted = self.get_filtered_lba(lba + lba_offs) != (lba + lba_offs);
                let sector = buffers.subrange(offs, SECTOR_SIZE as usize);
                self.filter_read_internal(disk, &sector, lba + lba_offs, SECTOR_SIZE, encrypted)
                    .await?;
            }
        }
        Ok(())
    }

    /// Filter for write requests.
    /// If the function returns true then the caller should proceed with writing
    /// the data to the disk. If the return value is false then the caller should
    /// not write the data, but should return success from the operation.
    pub async fn filter_write(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        fua: bool,
    ) -> Result<bool, DiskError> {
        //tracing::info!("Writing encrypted sector LBA {:#x}", lba);
        if (buffers.len() % SECTOR_SIZE as usize) != 0 {
            return Err(DiskError::InvalidInput);
        }

        // Make sure the full range fits within the data partition
        if lba < self.metadata.first_lba
            || lba + buffers.len() as u64 / SECTOR_SIZE as u64 > self.metadata.last_lba
        {
            return Ok(true);
        }

        // Mark each sector as encrypted
        let num_sectors = buffers.len() / SECTOR_SIZE as usize;
        for i in 0..num_sectors {
            let lba_offset = lba - self.metadata.first_lba;
            let crypt_list_index = (lba_offset + i as u64) / 8;
            let crypt_list_bit = (lba_offset + i as u64) % 8;
            self.crypt_list.write().unwrap()[crypt_list_index as usize] |= 1 << crypt_list_bit;
        }

        // This code is copied from disk_crypt/src/lib.rs write_vectored()
        let mut mem = GuestMemory::allocate(buffers.len());
        let buf = mem.inner_buf_mut().unwrap();
        let staged = OwnedRequestBuffers::linear(0, buffers.len(), true);

        // Encrypt the data a sector at a time.
        let mut ctx = self
            .cipher
            .encrypt()
            .map_err(|_| DiskError::IntegrityError)?;
        let mut reader = buffers.reader();
        let mut offset = 0;
        let mut tweak = lba;
        while offset < buffers.len() {
            let this_buf = &mut buf[offset..][..SECTOR_SIZE];
            reader.read(this_buf)?;
            ctx.cipher(tweak.into(), this_buf)
                .map_err(|_| DiskError::IntegrityError)?;
            offset += SECTOR_SIZE;
            tweak += 1;
        }

        let dest_lba = lba - self.metadata.first_lba + self.mirror_range.first_lba;
        disk.write_vectored(&staged.buffer(&mem), dest_lba, fua)
            .await
            .map_err(|_| DiskError::IntegrityError)?;

        // Update the expected hash for each of the written sectors.
        for i in 0..num_sectors {
            let mut digest_buffer = vec![0; SECTOR_SIZE];
            let sector = buffers.subrange(i * SECTOR_SIZE, SECTOR_SIZE as usize);
            let mut reader = sector.reader();
            reader.read(&mut digest_buffer).map_err(|e| {
                DiskError::Io(io::Error::new(
                    io::ErrorKind::Other,
                    format!("Failed to read sector buffer for hash calculation: {}", e),
                ))
            })?;

            let sector_digest = hash(MessageDigest::sha256(), digest_buffer.as_mut_slice())
                .map_err(|_| DiskError::IntegrityError)?;

            // Amend the hash block with the new hash
            // Index of the hash into the leaf hash array
            let hash_index = dest_lba + i as u64 - self.mirror_range.first_lba;
            // The index of the block containing the hash index
            let hash_block = (hash_index * self.metadata.hash_size_bytes as u64)
                / self.metadata.block_size as u64;
            let hash_block_offset = (hash_index * self.metadata.hash_size_bytes as u64)
                % self.metadata.block_size as u64;
            let hash_block_lba = self.hash_block_to_lba(hash_block, true);

            BlockCache::amend(
                disk,
                self,
                hash_block_lba,
                hash_block_offset as usize,
                &sector_digest,
            )
            .await
            .map_err(|_| DiskError::IntegrityError)?;
        }
        Ok(false)
    }
}

/// Implement the DiskFilter trait for IntegrityDisk
#[async_trait]
impl DiskFilter for IntegrityDisk {
    async fn filter_read(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
    ) -> Result<(), DiskError> {
        self.filter_read(disk, buffers, lba, size).await
    }

    async fn filter_write(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        fua: bool,
    ) -> Result<bool, DiskError> {
        self.filter_write(disk, buffers, lba, fua).await
    }
}

/// Implement SimpleDiskFilter for IntegrityDisk for convenience
impl SimpleDiskFilter for IntegrityDisk {}
