// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use disk_backend::Disk;
use disk_backend::DiskError;
use futures::executor::block_on;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guestmem::MemoryWrite;
use guid::Guid;
use openssl::hash::MessageDigest;
use openssl::hash::hash;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use std::collections::VecDeque;
use std::io;
use std::sync::RwLock;
use zerocopy::FromBytes;
struct BlockCacheEntry {
    lba: u64,
    dirty: bool,
    buffer: Vec<u8>,
}
struct BlockCache {}

static BLOCK_CACHE: RwLock<VecDeque<BlockCacheEntry>> = RwLock::new(VecDeque::new());
impl BlockCache {
    const CACHE_SIZE: usize = 32;
    const BLOCK_SIZE: usize = 4096;

    async fn fetch(disk: &Disk, lba: u64, buffer: &mut [u8]) -> io::Result<()> {
        let mut cache_lock = BLOCK_CACHE.write().unwrap();
        if let Some(entry) = cache_lock.iter().find(|entry| entry.lba == lba) {
            buffer.copy_from_slice(&entry.buffer);
            return Ok(());
        }
        // If not found in cache, read from disk
        Self::read_lba(disk, lba, buffer).await?;

        // Add to cache
        let new_entry = BlockCacheEntry {
            lba,
            dirty: false,
            buffer: buffer.to_vec(),
        };

        cache_lock.push_back(new_entry);
        Self::flush(disk).await?;

        Ok(())
    }

    async fn flush(disk: &Disk) -> io::Result<()> {
        let mut cache_lock = BLOCK_CACHE.write().unwrap();
        while cache_lock.len() > Self::CACHE_SIZE {
            // Remove the oldest entry if cache is full
            if let Some(entry) = cache_lock.pop_front() {
                if entry.dirty {
                    // Write the buffer back to disk
                    Self::write_lba(disk, entry.lba, &entry.buffer, false).await?;
                }
            }
        }
        Ok(())
    }

    async fn amend(disk: &Disk, lba: u64, offs: usize, buffer: &[u8]) -> io::Result<()> {
        let mut cache_lock = BLOCK_CACHE.write().unwrap();
        if let Some(entry) = cache_lock.iter_mut().find(|entry| entry.lba == lba) {
            entry
                .buffer
                .splice(offs..(offs + buffer.len()), buffer.iter().cloned());
            entry.dirty = true;
            return Ok(());
        }
        // If not found in cache, read from disk
        let mut block = vec![0; Self::BLOCK_SIZE];
        Self::read_lba(disk, lba, &mut block).await?;

        // Make the ammendment
        block.splice(offs..(offs + buffer.len()), buffer.iter().cloned());

        // Add to cache as dirty so it will be flushed back to disk
        let new_entry = BlockCacheEntry {
            lba,
            dirty: true,
            buffer: buffer.to_vec(),
        };

        cache_lock.push_back(new_entry);
        Self::flush(disk).await?;

        Ok(())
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

    async fn write_lba(disk: &Disk, lba: u64, buffer: &[u8], fua: bool) -> io::Result<()> {
        // Need to read the hash from the disk.
        let guest_mem = GuestMemory::allocate(buffer.len());
        let write_buffers = OwnedRequestBuffers::linear(0, buffer.len() as usize, true);
        let binding = write_buffers.buffer(&guest_mem);

        // Copy our buffer into the binding
        binding.writer().write(buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk write error: {}", e),
            )
        })?;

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
    version: u32,
    block_size: u32,
    num_data_blocks: u64,
    hash_algorithm: u32,
    hash_size_bytes: u32,
    start_lba: u64,
    end_lba: u64,
    root_hash: [u8; 32],
}

pub struct IntegrityDisk {
    first_lba: u64,
    last_lba: u64,
    metadata: IntegrityMetadata,
    current_hash_block: RwLock<(u64, Vec<u8>)>,
    current_encrypted_hash_block: RwLock<(u64, Vec<u8>)>,
    eow_scratch_first_lba: u64,
    eow_scratch_last_lba: u64,
    eow_integrity_first_lba: u64,
    eow_integrity_last_lba: u64,
    crypt_list: RwLock<Vec<u8>>,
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
            tracing::info!("Could not find required partition for integrity checking");
            return None;
        }

        // Read the metadata from the integrity partition
        if block_on(Self::read_lba(
            disk,
            integrity_range.unwrap().0,
            &mut buffer,
        ))
        .is_err()
        {
            return None;
        }
        let metadata = IntegrityMetadata::read_from_prefix(&buffer[..]).ok()?;
        let block_size = metadata.0.block_size as usize;

        // Metadata checks - only support sha256 and 512 byte block size for now.
        if metadata.0.hash_algorithm != 0x1 {
            tracing::info!("Unsupported integrity partition format");
            return None;
        }
        let current_hash_block = RwLock::new((metadata.0.num_data_blocks, vec![0; block_size]));
        let current_encrypted_hash_block =
            RwLock::new((metadata.0.num_data_blocks, vec![0; block_size]));

        // The scratch area is mirror of the data area that contains encrypted data that has been
        // written to the disk. This immediately follows the integrity partition.
        let eow_scratch_first_lba = integrity_range.unwrap().1 + 1;
        let eow_scratch_last_lba =
            eow_scratch_first_lba + metadata.0.end_lba - metadata.0.start_lba;

        // The eow integrity area contains the hashes of the mirror region.
        let eow_integrity_first_lba = eow_scratch_last_lba + 1;
        let eow_integrity_last_lba =
            eow_integrity_first_lba + (integrity_range.unwrap().1 - integrity_range.unwrap().0);

        // Allocate an in-memory crypt list for the ephemeral writes. Each bit represents a sector.
        let data_area_size_sectors = metadata.0.end_lba - metadata.0.start_lba + 1;
        let crypt_list_size = (data_area_size_sectors as usize + 7) / 8;
        tracing::info!("Reserving crypt list of size {:#x} bytes", crypt_list_size);
        let crypt_list = RwLock::new(vec![0u8; crypt_list_size]);

        Some(Self {
            first_lba: integrity_range.unwrap().0,
            last_lba: integrity_range.unwrap().1,
            metadata: metadata.0,
            current_hash_block,
            current_encrypted_hash_block,
            eow_scratch_first_lba,
            eow_scratch_last_lba,
            eow_integrity_first_lba,
            eow_integrity_last_lba,
            crypt_list,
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

    async fn write_lba(disk: &Disk, lba: u64, buffer: &[u8], fua: bool) -> io::Result<()> {
        // Need to read the hash from the disk.
        let guest_mem = GuestMemory::allocate(buffer.len());
        let write_buffers = OwnedRequestBuffers::linear(0, buffer.len() as usize, true);
        let binding = write_buffers.buffer(&guest_mem);

        // Copy our buffer into the binding
        binding.writer().write(buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk write error: {}", e),
            )
        })?;

        disk.write_vectored(&binding, lba, fua).await.map_err(|e| {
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
            if (lba < self.metadata.start_lba) || (lba > self.metadata.end_lba) {
                return Ok(());
            }
        } else {
            if (lba < self.eow_scratch_first_lba) || (lba > self.eow_scratch_last_lba) {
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
                    lba - self.eow_scratch_first_lba + self.metadata.start_lba
                );
            }
            /*
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Integrity check failed",
            ));
            */
        }
        Ok(())
    }

    fn hash_block_to_lba(&self, hash_block: u64, encrypted: bool) -> u64 {
        // The LBA of the hash block
        let integrity_first_lba = if !encrypted {
            self.first_lba
        } else {
            self.eow_integrity_first_lba
        };
        let hash_block_lba = integrity_first_lba
            + 1
            + (hash_block * self.metadata.block_size as u64) / SECTOR_SIZE as u64;
        hash_block_lba
    }

    async fn validate_current_hash_block(&self, disk: &Disk) -> io::Result<()> {
        // Number of blocks at the current tree level
        let mut num_blocks = self.metadata.num_data_blocks;
        // Index of the block at the current tree level
        let mut hash_block_index = self.current_hash_block.read().unwrap().0;
        // First LBA in the integrity partition for the entries for the current tree level
        let mut tree_level_lba = self.hash_block_to_lba(0, false);
        // Calculate the hash of the current block which we are verifying
        let mut current_hash = hash(
            MessageDigest::sha256(),
            &self.current_hash_block.read().unwrap().1,
        )
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk sha256 error: {}", e),
            )
        })?;

        while num_blocks > 1 {
            // Calculate the LBA of the first entry and the number of blocks for the next layer up in the tree
            tree_level_lba += (num_blocks * self.metadata.block_size as u64) / SECTOR_SIZE as u64;
            num_blocks = (num_blocks * self.metadata.hash_size_bytes as u64
                + self.metadata.block_size as u64
                - 1)
                / self.metadata.block_size as u64;

            // Find the entry and offset in this tree level
            let hash_block_offset = (hash_block_index * self.metadata.hash_size_bytes as u64)
                % self.metadata.block_size as u64;
            hash_block_index = hash_block_index * self.metadata.hash_size_bytes as u64
                / self.metadata.block_size as u64;

            // Read the block at this level that contains the hash of the child
            let mut buffer = vec![0u8; self.metadata.block_size as usize];
            Self::read_lba(
                disk,
                tree_level_lba
                    + (hash_block_index * self.metadata.block_size as u64) / SECTOR_SIZE as u64,
                &mut buffer,
            )
            .await?;

            // Read the expected digest from the block or the root hash
            let digest = buffer[hash_block_offset as usize
                ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize]
                .to_vec();

            // Check it matches the hash of the child block
            if digest != *current_hash {
                tracing::error!(
                    "Integrity check failed for hash block {:#x}",
                    hash_block_index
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
        if (lba < self.metadata.start_lba) || (lba > self.metadata.end_lba) {
            panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
        }
        // Index of the hash into the leaf hash array
        let hash_index = lba - self.metadata.start_lba;
        // The index of the block containing the hash index
        let hash_block =
            (hash_index * self.metadata.hash_size_bytes as u64) / self.metadata.block_size as u64;

        // Ensure we have the integrity block containing the requested LBA in our buffer
        if self.current_hash_block.read().unwrap().0 != hash_block {
            /*tracing::info!(
                "Reading integrity block {:#x}, size {:#x}, offset from start lba {:#x}",
                hash_block,
                self.metadata.block_size,
                self.hash_block_to_lba(hash_block, false) - self.first_lba
            );*/
            let hash_block_lba = self.hash_block_to_lba(hash_block, false);
            if hash_block_lba > self.last_lba {
                panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
            }
            // Read the integrity sector from the disk.
            let mut buffer = vec![0u8; self.metadata.block_size as usize];
            Self::read_lba(disk, hash_block_lba, &mut buffer).await?;
            *self.current_hash_block.write().unwrap() = (hash_block, buffer);

            // Validate the integrity block with the root hash
            self.validate_current_hash_block(disk).await?;
        }
        // Extract the 32 bytes of the hash from the integrity sector.
        let hash_block_offset =
            (hash_index * self.metadata.hash_size_bytes as u64) % self.metadata.block_size as u64;

        //tracing::info!("Hash is at offset {:#x}", hash_block_offset);
        let digest = &self.current_hash_block.read().unwrap().1[hash_block_offset as usize
            ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize];
        Ok(digest.to_vec())
    }

    async fn get_encrypted_expected_digest(&self, disk: &Disk, lba: u64) -> io::Result<Vec<u8>> {
        if (lba < self.eow_scratch_first_lba) || (lba > self.eow_scratch_last_lba) {
            panic!("IntegrityDisk::get_expected_digest called with invalid encrypted LBA");
        }
        // Index of the hash into the leaf hash array
        let hash_index = lba - self.eow_scratch_first_lba;
        // The index of the block containing the hash index
        let hash_block =
            (hash_index * self.metadata.hash_size_bytes as u64) / self.metadata.block_size as u64;

        // Ensure we have the integrity block containing the requested LBA in our buffer
        if self.current_encrypted_hash_block.read().unwrap().0 != hash_block {
            /*tracing::info!(
                "Reading integrity block {:#x}, size {:#x}, offset from start lba {:#x}",
                hash_block,
                self.metadata.block_size,
                self.hash_block_to_lba(hash_block, true) - self.first_lba
            );*/
            let hash_block_lba = self.hash_block_to_lba(hash_block, true);
            if hash_block_lba > self.eow_integrity_last_lba {
                panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
            }
            // Read the integrity sector from the disk.
            let mut buffer = vec![0u8; self.metadata.block_size as usize];
            Self::read_lba(disk, hash_block_lba, &mut buffer).await?;
            *self.current_encrypted_hash_block.write().unwrap() = (hash_block, buffer);

            // Decrypt the hash block
            // TODO
        }
        // Extract the 32 bytes of the hash from the integrity sector.
        let hash_block_offset =
            (hash_index * self.metadata.hash_size_bytes as u64) % self.metadata.block_size as u64;

        //tracing::info!("Hash is at offset {:#x}", hash_block_offset);
        let digest = &self.current_encrypted_hash_block.read().unwrap().1[hash_block_offset as usize
            ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize];
        Ok(digest.to_vec())
    }

    fn get_filtered_lba(&self, lba: u64) -> u64 {
        if lba < self.metadata.start_lba || lba > self.metadata.end_lba {
            return lba;
        }

        let crypt_list = self.crypt_list.read().unwrap().clone();
        let crypt_list_index = lba / 8;
        let crypt_list_bit = lba % 8;

        if (crypt_list[crypt_list_index as usize] & (1 << crypt_list_bit)) == 0 {
            // The sector is not encrypted, so return the original LBA
            lba
        } else {
            lba - self.metadata.start_lba + self.eow_scratch_first_lba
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

        if encrypted {
            tracing::info!(
                "Reading encrypted sector LBA {:#x} from {:#x}",
                lba,
                source_lba
            );
        }

        disk.read_vectored(buffers, source_lba)
            .await
            .map_err(|_| DiskError::IntegrityError)?;

        // Read the buffer a block at a time
        let mut filter_buffer = vec![0; SECTOR_SIZE];
        for offs in (0..size).step_by(SECTOR_SIZE as usize) {
            let sector = buffers.subrange(offs, SECTOR_SIZE as usize);
            let mut reader = sector.reader();
            reader.read(&mut filter_buffer).expect("Failed to read");

            // Check the integrity of the sector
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
        let mut any_encrypted = false;
        let mut any_plaintext = false;
        for offs in 0..(size as u64 / SECTOR_SIZE as u64) {
            if self.get_filtered_lba(lba + offs) != (lba + offs) {
                any_encrypted = true;
                break;
            } else {
                any_plaintext = true;
            }
        }
        // If the state of all sectors is the same then we do not need to read them one at a time.
        if !any_encrypted || !any_plaintext {
            self.filter_read_internal(disk, buffers, lba, size, any_encrypted)
                .await?;
        } else {
            // Process one sector at a time.
            for offs in (0..size).step_by(SECTOR_SIZE as usize) {
                let encrypted = self.get_filtered_lba(lba + (offs as u64 / SECTOR_SIZE as u64))
                    != (lba + (offs as u64 / SECTOR_SIZE as u64));
                let sector = buffers.subrange(offs, SECTOR_SIZE as usize);
                self.filter_read_internal(disk, &sector, lba + offs as u64, SECTOR_SIZE, encrypted)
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
        tracing::info!("Writing encrypted sector LBA {:#x}", lba);
        if (buffers.len() % SECTOR_SIZE as usize) != 0 {
            return Err(DiskError::InvalidInput);
        }

        // Make sure the full range fits within the data partition
        if lba < self.metadata.start_lba
            || lba + buffers.len() as u64 / SECTOR_SIZE as u64 > self.metadata.end_lba
        {
            return Ok(true);
        }

        // Mark each sector as encrypted
        // TODO: This copies the crypt list, modifies it then puts it back. This needs to be
        // made way more efficient.
        let mut crypt_list = self.crypt_list.read().unwrap().clone();
        let num_sectors = buffers.len() / SECTOR_SIZE as usize;
        for i in 0..num_sectors {
            let crypt_list_index = (lba + i as u64) / 8;
            let crypt_list_bit = (lba + i as u64) % 8;
            crypt_list[crypt_list_index as usize] |= 1 << crypt_list_bit;
        }
        *self.crypt_list.write().unwrap() = crypt_list;

        let dest_lba = lba - self.metadata.start_lba + self.eow_scratch_first_lba;
        disk.write_vectored(buffers, dest_lba, fua)
            .await
            .map_err(|_| DiskError::IntegrityError)?;

        // Update the expected hash for each of the written sectors.
        for i in 0..num_sectors {
            let mut digest_buffer = vec![0; SECTOR_SIZE];
            let sector = buffers.subrange(i * SECTOR_SIZE, SECTOR_SIZE as usize);
            let mut reader = sector.reader();
            reader.read(&mut digest_buffer).expect("Failed to read");

            let sector_digest = hash(MessageDigest::sha256(), digest_buffer.as_mut_slice())
                .map_err(|_| DiskError::IntegrityError)?;

            // Calling this function ensures that self.current_encrypted_hash_block contains
            // the block with the has for this sector.
            let _ = self
                .get_encrypted_expected_digest(disk, dest_lba + i as u64)
                .await
                .map_err(|_| DiskError::IntegrityError)?;

            // Update the hash block with the new hash
            let mut current_hash_block =
                self.current_encrypted_hash_block.read().unwrap().1.clone();
            let current_hash_block_offset = self.current_encrypted_hash_block.read().unwrap().0;

            // Index of the hash into the leaf hash array
            let hash_index = dest_lba - self.eow_scratch_first_lba;
            // Extract the 32 bytes of the hash from the integrity sector.
            let hash_block_offset = (hash_index * self.metadata.hash_size_bytes as u64)
                % self.metadata.block_size as u64;

            // Overwrite the current_hash_block at hash_block_offset with the the hash in sector_digest.
            current_hash_block[hash_block_offset as usize
                ..hash_block_offset as usize + self.metadata.hash_size_bytes as usize]
                .copy_from_slice(&*sector_digest);

            // Write the updated hash block back to the disk.
            let hash_block_lba = self.hash_block_to_lba(current_hash_block_offset, true);
            if hash_block_lba > self.eow_integrity_last_lba {
                panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
            }
            /*
            tracing::info!(
                "Writing encrypted hash block {:#x}, updated hash block offset {:#x}",
                hash_block_lba,
                hash_block_offset
            );
            */
            Self::write_lba(disk, hash_block_lba, &current_hash_block, fua)
                .await
                .map_err(|_| DiskError::IntegrityError)?;
            // Update the current hash block.
            *self.current_encrypted_hash_block.write().unwrap() =
                (current_hash_block_offset, current_hash_block);
        }
        Ok(false)
    }
}
