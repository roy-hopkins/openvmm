// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![expect(missing_docs)]
#![forbid(unsafe_code)]

use disk_backend::Disk;
use disk_backend::DiskError;
use futures::executor::block_on;
use guestmem::GuestMemory;
use guestmem::MemoryRead;
use guid::Guid;
use openssl::hash::MessageDigest;
use openssl::hash::hash;
use scsi_buffers::OwnedRequestBuffers;
use scsi_buffers::RequestBuffers;
use std::io;
use std::sync::RwLock;
use zerocopy::FromBytes;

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

        Some(Self {
            first_lba: integrity_range.unwrap().0,
            last_lba: integrity_range.unwrap().1,
            metadata: metadata.0,
            current_hash_block,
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

    async fn check_integrity(&self, disk: &Disk, buffer: &[u8], lba: u64) -> io::Result<()> {
        // For the PoC we are only checking the EFI system partition.
        if (lba < self.metadata.start_lba) || (lba > self.metadata.end_lba) {
            return Ok(());
        }
        // Calculate the hash of the data in this sector.
        let sector_digest = hash(MessageDigest::sha256(), buffer).map_err(|e| {
            io::Error::new(
                io::ErrorKind::Other,
                format!("IntegrityDisk sha256 error: {}", e),
            )
        })?;
        // Check the hash against the expected value in the integrity partition.
        let expected_digest = self.get_expected_digest(disk, lba).await?;
        if *sector_digest != expected_digest {
            tracing::error!("Integrity check failed for sector {:#x}", lba);
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "Integrity check failed",
            ));
        }
        Ok(())
    }

    fn hash_block_to_lba(&self, hash_block: u64) -> u64 {
        // The LBA of the hash block
        let hash_block_lba = self.first_lba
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
        let mut tree_level_lba = self.hash_block_to_lba(0);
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

    async fn get_expected_digest(&self, disk: &Disk, lba: u64) -> io::Result<Vec<u8>> {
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
                self.hash_block_to_lba(hash_block) - self.first_lba
            );*/
            let hash_block_lba = self.hash_block_to_lba(hash_block);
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
        // Read the buffer a block at a time
        let mut filter_buffer = vec![0; SECTOR_SIZE];
        for offs in (0..size).step_by(SECTOR_SIZE as usize) {
            let sector = buffers.subrange(offs, SECTOR_SIZE as usize);
            let mut reader = sector.reader();
            reader.read(&mut filter_buffer).expect("Failed to read");

            // Check the integrity of the sector
            self.check_integrity(disk, &filter_buffer, lba + offs as u64 / SECTOR_SIZE as u64)
                .await
                .map_err(|_| DiskError::IntegrityError)?;
        }
        Ok(())
    }
}
