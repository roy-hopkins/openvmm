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

// For the purposes of a PoC, the integrity check only happens over the EFI system partition
const EFI_SYSTEM_PARTITION_GUID: Guid = guid::guid!("C12A7328-F81F-11D2-BA4B-00A0C93EC93B");

const SECTOR_SIZE: usize = 512;
const INTEGRITY_ENTRY_SIZE: usize = 32;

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

pub struct IntegrityDisk {
    first_lba: u64,
    last_lba: u64,

    efi_sys_first_lba: u64,
    efi_sys_last_lba: u64,

    digest_lba: RwLock<(u64, Vec<u8>)>,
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
        let mut efi_sys_range: Option<(u64, u64)> = None;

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
            if entry.partition_type_guid == EFI_SYSTEM_PARTITION_GUID {
                tracing::info!(
                    "Found efi system partition: first_lba = {:#x}, last_lba = {:#x}",
                    entry.first_lba,
                    entry.last_lba
                );
                efi_sys_range = Some((entry.first_lba, entry.last_lba));
            }
        }
        if integrity_range.is_none() || efi_sys_range.is_none() {
            tracing::info!("Could not find required partition for integrity checking");
            return None;
        }
        Some(Self {
            first_lba: integrity_range.unwrap().0,
            last_lba: integrity_range.unwrap().1,
            efi_sys_first_lba: efi_sys_range.unwrap().0,
            efi_sys_last_lba: efi_sys_range.unwrap().1,
            digest_lba: RwLock::new((0, vec![0; 512])),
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
        if (lba < self.efi_sys_first_lba) || (lba > self.efi_sys_last_lba) {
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

    async fn get_expected_digest(&self, disk: &Disk, lba: u64) -> io::Result<Vec<u8>> {
        // For the PoC we are only checking the EFI system partition.
        if (lba < self.efi_sys_first_lba) || (lba > self.efi_sys_last_lba) {
            panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
        }
        // Ensure we have the integrity sector containing the requested LBA in our buffer
        let hashes_per_lba = SECTOR_SIZE / INTEGRITY_ENTRY_SIZE;
        let integrity_lba = (lba - self.efi_sys_first_lba) / hashes_per_lba as u64 + self.first_lba;
        let integrity_offset =
            ((lba - self.efi_sys_first_lba) % hashes_per_lba as u64) * INTEGRITY_ENTRY_SIZE as u64;

        if self.digest_lba.read().unwrap().0 != integrity_lba {
            //tracing::info!("Reading integrity sector {:#x}", integrity_lba);
            if integrity_lba > self.last_lba {
                panic!("IntegrityDisk::get_expected_digest called with invalid LBA");
            }
            // Read the integrity sector from the disk.
            let mut buffer = vec![0u8; SECTOR_SIZE];
            Self::read_lba(disk, integrity_lba, &mut buffer).await?;
            *self.digest_lba.write().unwrap() = (integrity_lba, buffer);
        }
        // Extract the 32 bytes of the hash from the integrity sector.
        let digest = &self.digest_lba.read().unwrap().1
            [integrity_offset as usize..integrity_offset as usize + INTEGRITY_ENTRY_SIZE];
        Ok(digest.to_vec())
    }

    pub async fn filter_read(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
    ) -> Result<(), DiskError> {
        if (size % SECTOR_SIZE) != 0 {
            return Err(DiskError::InvalidInput);
        }
        // Read the buffer a sector at a time
        let mut filter_buffer = vec![0; SECTOR_SIZE];
        for offs in (0..size).step_by(SECTOR_SIZE) {
            let sector = buffers.subrange(offs, 0x200);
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
