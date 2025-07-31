// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Disk filtering traits and implementations for storage devices.
//!
//! This module provides a generic filtering interface that can be applied to disk
//! read and write operations. Filters are applied in a sequential manner and can
//! be used for various purposes such as encryption, compression, integrity checking,
//! caching, and auditing.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use disk_backend::{Disk, DiskError};
use scsi_buffers::RequestBuffers;

#[cfg(feature = "integrity")]
use integrity::IntegrityDisk;

/// Trait for disk read/write filters that can be applied to SCSI disk operations.
/// Filters are applied in the order they are added to the disk.
///
/// # Filter Behavior
///
/// ## Read Filters
/// Read filters are applied after the data has been read from the disk.
/// This allows filters to decrypt, verify, decompress, or otherwise process
/// the data before it's returned to the caller.
///
/// ## Write Filters  
/// Write filters are applied before the data is written to the disk.
/// This allows filters to encrypt, sign, compress, or otherwise process
/// the data before storage. A filter can also choose to handle the write
/// completely itself (e.g., redirecting to a different location) by
/// returning `Ok(false)`.
///
/// # Filter Ordering
/// Filters are applied in the order they were added:
/// - For reads: Filter1 -> Filter2 -> Filter3 (after disk read)
/// - For writes: Filter1 -> Filter2 -> Filter3 (before disk write)
///
/// # Example
/// ```rust,ignore
/// let mut disk = SimpleScsiDisk::new(disk, params);
/// disk.add_filter(Box::new(EncryptionFilter::new(key)));
/// disk.add_filter(Box::new(IntegrityFilter::new()));
/// ```
#[async_trait]
pub trait DiskFilter: Send + Sync {
    /// Filter a read operation. This is called after reading data from the disk
    /// and allows the filter to decrypt, verify, or otherwise process the data.
    ///
    /// # Arguments
    /// * `disk` - The underlying disk being read from
    /// * `buffers` - The buffer containing the read data
    /// * `lba` - The logical block address being read
    /// * `size` - The size of the data being read in bytes
    async fn filter_read(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
    ) -> Result<(), DiskError>;

    /// Filter a write operation. This is called before writing data to the disk
    /// and allows the filter to encrypt, sign, or otherwise process the data.
    ///
    /// # Arguments
    /// * `disk` - The underlying disk being written to
    /// * `buffers` - The buffer containing the data to write
    /// * `lba` - The logical block address being written
    /// * `fua` - Whether forced unit access is requested
    ///
    /// # Returns
    /// * `Ok(true)` - Continue with the normal write operation to the disk
    /// * `Ok(false)` - Skip the write operation (filter handled it completely)
    /// * `Err(_)` - An error occurred during filtering
    async fn filter_write(
        &self,
        disk: &Disk,
        buffers: &RequestBuffers<'_>,
        lba: u64,
        fua: bool,
    ) -> Result<bool, DiskError>;
}

/// Helper trait for creating simple disk filters that don't need async operations
/// during construction. This provides a convenient way to create filters that
/// can be easily added to a disk.
pub trait SimpleDiskFilter: DiskFilter + 'static {
    /// Convert this filter into a boxed trait object suitable for adding to a disk.
    fn into_filter(self) -> Box<dyn DiskFilter>
    where
        Self: Sized,
    {
        Box::new(self)
    }
}

/// Implement the DiskFilter trait for IntegrityDisk when the integrity feature is enabled
#[cfg(feature = "integrity")]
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

/// Implement SimpleDiskFilter for IntegrityDisk for convenience when the integrity feature is enabled
#[cfg(feature = "integrity")]
impl SimpleDiskFilter for IntegrityDisk {}
