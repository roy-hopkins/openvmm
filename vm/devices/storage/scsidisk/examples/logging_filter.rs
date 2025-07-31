// Example implementation of a simple logging filter
// This would typically be in a separate module or crate

use async_trait::async_trait;
use disk_backend::{Disk, DiskError};
use disk_filter::{DiskFilter, SimpleDiskFilter};
use scsi_buffers::RequestBuffers;

/// A simple logging filter that logs all read and write operations
pub struct LoggingFilter {
    name: String,
}

impl LoggingFilter {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into() }
    }
}

#[async_trait]
impl DiskFilter for LoggingFilter {
    async fn filter_read(
        &self,
        _disk: &Disk,
        _buffers: &RequestBuffers<'_>,
        lba: u64,
        size: usize,
    ) -> Result<(), DiskError> {
        tracing::info!(
            filter = %self.name,
            lba = lba,
            size = size,
            "Read operation"
        );
        // Don't modify the data, just log the operation
        Ok(())
    }

    async fn filter_write(
        &self,
        _disk: &Disk,
        _buffers: &RequestBuffers<'_>,
        lba: u64,
        fua: bool,
    ) -> Result<bool, DiskError> {
        tracing::info!(
            filter = %self.name,
            lba = lba,
            fua = fua,
            "Write operation"
        );
        // Don't modify the data, just log the operation
        // Return true to continue with the write
        Ok(true)
    }
}

impl SimpleDiskFilter for LoggingFilter {}

// Example usage:
// let mut disk = SimpleScsiDisk::new(disk, params);
// disk.add_simple_filter(LoggingFilter::new("audit"));
