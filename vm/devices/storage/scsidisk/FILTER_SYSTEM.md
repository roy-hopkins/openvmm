# SCSI Disk Filter System

This document describes the refactored generic filtering system for `SimpleScsiDisk`.

## Overview

The `SimpleScsiDisk` now supports a generic filtering interface that allows multiple filters to be applied to disk read and write operations. This replaces the previous single `IntegrityDisk` integration with a flexible system that can support various types of filters.

The filtering system is implemented in the separate `disk_filter` crate, providing a reusable interface for any storage system.

## Crate Structure

### disk_filter crate
- Location: `vm/devices/storage/disk_filter`
- Provides the core `DiskFilter` and `SimpleDiskFilter` traits
- Optional integration with `IntegrityDisk` via the "integrity" feature
- Can be used by any storage implementation, not just SCSI disks

### scsidisk crate
- Uses `disk_filter` with the "integrity" feature enabled
- Automatically adds `IntegrityDisk` as a filter when detected
- Provides methods for managing filters on SCSI disks

## Core Components

### DiskFilter Trait (from disk_filter crate)

```rust
#[async_trait]
pub trait DiskFilter: Send + Sync {
    async fn filter_read(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, size: usize) -> Result<(), DiskError>;
    async fn filter_write(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, fua: bool) -> Result<bool, DiskError>;
}
```

### SimpleDiskFilter Trait (from disk_filter crate)

A convenience trait for creating simple filters:

```rust
pub trait SimpleDiskFilter: DiskFilter + 'static {
    fn into_filter(self) -> Box<dyn DiskFilter>;
}
```

## Filter Behavior

### Read Operations
1. Data is read from the underlying disk
2. Filters are applied in the order they were added
3. Each filter can process/transform the data in the buffer
4. Common use cases: decryption, integrity verification, decompression

### Write Operations
1. Filters are applied in the order they were added
2. Each filter can process/transform the data before writing
3. Filters return `true` to continue with the write, `false` to skip it
4. If any filter returns `false`, the disk write is skipped
5. Common use cases: encryption, integrity protection, compression, redirection

## API Usage

### Basic Usage
```rust
let mut disk = SimpleScsiDisk::new(disk, params);

// Add filters manually
disk.add_filter(Box::new(my_encryption_filter));
disk.add_filter(Box::new(my_integrity_filter));

// Or use the convenience method for SimpleDiskFilter implementations
disk.add_simple_filter(my_simple_filter);

// Check filter status
println!("Filters active: {}", disk.has_filters());
println!("Filter count: {}", disk.filter_count());

// Clear all filters
disk.clear_filters();
```

### Creating Custom Filters

```rust
use disk_filter::{DiskFilter, SimpleDiskFilter};
use async_trait::async_trait;

struct MyCustomFilter {
    key: [u8; 32],
}

#[async_trait]
impl DiskFilter for MyCustomFilter {
    async fn filter_read(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, size: usize) -> Result<(), DiskError> {
        // Process read data (e.g., decrypt)
        // Data is already in the buffer, modify it in place
        Ok(())
    }

    async fn filter_write(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, fua: bool) -> Result<bool, DiskError> {
        // Process write data (e.g., encrypt)
        // Data is in the buffer, modify it in place
        // Return true to continue with write, false to skip
        Ok(true)
    }
}

impl SimpleDiskFilter for MyCustomFilter {}
```

## Migration from Previous System

### Before (IntegrityDisk only):
```rust
pub struct SimpleScsiDisk {
    // ...
    integrity: Option<IntegrityDisk>,
}

// Usage was automatic based on disk detection
```

### After (Generic Filter System):
```rust
pub struct SimpleScsiDisk {
    // ...
    filters: Vec<Box<dyn DiskFilter>>,
}

// IntegrityDisk is automatically added as a filter if detected
// Additional filters can be added as needed
```

## Backward Compatibility

The refactoring maintains backward compatibility:
- `IntegrityDisk` is automatically detected and added as a filter during construction
- Existing code will work without changes
- The same integrity protection behavior is preserved

## Performance Considerations

- Filters are applied sequentially in the order they were added
- Each filter adds some overhead to read/write operations
- For optimal performance, place the most performance-critical filters first
- Consider the cost of filter operations when designing filter chains

## Example Use Cases

1. **Encryption + Integrity**: Add encryption filter followed by integrity filter
2. **Compression + Encryption**: Add compression filter followed by encryption filter  
3. **Caching + Integrity**: Add caching filter followed by integrity filter
4. **Audit Logging**: Add audit filter that logs all read/write operations
5. **Rate Limiting**: Add filter that enforces I/O rate limits

## Thread Safety

- All filters must implement `Send + Sync`
- Filters should be designed to handle concurrent access safely
- The filter system itself is thread-safe through the use of shared references
