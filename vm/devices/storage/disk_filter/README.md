# Disk Filter

A generic filtering interface for disk storage operations, providing support for read and write filters that can be applied to storage devices.

## Overview

The `disk_filter` crate provides traits and utilities for implementing filters that can process disk read and write operations. Filters can be used for various purposes such as:

- Encryption/Decryption
- Compression/Decompression  
- Integrity checking
- Caching
- Auditing and logging
- Rate limiting

## Features

- **`integrity`**: Optional integration with `IntegrityDisk` for integrity checking

## Traits

### `DiskFilter`

The main trait for implementing disk filters:

```rust
use disk_filter::DiskFilter;
use async_trait::async_trait;

#[async_trait]
impl DiskFilter for MyFilter {
    async fn filter_read(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, size: usize) -> Result<(), DiskError> {
        // Process read data
        Ok(())
    }

    async fn filter_write(&self, disk: &Disk, buffers: &RequestBuffers<'_>, lba: u64, fua: bool) -> Result<bool, DiskError> {
        // Process write data
        // Return true to continue with write, false to skip
        Ok(true)
    }
}
```

### `SimpleDiskFilter`

A convenience trait for filters that provides an `into_filter()` method:

```rust
use disk_filter::SimpleDiskFilter;

impl SimpleDiskFilter for MyFilter {}

// Usage
let filter = MyFilter::new();
let boxed_filter = filter.into_filter(); // Returns Box<dyn DiskFilter>
```

## Filter Behavior

### Read Operations
1. Data is read from the underlying disk
2. Filters are applied in the order they were added
3. Each filter can process/transform the data in the buffer

### Write Operations  
1. Filters are applied in the order they were added
2. Each filter can process/transform the data before writing
3. Filters return `true` to continue with the write, `false` to skip it
4. If any filter returns `false`, the disk write is skipped

## Integration

This crate is designed to be used by storage implementations like `scsidisk`. The storage implementation manages the filter chain and applies filters to read/write operations.

## Thread Safety

All filters must implement `Send + Sync` for thread-safe operation across async contexts.
