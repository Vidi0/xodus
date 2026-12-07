//! Parsing of `SegmentMetadata.bin` files.
//!
//! A `SegmentMetadata.bin` file consists of a header, a table of file entries
//! and a blob containing their paths. It doesn't contain the files' data or
//! offsets, but it's used to locate each file in the MSIXVC package without
//! the need to read the NTFS partition.
//!
//! [`SegmentMetadata::parse`] parses a `SegmentMetadata.bin` file into the
//! [`SegmentMetadata`] struct, and [`SegmentMetadata::read_from_user_data`]
//! can be used to read the file from the User Data region of an MSIXVC package.

mod models;

pub use models::{HeaderParseError, SegmentFlags};

use models::*;

use crate::layout::{Bytes, Pages};
use crate::user_data::{UserData, file_paths};
use msixvc_common::parse::{BinaryParse, BinaryTryParse};

use std::string::FromUtf16Error;

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncSeek};
use uuid::Uuid;

/// A file entry in the `SegmentMetadata.bin` file.
///
/// Each file entry contains only the metadata about the file, including its
/// size, path and flags.
#[derive(Clone, Debug)]
pub struct SegmentFile {
    size: Bytes,
    flags: SegmentFlags,
    path: String,
}

impl SegmentFile {
    /// The size of the file, in bytes.
    pub fn size(&self) -> Bytes {
        self.size
    }

    /// The number of pages that this file occupies in the MSIXVC package.
    ///
    /// This is different from `Self::size().to_page_count()` because empty
    /// files still occupy a page in the MSIXVC package.
    pub fn pages(&self) -> Pages {
        self.size.to_page_count().max(Pages(1))
    }

    pub fn flags(&self) -> SegmentFlags {
        self.flags
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

/// The parsed contents of a `SegmentMetadata.bin` file.
///
/// It contains the list of file entries in the MSIXVC package, which can be
/// accessed via [`Self::files`]. The list of files can be used to locate each
/// file in the package without the need to read the NTFS partition.
///
/// Use [`Self::parse`] to parse the `SegmentMetadata.bin` bytes, or
/// [`Self::read_from_user_data`] to read it from the User Data region of an
/// MSIXVC package.
#[derive(Clone, Debug)]
pub struct SegmentMetadata {
    pduid: Uuid,
    files: Vec<SegmentFile>,
}

impl SegmentMetadata {
    /// The PDUID located in the header of the `SegmentMetadata.bin` file.
    pub fn pduid(&self) -> Uuid {
        self.pduid
    }

    /// The file entries, in order as stored in the `SegmentMetadata.bin` file.
    pub fn files(&self) -> &[SegmentFile] {
        &self.files
    }
}

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("Encountered an out-of-bounds offset or length while parsing")]
    Truncated,

    #[error(transparent)]
    HeaderParseError(#[from] HeaderParseError),

    #[error("A file path is not valid UTF-16: {0}")]
    InvalidFilePath(#[from] FromUtf16Error),
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("SegmentMetadata.bin is missing from the User Data region")]
    MissingFileEntry,

    #[error("IO error: {0}")]
    Io(#[from] tokio::io::Error),

    #[error("Failed to parse SegmentMetadata.bin file: {0}")]
    ParseError(#[from] ParseError),
}

fn get_at(data: &[u8], n: usize, len: usize) -> Result<&[u8], ParseError> {
    data.get(n..n.saturating_add(len))
        .ok_or(ParseError::Truncated)
}

impl SegmentMetadata {
    /// Parses a `SegmentMetadata.bin` file.
    pub fn parse(data: &[u8]) -> Result<Self, ParseError> {
        // Parse the header

        let (header_data, data) = data
            .split_at_checked(Header::SIZE)
            .ok_or(ParseError::Truncated)?;

        let header = Header::try_from_slice(header_data)?;
        let num_segments = header.segment_count as usize;

        let (entries_table, data) = data
            .split_at_checked(num_segments * Segment::SIZE)
            .ok_or(ParseError::Truncated)?;

        let paths_blob = data
            .get(..header.file_paths_length as usize)
            .ok_or(ParseError::Truncated)?;

        // Parse the segment table and file paths

        let mut files = Vec::with_capacity(num_segments);

        for entry in entries_table.as_chunks::<{ Segment::SIZE }>().0 {
            let segment = Segment::from_slice(entry);
            let size = Bytes(segment.filesize);

            let path_bytes = get_at(
                paths_blob,
                segment.path_offset as usize,
                // Multiply by 2 because the length is measured in UTF-16 code
                // units (2 bytes each).
                segment.path_length as usize * 2,
            )?;

            let path = String::from_utf16le(path_bytes)?;

            files.push(SegmentFile {
                size,
                flags: segment.flags,
                path,
            });
        }

        Ok(Self {
            pduid: header.pduid,
            files,
        })
    }

    /// Reads and parses `SegmentMetadata.bin` from the User Data region.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::MissingFileEntry`] if the file is not present,
    /// which is expected for older MSIXVC packages.
    pub async fn read_from_user_data<R: AsyncRead + AsyncSeek + Unpin>(
        reader: R,
        user_data: &UserData,
        user_data_offset: Bytes,
    ) -> Result<Self, ReadError> {
        let file_entry = user_data
            .find_file(file_paths::SEGMENT_METADATA)
            .ok_or(ReadError::MissingFileEntry)?;

        let bytes = file_entry.read_async(reader, user_data_offset).await?;

        // Parse the file in a blocking task, since it takes in the order of
        // milliseconds when there are thousands of files.

        tokio::task::spawn_blocking(move || Self::parse(&bytes))
            .await
            .expect("SegmentMetadata parse task panicked")
            .map_err(ReadError::ParseError)
    }
}
