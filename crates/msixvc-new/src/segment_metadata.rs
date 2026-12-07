mod models;

pub use models::SegmentFlags;

use models::*;

use crate::layout::{Bytes, Pages};
use crate::user_data::{UserData, file_names};
use msixvc_common::parse::{BinaryParse, BinaryTryParse};

use thiserror::Error;
use tokio::io::{AsyncRead, AsyncSeek};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct SegmentFile {
    size: Bytes,
    flags: SegmentFlags,
    path: String,
}

impl SegmentFile {
    pub fn size(&self) -> Bytes {
        self.size
    }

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

#[derive(Clone, Debug)]
pub struct SegmentMetadata {
    pduid: Uuid,
    files: Vec<SegmentFile>,
}

impl SegmentMetadata {
    pub fn pduid(&self) -> Uuid {
        self.pduid
    }

    pub fn files(&self) -> &[SegmentFile] {
        &self.files
    }
}

#[derive(Debug, Error)]
pub enum ParseError {
    #[error(transparent)]
    HeaderParseError(#[from] HeaderParseError),

    #[error("Encountered an out-of-bounds offset or length while parsing")]
    Truncated,
}

#[derive(Debug, Error)]
pub enum ReadError {
    #[error("IO error: {0}")]
    Io(#[from] tokio::io::Error),

    #[error("Failed to parse Segment Metadata header: {0}")]
    ParseError(#[from] ParseError),
}

fn get_at(data: &[u8], n: usize, len: usize) -> Result<&[u8], ParseError> {
    data.get(n..n.saturating_add(len))
        .ok_or(ParseError::Truncated)
}

impl SegmentMetadata {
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

            let path = String::from_utf16le_lossy(path_bytes);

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

    pub async fn read_from_user_data<R: AsyncRead + AsyncSeek + Unpin>(
        reader: R,
        user_data: UserData,
        user_data_offset: Bytes,
    ) -> Option<Result<Self, ReadError>> {
        let file_entry = user_data.find_file(file_names::SEGMENT_METADATA)?;

        Some(
            match file_entry.async_read(reader, user_data_offset).await {
                Ok(bytes) => Self::parse(&bytes).map_err(ReadError::ParseError),
                Err(e) => Err(e.into()),
            },
        )
    }
}
