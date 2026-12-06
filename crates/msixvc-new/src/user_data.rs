mod models;

use models::*;

use crate::layout::Bytes;
use msixvc_common::parse::BinaryParse;

use std::io::SeekFrom;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeek, AsyncSeekExt};

/// Known names of [`FileEntry`] entries.
///
/// To be used as the `path` in [`UserData::find_file`].
pub mod file_names {
    pub const P7X: &str = "P7X";
    pub const APP_MANIFEST: &str = "appxmanifest.xml";
    pub const MICROSOFT_GAME_CONFIG: &str = "MicrosoftGame.config";
    pub const SUMMARY: &str = "Summary.json";
    pub const METADATA: &str = "Metadata.json";
    pub const SEGMENT_METADATA: &str = "SegmentMetadata.bin";
}

/// An entry in the Package Files list.
///
/// The file data can be extracted by calling [`Self::async_read`].
#[derive(Clone, Debug)]
pub struct FileEntry {
    path: String,

    /// Offset of the file data in bytes, relative to the start of the User
    /// Data region.
    offset: u32,

    /// Size of the file data, in bytes.
    size: u32,
}

impl FileEntry {
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the byte offset of the file data, relative to the start of the
    /// User Data region.
    pub fn offset(&self) -> u32 {
        self.offset
    }

    /// Returns the size of the file, in bytes.
    pub fn size(&self) -> u32 {
        self.size
    }

    /// Reads the file data of the [`FileEntry`] from the provided `reader`.
    ///
    /// `reader` must cover the whole MSIXVC file, and `user_data_offset` is
    /// the absolute byte offset of the User Data region within the reader.
    pub async fn async_read<R: AsyncRead + AsyncSeek + Unpin>(
        &self,
        mut reader: R,
        user_data_offset: Bytes,
    ) -> tokio::io::Result<Vec<u8>> {
        // Seek to the start of the file data.
        reader
            .seek(SeekFrom::Start(user_data_offset.0 + self.offset as u64))
            .await?;

        // Read the whole contents of the file into the buffer.
        let mut buf = vec![0u8; self.size as usize];
        reader.read_exact(&mut buf).await?;

        Ok(buf)
    }
}

/// The User Data region's package name and list of file entries.
///
/// Use [`Self::find_file`] to search for a specific [`FileEntry`] based on its
/// path, or [`Self::files`] to iterate over all the entries.
#[derive(Clone, Debug)]
pub struct UserData {
    package_name: String,
    files: Vec<FileEntry>,
}

impl UserData {
    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    pub fn files(&self) -> &[FileEntry] {
        &self.files
    }

    /// Searches for a [`FileEntry`] with the given `path`.
    ///
    /// The `path` can be one of the well-known paths from [`file_names`].
    pub fn find_file(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }
}

impl UserData {
    pub async fn read<R: AsyncRead + Unpin>(mut reader: R) -> tokio::io::Result<Self> {
        let header = {
            let mut buf = Header::buffer();
            reader.read_exact(&mut buf).await?;
            Header::from_array(&buf)
        };

        let files_header = {
            let mut buf = PackageFilesHeader::buffer();
            reader.read_exact(&mut buf).await?;
            PackageFilesHeader::from_array(&buf)
        };

        let mut files = Vec::with_capacity(files_header.file_count as usize);
        let mut buf = PackageFileEntry::buffer();

        for _ in 0..files_header.file_count {
            reader.read_exact(&mut buf).await?;
            let entry = PackageFileEntry::from_array(&buf);

            // Add `header.length` to make the offset relative to the start of
            // the User Data region.
            let offset = entry.offset.saturating_add(header.length);

            files.push(FileEntry {
                path: entry.file_path,
                offset,
                size: entry.size,
            });
        }

        Ok(Self {
            package_name: files_header.package_full_name,
            files,
        })
    }
}
