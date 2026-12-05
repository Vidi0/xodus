use crate::layout::{PAGE_SIZE, Pages};

use std::cmp;

use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HASH_ENTRY_LENGTH: usize = 0x18;
pub const HASH_ENTRIES_IN_PAGE: u32 = (PAGE_SIZE / HASH_ENTRY_LENGTH) as u32;

type HashEntry = [u8; HASH_ENTRY_LENGTH];

#[derive(Debug, Error)]
#[error(
    r#"hash mismatch at page {page_index}:
  expected {expected:?},
  got {got:?}"#
)]
pub struct HashMismatch {
    page_index: usize,
    expected: HashEntry,
    got: HashEntry,
}

/// Splits a HashTree page into its hash entries.
fn page_as_entries(
    page: &[u8; PAGE_SIZE],
) -> &[[u8; HASH_ENTRY_LENGTH]; HASH_ENTRIES_IN_PAGE as usize] {
    page.as_chunks::<HASH_ENTRY_LENGTH>()
        .0
        .try_into()
        .expect("obtaining 170 24-byte hash entries from a 4096-byte page is infallible")
}

#[derive(Clone, Copy, Debug)]
struct LevelLayout {
    /// Number of pages that the level spans.
    pages: Pages,
    /// Number of pages that the level covers.
    entries: Pages,
}

impl LevelLayout {
    fn new(hashed_pages: Pages) -> Option<LevelLayout> {
        if hashed_pages <= Pages(1) {
            return None;
        }

        Some(Self {
            pages: Pages(hashed_pages.0.div_ceil(HASH_ENTRIES_IN_PAGE)),
            entries: hashed_pages,
        })
    }
}

#[derive(Clone, Debug)]
struct HashTreeLayout {
    levels: Vec<LevelLayout>,
}

impl HashTreeLayout {
    fn new(mut hashed_pages: Pages) -> Self {
        // There's at most 4 levels (from L3 to L0).
        let mut levels = Vec::with_capacity(4);

        while let Some(level) = LevelLayout::new(hashed_pages) {
            hashed_pages = level.pages;
            levels.push(level);
        }

        // The levels are stored from L3 to L0 in the package.
        levels.reverse();

        Self { levels }
    }

    fn total_pages(&self) -> Pages {
        self.levels.iter().fold(Pages(0), |acc, l| acc + l.pages)
    }
}

async fn read_level<R: AsyncRead + Unpin>(
    mut reader: R,
    layout: &LevelLayout,
) -> tokio::io::Result<Box<[HashEntry]>> {
    let mut entries = Vec::with_capacity(layout.entries.0 as usize);

    // Box the array to avoid making the future too large.
    let mut page = Box::new([0u8; PAGE_SIZE]);
    let mut remaining_entries = layout.entries.0;

    while remaining_entries > 0 {
        reader.read_exact(&mut *page).await?;

        let entries_to_read = cmp::min(remaining_entries, HASH_ENTRIES_IN_PAGE);
        let page_entries = &page_as_entries(&page)[..entries_to_read as usize];
        entries.extend(page_entries);

        remaining_entries -= entries_to_read;
    }

    Ok(entries.into_boxed_slice())
}

// `hasher` must be in a clean state.
fn get_hash_of_tree_page(hasher: &mut Sha256, entries: &[HashEntry]) -> HashEntry {
    /// A page filled with zero bytes, used to pad before hashing.
    const ZEROES: &[u8; PAGE_SIZE] = &[0u8; PAGE_SIZE];

    let data = entries.as_flattened();

    hasher.update(data);
    hasher.update(&ZEROES[data.len()..]);

    hasher.finalize_reset().split::<typenum::U24>().0.0
}

/// Verifies the pages of `level` against `hashes`.
///
/// # Panics
///
/// If `hashes` doesn't have one hash per page of `level`. This condition is
/// always upheld if the tree layout was computed using [`HashTreeLayout::new`].
fn verify_tree_level(
    hasher: &mut Sha256,
    level: &[HashEntry],
    hashes: &[HashEntry],
) -> Result<(), HashMismatch> {
    assert_eq!(
        level.len().div_ceil(HASH_ENTRIES_IN_PAGE as usize),
        hashes.len()
    );

    hasher.reset();

    for ((page_index, expected), page_entries) in hashes
        .iter()
        .enumerate()
        .zip(level.chunks(HASH_ENTRIES_IN_PAGE as usize))
    {
        let hash = get_hash_of_tree_page(hasher, page_entries);

        if &hash != expected {
            return Err(HashMismatch {
                page_index,
                expected: *expected,
                got: hash,
            });
        }
    }

    Ok(())
}

pub async fn read_hash_tree<R: AsyncRead + Unpin>(
    mut reader: R,
    hashed_pages: Pages,
    top_hash: &HashEntry,
) -> tokio::io::Result<()> {
    let tree_layout = HashTreeLayout::new(hashed_pages);

    todo!()
}
