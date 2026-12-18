//! QCRIL-NR public request list (reqlist) ABI struct and in-memory table.

use alloc::vec::Vec;

/// Public QCRIL request list entry with exact 128-byte C ABI layout on 64-bit targets.
///
/// Field offsets on 64-bit (`usize` = 8 bytes, align = 8):
/// - `0..2`:   `req_id: u16` (+2 bytes implicit alignment padding)
/// - `4..8`:   `instance_id: i32`
/// - `8..12`:  `event_id: i32` (+4 bytes implicit alignment padding)
/// - `16..24`: `token: usize`
/// - `24..28`: `state: u32`
/// - `28..32`: `sub_id: u32`
/// - `32..128`: `reserved: [u8; 96]`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QcrilReqlistPublic {
    pub req_id: u16,
    pub instance_id: i32,
    pub event_id: i32,
    pub token: usize,
    pub state: u32,
    pub sub_id: u32,
    pub reserved: [u8; 96],
}

const _: () = assert!(core::mem::size_of::<QcrilReqlistPublic>() == 128);

impl QcrilReqlistPublic {
    /// Creates a zero-initialized reqlist entry with the given core identifiers.
    pub const fn new(req_id: u16, instance_id: i32, event_id: i32, token: usize) -> Self {
        Self {
            req_id,
            instance_id,
            event_id,
            token,
            state: 0,
            sub_id: 0,
            reserved: [0u8; 96],
        }
    }
}

impl Default for QcrilReqlistPublic {
    fn default() -> Self {
        Self::new(0, 0, 0, 0)
    }
}

/// Maximum number of active entries retained in `ReqlistTable` (bounded memory).
pub const MAX_REQLIST_ENTRIES: usize = 512;

/// Dynamic table tracking active `QcrilReqlistPublic` entries.
#[derive(Debug, Default)]
pub struct ReqlistTable {
    entries: Vec<QcrilReqlistPublic>,
}

impl ReqlistTable {
    /// Creates an empty `ReqlistTable`.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts an entry into the table, replacing any existing entry with the same
    /// `(instance_id, req_id)` key so DSDS instances do not clobber each other.
    /// Evicts the oldest entry if `MAX_REQLIST_ENTRIES` is reached.
    pub fn insert(&mut self, entry: QcrilReqlistPublic) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.instance_id == entry.instance_id && e.req_id == entry.req_id)
        {
            *existing = entry;
        } else {
            if self.entries.len() >= MAX_REQLIST_ENTRIES {
                self.entries.remove(0);
            }
            self.entries.push(entry);
        }
    }

    /// Looks up an entry by `req_id`.
    pub fn query_by_req_id(&self, req_id: u16) -> Option<QcrilReqlistPublic> {
        self.entries.iter().copied().find(|e| e.req_id == req_id)
    }

    /// Removes the entry matching `req_id`. Returns `true` if an entry was removed.
    pub fn remove_by_req_id(&mut self, req_id: u16) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.req_id == req_id) {
            self.entries.swap_remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns the number of entries currently stored.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the table contains no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all entries from the table.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reqlist_public_exact_size_128() {
        assert_eq!(core::mem::size_of::<QcrilReqlistPublic>(), 128);
    }

    #[test]
    fn reqlist_table_crud() {
        let mut table = ReqlistTable::new();
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
        assert_eq!(table.query_by_req_id(1), None);
        assert!(!table.remove_by_req_id(1));

        let mut e1 = QcrilReqlistPublic::new(10, 0, 1001, 0xDEAD_BEEF);
        e1.state = 1;
        e1.sub_id = 0;

        let mut e2 = QcrilReqlistPublic::new(20, 1, 1002, 0xCAFE_BABE);
        e2.state = 2;
        e2.sub_id = 1;

        table.insert(e1);
        table.insert(e2);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());
        assert_eq!(table.query_by_req_id(10), Some(e1));
        assert_eq!(table.query_by_req_id(20), Some(e2));
        assert_eq!(table.query_by_req_id(30), None);

        // Updating an existing req_id replaces it in place without growing len.
        let mut e1_updated = e1;
        e1_updated.state = 3;
        table.insert(e1_updated);
        assert_eq!(table.len(), 2);
        assert_eq!(table.query_by_req_id(10), Some(e1_updated));

        // Remove by req_id.
        assert!(table.remove_by_req_id(10));
        assert!(!table.remove_by_req_id(10));
        assert_eq!(table.len(), 1);
        assert_eq!(table.query_by_req_id(10), None);
        assert_eq!(table.query_by_req_id(20), Some(e2));

        // Clear all remaining entries.
        table.clear();
        assert_eq!(table.len(), 0);
        assert!(table.is_empty());
        assert_eq!(table.query_by_req_id(20), None);
    }
}
