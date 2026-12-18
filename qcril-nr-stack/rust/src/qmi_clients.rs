//! Fixed-capacity QMI client handle registry for QCRIL-NR (17 client slots).

/// Total number of QMI client slots (`0..=16`, i.e., `id < 17`).
pub const MAX_QMI_CLIENTS: usize = 17;

/// QMI client ID for Device Management Service (DMS).
pub const QMI_CLIENT_DMS: i32 = 4;

/// State for a single QMI client slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QmiClientSlot {
    pub handle: usize,
    pub initialized: bool,
}

impl QmiClientSlot {
    /// Creates an uninitialized QMI client slot with handle `0`.
    pub const fn empty() -> Self {
        Self {
            handle: 0,
            initialized: false,
        }
    }
}

/// Fixed 17-slot registry tracking QMI client user handles and initialization status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QmiClientRegistry {
    slots: [QmiClientSlot; MAX_QMI_CLIENTS],
}

impl QmiClientRegistry {
    /// Creates a new registry with all 17 slots uninitialized.
    pub const fn new() -> Self {
        Self {
            slots: [QmiClientSlot::empty(); MAX_QMI_CLIENTS],
        }
    }

    #[inline]
    const fn slot_index(client_id: i32) -> Option<usize> {
        if client_id >= 0 && (client_id as usize) < MAX_QMI_CLIENTS {
            Some(client_id as usize)
        } else {
            None
        }
    }

    /// Registers a non-null QMI client handle for `client_id` (`0..17`).
    ///
    /// Returns `false` if `client_id` is out of range or `handle == 0`.
    pub fn register(&mut self, client_id: i32, handle: usize) -> bool {
        if handle == 0 {
            return false;
        }
        match Self::slot_index(client_id) {
            Some(idx) => {
                self.slots[idx] = QmiClientSlot {
                    handle,
                    initialized: true,
                };
                true
            }
            None => false,
        }
    }

    /// Unregisters `client_id`, resetting its handle to `0` and `initialized` to `false`.
    /// Out-of-bounds IDs are ignored.
    pub fn unregister(&mut self, client_id: i32) {
        if let Some(idx) = Self::slot_index(client_id) {
            self.slots[idx] = QmiClientSlot::empty();
        }
    }

    /// Returns the registered user handle for `client_id`, or `0` if invalid or uninitialized.
    pub fn get_user_handle(&self, client_id: i32) -> usize {
        match Self::slot_index(client_id) {
            Some(idx) if self.slots[idx].initialized => self.slots[idx].handle,
            _ => 0,
        }
    }

    /// Returns `true` if `client_id` is in range and currently initialized.
    pub fn is_client_initialized(&self, client_id: i32) -> bool {
        match Self::slot_index(client_id) {
            Some(idx) => self.slots[idx].initialized,
            None => false,
        }
    }
}

impl Default for QmiClientRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_and_bounds() {
        assert_eq!(MAX_QMI_CLIENTS, 17);
        assert_eq!(QMI_CLIENT_DMS, 4);

        let mut reg = QmiClientRegistry::new();

        // Slot 0, DMS (4), and upper bound slot 16 are valid.
        assert!(reg.register(0, 0x1000));
        assert!(reg.register(QMI_CLIENT_DMS, 0x4000));
        assert!(reg.register(16, 0x1600));

        assert!(reg.is_client_initialized(0));
        assert!(reg.is_client_initialized(QMI_CLIENT_DMS));
        assert!(reg.is_client_initialized(16));
        assert_eq!(reg.get_user_handle(0), 0x1000);
        assert_eq!(reg.get_user_handle(QMI_CLIENT_DMS), 0x4000);
        assert_eq!(reg.get_user_handle(16), 0x1600);

        // Out-of-bounds: id = 17 and id = -1 are invalid.
        assert!(!reg.register(17, 0x1700));
        assert!(!reg.register(-1, 0xFFFF));
        assert!(!reg.is_client_initialized(17));
        assert!(!reg.is_client_initialized(-1));
        assert_eq!(reg.get_user_handle(17), 0);
        assert_eq!(reg.get_user_handle(-1), 0);

        // Out-of-bounds unregister is a safe no-op.
        reg.unregister(17);
        reg.unregister(-1);
        assert!(reg.is_client_initialized(16));

        // Valid unregister clears handle and initialized flag.
        reg.unregister(QMI_CLIENT_DMS);
        assert!(!reg.is_client_initialized(QMI_CLIENT_DMS));
        assert_eq!(reg.get_user_handle(QMI_CLIENT_DMS), 0);
    }
}
