//! QCRIL-NR boot state, RIL constants, and process instance ID mapping.

/// Android RIL interface version reported by the Yasvara QCRIL-NR stack.
pub const RIL_VERSION: i32 = 15;

/// Default null-terminated RIL service name (`"slot1\0"`).
pub const RIL_SERVICE_NAME_DEFAULT: [u8; 6] = *b"slot1\0";

/// Default modem HAL chip ID (`xiaomi_set_modem_hal_chip_id(5)`).
pub const MODEM_HAL_CHIP_ID_DEFAULT: i32 = 5;

/// Radio power state matching Android RIL / QCRIL-NR `RIL_RadioState`.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RadioState {
    Off = 0,
    Unavailable = 1,
    On = 10,
}

/// Maps a raw process instance identifier to a zero-based RIL instance ID.
///
/// Ghidra-verified mapping:
/// - `1 -> 0`
/// - `2 -> 1`
/// - `3 -> 2`
/// - any other value -> `0`
#[inline]
pub const fn map_process_instance_id(raw_id: i32) -> i32 {
    match raw_id {
        1 => 0,
        2 => 1,
        3 => 2,
        _ => 0,
    }
}

/// Tracks QCRIL-NR modem boot and subsystem initialization state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootState {
    pub instance_id: i32,
    pub radio_state: RadioState,
    pub db_initialized: bool,
    pub xiaomi_initialized: bool,
    pub modem_hal_chip_id: i32,
}

impl BootState {
    /// Creates a new `BootState` for the given raw process instance ID.
    pub const fn new(raw_instance_id: i32) -> Self {
        Self {
            instance_id: map_process_instance_id(raw_instance_id),
            radio_state: RadioState::Unavailable,
            db_initialized: false,
            xiaomi_initialized: false,
            modem_hal_chip_id: MODEM_HAL_CHIP_ID_DEFAULT,
        }
    }

    /// Updates the current radio state.
    pub fn set_radio_state(&mut self, state: RadioState) {
        self.radio_state = state;
    }

    /// Marks the QCRIL configuration database as initialized.
    pub fn mark_db_initialized(&mut self) {
        self.db_initialized = true;
    }

    /// Marks the Xiaomi modem extension subsystem as initialized.
    pub fn mark_xiaomi_initialized(&mut self) {
        self.xiaomi_initialized = true;
    }

    /// Overrides the modem HAL chip ID.
    pub fn set_modem_hal_chip_id(&mut self, chip_id: i32) {
        self.modem_hal_chip_id = chip_id;
    }

    /// Returns `true` when both database and Xiaomi subsystems are initialized
    /// and the radio is powered on.
    pub const fn is_ready(&self) -> bool {
        self.db_initialized
            && self.xiaomi_initialized
            && matches!(self.radio_state, RadioState::On)
    }
}

impl Default for BootState {
    fn default() -> Self {
        Self::new(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(RIL_VERSION, 15);
        assert_eq!(RIL_SERVICE_NAME_DEFAULT, *b"slot1\0");
        assert_eq!(RadioState::Off as i32, 0);
        assert_eq!(RadioState::Unavailable as i32, 1);
        assert_eq!(RadioState::On as i32, 10);
    }

    #[test]
    fn instance_id_mapping() {
        assert_eq!(map_process_instance_id(1), 0);
        assert_eq!(map_process_instance_id(2), 1);
        assert_eq!(map_process_instance_id(3), 2);
        assert_eq!(map_process_instance_id(0), 0);
        assert_eq!(map_process_instance_id(-1), 0);
        assert_eq!(map_process_instance_id(4), 0);
        assert_eq!(map_process_instance_id(99), 0);
    }

    #[test]
    fn boot_state_defaults_and_transitions() {
        let mut state = BootState::default();
        assert_eq!(state.instance_id, 0);
        assert_eq!(state.radio_state, RadioState::Unavailable);
        assert!(!state.db_initialized);
        assert!(!state.xiaomi_initialized);
        assert_eq!(state.modem_hal_chip_id, 5);
        assert!(!state.is_ready());

        state.mark_db_initialized();
        state.mark_xiaomi_initialized();
        state.set_radio_state(RadioState::On);
        assert!(state.is_ready());

        let slot2 = BootState::new(2);
        assert_eq!(slot2.instance_id, 1);
        assert_eq!(slot2.modem_hal_chip_id, 5);
    }
}
