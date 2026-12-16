//! Shared, deliberately small protocol types.
//!
//! This crate contains validation and state-transition rules only. It does not
//! implement cryptography, signalling, or remote input. Those must use reviewed
//! libraries and server-enforced authorization.

use serde::{Deserialize, Serialize};

/// Server-enforced lifecycle for a support session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    WaitingForOperator,
    WaitingForRecipientConsent,
    ActiveViewOnly,
    ActiveControl,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionEvent {
    OperatorJoined,
    RecipientApprovedView,
    RecipientApprovedControl,
    RecipientRevokedControl,
    RecipientStopped,
    OperatorDisconnected,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    InvalidTransition,
}

impl SessionState {
    /// Apply a lifecycle event. Callers must persist the resulting state
    /// atomically and must not trust a client-provided state value.
    pub fn transition(self, event: SessionEvent) -> Result<Self, TransitionError> {
        use SessionEvent as E;
        use SessionState as S;

        match (self, event) {
            (S::WaitingForOperator, E::OperatorJoined) => Ok(S::WaitingForRecipientConsent),
            (S::WaitingForOperator, E::Expired | E::RecipientStopped) => Ok(S::Ended),
            (S::WaitingForRecipientConsent, E::RecipientApprovedView) => Ok(S::ActiveViewOnly),
            (S::WaitingForRecipientConsent, E::RecipientStopped | E::OperatorDisconnected | E::Expired) => Ok(S::Ended),
            (S::ActiveViewOnly, E::RecipientApprovedControl) => Ok(S::ActiveControl),
            (S::ActiveViewOnly, E::RecipientStopped | E::OperatorDisconnected | E::Expired) => Ok(S::Ended),
            (S::ActiveControl, E::RecipientRevokedControl) => Ok(S::ActiveViewOnly),
            (S::ActiveControl, E::RecipientStopped | E::OperatorDisconnected | E::Expired) => Ok(S::Ended),
            (S::Ended, _) => Err(TransitionError::InvalidTransition),
            _ => Err(TransitionError::InvalidTransition),
        }
    }

    pub fn permits_control(self) -> bool {
        self == Self::ActiveControl
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

    pub fn is_compatible_with(&self, other: &Self) -> bool {
        self.major == other.major
    }
}


/// Validate the public pairing-code format without normalising ambiguous input.
pub fn is_valid_pairing_code(input: &str) -> bool {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let bytes = input.as_bytes();
    bytes.len() == 9
        && bytes[4] == b'-'
        && bytes[..4].iter().chain(bytes[5..].iter()).all(|byte| ALPHABET.contains(byte))
}

#[cfg(target_arch = "wasm32")]
mod wasm_api {
    use std::{alloc::{alloc, dealloc, Layout}, slice, str};

    use super::{is_valid_pairing_code, SessionEvent, SessionState};

    #[unsafe(no_mangle)]
    pub extern "C" fn ra_alloc(length: usize) -> *mut u8 {
        if length == 0 {
            return std::ptr::null_mut();
        }
        let Ok(layout) = Layout::array::<u8>(length) else {
            return std::ptr::null_mut();
        };
        // The caller owns the returned buffer until ra_dealloc is called.
        unsafe { alloc(layout) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ra_dealloc(pointer: *mut u8, length: usize) {
        if pointer.is_null() || length == 0 {
            return;
        }
        if let Ok(layout) = Layout::array::<u8>(length) {
            unsafe { dealloc(pointer, layout) };
        }
    }


    fn state_from_code(code: u32) -> Option<SessionState> {
        match code {
            0 => Some(SessionState::WaitingForOperator),
            1 => Some(SessionState::WaitingForRecipientConsent),
            2 => Some(SessionState::ActiveViewOnly),
            3 => Some(SessionState::ActiveControl),
            4 => Some(SessionState::Ended),
            _ => None,
        }
    }

    fn event_from_code(code: u32) -> Option<SessionEvent> {
        match code {
            0 => Some(SessionEvent::OperatorJoined),
            1 => Some(SessionEvent::RecipientApprovedView),
            2 => Some(SessionEvent::RecipientApprovedControl),
            3 => Some(SessionEvent::RecipientRevokedControl),
            4 => Some(SessionEvent::RecipientStopped),
            5 => Some(SessionEvent::OperatorDisconnected),
            6 => Some(SessionEvent::Expired),
            _ => None,
        }
    }

    fn state_to_code(state: SessionState) -> u32 {
        match state {
            SessionState::WaitingForOperator => 0,
            SessionState::WaitingForRecipientConsent => 1,
            SessionState::ActiveViewOnly => 2,
            SessionState::ActiveControl => 3,
            SessionState::Ended => 4,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ra_transition_state(state: u32, event: u32) -> u32 {
        let (Some(state), Some(event)) = (state_from_code(state), event_from_code(event)) else {
            return u32::MAX;
        };
        state
            .transition(event)
            .map(state_to_code)
            .unwrap_or(u32::MAX)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ra_state_permits_control(state: u32) -> u32 {
        state_from_code(state)
            .map(|state| u32::from(state.permits_control()))
            .unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ra_validate_pairing_code(pointer: *const u8, length: usize) -> u32 {
        if pointer.is_null() || length > 64 {
            return 0;
        }
        let bytes = unsafe { slice::from_raw_parts(pointer, length) };
        let Ok(code) = str::from_utf8(bytes) else {
            return 0;
        };
        u32::from(is_valid_pairing_code(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_validation_uses_uppercase_crockford_base32() {
        assert!(is_valid_pairing_code("7K9M-W2PX"));
        assert!(!is_valid_pairing_code("7K9M-W2P0X"));
        assert!(!is_valid_pairing_code("7K9M-W2PI"));
        assert!(!is_valid_pairing_code("7K9M-W2PL"));
        assert!(!is_valid_pairing_code("7K9M-W2PO"));
        assert!(!is_valid_pairing_code("7K9M-W2PU"));
        assert!(!is_valid_pairing_code("7k9m-w2px"));
        assert!(!is_valid_pairing_code("7K9MW2PX"));
    }

    #[test]
    fn control_requires_a_separate_recipient_approval() {
        let state = SessionState::WaitingForOperator
            .transition(SessionEvent::OperatorJoined).unwrap()
            .transition(SessionEvent::RecipientApprovedView).unwrap();

        assert_eq!(state, SessionState::ActiveViewOnly);
        assert!(!state.permits_control());

        let state = state.transition(SessionEvent::RecipientApprovedControl).unwrap();
        assert!(state.permits_control());
    }

    #[test]
    fn recipient_can_revoke_control_without_ending_view_session() {
        let state = SessionState::ActiveControl
            .transition(SessionEvent::RecipientRevokedControl).unwrap();

        assert_eq!(state, SessionState::ActiveViewOnly);
        assert!(!state.permits_control());
    }

    #[test]
    fn ended_sessions_cannot_be_reactivated() {
        let state = SessionState::ActiveViewOnly
            .transition(SessionEvent::RecipientStopped).unwrap();

        assert_eq!(state, SessionState::Ended);
        assert_eq!(
            state.transition(SessionEvent::RecipientApprovedView),
            Err(TransitionError::InvalidTransition)
        );
    }
}
