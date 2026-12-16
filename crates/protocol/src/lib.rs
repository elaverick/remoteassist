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

#[cfg(test)]
mod tests {
    use super::*;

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
