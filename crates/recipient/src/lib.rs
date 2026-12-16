//! Recipient-owned session permissions.
//!
//! This module is deliberately local and synchronous: the recipient process
//! owns the permission state. Network messages can request transitions, but
//! cannot grant themselves capture or input permission.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientState {
    Pairing,
    AwaitingConsent,
    Viewing,
    RemoteControl,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientError {
    InvalidTransition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecipientEvent {
    SupportRequestReceived,
    ApproveViewing,
    ApproveRemoteControl,
    RevokeRemoteControl,
    Stop,
    PeerDisconnected,
}

/// The authoritative, recipient-side permission gate.
///
/// The capture and input components must consult this object immediately
/// before every frame acquisition/send and every injected input event.
/// In particular, a peer disconnect or local Stop permanently ends this
/// session; a new pairing is required to create another one.
#[derive(Debug)]
pub struct RecipientSession {
    state: RecipientState,
}

impl Default for RecipientSession {
    fn default() -> Self {
        Self::new()
    }
}

impl RecipientSession {
    pub const fn new() -> Self {
        Self {
            state: RecipientState::Pairing,
        }
    }

    pub const fn state(&self) -> RecipientState {
        self.state
    }

    pub const fn capture_permitted(&self) -> bool {
        matches!(self.state, RecipientState::Viewing | RecipientState::RemoteControl)
    }

    pub const fn input_permitted(&self) -> bool {
        matches!(self.state, RecipientState::RemoteControl)
    }

    /// Apply a recipient-authorised event. There is intentionally no event
    /// that enables capture or control on behalf of the remote peer.
    pub fn apply(&mut self, event: RecipientEvent) -> Result<RecipientState, RecipientError> {
        use RecipientEvent as E;
        use RecipientState as S;

        let next = match (self.state, event) {
            (S::Pairing, E::SupportRequestReceived) => S::AwaitingConsent,
            (S::AwaitingConsent, E::ApproveViewing) => S::Viewing,
            (S::Viewing, E::ApproveRemoteControl) => S::RemoteControl,
            (S::RemoteControl, E::RevokeRemoteControl) => S::Viewing,
            (S::Pairing | S::AwaitingConsent | S::Viewing | S::RemoteControl, E::Stop | E::PeerDisconnected) => S::Ended,
            (S::Ended, _) => return Err(RecipientError::InvalidTransition),
            _ => return Err(RecipientError::InvalidTransition),
        };

        self.state = next;
        Ok(next)
    }

    /// Local stop is idempotent so UI shutdown paths can safely call it more
    /// than once. Permission checks become false before transport teardown.
    pub fn stop(&mut self) {
        self.state = RecipientState::Ended;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_capture_or_input_before_recipient_approval() {
        let mut session = RecipientSession::new();
        assert!(!session.capture_permitted());
        assert!(!session.input_permitted());

        session.apply(RecipientEvent::SupportRequestReceived).unwrap();
        assert!(!session.capture_permitted());
        assert!(!session.input_permitted());

        session.apply(RecipientEvent::ApproveViewing).unwrap();
        assert!(session.capture_permitted());
        assert!(!session.input_permitted());
    }

    #[test]
    fn remote_control_requires_separate_approval_and_can_be_revoked() {
        let mut session = RecipientSession::new();
        session.apply(RecipientEvent::SupportRequestReceived).unwrap();
        session.apply(RecipientEvent::ApproveViewing).unwrap();
        session.apply(RecipientEvent::ApproveRemoteControl).unwrap();

        assert!(session.capture_permitted());
        assert!(session.input_permitted());

        session.apply(RecipientEvent::RevokeRemoteControl).unwrap();
        assert!(session.capture_permitted());
        assert!(!session.input_permitted());
    }

    #[test]
    fn local_stop_revokes_every_permission_and_cannot_be_reversed() {
        let mut session = RecipientSession::new();
        session.apply(RecipientEvent::SupportRequestReceived).unwrap();
        session.apply(RecipientEvent::ApproveViewing).unwrap();
        session.apply(RecipientEvent::ApproveRemoteControl).unwrap();

        session.stop();
        assert_eq!(session.state(), RecipientState::Ended);
        assert!(!session.capture_permitted());
        assert!(!session.input_permitted());
        assert_eq!(
            session.apply(RecipientEvent::ApproveViewing),
            Err(RecipientError::InvalidTransition)
        );
    }

    #[test]
    fn peer_disconnect_ends_session() {
        let mut session = RecipientSession::new();
        session.apply(RecipientEvent::SupportRequestReceived).unwrap();
        session.apply(RecipientEvent::ApproveViewing).unwrap();
        session.apply(RecipientEvent::PeerDisconnected).unwrap();

        assert_eq!(session.state(), RecipientState::Ended);
        assert!(!session.capture_permitted());
        assert!(!session.input_permitted());
    }
}
