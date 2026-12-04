use serde_json::Value;

/// A user entered a valid one time password (`LoginSucceeded`).
#[derive(Debug, Clone, PartialEq)]
pub struct LoginSucceeded {
    /// The user's ID, as `Authenticatable::auth_id` serializes it.
    pub user_id: Option<Value>,
}

/// A user entered a wrong one time password (`LoginFailed`).
#[derive(Debug, Clone, PartialEq)]
pub struct LoginFailed {
    /// The user's ID.
    pub user_id: Option<Value>,
}

/// A verified session ended, through [`TwoFactorSession::logout`](crate::TwoFactorSession::logout) or because
/// its lifetime ran out (`LoggedOut`).
#[derive(Debug, Clone, PartialEq)]
pub struct LoggedOut {
    /// The user's ID.
    pub user_id: Option<Value>,
}

/// A verified session was idle for longer than `OTP_LIFETIME` minutes (`OneTimePasswordExpired`).
#[derive(Debug, Clone, PartialEq)]
pub struct OneTimePasswordExpired {
    /// The user's ID.
    pub user_id: Option<Value>,
}

/// The middleware is about to ask a user for a one time password (`OneTimePasswordRequested`).
#[derive(Debug, Clone, PartialEq)]
pub struct OneTimePasswordRequested {
    /// The user's ID.
    pub user_id: Option<Value>,
}

/// A request carried the one time password field, but it was empty (`EmptyOneTimePasswordReceived`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EmptyOneTimePasswordReceived;
