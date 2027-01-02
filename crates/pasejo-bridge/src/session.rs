// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Where the bridge's sign-in stands. [`State::after`] decides every
//! transition and [`State::need`] what a request has to do first.

use pasejo_protocol::Millis;

/// How long the bridge leaves the server alone after a refusal.
///
/// All sign-in routes share one limit per address, 30 a minute by default, so a
/// bridge that is not bound yet must not spend it on readiness probes.
pub const PAUSE: Millis = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    SignedOut,
    SignedIn {
        expires: Millis,
    },
    /// The server refused the bridge, for the reason in `message`.
    Refused {
        until: Millis,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    SignedIn {
        expires: Millis,
    },
    /// The server answered a sign-in, and not with a session.
    SignInRefused {
        message: String,
    },
    /// There was no token to present, or the server was not reached.
    SignInFailed,
    /// The server answered a request with `unauthorized`. `fresh` tells a
    /// session obtained for that request from an older one.
    SessionRefused {
        fresh: bool,
        message: String,
    },
}

/// What a request has to do before it reaches the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Need {
    Nothing,
    SignIn,
    /// Give up with this message.
    Wait(String),
}

impl State {
    #[must_use]
    pub fn need(&self, now: Millis) -> Need {
        match self {
            Self::SignedIn { expires } if *expires > now => Need::Nothing,
            // An end further away than the pause lasts comes from a clock
            // that was set back since.
            Self::Refused { until, message } if *until > now && *until - now <= PAUSE => {
                Need::Wait(message.clone())
            }
            Self::SignedOut | Self::SignedIn { .. } | Self::Refused { .. } => Need::SignIn,
        }
    }

    #[must_use]
    pub fn after(self, event: Event, now: Millis) -> Self {
        let refused = |message| Self::Refused {
            until: now.saturating_add(PAUSE),
            message,
        };
        match (self, event) {
            (_, Event::SignedIn { expires }) => Self::SignedIn { expires },
            (_, Event::SignInRefused { message })
            | (
                Self::SignedIn { .. },
                Event::SessionRefused {
                    fresh: true,
                    message,
                },
            ) => refused(message),
            (_, Event::SignInFailed)
            | (Self::SignedIn { .. }, Event::SessionRefused { fresh: false, .. }) => {
                Self::SignedOut
            }
            // Without a session there is none to refuse.
            (state, Event::SessionRefused { .. }) => state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Millis = 1_000_000;

    fn refused() -> State {
        State::Refused {
            until: NOW + PAUSE,
            message: "no".into(),
        }
    }

    fn states() -> [State; 3] {
        [
            State::SignedOut,
            State::SignedIn { expires: NOW + 1 },
            refused(),
        ]
    }

    fn session_refused(fresh: bool) -> Event {
        Event::SessionRefused {
            fresh,
            message: "no".into(),
        }
    }

    #[test]
    fn a_request_without_a_session_signs_in() {
        assert_eq!(State::default(), State::SignedOut);
        assert_eq!(State::SignedOut.need(NOW), Need::SignIn);
    }

    #[test]
    fn a_session_serves_until_it_expires() {
        let state = State::SignedIn { expires: NOW };
        assert_eq!(state.need(NOW - 1), Need::Nothing);
        assert_eq!(state.need(NOW), Need::SignIn);
    }

    #[test]
    fn a_sign_in_decides_the_state_whatever_it_was() {
        for state in states() {
            let after = |event| state.clone().after(event, NOW);
            assert_eq!(
                after(Event::SignedIn { expires: NOW + 7 }),
                State::SignedIn { expires: NOW + 7 }
            );
            let refusal = Event::SignInRefused {
                message: "no".into(),
            };
            assert_eq!(after(refusal), refused());
            assert_eq!(after(Event::SignInFailed), State::SignedOut);
        }
    }

    #[test]
    fn only_a_session_of_an_earlier_request_is_replaced_at_once() {
        let state = State::SignedIn { expires: NOW + 1 };
        assert_eq!(
            state.clone().after(session_refused(false), NOW),
            State::SignedOut
        );
        assert_eq!(state.after(session_refused(true), NOW), refused());
        for state in [State::SignedOut, refused()] {
            for fresh in [false, true] {
                assert_eq!(
                    state.clone().after(session_refused(fresh), NOW + 5),
                    state,
                    "{fresh}"
                );
            }
        }
    }

    #[test]
    fn a_refusal_holds_for_the_pause() {
        let state = refused();
        assert_eq!(state.need(NOW), Need::Wait("no".into()));
        assert_eq!(state.need(NOW + PAUSE - 1), Need::Wait("no".into()));
        assert_eq!(state.need(NOW + PAUSE), Need::SignIn);
    }

    #[test]
    fn a_clock_set_back_does_not_lengthen_the_pause() {
        assert_eq!(refused().need(NOW - 1), Need::SignIn);
        assert_eq!(refused().need(0), Need::SignIn);
    }
}
