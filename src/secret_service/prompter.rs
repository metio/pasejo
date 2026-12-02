// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! How identities ask the user while the Secret Service runs: pinentry
//! dialogs only, since the service has no terminal.

use std::sync::Arc;

use age::secrecy::{ExposeSecret, SecretString};
use pasejo_secret_service::backend::Prompter;
use zeroize::Zeroizing;

use crate::identities::callbacks::PinentryCallbacks;

/// Asks through pinentry, as the browser host does, and refuses when no
/// pinentry can be started.
pub struct PinentryPrompter;

impl Prompter for PinentryPrompter {
    fn confirm(&self, message: &str, yes: &str, no: Option<&str>) -> Option<bool> {
        age::Callbacks::confirm(&PinentryCallbacks, message, yes, no)
    }

    fn secret(&self, description: &str) -> Option<Zeroizing<String>> {
        age::Callbacks::request_passphrase(&PinentryCallbacks, description)
            .map(|secret| Zeroizing::new(secret.expose_secret().to_owned()))
    }

    fn message(&self, message: &str) {
        age::Callbacks::display_message(&PinentryCallbacks, message);
    }
}

/// Answers an age plugin's requests through a [`Prompter`]. A plugin that
/// asks nothing, such as a hardware key with neither PIN nor touch
/// required, never calls it, so unlocking with it needs nobody present.
#[derive(Clone)]
pub struct PrompterCallbacks(pub Arc<dyn Prompter>);

impl age::Callbacks for PrompterCallbacks {
    fn display_message(&self, message: &str) {
        self.0.message(message);
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        self.0.confirm(message, yes_string, no_string)
    }

    fn request_public_string(&self, _description: &str) -> Option<String> {
        None
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        self.0
            .secret(description)
            .map(|secret| SecretString::from(secret.as_str().to_owned()))
    }
}
