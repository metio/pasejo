// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! User-facing string seam.
//!
//! All translatable text the application emits to the user lives here. The
//! actual messages live as Fluent files in `i18n/<lang>/pasejo.ftl`,
//! embedded into the binary by `rust-embed` and loaded at runtime through
//! `i18n-embed`. English (`en`) is the fallback language; other languages
//! activate when the desktop locale matches.
//!
//! Wrapper functions (one per message) keep call sites free of message ids
//! and Fluent details — they accept native Rust types and emit the result
//! through the appropriate channel (`log` macro for status/error logs,
//! `println!` for stdout, returned `String` for notification bodies).

use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context, Result};
use i18n_embed::fluent::{FluentLanguageLoader, fluent_language_loader};
use i18n_embed::{DesktopLanguageRequester, LanguageLoader};
use i18n_embed_fl::fl;
use log::{debug, error, info, warn};
use pasejo_client::files::{Person, Refusal};
use pasejo_client::opened::ReadOnly;
use rust_embed::RustEmbed;
use unic_langid::LanguageIdentifier;

#[derive(RustEmbed)]
#[folder = "i18n/"]
struct Localizations;

static LANGUAGE_LOADER: LazyLock<FluentLanguageLoader> =
    LazyLock::new(|| fluent_language_loader!());

/// Loads the fallback language, selects the user's preferred language
/// based on the desktop locale, and applies project-wide Fluent settings.
/// Falls back to English when the requested locale has no translation.
pub fn init() -> Result<()> {
    LANGUAGE_LOADER
        .load_fallback_language(&Localizations)
        .context("Could not load fallback language")?;
    let requested = requested_languages();
    i18n_embed::select(&*LANGUAGE_LOADER, &Localizations, &requested)
        .context("Could not initialize translations")?;
    // Strip the bidi isolation marks Fluent wraps around interpolated
    // values by default. This keeps CLI output pipe-safe and snapshot tests
    // stable. Per i18n-embed docs `set_use_isolating` is a no-op until at
    // least one bundle has been loaded, so it must come *after* the loads
    // above. `select` may also have loaded an additional language bundle
    // whose `is_isolating` flag defaults back to true; this single call
    // applies the project-wide setting to every loaded bundle.
    LANGUAGE_LOADER.set_use_isolating(false);
    Ok(())
}

/// Test-only initializer for the language loader.
///
/// Unit tests don't go through `main`, so `init` never runs and any
/// `fl!` call returns the `"No localization for id: …"` placeholder
/// instead of a real string. This helper loads the English fallback
/// bundle deterministically — skipping the locale-driven `select` step
/// so a host `LANG=de_DE.UTF-8` (or similar) can't change which bundle
/// the assertions see — and turns off bidi isolation so the strings
/// match plain `assert_eq!` comparisons.
///
/// Idempotent: subsequent calls are a no-op, so it's cheap to invoke at
/// the top of every test that depends on resolved messages.
#[cfg(test)]
pub fn init_for_tests() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        LANGUAGE_LOADER
            .load_fallback_language(&Localizations)
            .expect("could not load English fallback bundle for tests");
        LANGUAGE_LOADER.set_use_isolating(false);
    });
}

/// Resolve the user's preferred languages.
///
/// We can't just call `DesktopLanguageRequester::requested_languages()`
/// directly: on macOS that delegates to `CFLocaleCopyPreferredLanguages`,
/// which reads System Preferences and ignores the POSIX `LANG` / `LC_*`
/// environment variables entirely. That makes it impossible to override
/// the locale from the shell or from CI, and it means our translation
/// snapshot tests (`cli_tests_de`, `cli_tests_es`, …) silently get the
/// English fallback on every macOS runner.
///
/// We follow standard CLI conventions instead: POSIX env vars win, the
/// OS-native preference is the fallback. Precedence matches GNU gettext —
/// `LANGUAGE` (colon-separated chain) overrides `LC_ALL`, which overrides
/// `LC_MESSAGES`, which overrides `LANG`. `C` / `POSIX` / unparseable
/// values are treated as "no specific locale", which lets the loader's
/// fallback language (English) be used.
fn requested_languages() -> Vec<LanguageIdentifier> {
    resolve_languages(|var| std::env::var(var).ok())
        .unwrap_or_else(DesktopLanguageRequester::requested_languages)
}

/// The pure core of [`requested_languages`], parameterized over the
/// environment `lookup` so the precedence chain can be unit-tested without
/// mutating process-global env vars. Returns `Some(langs)` as soon as one of
/// the gettext-precedence variables (`LANGUAGE` > `LC_ALL` > `LC_MESSAGES` >
/// `LANG`) is set and non-empty — even when every locale in it is `C`/`POSIX`
/// and the resulting list is empty, since the variable being *set* is the
/// signal to stop looking. Returns `None` only when none are set, so the
/// caller falls back to the OS-native requester. `LANGUAGE` is a
/// colon-separated chain; the others carry a single locale.
fn resolve_languages(lookup: impl Fn(&str) -> Option<String>) -> Option<Vec<LanguageIdentifier>> {
    for var in ["LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"] {
        let Some(value) = lookup(var) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let candidates: Vec<&str> = if var == "LANGUAGE" {
            value.split(':').collect()
        } else {
            vec![value.as_str()]
        };
        return Some(
            candidates
                .into_iter()
                .filter_map(parse_posix_locale)
                .collect(),
        );
    }
    None
}

/// Strip the codeset (`.UTF-8`) and modifier (`@euro`) suffixes a POSIX
/// locale tag may carry, normalize the underscore POSIX uses to the
/// hyphen BCP 47 expects, and return `None` for empty / `C` / `POSIX`
/// values so the caller can fall through to the next env var or to the
/// loader's fallback language.
fn parse_posix_locale(raw: &str) -> Option<LanguageIdentifier> {
    let trimmed = raw.split('.').next()?.split('@').next()?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("C")
        || trimmed.eq_ignore_ascii_case("POSIX")
    {
        return None;
    }
    trimmed.replace('_', "-").parse().ok()
}

const fn bool_key(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn path_string(path: &Path) -> String {
    path.display().to_string()
}

fn duration_string(duration: &Duration) -> String {
    format!("{duration:?}")
}

/// Generates a wrapper function that resolves a Fluent message with the
/// given positional `&str` arguments and emits it through one of the `log`
/// macros (`info!`, `debug!`, `warn!`, `error!`). Each argument name is
/// used both as the function parameter and as the Fluent variable name.
macro_rules! fl_log {
    ($level:ident, $fn:ident, $key:literal $(, $arg:ident)* $(,)?) => {
        pub fn $fn($($arg: &str),*) {
            $level!("{}", fl!(LANGUAGE_LOADER, $key $(, $arg = $arg)*));
        }
    };
}

/// Generates a wrapper function that resolves a Fluent message with the
/// given positional `&str` arguments and writes it to stdout. Used for
/// content the user pipes or visually inspects (list output, search hits)
/// rather than for status logs.
macro_rules! fl_println {
    ($fn:ident, $key:literal $(, $arg:ident)* $(,)?) => {
        pub fn $fn($($arg: &str),*) {
            println!("{}", fl!(LANGUAGE_LOADER, $key $(, $arg = $arg)*));
        }
    };
}

/// Generates a clipboard-notification helper: takes a `cancelled: bool`,
/// returns the resolved Fluent string for the notification body (which
/// `notify-rust` then renders as a desktop popup).
macro_rules! fl_notification {
    ($fn:ident, $key:literal) => {
        pub fn $fn(cancelled: bool) -> String {
            fl!(LANGUAGE_LOADER, $key, cancelled = bool_key(cancelled))
        }
    };
}

/// Generates a wrapper that takes a `&Path`, renders it via `path_string`,
/// and emits a Fluent message through one of the `log` macros.
macro_rules! fl_log_path {
    ($level:ident, $fn:ident, $key:literal, $arg:ident) => {
        pub fn $fn($arg: &Path) {
            let $arg = path_string($arg);
            $level!("{}", fl!(LANGUAGE_LOADER, $key, $arg = $arg.as_str()));
        }
    };
}

/// Like [`fl_log_path`] but writes to stdout. Used by list commands that
/// display path entries.
macro_rules! fl_println_path {
    ($fn:ident, $key:literal, $arg:ident) => {
        pub fn $fn($arg: &Path) {
            let $arg = path_string($arg);
            println!("{}", fl!(LANGUAGE_LOADER, $key, $arg = $arg.as_str()));
        }
    };
}

/// Generates a wrapper that takes any `Display` error, converts it to a
/// `String`, and emits a Fluent message through one of the `log` macros.
/// The Fluent variable is always named `error`.
macro_rules! fl_log_error {
    ($level:ident, $fn:ident, $key:literal) => {
        pub fn $fn(error: &impl std::fmt::Display) {
            let error = error.to_string();
            $level!("{}", fl!(LANGUAGE_LOADER, $key, error = error.as_str()));
        }
    };
}

/// Generates a wrapper that resolves a Fluent message with the given
/// positional `&str` arguments and returns the rendered `String`. Used
/// for content the caller embeds in a `Result` / `anyhow` context, or
/// passes as a prompt string to `inquire`.
macro_rules! fl_string {
    ($(#[$attribute:meta])* $fn:ident, $key:literal $(, $arg:ident)* $(,)?) => {
        $(#[$attribute])*
        pub fn $fn($($arg: &str),*) -> String {
            fl!(LANGUAGE_LOADER, $key $(, $arg = $arg)*)
        }
    };
}

// Status logs — info level
fl_log!(info, recipient_added, "recipient-added", public_key);
fl_log!(info, recipient_removed, "recipient-removed", public_key);
fl_log!(
    warn,
    recipient_unsupported_key_skipped,
    "recipient-unsupported-key-skipped",
    provider,
    key_type,
    username
);
fl_log!(info, secret_added, "secret-added", secret_path);
fl_log!(info, secret_edited, "secret-edited", secret_path);
fl_log!(info, secret_unchanged, "secret-unchanged", secret_path);
fl_log!(info, secret_generated, "secret-generated", secret_path);
fl_log!(info, secret_removed, "secret-removed", secret_path);
fl_log!(
    info,
    secret_copied,
    "secret-copied",
    source_path,
    target_path
);
fl_log!(info, secret_moved, "secret-moved", source_path, target_path);
fl_log!(
    info,
    one_time_password_added,
    "one-time-password-added",
    password_path
);
fl_log!(
    info,
    one_time_password_removed,
    "one-time-password-removed",
    password_path
);
fl_log!(
    info,
    one_time_password_copied,
    "one-time-password-copied",
    source_path,
    target_path
);
fl_log!(
    info,
    one_time_password_moved,
    "one-time-password-moved",
    source_path,
    target_path
);
fl_log!(
    info,
    store_add_success,
    "store-add-success",
    store_name,
    store_path
);
fl_log!(info, store_set_default, "store-set-default", store_name);
fl_log!(
    info,
    store_remove_success,
    "store-remove-success",
    store_name
);
fl_log!(
    info,
    store_remove_success_with_data,
    "store-remove-success-with-data",
    store_name
);
fl_log!(
    info,
    recipient_does_not_exist_ignored,
    "recipient-does-not-exist-ignored",
    public_key
);

// Status logs — debug level
fl_log!(
    debug,
    secret_show_as_qrcode,
    "secret-show-as-qrcode",
    secret_path
);
fl_log!(
    debug,
    secret_show_as_text,
    "secret-show-as-text",
    secret_path
);
fl_log!(
    debug,
    one_time_password_show,
    "one-time-password-show",
    password_path
);
fl_log!(debug, execute_pull_hooks, "execute-pull-hooks", store_name);
fl_log!(debug, execute_push_hooks, "execute-push-hooks", store_name);
fl_log!(warn, hook_run_nothing_selected, "hook-run-nothing-selected");
fl_log!(warn, export_plaintext_warning, "export-plaintext-warning");
fl_log!(
    warn,
    store_has_classic_recipients,
    "store-has-classic-recipients",
    store_name,
    recipient
);
fl_log!(warn, export_hotp_omitted, "export-hotp-omitted", names);
fl_string!(docker_credential_refused, "docker-credential-refused");
fl_string!(docker_credential_read_only, "docker-credential-read-only");
fl_log!(
    warn,
    docker_credential_failed,
    "docker-credential-failed",
    store,
    error
);
fl_log!(
    warn,
    docker_credential_several_matches,
    "docker-credential-several-matches",
    store,
    registry,
    names
);
fl_log!(
    warn,
    docker_credential_needs_confirmation,
    "docker-credential-needs-confirmation",
    store,
    name
);
fl_log!(
    warn,
    docker_credential_no_username,
    "docker-credential-no-username",
    store,
    name
);
fl_log!(
    warn,
    docker_credential_store_in_pull_hook,
    "docker-credential-store-in-pull-hook",
    store
);
fl_log!(
    warn,
    git_credential_store_in_pull_hook,
    "git-credential-store-in-pull-hook",
    store
);
fl_log!(
    warn,
    git_credential_failed,
    "git-credential-failed",
    store,
    error
);
fl_log!(
    warn,
    git_credential_several_matches,
    "git-credential-several-matches",
    store,
    host,
    names
);
fl_log!(
    warn,
    git_credential_needs_confirmation,
    "git-credential-needs-confirmation",
    store,
    name
);
fl_log!(
    warn,
    git_credential_unsafe_value,
    "git-credential-unsafe-value",
    store,
    name
);
fl_log!(
    warn,
    transfer_target_readers,
    "transfer-target-readers",
    target_store,
    source_store,
    readers
);
fl_log!(
    info,
    transfer_secret_copied,
    "transfer-secret-copied",
    source_path,
    source_store,
    target_path,
    target_store
);
fl_log!(
    info,
    transfer_secret_moved,
    "transfer-secret-moved",
    source_path,
    source_store,
    target_path,
    target_store
);
fl_log!(
    info,
    transfer_one_time_password_copied,
    "transfer-one-time-password-copied",
    source_path,
    source_store,
    target_path,
    target_store
);
fl_log!(
    info,
    transfer_one_time_password_moved,
    "transfer-one-time-password-moved",
    source_path,
    source_store,
    target_path,
    target_store
);
fl_log!(
    warn,
    export_orphaned_otp_omitted,
    "export-orphaned-otp-omitted",
    names
);
fl_log_path!(info, export_written_to_file, "export-written-to-file", path);
fl_log!(
    warn,
    export_google_csv_no_password_omitted,
    "export-google-csv-no-password-omitted",
    names
);
fl_log!(
    warn,
    export_google_csv_no_url,
    "export-google-csv-no-url",
    names
);
fl_log!(
    warn,
    export_google_csv_otp_omitted,
    "export-google-csv-otp-omitted",
    names
);
fl_log!(info, import_finished, "import-finished", count);
fl_log!(
    info,
    import_skipped_existing,
    "import-skipped-existing",
    names
);
fl_log!(
    warn,
    import_bitwarden_not_logins,
    "import-bitwarden-not-logins",
    names
);
fl_log!(
    warn,
    import_bitwarden_no_password,
    "import-bitwarden-no-password",
    names
);
fl_log!(
    warn,
    import_store_nested_recipients,
    "import-store-nested-recipients",
    directories
);
fl_log!(
    warn,
    import_store_recipients_not_carried,
    "import-store-recipients-not-carried",
    path
);

// Status logs — warn / error levels
fl_log!(
    warn,
    no_identities_exist_yet,
    "no-identities-exist-yet",
    store_name
);
fl_log!(
    error,
    merge_conflict_recipient_names,
    "merge-conflict-recipient-names",
    public_key,
    first_name,
    second_name
);
fl_log!(
    error,
    merge_conflict_recipient_removed_and_renamed,
    "merge-conflict-recipient-removed-and-renamed",
    public_key,
    new_name
);
fl_log!(
    error,
    merge_conflict_values,
    "merge-conflict-values",
    value_type,
    secret_path
);
fl_log!(
    error,
    merge_conflict_removed_and_modified,
    "merge-conflict-removed-and-modified",
    value_type,
    secret_path
);

// stdout output — used for content the user pipes or reads.
fl_println!(list_global_pull_hook, "list-global-pull-hook", command);
fl_println!(list_global_push_hook, "list-global-push-hook", command);
fl_println!(list_store_pull_hook, "list-store-pull-hook", command);
fl_println!(list_store_push_hook, "list-store-push-hook", command);
fl_println!(secret_search_match, "secret-search-match", key, value);

// Clipboard desktop notifications — return rendered String for notify-rust.
fl_notification!(
    clipboard_notification_cleared,
    "clipboard-notification-cleared"
);
fl_notification!(
    clipboard_notification_unchanged,
    "clipboard-notification-unchanged"
);
fl_notification!(
    clipboard_notification_forcibly_cleared,
    "clipboard-notification-forcibly-cleared"
);
fl_notification!(
    clipboard_notification_failed,
    "clipboard-notification-failed"
);

// Path wrappers
fl_log_path!(info, identity_added, "identity-added", identity_file);
fl_log_path!(info, identity_removed, "identity-removed", identity_file);
fl_println_path!(list_global_identity, "list-global-identity", identity_file);
fl_println_path!(list_store_identity, "list-store-identity", identity_file);
fl_println_path!(
    list_store_identity_also_global,
    "list-store-identity-also-global",
    identity_file
);

// Error-display wrappers
fl_log_error!(
    debug,
    clipboard_read_for_compare_failed,
    "clipboard-read-for-compare-failed"
);
fl_log_error!(
    warn,
    clipboard_ctrlc_handler_install_failed,
    "clipboard-ctrlc-handler-install-failed"
);
fl_log_error!(warn, clipboard_clear_failed, "clipboard-clear-failed");
fl_log_error!(
    warn,
    editor_ctrlc_handler_install_failed,
    "editor-ctrlc-handler-install-failed"
);
fl_log_error!(
    debug,
    clipboard_notification_dispatch_failed,
    "clipboard-notification-dispatch-failed"
);
fl_log_error!(
    debug,
    clipboard_drop_clear_failed,
    "clipboard-drop-clear-failed"
);

// Remaining hand-written wrappers: mixed argument types that don't fit a
// single-shape macro.

pub fn one_time_password_copy_into_clipboard(password_path: &str, duration: &Duration) {
    let duration = duration_string(duration);
    info!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "one-time-password-copy-into-clipboard",
            password_path = password_path,
            duration = duration.as_str()
        )
    );
}

pub fn secret_copy_into_clipboard(secret_path: &str, duration: &Duration) {
    let duration = duration_string(duration);
    info!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "secret-copy-into-clipboard",
            secret_path = secret_path,
            duration = duration.as_str()
        )
    );
}

pub fn list_store(store_name: &str, store_path: &Path, is_default: bool) {
    let store_path = path_string(store_path);
    println!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "list-store",
            store_name = store_name,
            store_path = store_path.as_str(),
            is_default = bool_key(is_default)
        )
    );
}

pub fn password_strength(secret_path: &str, score: f64) {
    println!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "password-strength",
            secret_path = secret_path,
            score = score
        )
    );
}

pub fn clipboard_manual_clear_required() {
    error!(
        "{}",
        fl!(LANGUAGE_LOADER, "clipboard-manual-clear-required")
    );
}

// String-returning helpers — used for anyhow context messages and prompt
// labels. Each renders a Fluent message and returns the result so the
// caller can embed it in a `Result` chain or pass it to `inquire`.

// Prompts
fl_string!(prompt_enter_secret, "prompt-enter-secret", secret_path);
fl_string!(
    prompt_could_not_read_secret,
    "prompt-could-not-read-secret",
    secret_path
);
fl_string!(prompt_overwrite_secret, "prompt-overwrite-secret");
fl_string!(
    error_editor_launch_failed,
    "error-editor-launch-failed",
    editor
);
fl_string!(
    error_editor_exited_unsuccessfully,
    "error-editor-exited-unsuccessfully",
    editor
);
fl_string!(error_editor_file_not_utf8, "error-editor-file-not-utf8");
fl_string!(
    error_editor_exited_with_status,
    "error-editor-exited-with-status",
    editor,
    code
);
fl_string!(
    error_editor_killed_by_signal,
    "error-editor-killed-by-signal",
    editor,
    signal
);
fl_string!(error_editor_interrupted, "error-editor-interrupted", editor);
fl_string!(error_editor_file_missing, "error-editor-file-missing");
fl_string!(error_editor_file_replaced, "error-editor-file-replaced");
fl_string!(error_editor_secret_empty, "error-editor-secret-empty");

pub fn error_editor_file_read_failed(path: &Path) -> String {
    let path = path_string(path);
    fl!(
        LANGUAGE_LOADER,
        "error-editor-file-read-failed",
        path = path.as_str()
    )
}

pub fn error_editor_file_create_failed(path: &Path) -> String {
    let path = path_string(path);
    fl!(
        LANGUAGE_LOADER,
        "error-editor-file-create-failed",
        path = path.as_str()
    )
}

fl_log_path!(
    warn,
    editor_file_in_temp_dir,
    "editor-file-in-temp-dir",
    path
);

pub fn editor_file_cleanup_failed(path: &Path, error: &impl std::fmt::Display) {
    let path = path_string(path);
    let error = error.to_string();
    warn!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "editor-file-cleanup-failed",
            path = path.as_str(),
            error = error.as_str()
        )
    );
}

fl_string!(prompt_remove_secret, "prompt-remove-secret");
fl_string!(
    prompt_overwrite_one_time_password,
    "prompt-overwrite-one-time-password"
);
fl_string!(
    prompt_remove_one_time_password,
    "prompt-remove-one-time-password"
);

// Error messages
fl_string!(
    error_cannot_get_user_confirmation,
    "error-cannot-get-user-confirmation"
);
fl_string!(
    error_no_confirmation_from_non_terminal,
    "error-no-confirmation-from-non-terminal"
);
fl_string!(
    error_could_not_load_configuration,
    "error-could-not-load-configuration"
);
fl_string!(
    error_store_does_not_exist,
    "error-store-does-not-exist",
    store_name
);
fl_string!(
    error_invalid_line_number,
    "error-invalid-line-number",
    input
);
fl_string!(
    error_line_number_must_not_be_zero,
    "error-line-number-must-not-be-zero"
);
fl_string!(error_invalid_count, "error-invalid-count", input);
fl_string!(error_count_must_not_be_zero, "error-count-must-not-be-zero");
fl_string!(
    error_file_does_not_exist,
    "error-file-does-not-exist",
    input
);
fl_string!(
    error_secret_already_exists,
    "error-secret-already-exists",
    secret_path
);
fl_string!(
    error_secret_already_exists_overwrite_or_inplace,
    "error-secret-already-exists-overwrite-or-inplace",
    secret_path
);
fl_string!(error_password_length_zero, "error-password-length-zero");
fl_string!(
    error_password_length_too_short,
    "error-password-length-too-short"
);
fl_string!(
    error_password_no_character_kinds,
    "error-password-no-character-kinds"
);
fl_string!(
    error_password_generation_failed,
    "error-password-generation-failed",
    reason
);
fl_string!(error_no_secret_found, "error-no-secret-found", secret_path);
fl_string!(
    error_not_allowed_to_remove_secret,
    "error-not-allowed-to-remove-secret",
    secret_path
);
fl_string!(
    error_secret_does_not_exist_for_edit,
    "error-secret-does-not-exist-for-edit",
    secret_path
);
fl_string!(
    error_one_time_password_already_exists,
    "error-one-time-password-already-exists",
    password_path
);
fl_string!(
    error_not_allowed_to_remove_one_time_password,
    "error-not-allowed-to-remove-one-time-password",
    password_path
);
fl_string!(
    error_no_one_time_password_found,
    "error-no-one-time-password-found",
    password_path
);
fl_string!(
    error_invalid_one_time_password_secret,
    "error-invalid-one-time-password-secret"
);
fl_string!(error_invalid_otpauth_url, "error-invalid-otpauth-url");
fl_string!(error_hotp_counter_exhausted, "error-hotp-counter-exhausted");
fl_string!(
    error_no_store_in_configuration,
    "error-no-store-in-configuration"
);
fl_string!(error_unknown_store, "error-unknown-store", store_name);
fl_string!(error_store_changed, "error-store-changed", store);
fl_string!(
    error_store_changed_in_merge,
    "error-store-changed-in-merge",
    store
);
fl_string!(error_store_changed_hint, "error-store-changed-hint", store);
fl_string!(error_store_unconfirmed, "error-store-unconfirmed", store);
fl_string!(
    store_changed_recipient_added,
    "store-changed-recipient-added",
    recipient
);
fl_string!(
    store_changed_recipient_removed,
    "store-changed-recipient-removed",
    recipient
);
fl_string!(
    store_changed_store_key_missing,
    "store-changed-store-key-missing"
);
fl_string!(
    store_changed_store_key_replaced,
    "store-changed-store-key-replaced"
);
fl_string!(
    store_changed_rolled_back,
    "store-changed-rolled-back",
    pinned,
    found
);
fl_string!(error_pin_unreadable, "error-pin-unreadable", path);
fl_string!(error_pin_unwritable, "error-pin-unwritable", path);
fl_string!(store_ack_recipients, "store-ack-recipients", store);
fl_string!(store_ack_changes, "store-ack-changes", store);
fl_string!(store_ack_other_version, "store-ack-other-version", store);
fl_string!(prompt_store_ack, "prompt-store-ack", store);
fl_log!(info, store_ack_success, "store-ack-success", store);
fl_log!(info, store_ack_nothing, "store-ack-nothing", store);
fl_string!(error_store_ack_declined, "error-store-ack-declined", store);
fl_string!(
    error_store_ack_needs_yes,
    "error-store-ack-needs-yes",
    store
);
fl_log!(warn, store_add_unconfirmed, "store-add-unconfirmed", store);
fl_string!(
    error_decrypt_requires_yes_i_know,
    "error-decrypt-requires-yes-i-know"
);
fl_string!(error_no_store_or_global, "error-no-store-or-global");
fl_string!(
    error_store_name_already_exists,
    "error-store-name-already-exists"
);
fl_string!(
    error_store_path_is_directory,
    "error-store-path-is-directory"
);
fl_string!(
    error_cannot_create_store_path,
    "error-cannot-create-store-path"
);
fl_string!(
    error_cannot_get_store_parent,
    "error-cannot-get-store-parent"
);
fl_string!(error_cannot_identify_store, "error-cannot-identify-store");
fl_string!(
    error_identity_file_already_added,
    "error-identity-file-already-added",
    file
);
fl_string!(
    error_identity_file_not_known,
    "error-identity-file-not-known",
    file
);
fl_string!(
    error_identity_did_you_mean,
    "error-identity-did-you-mean",
    stored
);
fl_string!(
    error_no_identity_files_to_decrypt,
    "error-no-identity-files-to-decrypt"
);
fl_string!(
    error_invalid_ssh_public_key_format,
    "error-invalid-ssh-public-key-format"
);
fl_string!(error_username_empty, "error-username-empty");
fl_string!(
    error_username_contains_dotdot,
    "error-username-contains-dotdot",
    username
);
fl_string!(
    error_username_invalid_character,
    "error-username-invalid-character",
    username
);
fl_string!(
    error_no_public_key_found_in_file,
    "error-no-public-key-found-in-file",
    filename
);
fl_string!(
    error_no_public_keys_for_user,
    "error-no-public-keys-for-user",
    provider,
    username
);
fl_string!(error_no_public_key_source, "error-no-public-key-source");
fl_string!(error_no_qrcode_found, "error-no-qrcode-found", qrcode);
fl_string!(
    error_failed_to_decode_qrcode,
    "error-failed-to-decode-qrcode",
    qrcode
);
fl_string!(
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    error_qr_sandbox_failed,
    "error-qr-sandbox-failed"
);
fl_string!(
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    error_qr_sandbox_child_signal,
    "error-qr-sandbox-child-signal",
    signal
);
fl_string!(
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    error_qr_sandbox_not_enforced,
    "error-qr-sandbox-not-enforced"
);
fl_string!(
    error_cannot_determine_store_name,
    "error-cannot-determine-store-name"
);
fl_string!(
    error_cannot_parse_hook_command,
    "error-cannot-parse-hook-command",
    command
);
fl_string!(
    error_empty_hook_command,
    "error-empty-hook-command",
    command
);
fl_string!(
    error_failed_to_run_hook,
    "error-failed-to-run-hook",
    command
);
fl_string!(
    error_hook_failed_no_detail,
    "error-hook-failed-no-detail",
    command,
    exit
);
fl_string!(
    error_hook_failed_with_detail,
    "error-hook-failed-with-detail",
    command,
    exit,
    detail
);
fl_string!(
    error_cannot_determine_store_parent_path,
    "error-cannot-determine-store-parent-path",
    path
);
fl_string!(
    error_store_path_not_utf8,
    "error-store-path-not-utf8",
    token,
    path
);
fl_string!(
    error_merge_conflict_recipients,
    "error-merge-conflict-recipients"
);
fl_string!(error_merge_conflict, "error-merge-conflict", value_type);
fl_string!(
    error_recipient_not_found_in_store,
    "error-recipient-not-found-in-store"
);
fl_string!(
    error_cannot_remove_last_recipient,
    "error-cannot-remove-last-recipient"
);
fl_string!(
    error_recipients_mix_post_quantum_and_classic,
    "error-recipients-mix-post-quantum-and-classic",
    post_quantum,
    classic
);
fl_string!(
    error_classic_recipient_needs_allow_classic,
    "error-classic-recipient-needs-allow-classic",
    recipient
);
fl_string!(
    error_replacement_locks_identities_out,
    "error-replacement-locks-identities-out"
);
fl_string!(
    error_cannot_decrypt_common_ancestor_store,
    "error-cannot-decrypt-common-ancestor-store"
);
fl_string!(
    error_cannot_decrypt_current_version_store,
    "error-cannot-decrypt-current-version-store"
);
fl_string!(
    error_cannot_decrypt_other_version_store,
    "error-cannot-decrypt-other-version-store"
);
fl_string!(error_cannot_read_file, "error-cannot-read-file", path);
fl_string!(error_import_csv_unreadable, "error-import-csv-unreadable");
fl_string!(
    error_import_csv_missing_column,
    "error-import-csv-missing-column",
    column
);
fl_string!(
    error_import_csv_duplicate_column,
    "error-import-csv-duplicate-column",
    column
);
fl_string!(
    error_import_csv_missing_password,
    "error-import-csv-missing-password",
    lines
);
fl_string!(
    error_import_csv_line_break,
    "error-import-csv-line-break",
    lines
);
fl_string!(
    error_import_csv_missing_name,
    "error-import-csv-missing-name",
    lines
);
fl_string!(
    error_import_secrets_exist,
    "error-import-secrets-exist",
    names
);
fl_string!(
    error_import_bitwarden_unreadable,
    "error-import-bitwarden-unreadable"
);
fl_string!(
    error_import_bitwarden_encrypted,
    "error-import-bitwarden-encrypted"
);
fl_string!(
    error_import_missing_password,
    "error-import-missing-password",
    entries
);
fl_string!(error_import_line_break, "error-import-line-break", entries);
fl_string!(
    error_import_missing_name,
    "error-import-missing-name",
    entries
);
fl_string!(error_import_invalid_otp, "error-import-invalid-otp", names);
fl_string!(
    error_import_store_empty,
    "error-import-store-empty",
    path,
    extension
);
fl_string!(
    error_import_store_cannot_decrypt,
    "error-import-store-cannot-decrypt",
    path
);
fl_string!(
    error_import_store_not_text,
    "error-import-store-not-text",
    path
);
fl_string!(
    error_import_gpg_not_started,
    "error-import-gpg-not-started",
    program
);
fl_string!(
    error_import_gpg_failed,
    "error-import-gpg-failed",
    path,
    code
);
fl_string!(
    error_downloading_public_key_failed,
    "error-downloading-public-key-failed",
    provider
);
fl_string!(
    error_download_user_not_found,
    "error-download-user-not-found",
    provider,
    username
);
fl_string!(
    error_download_rate_limited,
    "error-download-rate-limited",
    provider
);
fl_string!(
    error_download_server_error,
    "error-download-server-error",
    provider,
    status
);
fl_string!(error_download_timeout, "error-download-timeout", provider);
fl_string!(
    error_cannot_determine_parent_directory,
    "error-cannot-determine-parent-directory",
    path
);
fl_string!(
    error_failed_to_create_directory,
    "error-failed-to-create-directory",
    path
);
fl_string!(
    error_failed_to_write_file,
    "error-failed-to-write-file",
    path
);
fl_string!(
    error_failed_to_fsync_file,
    "error-failed-to-fsync-file",
    path
);
fl_string!(
    error_failed_to_rename_file,
    "error-failed-to-rename-file",
    from,
    to
);
fl_string!(
    error_failed_to_create_file,
    "error-failed-to-create-file",
    path
);
fl_string!(
    error_could_not_resolve_config_path,
    "error-could-not-resolve-config-path"
);
fl_string!(
    error_could_not_determine_config_path,
    "error-could-not-determine-config-path"
);
fl_string!(
    error_could_not_resolve_store_path,
    "error-could-not-resolve-store-path"
);
fl_string!(
    error_could_not_create_config_dir,
    "error-could-not-create-config-dir"
);
fl_string!(
    error_could_not_migrate_legacy_config,
    "error-could-not-migrate-legacy-config"
);
fl_string!(error_could_not_move_file, "error-could-not-move-file");
fl_string!(error_could_not_copy_file, "error-could-not-copy-file");
fl_string!(
    error_could_not_remove_source_after_copy,
    "error-could-not-remove-source-after-copy"
);
fl_string!(
    error_could_not_read_configuration,
    "error-could-not-read-configuration"
);
fl_string!(
    error_could_not_serialize_migrated_config,
    "error-could-not-serialize-migrated-config"
);
fl_string!(
    error_could_not_store_configuration,
    "error-could-not-store-configuration"
);
fl_string!(
    error_could_not_load_migrated_config,
    "error-could-not-load-migrated-config"
);
fl_string!(
    error_could_not_serialize_configuration,
    "error-could-not-serialize-configuration"
);
fl_string!(
    error_config_not_valid_toml,
    "error-config-not-valid-toml",
    path
);
fl_string!(
    error_config_invalid_integer,
    "error-config-invalid-integer",
    option,
    value
);
fl_string!(
    error_config_invalid_boolean,
    "error-config-invalid-boolean",
    option,
    value
);
fl_string!(
    error_could_not_open_store_for_lock,
    "error-could-not-open-store-for-lock",
    path
);
fl_string!(
    error_could_not_acquire_store_lock,
    "error-could-not-acquire-store-lock",
    path
);
fl_string!(
    error_store_lock_wait_timed_out,
    "error-store-lock-wait-timed-out",
    path
);
fl_string!(error_cannot_encrypt_store, "error-cannot-encrypt-store");
fl_string!(
    error_failed_to_run_command,
    "error-failed-to-run-command",
    binary
);
fl_string!(
    error_command_exited_with,
    "error-command-exited-with",
    binary,
    exit
);
fl_string!(
    error_no_field_found,
    "error-no-field-found",
    secret_path,
    field
);
fl_string!(
    error_no_line_found,
    "error-no-line-found",
    secret_path,
    line
);
fl_string!(error_value_unresolved, "error-value-unresolved", name);
fl_string!(
    error_env_assignment_invalid,
    "error-env-assignment-invalid",
    input
);
fl_string!(
    error_env_field_assignment_invalid,
    "error-env-field-assignment-invalid",
    input
);
fl_string!(
    error_env_variable_name_invalid,
    "error-env-variable-name-invalid",
    variable
);
fl_string!(
    error_env_variable_duplicate,
    "error-env-variable-duplicate",
    variable
);
fl_string!(
    error_env_reference_line_and_field,
    "error-env-reference-line-and-field",
    variable
);
fl_string!(error_resolve_input_invalid, "error-resolve-input-invalid");
fl_log!(
    warn,
    exec_value_too_short_to_redact,
    "exec-value-too-short-to-redact",
    variable,
    length
);
fl_log!(
    warn,
    exec_value_short_may_match_other_output,
    "exec-value-short-may-match-other-output",
    variable,
    length
);
fl_string!(
    error_browser_host_requires_pipe,
    "error-browser-host-requires-pipe"
);
fl_string!(
    error_browser_store_file_missing,
    "error-browser-store-file-missing",
    path
);
fl_string!(
    error_browser_identity_passphrase_protected,
    "error-browser-identity-passphrase-protected"
);
fl_string!(prompt_browser_host_pinentry, "prompt-browser-host-pinentry");
fl_string!(
    prompt_passkey_verify_sign_in,
    "prompt-passkey-verify-sign-in",
    rp_id,
    name
);
fl_string!(
    prompt_passkey_verify_create,
    "prompt-passkey-verify-create",
    rp_id
);
fl_string!(
    error_browser_message_too_large,
    "error-browser-message-too-large",
    length,
    limit
);
fl_string!(
    error_browser_response_too_large,
    "error-browser-response-too-large",
    length,
    limit
);
fl_string!(
    error_browser_install_manifest_no_browser,
    "error-browser-install-manifest-no-browser"
);
fl_string!(
    error_browser_install_manifest_needs_extension_id,
    "error-browser-install-manifest-needs-extension-id",
    browser
);
fl_string!(
    error_browser_install_manifest_extension_id_multiple_browsers,
    "error-browser-install-manifest-extension-id-multiple-browsers"
);
fl_string!(
    error_browser_install_manifest_unsupported_os,
    "error-browser-install-manifest-unsupported-os",
    os
);
// Reached only by the `#[cfg(windows)]` registry path, so it is unused on the
// (Linux) primary build — hand-rolled rather than `fl_string!`-generated so the
// dead-code allowance can be attached off Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn error_browser_install_manifest_registry_failed(key: &str) -> String {
    fl!(
        LANGUAGE_LOADER,
        "error-browser-install-manifest-registry-failed",
        key = key
    )
}
fl_string!(
    error_browser_install_manifest_no_home_dir,
    "error-browser-install-manifest-no-home-dir"
);
fl_string!(
    error_browser_install_manifest_no_data_dir,
    "error-browser-install-manifest-no-data-dir"
);
fl_string!(
    error_browser_install_manifest_no_current_exe,
    "error-browser-install-manifest-no-current-exe"
);
fl_string!(
    error_browser_install_manifest_invalid_env,
    "error-browser-install-manifest-invalid-env",
    entry
);
fl_string!(
    error_browser_install_manifest_invalid_env_name,
    "error-browser-install-manifest-invalid-env-name",
    name
);
fl_string!(
    error_browser_install_manifest_invalid_env_value_windows,
    "error-browser-install-manifest-invalid-env-value-windows",
    name
);
fl_string!(
    error_browser_install_manifest_invalid_extension_id,
    "error-browser-install-manifest-invalid-extension-id",
    id
);
fl_string!(
    error_browser_install_manifest_invalid_host_name,
    "error-browser-install-manifest-invalid-host-name",
    name,
    browser
);

fl_string!(
    error_browser_release_log_lock,
    "error-browser-release-log-lock",
    path
);
fl_string!(
    error_browser_release_log_no_data_dir,
    "error-browser-release-log-no-data-dir"
);
fl_string!(
    error_browser_release_log_failed,
    "error-browser-release-log-failed"
);
fl_string!(
    error_browser_caller_not_allowed,
    "error-browser-caller-not-allowed",
    caller
);
fl_string!(error_browser_caller_unnamed, "error-browser-caller-unnamed");
fl_log!(info, browser_log_empty, "browser-log-empty");
fl_log!(
    warn,
    browser_log_unreadable_lines,
    "browser-log-unreadable-lines",
    count
);
fl_string!(browser_log_header_time, "browser-log-header-time");
fl_string!(browser_log_header_domain, "browser-log-header-domain");
fl_string!(browser_log_header_store, "browser-log-header-store");
fl_string!(browser_log_header_secret, "browser-log-header-secret");
fl_string!(browser_log_header_caller, "browser-log-header-caller");
fl_string!(browser_log_header_kind, "browser-log-header-kind");
fl_string!(browser_log_kind_password, "browser-log-kind-password");
fl_string!(browser_log_kind_passkey, "browser-log-kind-passkey");
fl_string!(browser_log_kind_passkey_prf, "browser-log-kind-passkey-prf");

fl_log_path!(
    warn,
    browser_install_manifest_print_wrapper_note,
    "browser-install-manifest-print-wrapper-note",
    path
);

pub fn browser_install_manifest_written(browser: &str, path: &Path) {
    let path = path_string(path);
    info!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "browser-install-manifest-written",
            browser = browser,
            path = path.as_str()
        )
    );
}

// secretspec provider
fl_string!(error_provider_requires_pipe, "error-provider-requires-pipe");
fl_string!(
    error_provider_session_failed,
    "error-provider-session-failed"
);
fl_string!(
    error_provider_register_invalid_scheme,
    "error-provider-register-invalid-scheme",
    scheme
);
fl_string!(
    error_provider_register_no_directory,
    "error-provider-register-no-directory"
);

pub fn error_provider_register_write_failed(path: &Path) -> String {
    let path = path_string(path);
    fl!(
        LANGUAGE_LOADER,
        "error-provider-register-write-failed",
        path = path.as_str()
    )
}

#[cfg(unix)]
fl_log_path!(
    warn,
    provider_register_writable_directory,
    "provider-register-writable-directory",
    path
);
#[cfg(unix)]
fl_log_path!(
    warn,
    provider_register_foreign_directory,
    "provider-register-foreign-directory",
    path
);
#[cfg(unix)]
fl_log_path!(
    warn,
    provider_register_writable_executable,
    "provider-register-writable-executable",
    path
);

pub fn provider_registered(scheme: &str, path: &Path) {
    let path = path_string(path);
    info!(
        "{}",
        fl!(
            LANGUAGE_LOADER,
            "provider-registered",
            scheme = scheme,
            path = path.as_str()
        )
    );
}

fl_string!(
    error_identity_passphrase_needs_terminal,
    "error-identity-passphrase-needs-terminal"
);
fl_string!(
    error_identity_passphrase_needs_pinentry,
    "error-identity-passphrase-needs-pinentry"
);

// Remote stores
fl_string!(error_invalid_date, "error-invalid-date", value);
fl_string!(
    error_invalid_webhook_url,
    "error-invalid-webhook-url",
    value
);
fl_string!(error_remote_actions_failed, "error-remote-actions-failed");
fl_string!(error_remote_bad_request, "error-remote-bad-request");
fl_string!(
    error_remote_checkpoint_key_changed,
    "error-remote-checkpoint-key-changed",
    url
);
fl_string!(
    error_remote_concurrent_change,
    "error-remote-concurrent-change",
    name
);
fl_string!(error_remote_conflict, "error-remote-conflict");
fl_string!(
    error_transfer_same_store_file,
    "error-transfer-same-store-file",
    source_store,
    target_store,
    path
);
fl_string!(
    error_transfer_source_kept,
    "error-transfer-source-kept",
    target_path,
    target_store,
    source_path,
    source_store
);
fl_string!(
    error_remote_attestation_file,
    "error-remote-attestation-file",
    file,
    reason,
    recipient
);
fl_string!(
    error_remote_attestation_yubikey,
    "error-remote-attestation-yubikey",
    reason,
    recipient
);
fl_string!(
    error_remote_device_attestation,
    "error-remote-device-attestation",
    device,
    reason
);
fl_string!(
    error_remote_device_user_not_member,
    "error-remote-device-user-not-member",
    email
);
fl_string!(
    error_remote_approval_no_match,
    "error-remote-approval-no-match"
);
fl_string!(
    error_remote_fingerprint_mismatch,
    "error-remote-fingerprint-mismatch",
    expected
);
fl_string!(
    error_remote_fingerprint_not_confirmed,
    "error-remote-fingerprint-not-confirmed"
);
fl_string!(
    error_remote_fingerprint_required,
    "error-remote-fingerprint-required",
    expected
);
fl_string!(error_remote_forbidden, "error-remote-forbidden");
fl_string!(error_remote_invalid_id, "error-remote-invalid-id", value);
fl_string!(
    error_remote_invalid_recipient,
    "error-remote-invalid-recipient",
    recipient
);
fl_string!(error_remote_login_denied, "error-remote-login-denied");
fl_string!(error_remote_login_expired, "error-remote-login-expired");
fl_string!(
    error_remote_needs_second_admin,
    "error-remote-needs-second-admin"
);
fl_string!(error_remote_no_data_dir, "error-remote-no-data-dir");
fl_string!(error_remote_no_org, "error-remote-no-org");
fl_string!(
    error_remote_no_recovery_recipient,
    "error-remote-no-recovery-recipient",
    org
);
fl_string!(error_remote_no_server, "error-remote-no-server");
fl_string!(error_remote_no_session, "error-remote-no-session");
fl_string!(error_remote_not_found, "error-remote-not-found");
fl_string!(
    error_remote_not_logged_in,
    "error-remote-not-logged-in",
    url
);
fl_string!(
    error_remote_org_ambiguous,
    "error-remote-org-ambiguous",
    org
);
fl_string!(error_remote_org_required, "error-remote-org-required");
fl_string!(error_remote_pending_device, "error-remote-pending-device");
fl_string!(error_remote_rate_limited, "error-remote-rate-limited");
fl_string!(
    error_remote_recipient_required,
    "error-remote-recipient-required"
);
fl_string!(error_remote_rejected, "error-remote-rejected");
fl_string!(
    error_remote_device_not_listed,
    "error-remote-device-not-listed",
    digest
);
fl_string!(
    error_remote_device_keys_refused,
    "error-remote-device-keys-refused",
    org
);
fl_string!(error_remote_workload_role, "error-remote-workload-role");
fl_string!(
    remote_action_unlisted_device,
    "remote-action-unlisted-device",
    digest
);
fl_string!(
    error_remote_server_ambiguous,
    "error-remote-server-ambiguous"
);
fl_string!(error_remote_server_failed, "error-remote-server-failed");
fl_string!(
    error_remote_session_rejected,
    "error-remote-session-rejected"
);
fl_string!(
    error_remote_signing_key_unreadable,
    "error-remote-signing-key-unreadable",
    path
);
fl_string!(
    error_remote_signing_key_outdated,
    "error-remote-signing-key-outdated",
    path
);
fl_string!(
    error_remote_checkpoint_key_outdated,
    "error-remote-checkpoint-key-outdated",
    url
);
fl_string!(
    error_remote_device_keys_retired,
    "error-remote-device-keys-retired",
    org,
    url
);
fl_string!(
    error_remote_store_command_not_applicable,
    "error-remote-store-command-not-applicable",
    store_name
);
fl_string!(
    error_remote_store_name_taken,
    "error-remote-store-name-taken",
    name
);
fl_string!(
    error_remote_store_not_created,
    "error-remote-store-not-created",
    command
);
fl_string!(
    error_remote_store_deletion_proposed,
    "error-remote-store-deletion-proposed",
    store,
    proposal,
    command
);
fl_string!(
    error_remote_store_left_over,
    "error-remote-store-left-over",
    store,
    list,
    command
);
fl_string!(
    error_remote_store_not_registered,
    "error-remote-store-not-registered",
    command
);
fl_string!(
    error_remote_org_created_without_store,
    "error-remote-org-created-without-store",
    org
);
fl_string!(
    error_remote_store_required,
    "error-remote-store-required",
    store_name
);
fl_string!(error_remote_team_exists, "error-remote-team-exists", name);
fl_string!(error_remote_too_large, "error-remote-too-large");
fl_string!(error_remote_outdated, "error-remote-outdated");
fl_string!(error_remote_server_outdated, "error-remote-server-outdated");
fl_string!(error_remote_rotating_device, "error-remote-rotating-device");
fl_string!(
    error_remote_recovery_recipient,
    "error-remote-recovery-recipient"
);
fl_string!(error_remote_policy, "error-remote-policy", policy);
fl_string!(error_remote_plan_limit, "error-remote-plan-limit");
fl_string!(error_remote_plan_lapsed, "error-remote-plan-lapsed");
fl_string!(
    error_remote_plan_lapsed_limit,
    "error-remote-plan-lapsed-limit"
);
fl_string!(error_remote_plan_disabled, "error-remote-plan-disabled");
fl_string!(
    error_remote_plan_not_reported,
    "error-remote-plan-not-reported",
    url
);
fl_string!(
    error_remote_billing_no_portal,
    "error-remote-billing-no-portal",
    url
);
fl_string!(
    error_remote_billing_no_subscription,
    "error-remote-billing-no-subscription"
);
fl_string!(
    error_remote_billing_unavailable,
    "error-remote-billing-unavailable"
);
fl_string!(remote_billing_overview, "remote-billing-overview", url);
fl_string!(
    remote_billing_subscription,
    "remote-billing-subscription",
    url
);
fl_string!(
    remote_billing_payment_method,
    "remote-billing-payment-method",
    url
);
fl_string!(remote_billing_cancel, "remote-billing-cancel", url);
fl_log!(info, remote_billing_notice, "remote-billing-notice");
fl_string!(remote_plan_name, "remote-plan-name", plan);
fl_string!(remote_plan_none, "remote-plan-none");
fl_string!(remote_plan_unknown, "remote-plan-unknown");
fl_string!(
    remote_plan_phase,
    "remote-plan-phase",
    phase,
    lapsed,
    disabled,
    deletable
);
fl_string!(remote_plan_usage, "remote-plan-usage", what, used, limit);
fl_string!(
    remote_plan_usage_unlimited,
    "remote-plan-usage-unlimited",
    what,
    used
);
fl_string!(remote_plan_seats, "remote-plan-seats");
fl_string!(remote_plan_devices, "remote-plan-devices");
fl_string!(remote_plan_stores, "remote-plan-stores");
fl_string!(remote_plan_storage, "remote-plan-storage");
fl_string!(
    remote_plan_at_device_limit,
    "remote-plan-at-device-limit",
    users
);
fl_string!(
    error_remote_invitation_other_org,
    "error-remote-invitation-other-org",
    invited,
    org
);
fl_string!(error_policy_device_file, "error-policy-device-file", path);
fl_string!(
    error_policy_unsupported,
    "error-policy-unsupported",
    org,
    policy
);
fl_string!(
    error_policy_min_client_version,
    "error-policy-min-client-version",
    org,
    version,
    current
);
fl_string!(
    error_policy_key_protection_hardware,
    "error-policy-key-protection-hardware",
    org
);
fl_string!(
    error_policy_key_protection_verified,
    "error-policy-key-protection-verified",
    org
);
fl_string!(
    error_policy_unlock_max_seconds,
    "error-policy-unlock-max-seconds",
    org,
    seconds
);
fl_string!(
    error_policy_device_approval,
    "error-policy-device-approval",
    org
);
fl_string!(
    error_policy_clipboard_allowed,
    "error-policy-clipboard-allowed",
    org
);
fl_string!(
    error_policy_export_allowed,
    "error-policy-export-allowed",
    org
);
fl_string!(
    error_policy_file_stores_allowed,
    "error-policy-file-stores-allowed",
    org
);
fl_string!(
    error_policy_stdout_reveal_allowed,
    "error-policy-stdout-reveal-allowed",
    org
);
fl_string!(
    error_policy_offline_reads,
    "error-policy-offline-reads",
    org
);
fl_string!(
    error_policy_forbidden,
    "error-policy-forbidden",
    policy,
    org
);
fl_string!(
    policy_source_organization,
    "policy-source-organization",
    seq,
    date
);
fl_string!(policy_source_device, "policy-source-device");
fl_string!(policy_source_operator, "policy-source-operator");
fl_string!(error_policy_assignment, "error-policy-assignment", setting);
fl_string!(error_policy_invalid_key, "error-policy-invalid-key", policy);
fl_string!(
    error_policy_invalid_value,
    "error-policy-invalid-value",
    value,
    policy
);
fl_string!(error_policy_unknown_key, "error-policy-unknown-key", policy);
fl_string!(
    error_policy_repeated_key,
    "error-policy-repeated-key",
    policy
);
fl_string!(
    policy_source_short_organization,
    "policy-source-short-organization",
    seq,
    date
);
fl_string!(policy_source_short_device, "policy-source-short-device");
fl_string!(policy_source_short_operator, "policy-source-short-operator");
fl_string!(policy_source_short_default, "policy-source-short-default");
fl_string!(policy_value_none, "policy-value-none");
fl_string!(policy_direction_tightened, "policy-direction-tightened");
fl_string!(policy_direction_loosened, "policy-direction-loosened");
fl_string!(policy_direction_unchanged, "policy-direction-unchanged");
fl_string!(policy_direction_unknown, "policy-direction-unknown");
fl_println!(
    policy_show_value,
    "policy-show-value",
    policy,
    value,
    source
);
fl_println!(policy_show_unsupported, "policy-show-unsupported", policy);
fl_println!(policy_show_server, "policy-show-server", policy, value);
fl_println!(
    policy_history_change,
    "policy-history-change",
    seq,
    date,
    signers
);
fl_println!(
    policy_history_set,
    "policy-history-set",
    policy,
    value,
    direction
);
fl_println!(
    policy_history_unset,
    "policy-history-unset",
    policy,
    direction
);
fl_string!(error_remote_unavailable, "error-remote-unavailable");
fl_string!(
    error_remote_unknown_device,
    "error-remote-unknown-device",
    device
);
fl_string!(error_remote_unknown_org, "error-remote-unknown-org", org);
fl_string!(
    error_remote_unknown_proposal,
    "error-remote-unknown-proposal",
    proposal
);
fl_string!(
    error_remote_unknown_server,
    "error-remote-unknown-server",
    url
);
fl_string!(
    error_remote_unknown_store,
    "error-remote-unknown-store",
    store
);
fl_string!(error_remote_unknown_team, "error-remote-unknown-team", name);
fl_string!(
    error_remote_store_delete_needs_force,
    "error-remote-store-delete-needs-force",
    name
);
fl_string!(
    error_remote_store_delete_not_confirmed,
    "error-remote-store-delete-not-confirmed",
    name
);
fl_string!(
    error_remote_unknown_user,
    "error-remote-unknown-user",
    email
);
fl_string!(error_remote_unreachable, "error-remote-unreachable");
fl_string!(
    error_remote_verification_failed,
    "error-remote-verification-failed"
);
fl_string!(
    error_remote_workload_token_command_empty,
    "error-remote-workload-token-command-empty",
    program
);
fl_string!(
    error_remote_workload_token_command_ended,
    "error-remote-workload-token-command-ended",
    program
);
fl_string!(
    error_remote_workload_token_command_failed,
    "error-remote-workload-token-command-failed",
    program,
    code
);
fl_string!(
    error_remote_workload_token_command_malformed,
    "error-remote-workload-token-command-malformed",
    command
);
fl_string!(
    error_remote_workload_token_command_not_text,
    "error-remote-workload-token-command-not-text",
    program
);
fl_string!(
    error_remote_workload_token_command_timed_out,
    "error-remote-workload-token-command-timed-out",
    program,
    seconds
);
fl_string!(
    error_remote_workload_token_command_unstartable,
    "error-remote-workload-token-command-unstartable",
    program
);
fl_string!(
    error_remote_workload_token_sources_conflict,
    "error-remote-workload-token-sources-conflict",
    url
);
fl_string!(
    error_remote_workload_token_unreadable,
    "error-remote-workload-token-unreadable",
    path
);
fl_string!(
    error_remote_wrong_object_kind,
    "error-remote-wrong-object-kind",
    name
);
fl_string!(
    prompt_remote_confirm_fingerprint,
    "prompt-remote-confirm-fingerprint",
    fingerprint,
    code
);
fl_string!(
    prompt_remote_delete_store,
    "prompt-remote-delete-store",
    name
);
fl_string!(
    remote_action_approve_device,
    "remote-action-approve-device",
    label,
    user,
    fingerprint
);
fl_string!(
    remote_action_cosign_checkpoint,
    "remote-action-cosign-checkpoint",
    seq
);
fl_string!(remote_action_join_member, "remote-action-join-member", user);
fl_string!(
    remote_user_without_email,
    "remote-user-without-email",
    name,
    id
);
fl_string!(
    remote_action_remove_member,
    "remote-action-remove-member",
    user
);
fl_string!(
    remote_action_revoke_grant,
    "remote-action-revoke-grant",
    principal,
    store
);
fl_string!(
    remote_action_replace_device,
    "remote-action-replace-device",
    device,
    user,
    reason
);
fl_string!(
    remote_action_rotate_epoch,
    "remote-action-rotate-epoch",
    store
);
fl_string!(remote_action_sync_team, "remote-action-sync-team", team);
fl_string!(
    remote_action_wrap_keys,
    "remote-action-wrap-keys",
    store,
    count
);
fl_string!(remote_device_state_active, "remote-device-state-active");
fl_string!(remote_device_state_pending, "remote-device-state-pending");
fl_println!(remote_action_done, "remote-action-done", action);
fl_println!(
    remote_action_skipped,
    "remote-action-skipped",
    action,
    reason
);
fl_println!(remote_action_failed, "remote-action-failed", action, error);
fl_println!(remote_action_pending, "remote-action-pending", action);
fl_println!(
    remote_audit_line,
    "remote-audit-line",
    seq,
    time,
    actor,
    action,
    outcome,
    store,
    detail
);
fl_println!(
    remote_device_line,
    "remote-device-line",
    id,
    label,
    user,
    fingerprint,
    state
);
fl_println!(
    remote_proposal_line,
    "remote-proposal-line",
    proposal,
    kind,
    author
);
fl_println!(
    remote_store_line,
    "remote-store-line",
    store,
    label,
    role,
    local
);
fl_println!(remote_rotation_item, "remote-rotation-item", name);
fl_string!(
    error_remote_workload_source_required,
    "error-remote-workload-source-required"
);
fl_string!(
    error_remote_workload_refused,
    "error-remote-workload-refused",
    audience
);
fl_string!(
    error_remote_workload_unbound,
    "error-remote-workload-unbound"
);
fl_string!(
    error_remote_workload_origin,
    "error-remote-workload-origin",
    url
);
fl_string!(
    error_remote_workload_account,
    "error-remote-workload-account",
    url
);
fl_string!(
    error_remote_workload_invitation,
    "error-remote-workload-invitation"
);
fl_string!(
    error_remote_workload_org_unlisted,
    "error-remote-workload-org-unlisted",
    url,
    org
);
fl_string!(
    error_remote_workload_not_signed_in,
    "error-remote-workload-not-signed-in",
    url,
    org
);
fl_string!(
    error_remote_workload_org_required,
    "error-remote-workload-org-required",
    url
);
fl_string!(
    error_remote_public_origin_needs_org,
    "error-remote-public-origin-needs-org"
);
fl_string!(
    error_remote_untrusted_domain,
    "error-remote-untrusted-domain",
    domain
);
fl_string!(
    error_remote_spiffe_id_in_use,
    "error-remote-spiffe-id-in-use"
);
fl_string!(
    error_remote_invalid_trust_domain,
    "error-remote-invalid-trust-domain",
    domain
);
fl_string!(
    error_remote_invalid_spiffe_id,
    "error-remote-invalid-spiffe-id",
    id
);
fl_string!(
    error_remote_device_listed,
    "error-remote-device-listed",
    digest
);
fl_string!(
    error_remote_device_digest_revoked,
    "error-remote-device-digest-revoked",
    digest
);
fl_string!(error_remote_not_workload, "error-remote-not-workload");
fl_string!(
    error_remote_unknown_fingerprint,
    "error-remote-unknown-fingerprint",
    fingerprint
);
fl_string!(
    error_remote_user_ambiguous,
    "error-remote-user-ambiguous",
    name,
    ids
);
fl_string!(
    error_remote_unknown_machine,
    "error-remote-unknown-machine",
    name
);
fl_string!(
    error_remote_machine_not_member,
    "error-remote-machine-not-member",
    machine
);
fl_string!(
    error_remote_machine_name_empty,
    "error-remote-machine-name-empty"
);
fl_string!(
    error_remote_machines_not_offered,
    "error-remote-machines-not-offered",
    url
);
fl_string!(
    error_remote_spiffe_id_unbound,
    "error-remote-spiffe-id-unbound",
    id
);
fl_string!(
    error_remote_trust_not_confirmed,
    "error-remote-trust-not-confirmed"
);
fl_string!(error_remote_trust_needs_yes, "error-remote-trust-needs-yes");
fl_string!(
    prompt_remote_trust_older_releases,
    "prompt-remote-trust-older-releases"
);
fl_println!(
    remote_workload_audience,
    "remote-workload-audience",
    audience
);
fl_println!(remote_device_digest, "remote-device-digest", digest);
fl_println!(
    remote_device_fingerprint,
    "remote-device-fingerprint",
    fingerprint
);
fl_println!(
    remote_status_workload,
    "remote-status-workload",
    org,
    session
);
fl_log!(warn, remote_no_second_admin, "remote-no-second-admin");
fl_log!(
    warn,
    remote_drops_workload,
    "remote-drops-workload",
    machine
);
fl_log!(
    warn,
    remote_distrust_unbinds,
    "remote-distrust-unbinds",
    machine,
    id
);
fl_log!(
    info,
    remote_machine_created,
    "remote-machine-created",
    machine,
    id
);
fl_log!(
    info,
    remote_machine_is_member,
    "remote-machine-is-member",
    machine
);
fl_log!(info, remote_workload_unchanged, "remote-workload-unchanged");
fl_log!(
    info,
    remote_change_waiting,
    "remote-change-waiting",
    kind,
    proposal
);
fl_log!(info, remote_no_workloads, "remote-no-workloads");
fl_println!(
    remote_trusted_domain_line,
    "remote-trusted-domain-line",
    domain
);
fl_println!(
    remote_workload_line,
    "remote-workload-line",
    machine,
    id,
    binding
);
fl_string!(remote_workload_not_bound, "remote-workload-not-bound");
fl_println!(
    remote_workload_device_line,
    "remote-workload-device-line",
    digest
);
fl_println!(
    remote_workload_member_line,
    "remote-workload-member-line",
    user,
    role,
    teams,
    id
);
fl_println!(remote_member_line, "remote-member-line", user, role, teams);
fl_println!(remote_team_line, "remote-team-line", team, members);
fl_println!(
    remote_status_server,
    "remote-status-server",
    url,
    label,
    device,
    fingerprint,
    session
);
fl_println!(remote_status_account, "remote-status-account", url);
fl_println!(
    remote_status_org,
    "remote-status-org",
    name,
    org,
    fingerprint
);
fl_log!(
    info,
    remote_audit_verified,
    "remote-audit-verified",
    events,
    checkpoints
);
fl_log!(
    info,
    remote_audit_anchored,
    "remote-audit-anchored",
    seq,
    tree
);
fl_log!(info, remote_audit_not_anchored, "remote-audit-not-anchored");
fl_log!(
    info,
    remote_change_proposed,
    "remote-change-proposed",
    kind,
    proposal
);
fl_log!(info, remote_change_recorded, "remote-change-recorded", kind);
fl_log!(info, remote_device_active, "remote-device-active", org);
fl_log!(
    info,
    remote_device_pending,
    "remote-device-pending",
    org,
    device,
    fingerprint
);
fl_log!(
    info,
    remote_device_approval_code,
    "remote-device-approval-code",
    code
);
fl_log!(
    info,
    remote_enrollment_refused,
    "remote-enrollment-refused",
    device
);
fl_log!(
    warn,
    remote_own_device_pending,
    "remote-own-device-pending",
    label,
    org,
    id,
    requested,
    code,
    device
);
fl_log!(
    warn,
    remote_own_device_pending_automatic,
    "remote-own-device-pending-automatic",
    label,
    org,
    id,
    requested,
    code,
    device
);
fl_log!(
    warn,
    remote_own_devices_more,
    "remote-own-devices-more",
    count,
    org,
    id
);
fl_log!(
    debug,
    remote_own_devices_unchecked,
    "remote-own-devices-unchecked",
    error
);
fl_log!(info, remote_logged_in, "remote-logged-in", url, user);
fl_log!(info, remote_logged_out, "remote-logged-out", url);
fl_log!(
    info,
    remote_next_create_with_store,
    "remote-next-create-with-store",
    command
);
fl_log!(
    info,
    remote_next_change_keys,
    "remote-next-change-keys",
    command
);
fl_log!(info, remote_next_create, "remote-next-create", command);
fl_log!(info, remote_next_buy, "remote-next-buy", url);
fl_log!(
    info,
    remote_next_request_access,
    "remote-next-request-access",
    url
);
fl_log!(
    info,
    remote_next_request_again,
    "remote-next-request-again",
    url
);
fl_log!(
    info,
    remote_next_request_pending,
    "remote-next-request-pending"
);
fl_log!(
    info,
    remote_next_ask_operator,
    "remote-next-ask-operator",
    account
);
fl_log!(
    info,
    remote_next_join_invited,
    "remote-next-join-invited",
    command
);
fl_log!(info, remote_next_join, "remote-next-join", command);
fl_log!(
    warn,
    remote_org_only_device,
    "remote-org-only-device",
    command
);
fl_log!(
    info,
    remote_login_key_fingerprint,
    "remote-login-key-fingerprint",
    fingerprint
);
fl_log!(info, remote_login_visit, "remote-login-visit", url, code);
fl_log!(info, remote_no_actions, "remote-no-actions");
fl_log!(info, remote_no_proposals, "remote-no-proposals");
fl_log!(info, remote_no_teams, "remote-no-teams");
fl_log!(info, remote_no_servers, "remote-no-servers");
fl_log!(info, remote_no_stores, "remote-no-stores");
fl_log!(
    info,
    remote_org_created,
    "remote-org-created",
    name,
    org,
    fingerprint
);
fl_log!(
    info,
    remote_rotation_access_continues,
    "remote-rotation-access-continues",
    user
);
fl_log!(
    info,
    remote_rotation_nothing,
    "remote-rotation-nothing",
    user
);
fl_log!(info, remote_settings_unchanged, "remote-settings-unchanged");
fl_log!(info, remote_recovery_unchanged, "remote-recovery-unchanged");
fl_log!(
    warn,
    remote_automatic_approval_warning,
    "remote-automatic-approval-warning"
);
fl_log!(
    warn,
    remote_offline_reads_warning,
    "remote-offline-reads-warning"
);
fl_log!(
    warn,
    remote_audit_offline_reads_open,
    "remote-audit-offline-reads-open",
    from
);
fl_log!(
    warn,
    remote_audit_offline_reads_closed,
    "remote-audit-offline-reads-closed",
    from,
    until
);
fl_log!(
    warn,
    remote_device_approved_automatically,
    "remote-device-approved-automatically",
    label
);
fl_log!(info, remote_store_added, "remote-store-added", name, label);
fl_log!(
    info,
    remote_store_created,
    "remote-store-created",
    name,
    store
);
fl_log!(info, remote_store_deleted, "remote-store-deleted", name);
fl_log!(
    info,
    remote_store_migrated,
    "remote-store-migrated",
    name,
    count,
    path
);
fl_log!(
    info,
    remote_store_recovered,
    "remote-store-recovered",
    label,
    path,
    count
);
fl_log!(info, remote_store_rekeyed, "remote-store-rekeyed", count);
fl_log!(
    warn,
    remote_pq_wrappings_classic_devices,
    "remote-pq-wrappings-classic-devices",
    count
);
fl_log!(
    warn,
    remote_classic_key_exchange,
    "remote-classic-key-exchange",
    server,
    group
);
fl_log!(
    warn,
    remote_store_has_classic_wrappings,
    "remote-store-has-classic-wrappings",
    store_name
);
fl_log!(
    info,
    remote_store_purged,
    "remote-store-purged",
    store_name,
    wrappings,
    objects
);
fl_log!(
    info,
    remote_device_keys_changed,
    "remote-device-keys-changed",
    org
);
fl_string!(
    remote_recovery_recipient_label,
    "remote-recovery-recipient-label"
);
fl_string!(
    error_remote_purge_classic_devices,
    "error-remote-purge-classic-devices",
    store_name,
    devices
);
fl_string!(
    error_remote_classic_recipient,
    "error-remote-classic-recipient"
);
fl_string!(
    error_classic_device_recipient_needs_allow_classic,
    "error-classic-device-recipient-needs-allow-classic",
    recipient
);
fl_string!(
    error_classic_recovery_recipient_needs_allow_classic,
    "error-classic-recovery-recipient-needs-allow-classic",
    recipient
);
fl_string!(
    error_founder_classic_recipient_needs_pq_wrappings_false,
    "error-founder-classic-recipient-needs-pq-wrappings-false",
    recipient
);
fl_log!(
    warn,
    remote_org_classic_keys,
    "remote-org-classic-keys",
    org,
    count
);
fl_log!(
    warn,
    remote_org_admits_classic_keys,
    "remote-org-admits-classic-keys",
    org
);

// Paper devices
fl_log!(
    info,
    remote_paper_device_created,
    "remote-paper-device-created",
    device,
    fingerprint,
    path,
    count
);
fl_log!(
    info,
    remote_paper_device_approved,
    "remote-paper-device-approved",
    device,
    count
);
fl_log!(
    info,
    remote_paper_device_revoked,
    "remote-paper-device-revoked",
    device
);
fl_log!(
    warn,
    remote_device_keys_waiting,
    "remote-device-keys-waiting",
    device,
    count
);
fl_log!(
    warn,
    remote_device_left_out,
    "remote-device-left-out",
    device,
    reason
);
fl_log!(
    warn,
    remote_recovery_left_out,
    "remote-recovery-left-out",
    reason
);
fl_log!(
    warn,
    remote_paper_keys_not_wrapped,
    "remote-paper-keys-not-wrapped",
    store,
    device
);
fl_log!(
    warn,
    remote_paper_keys_excluded,
    "remote-paper-keys-excluded",
    store,
    device
);
fl_string!(
    error_remote_paper_key_exists,
    "error-remote-paper-key-exists",
    path
);
fl_string!(
    error_remote_paper_key_unwritable,
    "error-remote-paper-key-unwritable",
    path
);
fl_string!(
    error_remote_paper_key_unreadable,
    "error-remote-paper-key-unreadable",
    path
);
fl_string!(
    error_remote_paper_key_invalid,
    "error-remote-paper-key-invalid",
    path
);
fl_string!(
    error_remote_paper_requires_admin,
    "error-remote-paper-requires-admin",
    org
);
fl_string!(
    error_remote_paper_device_inactive,
    "error-remote-paper-device-inactive",
    device,
    org
);
fl_string!(
    error_remote_paper_other_user,
    "error-remote-paper-other-user",
    device
);
fl_string!(
    error_remote_paper_outcome_unknown,
    "error-remote-paper-outcome-unknown",
    device,
    path
);
fl_string!(
    error_org_export_output_exists,
    "error-org-export-output-exists",
    path
);
fl_string!(
    error_org_export_admin_only,
    "error-org-export-admin-only",
    org
);
fl_string!(
    error_org_export_download_failed,
    "error-org-export-download-failed"
);
fl_string!(
    error_org_export_not_an_archive,
    "error-org-export-not-an-archive"
);
fl_string!(
    error_org_export_key_mismatch,
    "error-org-export-key-mismatch",
    url
);
fl_log!(info, org_exported, "org-exported", org, path);

// Remote administration
fl_string!(
    error_remote_emergency_unregistered,
    "error-remote-emergency-unregistered",
    url
);
fl_string!(
    error_remote_unknown_review,
    "error-remote-unknown-review",
    review
);
fl_string!(
    error_remote_not_under_review,
    "error-remote-not-under-review",
    principal,
    review
);
fl_log!(
    info,
    remote_emergency_logged_in,
    "remote-emergency-logged-in",
    url,
    user,
    expires
);
fl_log!(
    info,
    remote_scim_token_created,
    "remote-scim-token-created",
    id
);
fl_println!(
    remote_scim_token_line,
    "remote-scim-token-line",
    id,
    created
);
fl_log!(info, remote_no_scim_tokens, "remote-no-scim-tokens");
fl_log!(
    info,
    remote_scim_token_revoked,
    "remote-scim-token-revoked",
    id
);
fl_log!(info, remote_webhook_set, "remote-webhook-set", url);
fl_log!(info, remote_webhook_secret, "remote-webhook-secret");
fl_println!(
    remote_webhook_line,
    "remote-webhook-line",
    url,
    created,
    rotated
);
fl_log!(info, remote_no_webhook, "remote-no-webhook");
fl_log!(info, remote_webhook_removed, "remote-webhook-removed");
fl_log!(info, remote_webhook_rotated, "remote-webhook-rotated");
fl_log!(
    info,
    remote_invitation_created,
    "remote-invitation-created",
    id,
    expires
);
fl_log!(
    info,
    remote_invitation_usage,
    "remote-invitation-usage",
    url,
    org,
    fingerprint
);
fl_println!(
    remote_invitation_line,
    "remote-invitation-line",
    id,
    created,
    expires,
    state
);
fl_log!(info, remote_no_invitations, "remote-no-invitations");
fl_log!(
    info,
    remote_invitation_revoked,
    "remote-invitation-revoked",
    id
);
fl_string!(remote_invitation_open, "remote-invitation-open");
fl_string!(remote_invitation_used, "remote-invitation-used");
fl_string!(
    remote_invitation_revoked_state,
    "remote-invitation-revoked-state"
);
fl_string!(remote_invitation_expired, "remote-invitation-expired");
fl_log!(
    info,
    remote_invitation_redeemed,
    "remote-invitation-redeemed",
    org
);
fl_log!(
    info,
    remote_review_opened,
    "remote-review-opened",
    review,
    store,
    due
);
fl_println!(
    remote_review_line,
    "remote-review-line",
    review,
    store,
    due,
    state
);
fl_println!(
    remote_review_item,
    "remote-review-item",
    principal,
    role,
    decision
);
fl_string!(remote_review_state_open, "remote-review-state-open");
fl_string!(remote_review_state_complete, "remote-review-state-complete");
fl_string!(remote_review_decision_keep, "remote-review-decision-keep");
fl_string!(
    remote_review_decision_revoke,
    "remote-review-decision-revoke"
);
fl_string!(
    remote_review_decision_pending,
    "remote-review-decision-pending"
);
fl_log!(info, remote_no_reviews, "remote-no-reviews");
fl_log!(
    info,
    remote_review_decided,
    "remote-review-decided",
    decision,
    principal,
    review
);
fl_log!(
    info,
    remote_review_revokes_pending,
    "remote-review-revokes-pending"
);

// `systemd-credential serve` runs only on Linux, so its messages are unused
// on the other targets.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod systemd_credential {
    use i18n_embed_fl::fl;
    use log::info;

    use super::LANGUAGE_LOADER;

    fl_string!(
        error_systemd_credential_not_a_socket,
        "error-systemd-credential-not-a-socket"
    );
    fl_string!(
        error_systemd_credential_output_is_connection,
        "error-systemd-credential-output-is-connection"
    );
    fl_string!(
        error_systemd_credential_address_absent,
        "error-systemd-credential-address-absent"
    );
    fl_string!(
        error_systemd_credential_address_malformed,
        "error-systemd-credential-address-malformed",
        address
    );
    fl_string!(
        error_systemd_credential_peer_unverifiable,
        "error-systemd-credential-peer-unverifiable"
    );
    fl_string!(
        error_systemd_credential_peer_user,
        "error-systemd-credential-peer-user",
        peer,
        own
    );
    fl_string!(
        error_systemd_credential_cgroup_not_a_unit,
        "error-systemd-credential-cgroup-not-a-unit",
        cgroup
    );
    fl_string!(
        error_systemd_credential_cgroup_mismatch,
        "error-systemd-credential-cgroup-mismatch",
        unit,
        cgroup
    );
    fl_string!(
        error_systemd_credential_not_allowed,
        "error-systemd-credential-not-allowed",
        unit,
        credential
    );
    fl_string!(
        error_systemd_credential_ambiguous,
        "error-systemd-credential-ambiguous",
        unit,
        credential
    );
    fl_string!(
        error_systemd_credential_remote_store,
        "error-systemd-credential-remote-store",
        store
    );
    fl_string!(
        error_systemd_credential_identity_passphrase_protected,
        "error-systemd-credential-identity-passphrase-protected"
    );
    fl_string!(
        error_systemd_credential_write_failed,
        "error-systemd-credential-write-failed",
        unit,
        credential
    );
    fl_string!(
        error_systemd_credential_empty_secret,
        "error-systemd-credential-empty-secret",
        unit,
        credential
    );
    fl_log!(
        info,
        systemd_credential_released,
        "systemd-credential-released",
        credential,
        unit
    );
}
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub use systemd_credential::*;

// Reached only off Linux, where `systemd-credential serve` cannot run, so it
// is hand-rolled to carry the dead-code allowance on Linux.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub fn error_systemd_credential_unsupported_os() -> String {
    fl!(LANGUAGE_LOADER, "error-systemd-credential-unsupported-os")
}

// Passkeys
fl_println!(
    passkey_list_item,
    "passkey-list-item",
    name,
    rp_id,
    user_name
);
fl_log!(info, passkey_removed, "passkey-removed", name);
fl_string!(prompt_remove_passkey, "prompt-remove-passkey");
fl_string!(error_no_passkey_found, "error-no-passkey-found", name);
fl_string!(
    error_not_allowed_to_remove_passkey,
    "error-not-allowed-to-remove-passkey",
    name
);
fl_println!(passkey_setting_allowed, "passkey-setting-allowed");
fl_println!(passkey_setting_allowed_prf, "passkey-setting-allowed-prf");
fl_println!(passkey_setting_refused, "passkey-setting-refused");
fl_println!(
    passkey_setting_default_accepts,
    "passkey-setting-default-accepts"
);
fl_println!(
    passkey_setting_default_refuses,
    "passkey-setting-default-refuses"
);
fl_string!(error_passkeys_refused, "error-passkeys-refused", names);
fl_log!(
    warn,
    passkey_shared_warning,
    "passkey-shared-warning",
    names
);
fl_string!(error_invalid_passkey, "error-invalid-passkey", name, reason);
fl_string!(error_store_format, "error-store-format");
fl_log!(
    warn,
    import_bitwarden_unreadable_passkeys,
    "import-bitwarden-unreadable-passkeys",
    names
);
fl_log!(
    warn,
    export_passkeys_not_requested,
    "export-passkeys-not-requested",
    names
);
fl_log!(
    warn,
    export_passkeys_unsupported,
    "export-passkeys-unsupported",
    names
);
fl_log!(
    warn,
    export_passkeys_prf_omitted,
    "export-passkeys-prf-omitted",
    names
);
fl_log!(
    warn,
    export_passkeys_warning,
    "export-passkeys-warning",
    count
);
fl_log!(
    warn,
    export_google_csv_passkeys_omitted,
    "export-google-csv-passkeys-omitted",
    names
);
fl_println!(
    remote_rotation_passkey,
    "remote-rotation-passkey",
    name,
    rp_id
);

/// Messages of `pasejo secret-service`. Serving exists on Linux only, so
/// most of them are unused elsewhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod secret_service_messages {
    use log::{info, warn};

    use super::{LANGUAGE_LOADER, fl};

    fl_string!(
        error_secret_service_no_collections,
        "error-secret-service-no-collections"
    );
    fl_string!(
        error_secret_service_no_default,
        "error-secret-service-no-default"
    );
    fl_string!(
        error_secret_service_default_not_listed,
        "error-secret-service-default-not-listed",
        store
    );
    fl_string!(
        error_secret_service_duplicate_collection,
        "error-secret-service-duplicate-collection",
        store
    );
    fl_string!(
        error_secret_service_remote_store,
        "error-secret-service-remote-store",
        store
    );
    // Reached only off Linux, where the Secret Service cannot be served.
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub fn error_secret_service_unsupported_platform() -> String {
        fl!(LANGUAGE_LOADER, "error-secret-service-unsupported-platform")
    }
    fl_string!(
        error_secret_service_replace_refused,
        "error-secret-service-replace-refused",
        owner
    );
    fl_string!(
        error_secret_service_name_taken,
        "error-secret-service-name-taken",
        owner
    );
    fl_string!(secret_service_owner_unknown, "secret-service-owner-unknown");
    fl_string!(
        error_secret_service_name_lost,
        "error-secret-service-name-lost"
    );
    fl_string!(error_secret_service_bus, "error-secret-service-bus");
    fl_string!(
        error_secret_service_signal_handler,
        "error-secret-service-signal-handler"
    );
    fl_string!(
        error_secret_service_release_log_lock,
        "error-secret-service-release-log-lock",
        path
    );
    fl_string!(
        error_secret_service_release_log_no_data_dir,
        "error-secret-service-release-log-no-data-dir"
    );
    fl_string!(
        error_secret_service_release_log_failed,
        "error-secret-service-release-log-failed"
    );
    fl_string!(
        error_secret_service_identity_passphrase_protected,
        "error-secret-service-identity-passphrase-protected"
    );
    fl_string!(
        error_secret_service_current_exe,
        "error-secret-service-current-exe"
    );
    fl_string!(error_secret_service_no_home, "error-secret-service-no-home");
    fl_log!(info, secret_service_serving, "secret-service-serving");
    fl_log!(
        info,
        secret_service_unlocked,
        "secret-service-unlocked",
        collection
    );
    fl_log!(
        warn,
        secret_service_unlock_failed,
        "secret-service-unlock-failed",
        collection,
        reason
    );
    fl_log!(
        info,
        secret_service_locked_requested,
        "secret-service-locked-requested",
        collection
    );
    fl_log!(
        info,
        secret_service_locked_idle,
        "secret-service-locked-idle",
        collection
    );
    fl_log!(
        info,
        secret_service_locked_screen_lock,
        "secret-service-locked-screen-lock",
        collection
    );
    fl_log!(
        info,
        secret_service_locked_sleep,
        "secret-service-locked-sleep",
        collection
    );
    fl_log!(
        info,
        secret_service_locked_shutdown,
        "secret-service-locked-shutdown",
        collection
    );
    fl_log!(
        warn,
        secret_service_push_failed,
        "secret-service-push-failed",
        store,
        error
    );
    fl_log!(
        info,
        secret_service_install_written,
        "secret-service-install-written",
        path
    );
    fl_log!(
        info,
        secret_service_install_hint,
        "secret-service-install-hint",
        unit
    );
    fl_log!(info, secret_service_log_empty, "secret-service-log-empty");
    fl_log!(
        warn,
        secret_service_log_unreadable_lines,
        "secret-service-log-unreadable-lines",
        count
    );
    fl_string!(
        secret_service_log_header_time,
        "secret-service-log-header-time"
    );
    fl_string!(
        secret_service_log_header_action,
        "secret-service-log-header-action"
    );
    fl_string!(
        secret_service_log_header_store,
        "secret-service-log-header-store"
    );
    fl_string!(
        secret_service_log_header_secret,
        "secret-service-log-header-secret"
    );
    fl_string!(
        secret_service_log_header_label,
        "secret-service-log-header-label"
    );
    fl_string!(
        secret_service_log_header_process,
        "secret-service-log-header-process"
    );
    fl_string!(
        secret_service_log_action_read,
        "secret-service-log-action-read"
    );
    fl_string!(
        secret_service_log_action_create,
        "secret-service-log-action-create"
    );
    fl_string!(
        secret_service_log_action_write,
        "secret-service-log-action-write"
    );
    fl_string!(
        secret_service_log_action_delete,
        "secret-service-log-action-delete"
    );
}
pub use secret_service_messages::*;

/// Why a file store does not open or takes no write, and who can end it.
pub fn error_file_store(refusal: &Refusal) -> String {
    file_store_refusal(&LANGUAGE_LOADER, refusal)
}

/// [`error_file_store`] in the languages `loader` holds.
#[allow(clippy::too_many_lines)]
fn file_store_refusal(loader: &FluentLanguageLoader, refusal: &Refusal) -> String {
    match refusal {
        Refusal::NotAStore => fl!(loader, "error-file-store-not-a-store"),
        Refusal::UnknownFormat => fl!(loader, "error-file-store-unknown-format"),
        Refusal::FormatChanged => fl!(loader, "error-file-store-format-changed"),
        Refusal::Occupied(path) => {
            fl!(loader, "error-file-store-occupied", path = path.as_str())
        }
        Refusal::MissingKeys { epoch } => fl!(
            loader,
            "error-file-store-missing-keys",
            known = if epoch.is_some() { "yes" } else { "no" },
            epoch = epoch.unwrap_or_default().to_string()
        ),
        Refusal::GenesisMismatch => fl!(loader, "error-file-store-genesis-mismatch"),
        Refusal::AmbiguousGenesis => fl!(loader, "error-file-store-ambiguous-genesis"),
        Refusal::Forked(heads) => {
            fl!(loader, "error-file-store-forked", count = heads.len())
        }
        Refusal::PinGone { seq, .. } => {
            fl!(loader, "error-file-store-pin-gone", seq = seq.to_string())
        }
        Refusal::PinnedVersionGone(_) => fl!(loader, "error-file-store-pinned-version-gone"),
        Refusal::Withheld { seq, signer } => fl!(
            loader,
            "error-file-store-withheld",
            seq = seq.to_string(),
            device = signer.to_string()
        ),
        Refusal::NewerLog { seq } => {
            fl!(loader, "error-file-store-newer-log", seq = seq.to_string())
        }
        Refusal::KeysDiffer { epoch } => fl!(
            loader,
            "error-file-store-keys-differ",
            epoch = epoch.to_string()
        ),
        Refusal::NotEntitled => fl!(loader, "error-file-store-not-entitled"),
        Refusal::ReadOnly(reason) => fl!(
            loader,
            "error-file-store-read-only",
            reason = match reason {
                ReadOnly::Keyholder => "keyholder",
                ReadOnly::Role => "role",
                ReadOnly::NamesOnly => "names",
                ReadOnly::PaperDevice => "paper",
            }
        ),
        Refusal::ForeignBranch => fl!(loader, "error-file-store-foreign-branch"),
        Refusal::FilesMissing(_) => fl!(loader, "error-file-store-files-missing"),
        Refusal::RotationDue { rotators, rescuers } if rotators.is_empty() => fl!(
            loader,
            "error-file-store-rotation-due-no-admin",
            people = people(rescuers)
        ),
        Refusal::RotationDue { rotators, .. } => fl!(
            loader,
            "error-file-store-rotation-due",
            people = people(rotators)
        ),
        Refusal::UnseenRotation(entries) => fl!(
            loader,
            "error-file-store-unseen-rotation",
            count = entries.len()
        ),
        Refusal::NewerRelease(entries) => fl!(
            loader,
            "error-file-store-newer-release",
            count = entries.len()
        ),
        Refusal::OnlyWaiting(_) => fl!(loader, "error-file-store-only-waiting"),
        Refusal::NotWaiting(_) => fl!(loader, "error-file-store-not-waiting"),
        Refusal::LookupMissing(name) => fl!(
            loader,
            "error-file-store-lookup-missing",
            name = name.as_str()
        ),
        Refusal::ObjectMissing(name) => fl!(
            loader,
            "error-file-store-object-missing",
            name = name.as_str()
        ),
        Refusal::OpenAgain => fl!(loader, "error-file-store-open-again"),
        Refusal::Unsafe(path) => {
            fl!(loader, "error-file-store-unsafe", path = path.as_str())
        }
        Refusal::TooManyFiles(listed) if listed.is_empty() => {
            fl!(loader, "error-file-store-outgrown")
        }
        Refusal::TooManyFiles(listed) => fl!(
            loader,
            "error-file-store-too-many-files",
            junk = listed.junk.len(),
            unproven = listed.unproven.len()
        ),
        Refusal::TooManyWrappings(listed) => fl!(
            loader,
            "error-file-store-too-many-wrappings",
            junk = listed.junk.len(),
            unproven = listed.unproven.len()
        ),
        Refusal::TooLarge { part, size, limit } => fl!(
            loader,
            "error-file-store-too-large",
            part = part.as_str(),
            size = size.to_string(),
            limit = limit.to_string()
        ),
        Refusal::Io { path, reason } => fl!(
            loader,
            "error-file-store-io",
            path = path.as_str(),
            reason = reason.as_str()
        ),
    }
}

/// People as the log of a file store knows them: by their devices, and by
/// the start of their identifier.
fn people(people: &[Person]) -> String {
    people
        .iter()
        .map(|person| {
            let user: String = person.user.to_string().chars().take(8).collect();
            if person.devices.is_empty() {
                user
            } else {
                format!("{} ({user})", person.devices.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};

    use super::{parse_posix_locale, resolve_languages};

    /// Build an environment lookup from `(var, value)` pairs.
    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |var: &str| map.get(var).cloned()
    }

    fn tags(langs: &[unic_langid::LanguageIdentifier]) -> Vec<String> {
        langs.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parse_posix_locale_strips_codeset_and_modifier() {
        assert_eq!(
            parse_posix_locale("de_DE.UTF-8@euro").unwrap().to_string(),
            "de-DE"
        );
        assert_eq!(
            parse_posix_locale("en_US.UTF-8").unwrap().to_string(),
            "en-US"
        );
        assert_eq!(parse_posix_locale("ja").unwrap().to_string(), "ja");
    }

    #[test]
    fn parse_posix_locale_treats_c_posix_and_empty_as_no_locale() {
        assert!(parse_posix_locale("C").is_none());
        assert!(parse_posix_locale("posix").is_none());
        assert!(parse_posix_locale("").is_none());
        assert!(parse_posix_locale("   ").is_none());
    }

    #[test]
    fn resolve_languages_language_var_wins_and_splits_on_colon() {
        let langs = resolve_languages(env(&[("LANGUAGE", "de:fr"), ("LC_ALL", "es")])).unwrap();
        assert_eq!(tags(&langs), ["de", "fr"]);
    }

    #[test]
    fn resolve_languages_lc_all_beats_lc_messages_and_lang() {
        let langs = resolve_languages(env(&[
            ("LC_ALL", "es"),
            ("LC_MESSAGES", "fr"),
            ("LANG", "de"),
        ]))
        .unwrap();
        assert_eq!(tags(&langs), ["es"]);
    }

    #[test]
    fn resolve_languages_falls_through_to_lang_when_higher_vars_unset() {
        let langs = resolve_languages(env(&[("LANG", "ko_KR.UTF-8")])).unwrap();
        assert_eq!(tags(&langs), ["ko-KR"]);
    }

    #[test]
    fn resolve_languages_returns_none_when_nothing_is_set() {
        // Signals the caller to fall back to the OS-native requester.
        assert!(resolve_languages(env(&[])).is_none());
    }

    #[test]
    fn resolve_languages_returns_some_empty_for_a_set_but_c_locale() {
        // `LANG=C` is *set*, so resolution stops here and yields an empty
        // list (English fallback) rather than consulting the OS requester.
        let langs = resolve_languages(env(&[("LANG", "C")])).unwrap();
        assert!(langs.is_empty());
    }

    /// Every shipped language bundle, embedded at compile time so the
    /// coverage check needs no filesystem access at test time.
    const BUNDLES: &[(&str, &str)] = &[
        ("en", include_str!("../../i18n/en/pasejo.ftl")),
        ("de", include_str!("../../i18n/de/pasejo.ftl")),
        ("es", include_str!("../../i18n/es/pasejo.ftl")),
        ("fr", include_str!("../../i18n/fr/pasejo.ftl")),
        ("it", include_str!("../../i18n/it/pasejo.ftl")),
        ("ja", include_str!("../../i18n/ja/pasejo.ftl")),
        ("ko", include_str!("../../i18n/ko/pasejo.ftl")),
        ("zh", include_str!("../../i18n/zh/pasejo.ftl")),
    ];

    /// This source file, so the test can confirm every message has a wrapper.
    const I18N_SRC: &str = include_str!("i18n.rs");

    /// Extract the Fluent message ids from a `.ftl` bundle. Message ids start
    /// in column 0 with an ASCII letter and are followed by ` =`; comments
    /// (`#`), terms (`-…`), and indented attributes/continuations are not
    /// message ids and are skipped.
    fn message_ids(bundle: &str) -> BTreeSet<String> {
        bundle
            .lines()
            .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
            .filter_map(|line| line.split_once(" ="))
            .map(|(id, _)| id.trim().to_string())
            .filter(|id| id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
            .collect()
    }

    fn english_ids() -> BTreeSet<String> {
        message_ids(BUNDLES[0].1)
    }

    #[test]
    fn every_language_defines_exactly_the_english_key_set() {
        // English is the fallback, so a key it has but another bundle lacks
        // silently falls back to English at runtime — the localization hole
        // this guards against. A key a translation has but English lacks is
        // an orphan (usually a typo'd id). Both are failures here, turning a
        // silent runtime fallback into a build failure.
        let english = english_ids();
        assert!(!english.is_empty(), "English bundle has no message ids");
        for (lang, bundle) in &BUNDLES[1..] {
            let theirs = message_ids(bundle);
            let missing: Vec<_> = english.difference(&theirs).collect();
            let orphan: Vec<_> = theirs.difference(&english).collect();
            assert!(
                missing.is_empty() && orphan.is_empty(),
                "`{lang}` key set diverges from English — missing: {missing:?}, orphan: {orphan:?}"
            );
        }
    }

    #[test]
    fn an_outdated_release_is_told_to_upgrade_in_german() {
        use i18n_embed::LanguageLoader;

        let loader: super::FluentLanguageLoader = super::fluent_language_loader!();
        loader
            .load_languages(&super::Localizations, &["de".parse().unwrap()])
            .unwrap();
        let message = super::fl!(loader, "error-remote-outdated");
        assert!(message.contains("neuere Version von pasejo"), "{message}");
    }

    #[test]
    fn every_refusal_of_a_file_store_has_its_own_message_with_its_arguments() {
        use std::collections::BTreeSet;

        use i18n_embed::LanguageLoader;
        use pasejo_client::files::{Person, Refusal, Removable, UnreadEntry};
        use pasejo_client::opened::ReadOnly;
        use pasejo_protocol::Id;
        use pasejo_protocol::encoding::Hash;
        use pasejo_protocol::filestore::names::FilePath;

        let hash = Hash([7; 32]);
        let person = Person {
            user: Id([0xab; 16]),
            devices: vec!["Laptop".into(), "Phone".into()],
        };
        let listed = |junk, unproven| Removable {
            junk: vec![FilePath::Format; junk],
            unproven: vec![FilePath::Format; unproven],
            ..Removable::default()
        };
        let unread = UnreadEntry {
            position: 4,
            epoch: 2,
            file: hash,
        };
        let cases: Vec<(Refusal, Vec<&str>)> = vec![
            (Refusal::NotAStore, vec![]),
            (Refusal::UnknownFormat, vec![]),
            (Refusal::FormatChanged, vec!["FORMAT"]),
            (Refusal::Occupied("/a/b".into()), vec!["/a/b"]),
            (Refusal::MissingKeys { epoch: Some(31) }, vec!["31"]),
            (Refusal::MissingKeys { epoch: None }, vec![]),
            (Refusal::GenesisMismatch, vec![]),
            (Refusal::AmbiguousGenesis, vec![]),
            (Refusal::Forked(vec![]), vec!["0"]),
            (
                Refusal::PinGone {
                    seq: 41,
                    heads: vec![],
                },
                vec!["41"],
            ),
            (Refusal::PinnedVersionGone(hash), vec![]),
            (
                Refusal::Withheld {
                    seq: 42,
                    signer: Id([0xcd; 16]),
                },
                vec!["42", "cdcdcdcd"],
            ),
            (Refusal::NewerLog { seq: 44 }, vec!["44", "pasejo"]),
            (Refusal::KeysDiffer { epoch: 43 }, vec!["43"]),
            (Refusal::NotEntitled, vec![]),
            (Refusal::ReadOnly(ReadOnly::Keyholder), vec![]),
            (Refusal::ReadOnly(ReadOnly::Role), vec![]),
            (Refusal::ReadOnly(ReadOnly::NamesOnly), vec![]),
            (Refusal::ReadOnly(ReadOnly::PaperDevice), vec![]),
            (Refusal::ForeignBranch, vec![]),
            (Refusal::FilesMissing(None), vec![]),
            (
                Refusal::RotationDue {
                    rotators: vec![person.clone()],
                    rescuers: vec![],
                },
                vec!["Laptop, Phone (abababab)"],
            ),
            (
                Refusal::RotationDue {
                    rotators: vec![],
                    rescuers: vec![person],
                },
                vec!["Laptop, Phone (abababab)"],
            ),
            (Refusal::UnseenRotation(vec![unread]), vec![]),
            (Refusal::UnseenRotation(vec![unread; 3]), vec!["3"]),
            (Refusal::NewerRelease(vec![unread]), vec!["pasejo"]),
            (Refusal::NewerRelease(vec![unread; 3]), vec!["3", "pasejo"]),
            (Refusal::OnlyWaiting(vec![hash]), vec![]),
            (Refusal::NotWaiting(hash), vec![]),
            (Refusal::LookupMissing("web/mail".into()), vec!["web/mail"]),
            (Refusal::ObjectMissing("web/mail".into()), vec!["web/mail"]),
            (Refusal::OpenAgain, vec![]),
            (Refusal::Unsafe("objects/ab".into()), vec!["objects/ab"]),
            (Refusal::TooManyFiles(listed(5, 6)), vec!["5", "6"]),
            (Refusal::TooManyFiles(listed(0, 0)), vec![]),
            (Refusal::TooManyWrappings(listed(7, 8)), vec!["7", "8"]),
            (
                Refusal::TooLarge {
                    part: "objects/x".into(),
                    size: 99,
                    limit: 77,
                },
                vec!["objects/x", "99", "77"],
            ),
            (
                Refusal::Io {
                    path: "log/x".into(),
                    reason: "disk full".into(),
                },
                vec!["log/x", "disk full"],
            ),
        ];
        let mut seen = BTreeSet::new();
        for language in ["en", "de"] {
            let loader: super::FluentLanguageLoader = super::fluent_language_loader!();
            loader
                .load_languages(&super::Localizations, &[language.parse().unwrap()])
                .unwrap();
            loader.set_use_isolating(false);
            for (refusal, arguments) in &cases {
                let text = super::file_store_refusal(&loader, refusal);
                assert!(!text.contains("No localization"), "{text}");
                for argument in arguments {
                    assert!(text.contains(argument), "{argument} in {text}");
                }
                assert!(seen.insert(text.clone()), "{language} repeats {text}");
            }
        }
    }

    #[test]
    fn policy_denials_name_the_organization_and_the_policy_in_german() {
        use i18n_embed::LanguageLoader;

        let loader: super::FluentLanguageLoader = super::fluent_language_loader!();
        loader
            .load_languages(&super::Localizations, &["de".parse().unwrap()])
            .unwrap();
        let clipboard = super::fl!(loader, "error-policy-clipboard-allowed", org = "acme");
        assert!(
            clipboard.contains("Zwischenablage") && clipboard.contains("acme"),
            "{clipboard}"
        );
        let outdated = super::fl!(
            loader,
            "error-policy-min-client-version",
            org = "acme",
            version = "2027.1.4",
            current = "2026.11.30"
        );
        assert!(
            outdated.contains("2027.1.4") && outdated.contains("Aktualisiere"),
            "{outdated}"
        );
        let source = super::fl!(
            loader,
            "policy-source-organization",
            seq = "4",
            date = "2026-11-29"
        );
        assert!(
            source.contains("Logeintrag") && source.contains("2026-11-29"),
            "{source}"
        );
    }

    #[test]
    fn editor_temp_dir_warning_keeps_the_literal_variable_name() {
        super::init_for_tests();
        let message = super::fl!(
            super::LANGUAGE_LOADER,
            "editor-file-in-temp-dir",
            path = "/some/temp"
        );
        assert!(message.contains("$XDG_RUNTIME_DIR"), "{message}");
        assert!(message.contains("/some/temp"), "{message}");
    }

    #[test]
    fn every_english_message_has_a_wrapper_in_this_module() {
        // Each user-facing message is reached only through a `fl_*!` wrapper
        // (or a hand-written `fl!` call) that names its id as a string
        // literal. A key with no such reference is dead weight; flag it so
        // the catalogue and the code stay in step.
        for id in english_ids() {
            let quoted = format!("\"{id}\"");
            assert!(
                I18N_SRC.contains(&quoted),
                "message id `{id}` has no wrapper referencing it in cli/i18n.rs"
            );
        }
    }
}
