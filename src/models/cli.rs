// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::ffi::OsString;
use std::path::PathBuf;

use clap::ValueHint::{DirPath, FilePath};
use clap::{Args, Parser, Subcommand};
use clap_verbosity_flag::InfoLevel;
use pasejo_store::generator::PasswordOptions;
use serde::{Deserialize, Serialize};

use crate::cli::completer;
use crate::cli::constants::{
    DEFAULT_URI_KEYS, DEFAULT_USERNAME_KEYS, default_uri_keys, default_username_keys,
};
use crate::cli::parser;
use crate::models::environment::EnvAssignment;
use crate::models::password_store::{OneTimePasswordAlgorithm, OneTimePasswordType};

/// age-backed password manager for teams
#[derive(Parser)]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    #[command(flatten)]
    pub verbose: clap_verbosity_flag::Verbosity<InfoLevel>,

    /// Work offline, do not synchronize with remote stores
    #[arg(short = 'O', long)]
    pub offline: bool,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Read and verify the audit trails of an organization and of your account
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },

    /// Browser integration
    Browser {
        #[command(subcommand)]
        command: BrowserCommands,
    },

    /// Manage pasejo configuration
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },

    /// Answer Docker's and Podman's registry credential requests from a store
    /// (they start this)
    DockerCredential(DockerCredentialArgs),

    /// Run a command with values from secrets in its environment
    Exec(ExecArgs),

    /// Export passwords
    Export {
        #[command(subcommand)]
        command: ExportCommands,
    },

    /// Answer git's credential requests from a store (git starts this)
    GitCredential(GitCredentialArgs),

    /// Manage hooks
    Hook {
        #[command(subcommand)]
        command: HookCommands,
    },

    /// Manage identities
    Identity {
        #[command(subcommand)]
        command: IdentityCommands,
    },

    /// Import passwords
    Import {
        #[command(subcommand)]
        command: ImportCommands,
    },

    /// Manage organizations on a pasejo server
    Org {
        #[command(subcommand)]
        command: OrgCommands,
    },

    /// Manage one-time passwords
    Otp {
        #[command(subcommand)]
        command: OtpCommands,
    },

    /// Manage passkeys
    Passkey {
        #[command(subcommand)]
        command: PasskeyCommands,
    },

    /// Serve secrets to secretspec as its provider (secretspec starts this)
    Provider(ProviderArgs),

    /// Manage recipients
    Recipient {
        #[command(subcommand)]
        command: RecipientCommands,
    },

    /// Manage secrets
    Secret {
        #[command(subcommand)]
        command: SecretCommands,
    },

    /// Serve stores to desktop applications as the freedesktop Secret
    /// Service
    SecretService {
        #[command(subcommand)]
        command: SecretServiceCommands,
    },

    /// Sign in to pasejo servers
    Server {
        #[command(subcommand)]
        command: ServerCommands,
    },

    /// Manage stores
    Store {
        #[command(subcommand)]
        command: StoreCommands,
    },

    /// Hand secrets to systemd units as credentials
    SystemdCredential {
        #[command(subcommand)]
        command: SystemdCredentialCommands,
    },
}

#[derive(Subcommand)]
pub enum SystemdCredentialCommands {
    /// Answer one systemd credential request on standard input
    Serve,
}

#[derive(Subcommand)]
pub enum ServerCommands {
    /// Register this installation as a device of a server and sign in
    Login(ServerLoginArgs),

    /// Sign out of a server
    Logout(ServerLogoutArgs),

    /// Show the servers, organizations and sessions of this installation
    Status,

    /// Change the age recipient this device's store keys are wrapped to,
    /// in every organization of a server, without a new approval
    Keys(ServerKeysArgs),
}

#[derive(Args)]
pub struct ServerKeysArgs {
    /// The server's base URL. Defaults to the only registered server
    #[arg(value_hint = clap::ValueHint::Url)]
    pub url: Option<String>,

    /// The new age recipient. Defaults to the recipient of the first global
    /// identity
    #[arg(long)]
    pub recipient: Option<String>,

    /// Accept a classic recipient (age X25519, SSH, age1yubikey1,
    /// age1tag1), although whoever breaks its key with a quantum computer
    /// could decrypt every store key the device receives
    #[arg(long)]
    pub allow_classic: bool,

    /// A PEM file attesting the new age-plugin-yubikey recipient: the slot's
    /// attestation certificate, then the YubiKey's f9 certificate.
    /// Organizations that require hardware attestation need it
    #[arg(long, value_hint = FilePath)]
    pub attestation: Option<PathBuf>,

    /// Record the attestation of the new age-plugin-yubikey recipient from
    /// the connected YubiKey that holds it, instead of reading
    /// --attestation. Needs a pasejo built with the yubikey feature
    #[arg(long, conflicts_with = "attestation")]
    pub attestation_from_yubikey: bool,
}

#[derive(Args)]
pub struct ServerLoginArgs {
    /// The server's base URL
    #[arg(value_hint = clap::ValueHint::Url)]
    pub url: String,

    /// The device label shown to approvers. Defaults to the host name
    #[arg(long)]
    pub label: Option<String>,

    /// The age recipient the server encrypts store keys to. Defaults to
    /// the recipient of the first global post-quantum, X25519 or SSH
    /// identity
    #[arg(long)]
    pub recipient: Option<String>,

    /// Accept a classic recipient (age X25519, SSH, age1yubikey1,
    /// age1tag1), although whoever breaks its key with a quantum computer
    /// could decrypt every store key the device receives
    #[arg(long)]
    pub allow_classic: bool,

    /// Sign in as a machine with the workload token in this file, read
    /// again whenever the session expires
    #[arg(long, value_hint = FilePath)]
    pub workload_token: Option<PathBuf>,

    /// Sign in as a machine with the workload token this command prints,
    /// run again whenever the session expires. The program and its
    /// arguments are split with shell quoting rules and run without a
    /// shell; the token is its trimmed standard output
    #[arg(long, value_name = "COMMAND", conflicts_with = "workload_token")]
    pub workload_token_command: Option<String>,

    #[arg(
        long,
        help = "Sign in to the organization with this identifier by the SPIFFE ID of the workload token, which the organization's log binds to this machine. Each organization gets a session of its own, and a token command reads the audience the token must carry from PASEJO_WORKLOAD_AUDIENCE"
    )]
    pub org: Option<String>,

    /// The server's public origin, when this machine reaches the server
    /// under another address. The audience of the workload token names it
    #[arg(long, value_name = "URL")]
    pub public_origin: Option<String>,

    /// A PEM file attesting an age-plugin-yubikey recipient: the slot's
    /// attestation certificate, then the YubiKey's f9 certificate.
    /// Organizations that require hardware attestation need it
    #[arg(long, value_hint = FilePath)]
    pub attestation: Option<PathBuf>,

    /// Record the attestation of the age-plugin-yubikey recipient from the
    /// connected YubiKey that holds it, instead of reading --attestation.
    /// Needs a pasejo built with the yubikey feature
    #[arg(long, conflicts_with_all = ["attestation", "emergency"])]
    pub attestation_from_yubikey: bool,

    /// Sign in with this device's key while the server's emergency window
    /// is open, without the identity provider
    #[arg(long, conflicts_with_all = ["label", "recipient", "allow_classic", "workload_token", "workload_token_command", "org", "public_origin", "attestation"])]
    pub emergency: bool,
}

#[derive(Args)]
pub struct ServerLogoutArgs {
    /// The server's base URL. Defaults to the only registered server
    pub url: Option<String>,

    /// Also remove the device's keys and registration
    #[arg(long)]
    pub forget: bool,
}

#[derive(Args)]
pub struct OrgSelectionArgs {
    /// Name or identifier of the organization. Defaults to the only
    /// registered organization
    #[arg(short, long)]
    pub org: Option<String>,
}

#[derive(Subcommand)]
pub enum OrgCommands {
    /// Show and run pending actions
    Actions(OrgActionsArgs),

    /// Approve a pending device
    Approve(OrgApproveArgs),

    /// Show the links into the payment provider's customer portal (admins
    /// only)
    Billing(OrgSelectionArgs),

    /// Co-sign a change proposed by another admin
    Cosign(OrgCosignArgs),

    /// Create an organization with this device as its founding device
    Create(OrgCreateArgs),

    /// List the organization's devices and pending enrollments
    Devices(OrgSelectionArgs),

    /// Write the organization's signed archive for `pasejo-server import`
    Export(OrgExportArgs),

    /// Manage the invitations people join the organization through
    Invitation {
        #[command(subcommand)]
        command: OrgInvitationCommands,
    },

    /// Join an organization, or check whether this device was approved
    Join(OrgJoinArgs),

    /// List the organization's members with their roles and teams
    Members(OrgSelectionArgs),

    /// Show the organization's plan, its limits and what is used of them
    /// (admins only)
    Plan(OrgSelectionArgs),

    /// Show and change the organization's policies
    Policy {
        #[command(subcommand)]
        command: OrgPolicyCommands,
    },

    /// Create paper devices and recover from lost devices with them
    PaperDevice {
        #[command(subcommand)]
        command: OrgPaperDeviceCommands,
    },

    /// List changes waiting for a second admin
    Proposals(OrgSelectionArgs),

    /// Refuse a pending device, or withdraw this device's own request
    Refuse(OrgRefuseArgs),

    /// Decrypt every store with the organization's recovery identity
    Recover(OrgRecoverArgs),

    /// Manage the organization's recovery recipient
    Recovery {
        #[command(subcommand)]
        command: OrgRecoveryCommands,
    },

    /// Review who has access to a remote store
    Review {
        #[command(subcommand)]
        command: OrgReviewCommands,
    },

    /// Revoke a device
    Revoke(OrgRevokeArgs),

    /// Change a member's role
    Role(OrgRoleArgs),

    /// Manage the tokens the identity provider provisions users with
    ScimToken {
        #[command(subcommand)]
        command: OrgScimTokenCommands,
    },

    /// Change the organization's settings
    Settings(OrgSettingsArgs),

    /// List the organization's stores
    Stores(OrgSelectionArgs),

    /// Manage teams
    Team {
        #[command(subcommand)]
        command: OrgTeamCommands,
    },

    /// Manage the webhook the organization's audit events are posted to
    Webhook {
        #[command(subcommand)]
        command: OrgWebhookCommands,
    },

    /// Manage the machines that sign in by their SPIFFE ID
    Workload {
        #[command(subcommand)]
        command: OrgWorkloadCommands,
    },
}

#[derive(Subcommand)]
pub enum OrgWorkloadCommands {
    /// Bind a machine to a SPIFFE ID and list its devices. Repeated with
    /// the same ID, it changes the list and keeps the binding
    Bind(OrgWorkloadBindArgs),

    /// Create a machine user and make it a member
    Create(OrgWorkloadCreateArgs),

    /// Withdraw the trust in a SPIFFE domain, which unbinds every machine
    /// bound to an ID of it
    Distrust(OrgWorkloadDistrustArgs),

    /// List the trusted domains and the recorded machines with their
    /// SPIFFE IDs and devices
    List(OrgSelectionArgs),

    /// Trust a SPIFFE domain, so machines can be bound to its IDs
    Trust(OrgWorkloadTrustArgs),

    /// Unbind a SPIFFE ID, which ends the sessions it started
    Unbind(OrgWorkloadUnbindArgs),
}

#[derive(Args)]
pub struct OrgWorkloadBindArgs {
    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,

    #[arg(help = "The SPIFFE ID of the workload, such as spiffe://example.org/ci")]
    pub spiffe_id: String,

    /// The machine user, as machine:NAME or by its identifier
    pub machine: String,

    /// List a device of the machine: its digest, or the fingerprint or
    /// approval code of an active or waiting device. Only listed devices
    /// can be approved. Repeat it for several devices
    #[arg(long = "device", value_name = "DEVICE")]
    pub devices: Vec<String>,

    /// Take a device off the machine's list, named like --device
    #[arg(long = "remove-device", value_name = "DEVICE")]
    pub remove_devices: Vec<String>,
}

#[derive(Args)]
pub struct OrgWorkloadCreateArgs {
    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,

    /// The machine's name, without the prefix machine:
    pub name: String,
}

#[derive(Args)]
pub struct OrgWorkloadTrustArgs {
    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,

    /// The trust domain, such as example.org
    pub domain: String,

    /// Record the organization's first entry about SPIFFE without asking.
    /// Every pasejo up to release 2026.12.31 refuses the whole
    /// organization from then on
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args)]
pub struct OrgWorkloadDistrustArgs {
    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,

    /// The trust domain, such as example.org
    pub domain: String,
}

#[derive(Args)]
pub struct OrgWorkloadUnbindArgs {
    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,

    /// The SPIFFE ID to unbind
    pub spiffe_id: String,
}

#[derive(Subcommand)]
pub enum OrgWebhookCommands {
    /// Remove the webhook, which stops its deliveries
    Remove(OrgSelectionArgs),

    /// Generate a new signing secret and print it once
    Rotate(OrgSelectionArgs),

    /// Point the webhook at a URL; a new webhook's signing secret is
    /// printed once
    Set(OrgWebhookSetArgs),

    /// Show the webhook's URL and when its secret was generated
    Show(OrgSelectionArgs),
}

#[derive(Args)]
pub struct OrgWebhookSetArgs {
    /// The URL audit events are posted to
    #[arg(value_parser = parser::webhook_url)]
    pub url: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum OrgPaperDeviceCommands {
    /// Generate a paper device's keys offline, write them to a file to print,
    /// and add the device to the organization as a device of yours
    Create(OrgPaperDeviceCreateArgs),

    /// Sign in with a paper key file and approve a device its owner enrolled
    Approve(OrgPaperDeviceApproveArgs),

    /// Sign in with a paper key file and revoke a device of its owner
    Revoke(OrgPaperDeviceRevokeArgs),
}

#[derive(Args)]
pub struct OrgPaperDeviceCreateArgs {
    /// The file receiving the paper device's keys; it must not exist yet
    #[arg(long, value_hint = FilePath)]
    pub output: PathBuf,

    /// The paper device's label
    #[arg(long, default_value = "paper")]
    pub label: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgPaperDeviceApproveArgs {
    /// The paper key file
    #[arg(long, value_hint = FilePath)]
    pub key: PathBuf,

    /// The identifier of the device to approve
    pub device: String,

    /// The device's approval code or fingerprint, as the new device shows it
    #[arg(long)]
    pub fingerprint: String,
}

#[derive(Args)]
pub struct OrgPaperDeviceRevokeArgs {
    /// The paper key file
    #[arg(long, value_hint = FilePath)]
    pub key: PathBuf,

    /// The identifier of the device to revoke
    pub device: String,
}

#[derive(Subcommand)]
pub enum OrgReviewCommands {
    /// Decide whether a grant under review stays
    Decide(OrgReviewDecideArgs),

    /// List the organization's access reviews
    List(OrgSelectionArgs),

    /// Ask reviewers to keep or revoke every grant of a remote store
    Open(OrgReviewOpenArgs),
}

#[derive(Args)]
pub struct OrgReviewOpenArgs {
    /// Email address of a reviewer; repeat for several reviewers
    #[arg(long = "reviewer", value_name = "EMAIL", required = true)]
    pub reviewers: Vec<String>,

    /// The day the review is due, as YYYY-MM-DD in UTC
    #[arg(long, value_parser = parser::utc_date)]
    pub due: u64,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct OrgReviewDecideArgs {
    /// The review's identifier
    pub review: String,

    /// The member's email address, `machine:NAME` for a machine, or the
    /// team's name, whose grant is decided
    pub principal: String,

    /// Whether the grant stays
    pub decision: ReviewDecisionArg,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ReviewDecisionArg {
    Keep,
    Revoke,
}

#[derive(Subcommand)]
pub enum OrgScimTokenCommands {
    /// Create a SCIM token and print it once
    Create(OrgSelectionArgs),

    /// List the live SCIM tokens
    List(OrgSelectionArgs),

    /// Revoke a SCIM token
    Revoke(OrgScimTokenRevokeArgs),
}

#[derive(Subcommand)]
pub enum OrgInvitationCommands {
    /// Create an invitation and print its token once
    Create(OrgSelectionArgs),

    /// List the organization's invitations
    List(OrgSelectionArgs),

    /// Revoke an open invitation
    Revoke(OrgInvitationRevokeArgs),
}

#[derive(Args)]
pub struct OrgInvitationRevokeArgs {
    /// The invitation's identifier
    pub invitation: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgScimTokenRevokeArgs {
    /// The token's identifier
    pub token: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgCreateArgs {
    /// The organization's name
    pub name: String,

    /// The server's base URL. Defaults to the only registered server
    #[arg(long)]
    pub server: Option<String>,

    /// Whether store keys reach only post-quantum recipients. Found with
    /// `false` to admit devices or a recovery recipient with classic keys
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    pub pq_wrappings: bool,

    /// Also create the organization's first store with this label, and
    /// register it under the same name
    #[arg(long, value_name = "LABEL")]
    pub store: Option<String>,
}

#[derive(Args)]
pub struct OrgJoinArgs {
    /// The server's base URL
    #[arg(value_hint = clap::ValueHint::Url)]
    pub url: String,

    /// The organization's identifier
    pub org: String,

    /// The organization's fingerprint, compared over another channel
    #[arg(long)]
    pub fingerprint: Option<String>,

    /// The token of an invitation an admin passed on
    #[arg(long)]
    pub invitation: Option<String>,
}

#[derive(Args)]
pub struct OrgApproveArgs {
    /// The device's identifier; without it, --fingerprint selects the device
    #[arg(required_unless_present = "fingerprint")]
    pub device: Option<String>,

    /// The approval code or fingerprint the new device shows
    #[arg(long)]
    pub fingerprint: Option<String>,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgRefuseArgs {
    /// The device's identifier
    pub device: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgRevokeArgs {
    /// The device's identifier
    pub device: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OrgRoleArg {
    Admin,
    Approver,
    Auditor,
    Member,
    None,
}

#[derive(Args)]
pub struct OrgRoleArgs {
    /// The member's email address, or `machine:NAME` for a machine
    pub user: String,

    /// The new role; `none` removes the member
    pub role: OrgRoleArg,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ApprovalArg {
    Manual,
    Automatic,
}

#[derive(Args)]
pub struct OrgSettingsArgs {
    /// How devices are approved
    #[arg(long)]
    pub device_approval: Option<ApprovalArg>,

    /// Whether role, setting and recovery changes need a second admin
    #[arg(long)]
    pub two_admin: Option<bool>,

    /// Whether users signing in through the identity provider join
    /// automatically
    #[arg(long)]
    pub auto_join: Option<bool>,

    /// Whether devices may keep an offline copy of secret values, whose
    /// reads reach the audit log only when the device reports them
    #[arg(long)]
    pub offline_reads: Option<bool>,

    /// Whether store keys reach only post-quantum recipients; classic
    /// devices then receive no keys until they change their keys
    #[arg(long)]
    pub pq_wrappings: Option<bool>,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum OrgPolicyCommands {
    /// Show the policy in force, with the source of each value
    Show(OrgSelectionArgs),

    /// List every change of the organization's policies
    History(OrgSelectionArgs),

    /// Set policies, given as KEY=VALUE; a value that is not JSON is a
    /// string
    Set(OrgPolicySetArgs),

    /// Unset policies, returning them to their defaults
    Unset(OrgPolicyUnsetArgs),
}

#[derive(Args)]
pub struct OrgPolicySetArgs {
    /// The policies to set, such as `clipboard_allowed=false`
    #[arg(required = true, value_name = "KEY=VALUE")]
    pub settings: Vec<String>,

    /// Set policies the server enforces, which this pasejo need not know
    #[arg(long)]
    pub server: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgPolicyUnsetArgs {
    /// The policies to unset
    #[arg(required = true, value_name = "KEY")]
    pub keys: Vec<String>,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum OrgRecoveryCommands {
    /// Set the age recipient whose identity the organization keeps offline
    Set(OrgRecoverySetArgs),
}

#[derive(Args)]
pub struct OrgRecoverySetArgs {
    /// The age recipient
    pub recipient: String,

    /// Accept a classic recipient (age X25519, SSH, age1yubikey1,
    /// age1tag1), although whoever breaks its key with a quantum computer
    /// could decrypt every store of the organization
    #[arg(long)]
    pub allow_classic: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgExportArgs {
    /// The file receiving the archive
    #[arg(long, value_hint = FilePath)]
    pub output: PathBuf,

    /// Replace the file when it exists
    #[arg(long)]
    pub force: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgRecoverArgs {
    /// The organization's recovery identity
    #[arg(long, value_hint = FilePath)]
    pub identity: PathBuf,

    /// The directory receiving one file store per remote store, encrypted
    /// to the recovery recipient
    #[arg(long, value_hint = DirPath)]
    pub output: PathBuf,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum OrgTeamCommands {
    /// Create a team
    Create(OrgTeamCreateArgs),

    /// Add a member to a team
    Add(OrgTeamMemberArgs),

    /// Remove a member from a team
    Remove(OrgTeamMemberArgs),

    /// List the teams with their members
    List(OrgSelectionArgs),

    /// Delete a team and every store role granted to it
    Delete(OrgTeamDeleteArgs),
}

#[derive(Args)]
pub struct OrgTeamDeleteArgs {
    /// The team's name
    pub name: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgTeamCreateArgs {
    /// The team's name
    pub name: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgTeamMemberArgs {
    /// The team's name
    pub team: String,

    /// The member's email address
    pub user: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgActionsArgs {
    /// Run every action this device may run
    #[arg(long)]
    pub run: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct OrgCosignArgs {
    /// The proposal's identifier
    pub proposal: String,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum AuditCommands {
    /// Print the organization's audit events
    Log(AuditLogArgs),

    /// Verify the audit chain against the server's signed checkpoints and
    /// audit tree
    Verify(OrgSelectionArgs),

    /// Verify the signed-in account's audit chain, which records its
    /// sign-ins, and print its events
    Account(AuditAccountArgs),
}

#[derive(Args)]
pub struct AuditAccountArgs {
    /// The server's base URL. Defaults to the only registered server
    #[arg(long)]
    pub server: Option<String>,

    /// Only print events after this sequence number
    #[arg(long, default_value_t = 0)]
    pub since: u64,
}

#[derive(Args)]
pub struct AuditLogArgs {
    /// Only events of this registered store
    #[arg(long, add = completer::store_name(), value_parser = parser::store_name)]
    pub store: Option<String>,

    /// Only events after this sequence number
    #[arg(long, default_value_t = 0)]
    pub since: u64,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Subcommand)]
pub enum ConfigCommands {
    /// Get a configuration value
    Get(ConfigGetArgs),

    /// Set a configuration value
    Set(ConfigSetArgs),
}

#[derive(Args)]
pub struct ConfigGetArgs {
    /// Name of the configuration option to get
    pub option: ConfigurationOption,
}

#[derive(Args)]
pub struct ConfigSetArgs {
    /// Name of the configuration option to set
    pub option: ConfigurationOption,

    /// Value to set the configuration option to
    pub value: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone, Copy, clap::ValueEnum)]
pub enum ConfigurationOption {
    IgnoreMissingIdentities,
    ClipboardTimeout,
    ClipboardNotify,
    KeyDownloadTimeoutSeconds,
    PullIntervalSeconds,
    PushIntervalSeconds,
    RequirePostQuantumTls,
}

/// Whether a `config` option holds a boolean or a (non-negative) integer.
/// Drives how `config set` parses and validates the supplied value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionValueKind {
    Boolean,
    Integer,
}

impl ConfigurationOption {
    /// The TOML key this option is stored under — identical to the matching
    /// field name on `Configuration`. This is the single source for the key
    /// so `config get`/`set` cannot drift from the struct; a round-trip test
    /// pins every variant's key to a real serialized field.
    pub const fn toml_key(self) -> &'static str {
        match self {
            Self::IgnoreMissingIdentities => "ignore_missing_identities",
            Self::ClipboardTimeout => "clipboard_timeout",
            Self::ClipboardNotify => "clipboard_notify",
            Self::KeyDownloadTimeoutSeconds => "key_download_timeout_seconds",
            Self::PullIntervalSeconds => "pull_interval_seconds",
            Self::PushIntervalSeconds => "push_interval_seconds",
            Self::RequirePostQuantumTls => "require_post_quantum_tls",
        }
    }

    /// The value kind `config set` accepts and validates for this option.
    pub const fn value_kind(self) -> OptionValueKind {
        match self {
            Self::IgnoreMissingIdentities | Self::ClipboardNotify | Self::RequirePostQuantumTls => {
                OptionValueKind::Boolean
            }
            Self::ClipboardTimeout
            | Self::KeyDownloadTimeoutSeconds
            | Self::PullIntervalSeconds
            | Self::PushIntervalSeconds => OptionValueKind::Integer,
        }
    }
}

/// secretspec starts its providers as `<executable> provider`, so this
/// command serves its Secret Provider Protocol on stdin and stdout when it
/// runs without a subcommand.
#[derive(Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct ProviderArgs {
    #[command(subcommand)]
    pub command: Option<ProviderCommands>,
}

#[derive(Subcommand)]
pub enum ProviderCommands {
    /// Register pasejo with secretspec as a provider
    Register(ProviderRegisterArgs),
}

#[derive(Args)]
pub struct ProviderRegisterArgs {
    /// The scheme of the provider URIs that select pasejo, such as
    /// `pasejo://work`
    #[arg(long, default_value = crate::secretspec::registration::DEFAULT_SCHEME)]
    pub scheme: String,

    /// Print the registration instead of writing it
    #[arg(long)]
    pub print: bool,
}

#[derive(Subcommand)]
pub enum SecretServiceCommands {
    /// Own `org.freedesktop.secrets` on the session bus and serve the stores
    /// listed in the `[secret_service]` table (Linux only)
    Serve(SecretServiceServeArgs),

    /// Write the D-Bus activation file and the systemd user unit, without
    /// enabling either (Linux only)
    Install(SecretServiceInstallArgs),

    /// Show which values the Secret Service released to which process
    Log,
}

#[derive(Args)]
pub struct SecretServiceServeArgs {
    /// Take `org.freedesktop.secrets` over from the process that owns it,
    /// such as GNOME Keyring, instead of refusing to start
    #[arg(long)]
    pub replace: bool,
}

#[derive(Args)]
pub struct SecretServiceInstallArgs {
    /// The pasejo binary the files start; this binary when unset
    #[arg(long, value_hint = FilePath)]
    pub binary: Option<PathBuf>,

    /// The pinentry program identities ask through, written into the
    /// unit as `PINENTRY_PROGRAM`
    #[arg(long, value_hint = FilePath)]
    pub pinentry: Option<PathBuf>,

    /// Print both files instead of writing them
    #[arg(long)]
    pub print: bool,
}

#[derive(Subcommand)]
pub enum BrowserCommands {
    /// Search a store for credentials matching a domain
    Query(QueryArgs),

    /// Run a native-messaging host that browser extensions connect to
    Host(HostArgs),

    /// Install the native-messaging manifest for one or more browsers
    InstallManifest(InstallManifestArgs),

    /// Show which credentials the native-messaging host released to which
    /// site
    Log,
}

#[derive(Args)]
pub struct InstallManifestArgs {
    /// Browser to install the manifest for. Repeatable.
    #[arg(long = "browser", required = true)]
    pub browsers: Vec<InstallManifestBrowser>,

    /// Extension id allowed to connect to the host. Repeatable. Required
    /// for chromium-family browsers; Firefox defaults to the bundled
    /// extension id.
    #[arg(long = "extension-id")]
    pub extension_ids: Vec<String>,

    /// Print the resulting manifest JSON to stdout instead of writing
    /// it to disk. Does not create the wrapper script.
    #[arg(long)]
    pub print: bool,

    /// Override the path written into the manifest. When set, no
    /// wrapper script is installed and the supplied path is referenced
    /// verbatim — useful for callers that maintain their own launcher.
    #[arg(long, value_hint = FilePath)]
    pub binary: Option<PathBuf>,

    /// Override the native-messaging host name. Defaults to
    /// `wtf.metio.pasejo`; only change when integrating with a
    /// non-default extension build.
    #[arg(long)]
    pub host_name: Option<String>,

    /// Environment variable in `KEY=VALUE` form to bake into the
    /// generated wrapper script. Repeatable. Use this to pin
    /// `PASEJO_CONFIG`, `PASEJO_DEFAULT_STORE`, `PINENTRY_PROGRAM`, or
    /// anything else the browser-spawned host won't otherwise inherit.
    /// Has no effect with `--print` (the wrapper isn't generated then)
    /// or with `--binary` (the wrapper isn't generated then).
    #[arg(long = "env")]
    pub envs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
#[clap(rename_all = "lowercase")]
pub enum InstallManifestBrowser {
    Firefox,
    Chrome,
    Chromium,
    Brave,
    Edge,
    Vivaldi,
    Opera,
}

impl InstallManifestBrowser {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firefox => "firefox",
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Brave => "brave",
            Self::Edge => "edge",
            Self::Vivaldi => "vivaldi",
            Self::Opera => "opera",
        }
    }
}

#[derive(Args)]
pub struct QueryArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Page origin or domain to search for matching credentials; a page on
    /// http matches only URLs stored for http
    pub domain: String,

    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    #[arg(long, default_values_t = default_uri_keys())]
    pub uri_keys: Vec<String>,

    /// Toggle whether to print pretty JSON or not
    #[arg(long, default_missing_value="true", default_value("false"), num_args=0..=1)]
    pub pretty: Option<bool>,
}

#[derive(Args)]
pub struct DockerCredentialArgs {
    #[command(flatten)]
    pub store: StoreSelectionArgs,

    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    /// The operation the client appends
    #[arg(value_enum)]
    pub operation: DockerCredentialOperation,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub enum DockerCredentialOperation {
    /// Print the login of the registry named on standard input
    Get,
    /// Print the registries `get` answers for, with their usernames
    List,
    /// Refused: pasejo saves no login a client sends
    Store,
    /// Refused: pasejo removes no login for a client
    Erase,
    /// Print the version
    Version,
}

#[derive(Args)]
pub struct GitCredentialArgs {
    #[command(flatten)]
    pub store: StoreSelectionArgs,

    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    #[arg(long, default_values_t = default_uri_keys())]
    pub uri_keys: Vec<String>,

    /// The operation git appends. Only `get` is answered; every other one is
    /// ignored
    pub operation: String,
}

#[derive(Args, Default)]
pub struct HostArgs {
    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    #[arg(long, default_values_t = default_uri_keys())]
    pub uri_keys: Vec<String>,

    /// Extension allowed to use this host, exactly as the browser names it:
    /// `chrome-extension://<id>/` for chromium-family browsers, the add-on
    /// id for Firefox. Repeatable. Without it, every caller is accepted.
    #[arg(long = "allowed-caller", value_name = "CALLER")]
    pub allowed_callers: Vec<String>,

    /// The arguments a browser appends when it starts a native-messaging
    /// host: the calling extension's origin for chromium-family browsers
    /// (plus `--parent-window=<id>` on Windows), the manifest path and the
    /// add-on id for Firefox.
    #[arg(hide = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub browser_args: Vec<String>,
}

#[derive(Subcommand)]
pub enum ExportCommands {
    /// Export all passwords of a store in Bitwarden JSON format
    Bitwarden(BitwardenArgs),

    /// Export all passwords of a store as a Google Password Manager CSV file
    GoogleCsv(GoogleCsvExportArgs),
}

#[derive(Args)]
pub struct GoogleCsvExportArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Field names whose first match becomes the username column
    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    /// Field names whose first match becomes the url column
    #[arg(long, default_values_t = default_uri_keys())]
    pub uri_keys: Vec<String>,

    /// Write the export to this file (created mode 0600 on Unix) instead
    /// of stdout
    #[arg(long, value_hint = FilePath)]
    pub out: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum ImportCommands {
    /// Import passwords from a CSV file of Apple's Passwords app or Safari
    AppleCsv(FileImportArgs),

    /// Import logins from an unencrypted Bitwarden JSON export
    Bitwarden(FileImportArgs),

    /// Import passwords from a Firefox CSV file
    FirefoxCsv(FileImportArgs),

    /// Import passwords from a Google Password Manager CSV file
    GoogleCsv(FileImportArgs),

    /// Import the secrets of a gopass store
    Gopass(GopassImportArgs),

    /// Import entries from a KeePassXC CSV file
    KeepassxcCsv(FileImportArgs),

    /// Import the secrets of a pass store
    Pass(PassImportArgs),

    /// Import the secrets of a passage store
    Passage(PassageImportArgs),
}

#[derive(Args)]
pub struct PassImportArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    #[arg(
        value_hint = DirPath,
        help = "The store directory [default: $PASSWORD_STORE_DIR, else ~/.password-store]"
    )]
    pub directory: Option<PathBuf>,

    #[arg(
        long,
        default_value = "gpg",
        value_hint = clap::ValueHint::CommandName,
        help = "The GnuPG program that decrypts the secrets"
    )]
    pub gpg: OsString,

    #[command(flatten)]
    pub options: ImportOptions,
}

#[derive(Args)]
pub struct PassageImportArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    #[arg(
        value_hint = DirPath,
        help = "The store directory [default: $PASSAGE_DIR, else ~/.passage/store]"
    )]
    pub directory: Option<PathBuf>,

    #[arg(
        short,
        long,
        value_hint = FilePath,
        help = "An identity file to decrypt the secrets with; repeat it for several [default: $PASSAGE_IDENTITIES_FILE, else ~/.passage/identities]"
    )]
    pub identity: Vec<PathBuf>,

    #[arg(
        long,
        help = "Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file"
    )]
    pub no_recipients: bool,

    #[command(flatten)]
    pub options: ImportOptions,
}

#[derive(Args)]
pub struct GopassImportArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    #[arg(
        value_hint = DirPath,
        help = "The store directory [default: $PASSWORD_STORE_DIR, else ~/.password-store if it exists, else $XDG_DATA_HOME/gopass/stores/root]"
    )]
    pub directory: Option<PathBuf>,

    #[arg(
        short,
        long,
        value_hint = FilePath,
        help = "An identity file to decrypt the .age files of a store using gopass's age backend with; repeat it for several [default: $XDG_CONFIG_HOME/gopass/age/identities]"
    )]
    pub identity: Vec<PathBuf>,

    #[arg(
        long,
        help = "Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file"
    )]
    pub no_recipients: bool,

    #[arg(
        long,
        default_value = "gpg",
        value_hint = clap::ValueHint::CommandName,
        help = "The GnuPG program that decrypts the .gpg files of a store using gopass's gpg backend"
    )]
    pub gpg: OsString,

    #[command(flatten)]
    pub options: ImportOptions,
}

#[derive(Args)]
pub struct FileImportArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The file to import, or - to read standard input
    #[arg(value_hint = FilePath)]
    pub file: PathBuf,

    #[command(flatten)]
    pub options: ImportOptions,

    #[command(flatten)]
    pub keys: ImportKeyArgs,
}

/// What an import does with secrets that already exist.
#[derive(Args)]
pub struct ImportOptions {
    /// Overwrite secrets that already exist
    #[arg(long, conflicts_with = "skip_existing")]
    pub force: bool,

    /// Keep secrets that already exist and import only the other entries
    #[arg(long)]
    pub skip_existing: bool,
}

/// The fields an import writes usernames and URLs into.
#[derive(Args)]
pub struct ImportKeyArgs {
    /// The field name for usernames
    #[arg(long, default_value = DEFAULT_USERNAME_KEYS[0])]
    pub username_key: String,

    /// The field name for URLs
    #[arg(long, default_value = DEFAULT_URI_KEYS[0])]
    pub uri_key: String,
}

#[derive(Args)]
pub struct BitwardenArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The organization ID to use. When set, outputs organization JSON format
    #[arg(long)]
    pub organization_id: Option<String>,

    /// The collection ID to use
    #[arg(long, requires = "organization_id")]
    pub collection_id: Option<String>,

    /// The collection name to use
    #[arg(long, requires = "organization_id")]
    pub collection_name: Option<String>,

    #[arg(long, default_values_t = default_username_keys())]
    pub username_keys: Vec<String>,

    #[arg(long, default_values_t = default_uri_keys())]
    pub uri_keys: Vec<String>,

    /// Toggle whether to print pretty JSON or not
    #[arg(long, default_missing_value="true", default_value("false"), num_args=0..=1)]
    pub pretty: Option<bool>,

    /// Write the export to this file (created mode 0600 on Unix) instead
    /// of stdout. Avoids a shell-redirected file landing at the umask
    /// default and avoids the cleartext export sitting in shell history.
    #[arg(long)]
    pub out: Option<PathBuf>,

    /// Include the passkeys, private keys included, with the logins of the
    /// same name
    #[arg(long)]
    pub passkeys: bool,
}

#[derive(Subcommand)]
pub enum PasskeyCommands {
    /// List passkeys with their relying party and user name
    List(PasskeyListArgs),

    /// Remove a passkey
    Remove(PasskeyRemoveArgs),

    /// Show or change whether the store accepts passkeys
    Setting(PasskeySettingArgs),
}

#[derive(Args)]
pub struct PasskeyListArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct PasskeyRemoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Delete an existing passkey without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The name of the passkey within the selected store
    pub name: String,
}

#[derive(Args)]
pub struct PasskeySettingArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The new setting; without it, the current one is shown
    pub value: Option<PasskeySetting>,
}

/// Whether a store accepts passkeys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum PasskeySetting {
    /// Accept passkeys, whoever reads the store
    Allow,
    /// Refuse new passkeys
    Refuse,
    /// Accept passkeys only while a single person reads the store
    Default,
}

#[derive(Subcommand)]
pub enum HookCommands {
    /// Set hook commands to a store or globally to all stores
    Set(HookSetArgs),

    /// Get configured hook commands
    Get(HookGetArgs),

    /// Run configured hook commands
    Run(HookRunArgs),
}

#[derive(Args)]
pub struct HookSetArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Add commands to the global configuration or save them per store.
    #[arg(short, long, conflicts_with = "store")]
    pub global: bool,

    /// The pull command(s) to set
    #[arg(long)]
    pub pull: Vec<String>,

    /// The push command(s) to set
    #[arg(long)]
    pub push: Vec<String>,

    /// Prepend commands instead of replacing them
    #[arg(long, conflicts_with = "append")]
    pub prepend: bool,

    /// Append commands instead of replacing them
    #[arg(long, conflicts_with = "prepend")]
    pub append: bool,
}

#[derive(Args)]
pub struct HookGetArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Add commands to the global configuration or save them per store.
    #[arg(short, long, conflicts_with = "store")]
    pub global: bool,
}

#[derive(Args)]
pub struct HookRunArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Toggle whether hooks should be executed in all stores
    #[arg(
        long,
        default_missing_value = "true",
        default_value("false"),
        num_args=0..=1,
        conflicts_with = "store"
    )]
    pub all: Option<bool>,

    /// Toggle whether changes from the remote store should be pulled
    #[arg(long, default_missing_value="true", default_value("false"), num_args=0..=1)]
    pub pull: Option<bool>,

    /// Toggle whether local changes should be pushed to the remote store
    #[arg(long, default_missing_value="true", default_value("false"), num_args=0..=1)]
    pub push: Option<bool>,
}

#[derive(Subcommand)]
pub enum OtpCommands {
    /// Adds a one-time password
    Add(OtpAddArgs),

    /// Remove a one-time password
    Remove(OtpRemoveArgs),

    /// List one-time passwords
    List(OtpListArgs),

    /// Show a one-time password
    Show(OtpShowArgs),

    /// Copy a one-time password from old-path to new-path
    Copy(OtpCopyArgs),

    /// Move a one-time password from old-path to new-path
    Move(OtpMoveArgs),
}

#[derive(Args)]
pub struct OtpAddArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Overwrite an existing one-time password without prompting
    #[arg(short, long)]
    pub force: bool,

    /// Parse an otpauth URL
    #[arg(long, conflicts_with_all = ["qrcode"])]
    pub url: Option<String>,

    /// Parse a QR code containing an otpauth URL
    #[arg(long, value_hint = FilePath, value_parser = parser::existing_file, conflicts_with_all = ["url"])]
    pub qrcode: Option<PathBuf>,

    /// The base secret of the one-time password
    #[arg(long, conflicts_with_all = ["url", "qrcode"], required_unless_present_any = ["url", "qrcode"])]
    pub secret: Option<String>,

    /// The type of the one-time password
    #[arg(long = "type", conflicts_with_all = ["url", "qrcode"])]
    pub otp_type: Option<OneTimePasswordType>,

    /// The algorithm of the one-time password
    #[arg(long, conflicts_with_all = ["url", "qrcode"])]
    pub algorithm: Option<OneTimePasswordAlgorithm>,

    /// The digits of the one-time password
    // `otp-std` only generates codes of 6 to 8 digits; range-check at parse
    // time so `otp add --digits 4` fails here (where the user can fix it)
    // rather than succeeding and dead-ending every later `otp show`.
    #[arg(long, conflicts_with_all = ["url", "qrcode"], value_parser = clap::value_parser!(u8).range(6..=8))]
    pub digits: Option<u8>,

    /// The period of the one-time password
    // A zero period is rejected by `otp-std`; reject it at parse time for the
    // same fail-early reason as `--digits`.
    #[arg(long, conflicts_with_all = ["url", "qrcode", "counter"], value_parser = clap::value_parser!(u64).range(1..))]
    pub period: Option<u64>,

    /// The skew of the one-time password
    #[arg(long, group = "manual", conflicts_with_all = ["url", "qrcode", "counter"])]
    pub skew: Option<u64>,

    /// The counter of the one-time password
    #[arg(long, group = "manual", conflicts_with_all = ["url", "qrcode", "period"])]
    pub counter: Option<u64>,

    /// The path of the one-time password within the selected store
    pub password_path: String,
}

#[derive(Args)]
pub struct OtpRemoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Delete an existing one-time password without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The path of the one-time password within the selected store
    pub password_path: String,
}

#[derive(Args)]
pub struct OtpListArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Toggle to display one-time passwords as a tree
    #[arg(short, long)]
    pub tree: bool,
}

#[derive(Args)]
pub struct OtpShowArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Copy one-time password to clipboard
    #[arg(short, long)]
    pub clip: bool,

    /// The path of the one-time password within the selected store
    pub password_path: String,
}

#[derive(Args)]
pub struct OtpCopyArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Copy the one-time password into this store instead of the selected one
    #[arg(long, add = completer::store_name(), value_parser = parser::store_name)]
    pub to_store: Option<String>,

    /// Overwrite an existing one-time password without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The source path of the one-time password
    pub source_path: String,

    /// The target path of the one-time password
    pub target_path: String,
}

#[derive(Args)]
pub struct OtpMoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Move the one-time password into this store instead of the selected one
    #[arg(long, add = completer::store_name(), value_parser = parser::store_name)]
    pub to_store: Option<String>,

    /// Overwrite an existing one-time password without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The current path of the secret
    pub current_path: String,

    /// The new path of the secret
    pub new_path: String,
}

#[derive(Subcommand)]
pub enum IdentityCommands {
    /// Adds an identity either to a single store or to your global
    /// configuration file.
    Add(IdentityAddArgs),

    /// Remove an identity
    Remove(IdentityRemoveArgs),

    /// List identities
    List(IdentityListArgs),
}

#[derive(Args)]
pub struct IdentityAddArgs {
    /// The path to the identity file
    #[arg(short, long, value_hint = FilePath, value_parser = parser::existing_file)]
    pub file: PathBuf,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Add to the global configuration file when enabled, otherwise add to
    /// store
    #[arg(short, long, conflicts_with = "store")]
    pub global: bool,
}

#[derive(Args)]
pub struct IdentityRemoveArgs {
    /// The path to the identity file
    #[arg(short, long, value_hint = FilePath)]
    pub file: PathBuf,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Remove from the global configuration file when enabled, otherwise remove
    /// from store
    #[arg(short, long, conflicts_with = "store")]
    pub global: bool,

    /// Don't fail on unknown identities
    #[arg(short, long)]
    pub ignore_unknown: bool,
}

#[derive(Args)]
pub struct IdentityListArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Show only the global identities
    #[arg(short, long)]
    pub global: bool,
}

#[derive(Subcommand)]
pub enum RecipientCommands {
    /// Adds a recipient
    Add(RecipientAddArgs),

    /// Remove a recipient
    Remove(RecipientRemoveArgs),

    /// Lists all recipients
    List(RecipientListArgs),
}

#[derive(Args)]
pub struct RecipientAddArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    #[command(flatten)]
    pub keys: RecipientKeysArgs,

    /// The name of the new recipient
    #[arg(short, long)]
    pub name: Option<String>,

    /// Replace every recipient of the store with the new ones, for example to
    /// move a store to post-quantum recipients
    #[arg(long)]
    pub replace: bool,

    /// Accept classic recipients (age X25519, SSH, age1yubikey1, age1tag1)
    /// for a store that has none yet, although whoever breaks their keys
    /// with a quantum computer could decrypt the store
    #[arg(long)]
    pub allow_classic: bool,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
pub struct RecipientKeysArgs {
    /// The public key of the new recipient
    #[arg(short, long)]
    pub public_key: Option<String>,

    /// Read public key of recipient from a file
    #[arg(short, long)]
    pub file: Option<String>,

    /// The Codeberg username to add as recipient
    #[arg(long)]
    pub codeberg: Option<String>,

    /// The GitHub username to add as recipient
    #[arg(long)]
    pub github: Option<String>,

    /// The GitLab username to add as recipient
    #[arg(long)]
    pub gitlab: Option<String>,
}

#[derive(Args)]
pub struct RecipientRemoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Don't fail on unknown recipients
    #[arg(short, long)]
    pub ignore_unknown: bool,

    /// The public key of the recipient to remove
    pub public_key: String,
}

#[derive(Args)]
pub struct RecipientListArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Subcommand)]
pub enum SecretCommands {
    /// Add a new secret or overwrite an existing one
    Add(SecretAddArgs),

    /// Audit password strength of secrets
    Audit(SecretAuditArgs),

    /// Copy secret from old-path to new-path
    Copy(SecretCopyArgs),

    /// Edit an existing secret
    Edit(SecretEditArgs),

    /// Generate a secret and add it into the store
    Generate(SecretGenerateArgs),

    /// Grep for a search-string in secrets when decrypted
    Grep(SecretGrepArgs),

    /// List all secrets
    List(SecretListArgs),

    /// Move secret from old-path to new-path
    Move(SecretMoveArgs),

    /// Remove an existing secret
    Remove(SecretRemoveArgs),

    /// Print values from secrets as JSON, for references read from stdin
    Resolve(SecretResolveArgs),

    /// Show secret
    Show(SecretShowArgs),
}

#[derive(Args)]
pub struct SecretResolveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct ExecArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Set VARIABLE to the first line of SECRET, the conventional place of
    /// its password. Repeatable
    #[arg(short, long = "env", value_name = "VARIABLE=SECRET", value_parser = parser::env_assignment)]
    pub env: Vec<EnvAssignment>,

    /// Set VARIABLE to the value of the FIELD field of SECRET. Repeatable
    #[arg(long = "env-field", value_name = "VARIABLE=SECRET=FIELD", value_parser = parser::env_field_assignment)]
    pub env_field: Vec<EnvAssignment>,

    /// Replace the values in the command's output with ${VARIABLE}, also
    /// when stdout is a terminal
    #[arg(long)]
    pub redact: bool,

    /// Pass the command's output through unchanged, also when stdout is not
    /// a terminal
    #[arg(long, conflicts_with = "redact")]
    pub no_redact: bool,

    /// The command to run, followed by its arguments
    #[arg(
        required = true,
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "COMMAND"
    )]
    pub command: Vec<String>,
}

#[derive(Args)]
pub struct SecretAddArgs {
    /// Toggle multiline edit mode
    #[arg(short, long)]
    pub multiline: bool,

    /// Overwrite an existing secrets without prompting
    #[arg(short, long)]
    pub force: bool,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The path of the secret within the selected store
    pub secret_path: String,
}

#[derive(Args)]
pub struct SecretAuditArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The path of the secret within the selected store
    pub secret_path: Option<String>,
}

#[derive(Args)]
pub struct SecretCopyArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Copy the secret into this store instead of the selected one
    #[arg(long, add = completer::store_name(), value_parser = parser::store_name)]
    pub to_store: Option<String>,

    /// Overwrite an existing secrets without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The path of an existing secret
    pub source_path: String,

    /// The target path for the copied secret
    pub target_path: String,
}

#[derive(Args)]
pub struct SecretEditArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The path of the secret within the selected store
    pub secret_path: String,
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct SecretGenerateArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Overwrite an existing secrets without prompting
    #[arg(short, long)]
    pub force: bool,

    /// Overwrite just the password of an existing secret without prompting
    #[arg(short, long)]
    pub inplace: bool,

    /// Copy the generated password to the clipboard
    #[arg(short, long)]
    pub clip: bool,

    /// The path of the secret within the selected store
    pub secret_path: String,

    /// The length of the generated passwords.
    #[arg(short, long, default_value_t = PasswordOptions::DEFAULT.length)]
    pub length: usize,

    /// Passwords are allowed to, or must if the strict is true, contain a
    /// number.
    #[arg(short, long, default_value_t = PasswordOptions::DEFAULT.numbers, overrides_with = "no_numbers")]
    pub numbers: bool,

    /// Passwords must not contain a number.
    #[arg(long, overrides_with = "numbers")]
    pub no_numbers: bool,

    /// Passwords are allowed to, or must if the strict is true, contain a
    /// lowercase letter.
    #[arg(
        short = 'j',
        long,
        default_value_t = PasswordOptions::DEFAULT.lowercase_letters,
        overrides_with = "no_lowercase_letters"
    )]
    pub lowercase_letters: bool,

    /// Passwords must not contain a lowercase letter.
    #[arg(long, overrides_with = "lowercase_letters")]
    pub no_lowercase_letters: bool,

    /// Passwords are allowed to, or must if the strict is true, contain an
    /// uppercase letter.
    #[arg(
        short,
        long,
        default_value_t = PasswordOptions::DEFAULT.uppercase_letters,
        overrides_with = "no_uppercase_letters"
    )]
    pub uppercase_letters: bool,

    /// Passwords must not contain an uppercase letter.
    #[arg(long, overrides_with = "uppercase_letters")]
    pub no_uppercase_letters: bool,

    /// Passwords are allowed to, or must if the strict is true, contain a
    /// symbol.
    #[arg(short = 'y', long, default_value_t = PasswordOptions::DEFAULT.symbols)]
    pub symbols: bool,

    /// Passwords are allowed to, or must if the strict is true, contain a
    /// space.
    #[arg(short = 'w', long, default_value_t = PasswordOptions::DEFAULT.spaces)]
    pub spaces: bool,

    /// Whether to exclude similar characters, iI1loO0"'`|`
    #[arg(
        short,
        long,
        default_value_t = PasswordOptions::DEFAULT.exclude_similar_characters,
        overrides_with = "no_exclude_similar_characters"
    )]
    pub exclude_similar_characters: bool,

    /// Allow similar characters, iI1loO0"'`|`
    #[arg(long, overrides_with = "exclude_similar_characters")]
    pub no_exclude_similar_characters: bool,

    /// Whether the password rules are strict.
    #[arg(
        short = 't',
        long,
        default_value_t = PasswordOptions::DEFAULT.strict,
        overrides_with = "no_strict"
    )]
    pub strict: bool,

    /// Passwords are allowed to, but do not have to, contain every enabled
    /// kind of character.
    #[arg(long, overrides_with = "strict")]
    pub no_strict: bool,
}

/// A positive flag and its `--no-*` counterpart override each other, so
/// the last of the two on the command line wins: an override resets the
/// losing flag to its default, which leaves the `--no-*` flag as the
/// deciding value.
impl SecretGenerateArgs {
    pub const fn password_options(&self) -> PasswordOptions {
        PasswordOptions {
            length: self.length,
            numbers: self.numbers && !self.no_numbers,
            lowercase_letters: self.lowercase_letters && !self.no_lowercase_letters,
            uppercase_letters: self.uppercase_letters && !self.no_uppercase_letters,
            symbols: self.symbols,
            spaces: self.spaces,
            exclude_similar_characters: self.exclude_similar_characters
                && !self.no_exclude_similar_characters,
            strict: self.strict && !self.no_strict,
        }
    }
}

#[derive(Args)]
pub struct SecretGrepArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Whether the search string should be used as a regular expression
    #[arg(short, long)]
    pub regex: bool,

    /// Also print matching secret values, not just their keys
    #[arg(short = 'V', long)]
    pub show_values: bool,

    /// The string to search in all secrets
    pub search_string: String,
}

#[derive(Args)]
pub struct SecretListArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Toggle to display secrets as a tree
    #[arg(short, long)]
    pub tree: bool,
}

#[derive(Args)]
pub struct SecretMoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Move the secret into this store instead of the selected one
    #[arg(long, add = completer::store_name(), value_parser = parser::store_name)]
    pub to_store: Option<String>,

    /// Overwrite an existing secrets without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The current path of the secret
    pub current_path: String,

    /// The new path of the secret
    pub new_path: String,
}

#[derive(Args)]
pub struct SecretRemoveArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Delete an existing secrets without prompting
    #[arg(short, long)]
    pub force: bool,

    /// The path of the secret within the selected store
    pub secret_path: String,
}

#[derive(Args)]
pub struct SecretShowArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Toggle to display secrets as QR code
    #[arg(short = 'o', long, conflicts_with = "clip")]
    pub qrcode: bool,

    /// Copy secret to clipboard
    #[arg(short, long, conflicts_with = "qrcode")]
    pub clip: bool,

    /// Show only the specified line (1-indexed). A negative value counts
    /// from the end: -1 is the last line, -2 the second-to-last.
    #[arg(short, long, conflicts_with = "skip_lines", value_parser = parser::nonzero_isize)]
    pub line: Option<isize>,

    /// Show everything except the first N lines. Useful with the convention
    /// that the password lives on the first line: `--skip-lines 1` returns
    /// just the metadata.
    #[arg(long, value_parser = parser::positive_u64, conflicts_with = "field")]
    pub skip_lines: Option<u64>,

    /// Show only the value of the `KEY: value` field named KEY, without
    /// surrounding whitespace. The key compares exactly; when it repeats,
    /// the last field wins.
    #[arg(short, long, value_name = "KEY", conflicts_with = "line")]
    pub field: Option<String>,

    /// The path of the secret within the selected store
    pub secret_path: String,
}

#[derive(Subcommand)]
pub enum StoreCommands {
    /// Trust a store that changed in ways this device did not make, or whose
    /// recipients this device has not confirmed yet
    Ack(StoreAckArgs),

    /// Adds a new store
    Add(StoreAddArgs),

    /// Decrypt a store and print its content
    Decrypt(StoreDecryptArgs),

    /// Executes a command inside the directory of a store
    Exec(StoreExecArgs),

    /// List all available stores
    List(StoreListArgs),

    /// Merge two stores
    Merge(StoreMergeArgs),

    /// Remove an existing store
    Remove(StoreRemoveArgs),

    /// Mark a store as default
    SetDefault(StoreSetDefaultArgs),

    /// Create a store on a server and register it
    CreateRemote(StoreCreateRemoteArgs),

    /// Register a store that exists on a server
    AddRemote(StoreAddRemoteArgs),

    /// Delete a remote store on its server for every device, and remove
    /// its registration
    DeleteRemote(StoreDeleteRemoteArgs),

    /// Grant a user or team a role on a remote store
    Grant(StoreGrantArgs),

    /// Rewrite every entry of a remote store under its current keys
    Rekey(StoreSelectionArgs),

    /// Rotate a remote store's keys, rewrite its entries and delete every
    /// wrapping of its keys that a classic key opens
    Purge(StoreSelectionArgs),

    /// List what a user who lost access could still know
    Rotation(StoreRotationArgs),

    /// Copy a file store to a server and register the copy in its place
    Migrate(StoreMigrateArgs),
}

#[derive(Args)]
pub struct StoreCreateRemoteArgs {
    /// The store's label, encrypted on the server
    pub label: String,

    /// The local name of the store. Defaults to the label
    #[arg(short, long)]
    pub name: Option<String>,

    /// Whether the new store should be the default store
    #[arg(short, long)]
    pub default: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Args)]
pub struct StoreAddRemoteArgs {
    /// The store's identifier, as `pasejo org stores` lists it
    pub store: String,

    /// The local name of the store
    #[arg(short, long)]
    pub name: String,

    /// Whether the store should be the default store
    #[arg(short, long)]
    pub default: bool,

    #[command(flatten)]
    pub org_selection: OrgSelectionArgs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum StoreRoleArg {
    Reader,
    Writer,
    Admin,
    None,
}

#[derive(Args)]
pub struct StoreGrantArgs {
    /// A member's email address, `machine:NAME` for a machine, or a
    /// team's name
    pub principal: String,

    /// The role; `none` takes the grant away
    pub role: StoreRoleArg,

    /// The day the grant ends, as YYYY-MM-DD in UTC
    #[arg(long, value_parser = parser::utc_date)]
    pub expires: Option<u64>,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct StoreDeleteRemoteArgs {
    /// Delete without asking for confirmation
    #[arg(short, long)]
    pub force: bool,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct StoreRotationArgs {
    /// The email address of the user who lost access
    pub user: String,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct StoreMigrateArgs {
    /// The organization receiving the store
    #[arg(long)]
    pub to_remote: String,

    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,
}

#[derive(Args)]
pub struct StoreAddArgs {
    /// The path on your local system for the new store
    #[arg(short, long, value_hint = DirPath)]
    pub path: PathBuf,

    /// The name for the new store
    #[arg(short, long)]
    pub name: String,

    /// Whether the new store should be the default store
    #[arg(short, long)]
    pub default: bool,
}

#[derive(Args)]
pub struct StoreRemoveArgs {
    /// Optional name of store to use. Defaults to the default store or the
    /// first one defined in the local user configuration
    #[arg(add = completer::store_name(), value_parser = parser::store_name)]
    pub store: Option<String>,

    /// Whether the store should be removed from the local file system
    #[arg(short, long)]
    pub remove_data: bool,
}

#[derive(Args)]
pub struct StoreSetDefaultArgs {
    /// The name of the store to use as default
    #[arg(value_parser = parser::store_name)]
    pub name: String,
}

#[derive(Args)]
pub struct StoreExecArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The command to execute inside the store
    #[arg(num_args=0..)]
    pub command: Vec<String>,
}

#[derive(Args)]
pub struct StoreDecryptArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Overwrite the path to the store
    #[arg(long, value_hint = FilePath)]
    pub store_path: Option<PathBuf>,

    /// Acknowledge that every secret will be printed in plaintext to stdout
    #[arg(long)]
    pub yes_i_know: bool,
}

#[derive(Args)]
pub struct StoreAckArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// Trust the store as shown without asking
    #[arg(long)]
    pub yes: bool,
}

#[derive(Args)]
pub struct StoreMergeArgs {
    #[command(flatten)]
    pub store_selection: StoreSelectionArgs,

    /// The path to the common ancestor of the two stores
    #[arg(long, value_hint = FilePath)]
    pub common_ancestor: PathBuf,

    /// The path to current version of the store
    #[arg(long, value_hint = FilePath)]
    pub current_version: PathBuf,

    /// The path to the other version of the store
    #[arg(long, value_hint = FilePath)]
    pub other_version: PathBuf,
}

#[derive(Args)]
pub struct StoreListArgs {}

#[derive(Args)]
pub struct StoreSelectionArgs {
    /// Optional name of store to use. Defaults to the default store or the
    /// first one defined in the local user configuration
    #[arg(short, long, add = completer::store_name(), value_parser = parser::store_name)]
    pub store: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cli() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    fn parse_generate(flags: &[&str]) -> SecretGenerateArgs {
        let command_line = ["pasejo", "secret", "generate", "name"]
            .iter()
            .chain(flags)
            .copied();
        let Commands::Secret {
            command: SecretCommands::Generate(args),
        } = Cli::try_parse_from(command_line).unwrap().command
        else {
            panic!("expected `secret generate`");
        };
        args
    }

    #[test]
    fn generate_without_flags_uses_the_shared_defaults() {
        assert_eq!(
            parse_generate(&[]).password_options(),
            PasswordOptions::DEFAULT
        );
    }

    #[test]
    fn generate_negation_flags_disable_their_option() {
        let options = parse_generate(&[
            "--no-numbers",
            "--no-lowercase-letters",
            "--no-uppercase-letters",
            "--no-exclude-similar-characters",
            "--no-strict",
        ])
        .password_options();
        assert!(!options.numbers);
        assert!(!options.lowercase_letters);
        assert!(!options.uppercase_letters);
        assert!(!options.exclude_similar_characters);
        assert!(!options.strict);
    }

    #[test]
    fn generate_last_of_positive_and_negation_flag_wins() {
        let options = parse_generate(&["--no-numbers", "--numbers", "--strict", "--no-strict"])
            .password_options();
        assert!(options.numbers);
        assert!(!options.strict);

        let options =
            parse_generate(&["-n", "--no-numbers", "--no-strict", "-t"]).password_options();
        assert!(!options.numbers);
        assert!(options.strict);
    }

    #[test]
    fn generate_flags_set_length_symbols_and_spaces() {
        let options =
            parse_generate(&["--length", "12", "--symbols", "--spaces"]).password_options();
        assert_eq!(options.length, 12);
        assert!(options.symbols);
        assert!(options.spaces);
    }

    #[test]
    fn generate_copies_to_the_clipboard_only_with_clip() {
        assert!(!parse_generate(&[]).clip);
        assert!(parse_generate(&["--clip"]).clip);
        assert!(parse_generate(&["-c", "--inplace"]).clip);
    }
}
