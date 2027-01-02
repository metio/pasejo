// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The Rust core of the pasejo apps.
//!
//! Every check the CLI makes on what a server returns runs here as the same
//! code, through `pasejo-client`. The apps hold the device keys in their
//! platform's key store and implement [`EcdsaSigner`] (the P-384 half of the
//! composite [`DeviceSigner`]) and [`KeyEncapsulation`] (or
//! [`KeyAgreement`] for its X25519 half) over them;
//! they keep the [`Device`] state encrypted at rest and contain no
//! protocol logic.

#![forbid(unsafe_code)]

mod admin;
mod archive;
mod attestation;
mod audit;
mod authenticator;
mod device;
mod error;
mod files;
mod fill;
mod founding;
mod generator;
mod google;
mod integrations;
mod invitations;
mod keys;
mod links;
mod offline;
mod otp;
mod pending;
mod policy;
mod recovery;
mod reviews;
mod transfer;
mod xwing;

pub use admin::{
    ActionFailure, ActionOutcome, ActionResult, ActionSkip, AdminRefusal, ChangeOutcome,
    DeviceApproval, DeviceView, GrantHolder, GrantView, LeftOutDevice, MemberView, OrgAdminView,
    OrgChange, OrgRole, OrgSettings, PendingAction, PendingDevice, PolicyAssignment, ProposalView,
    RoleChoice, SettingsChange, SettingsNotice, StoreGrants, StoreRoleChoice, StoreRoleKind,
    TeamView, UnwrappedReason, WorkloadNotice, WorkloadView,
};
pub use archive::{ArchiveExport, ArchiveSink};
pub use attestation::{AttestationReport, attestation_report};
pub use audit::{AuditEventView, AuditPageView, AuditVerification, OfflineReadPeriod};
pub use device::{
    Device, Enrollment, EntryKind, ExposedEntry, OrgInfo, OrgStatus, PasskeyClient, PasskeySignUp,
    PasskeySignUpStart, PendingPasskeySignUp, PurgeResult, RotationView, ServerInfo, ServerStatus,
    StoreView, VerifiedOrg,
};
pub use error::{
    AuditFailure, AuditRefusal, EmergencyRefusal, ExportRefusal, FileRefusal, ImportRefusal,
    InvalidReason, MobileError, PasskeyRefusal, PasswordRefusal, PlanRefusal, RecoveryRefusal,
    TransferRefusal, WriteRefusal,
};
pub use files::{
    FileConflict, FilePasskey, FileRecipient, FileStores, PasskeyCaller, PasskeyOffer, SaveOutcome,
};
pub use fill::{
    AppRequest, DomainVerifier, FillCredential, FillMatch, FillRequest, QueryResult,
    autofill_secret, package_domains,
};
pub use founding::{Founding, FoundingRefusal, FoundingRequestState, max_founding_note};
pub use generator::{PasswordOptions, generate_password, password_defaults};
pub use google::{
    CsvExport, CsvImportOutcome, CsvImportPreview, LeftOutEntry, LeftOutReason, RenamedEntry,
};
pub use integrations::{ScimToken, ScimTokenView, WebhookSet, WebhookView};
pub use invitations::{InvitationState, InvitationToken, InvitationView, UserName};
pub use keys::{
    AgreementIdentity, DecryptionIdentity, DeviceSigner, EcdsaSigner, KeyAgreement,
    generate_ecdsa_scalar, generate_secret, recipient, software_agreement, software_ecdsa_signer,
};
pub use links::{verify_app_domain, verify_statements_at};
pub use otp::TotpCode;
pub use pending::{ApprovalLink, parse_approval_link};
pub use policy::{
    DeviceTier, PolicyDenial, PolicyEntry, PolicyReason, PolicySource, PolicyValue, PolicyView,
};
pub use recovery::RecoveredStore;
pub use reviews::{ReviewDecision, ReviewItemView, ReviewView};
pub use transfer::{
    PendingMove, StoreReader, StoreRef, TransferEntry, TransferMode, TransferOutcome,
    TransferReaders, TransferRequest,
};
pub use xwing::{
    KeyEncapsulation, XWingIdentity, generate_mlkem_seed, pq_recipient, software_xwing,
    split_xwing, xwing_attestation_challenge,
};

uniffi::setup_scaffolding!();
