// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org recover`: decrypting every remote store with the
//! organization's offline recovery identity and writing each one as a file
//! store encrypted to the recovery recipient.

use std::fs;

use anyhow::Result;
use pasejo_client::store::recover as recover_store;
use pasejo_protocol::policy::{Action, ClientFacts};
use pasejo_store::recovery_store;

use crate::cli::i18n;
use crate::commands::org::OrgContext;
use crate::models::cli::OrgRecoverArgs;
use crate::models::configuration::{Configuration, encrypt_store_to_path};
use crate::remote::errors::Localize;
use crate::remote::policy;

pub fn recover(configuration: &Configuration, args: &OrgRecoverArgs) -> Result<()> {
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let (effective, administrator) = context.administration()?;
    let facts = ClientFacts {
        protection: policy::device_protection(configuration),
        ..administrator
    };
    policy::allow(&effective, &facts, &context.org.name, Action::Export)?;
    let Some(recipient) = context.log.state().recovery.clone() else {
        anyhow::bail!(i18n::error_remote_no_recovery_recipient(&context.org.name));
    };
    let identities = configuration.read_identity_files(vec![args.identity.clone()])?;
    let export = context
        .remote
        .client
        .recovery_export(context.id())
        .localized()?;
    let output = args.output.display().to_string();
    fs::create_dir_all(&args.output)
        .map_err(|_| anyhow::anyhow!(i18n::error_failed_to_create_directory(&output)))?;
    for exported in &export.stores {
        let recovered = recover_store(&context.log, exported, &identities).localized()?;
        let values = recovered
            .values
            .iter()
            .map(|((_, name), value)| (name.as_str(), value));
        let store = recovery_store(&recipient, &recovered.settings, values)
            .map_err(|error| anyhow::anyhow!(i18n::error_remote_wrong_object_kind(&error.name)))?;
        let path = args.output.join(format!("{}.age", recovered.store));
        encrypt_store_to_path(&store, &path)?;
        i18n::remote_store_recovered(
            &recovered.label,
            &path.display().to_string(),
            &recovered.values.len().to_string(),
        );
    }
    Ok(())
}
