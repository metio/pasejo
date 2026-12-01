// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use pasejo_store::merge::{Conflict, ConflictReason, EntryKind};

use crate::cli::i18n;

/// The kinds in the order `store merge` reports them, each with the name
/// its messages use.
const KINDS: [(EntryKind, &str); 4] = [
    (EntryKind::Recipient, "recipient"),
    (EntryKind::Secret, "secret"),
    (EntryKind::OneTimePassword, "one-time password"),
    (EntryKind::Passkey, "passkey"),
];

/// Logs one localized line per conflict and returns the error naming every
/// kind of entry that conflicts, one kind per line.
pub fn conflict_error(conflicts: &[Conflict]) -> anyhow::Error {
    for conflict in conflicts {
        log_conflict(conflict);
    }
    let lines: Vec<String> = KINDS
        .iter()
        .filter(|(kind, _)| conflicts.iter().any(|conflict| conflict.kind == *kind))
        .map(|(kind, value_type)| match kind {
            EntryKind::Recipient => i18n::error_merge_conflict_recipients(),
            EntryKind::Secret | EntryKind::OneTimePassword | EntryKind::Passkey => {
                i18n::error_merge_conflict(value_type)
            }
        })
        .collect();
    anyhow::anyhow!(lines.join("\n       "))
}

fn log_conflict(conflict: &Conflict) {
    let value_type = KINDS
        .iter()
        .find(|(kind, _)| *kind == conflict.kind)
        .map_or("", |(_, value_type)| value_type);
    match &conflict.reason {
        ConflictReason::ModifiedOnBothSides | ConflictReason::AddedOnBothSides => {
            i18n::merge_conflict_values(value_type, &conflict.name);
        }
        ConflictReason::RemovedAndModified { .. } => {
            i18n::merge_conflict_removed_and_modified(value_type, &conflict.name);
        }
        ConflictReason::RecipientNamesDiffer {
            current_name,
            other_name,
        } => i18n::merge_conflict_recipient_names(&conflict.name, current_name, other_name),
        ConflictReason::RecipientRemovedAndRenamed { new_name, .. } => {
            i18n::merge_conflict_recipient_removed_and_renamed(&conflict.name, new_name);
        }
    }
}

#[cfg(test)]
mod tests {
    use pasejo_store::merge::Side;

    use super::*;

    fn conflict(kind: EntryKind, reason: ConflictReason) -> Conflict {
        Conflict {
            kind,
            name: String::from("entry"),
            reason,
        }
    }

    #[test]
    fn error_names_each_conflicting_kind_once_in_report_order() {
        i18n::init_for_tests();
        let error = conflict_error(&[
            conflict(EntryKind::OneTimePassword, ConflictReason::AddedOnBothSides),
            conflict(EntryKind::Secret, ConflictReason::ModifiedOnBothSides),
            conflict(
                EntryKind::Secret,
                ConflictReason::RemovedAndModified {
                    removed_in: Side::Other,
                },
            ),
            conflict(
                EntryKind::Recipient,
                ConflictReason::RecipientRemovedAndRenamed {
                    removed_in: Side::Current,
                    new_name: String::from("phone"),
                },
            ),
        ]);
        assert_eq!(
            error.to_string(),
            [
                i18n::error_merge_conflict_recipients(),
                i18n::error_merge_conflict("secret"),
                i18n::error_merge_conflict("one-time password"),
            ]
            .join("\n       ")
        );
    }

    #[test]
    fn error_leaves_out_kinds_without_conflicts() {
        i18n::init_for_tests();
        let error = conflict_error(&[conflict(
            EntryKind::Secret,
            ConflictReason::ModifiedOnBothSides,
        )]);
        assert_eq!(error.to_string(), i18n::error_merge_conflict("secret"));
    }
}
