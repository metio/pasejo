-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Signing keys and checkpoint signatures are composite ML-DSA-87 and P-384
-- values held whole in sessions.signing_key, enrollments.signing_key and
-- checkpoints.signature, so the columns for a separate ML-DSA half go.
ALTER TABLE sessions DROP COLUMN ml_dsa_key;
ALTER TABLE enrollments DROP COLUMN ml_dsa_key;
ALTER TABLE checkpoints DROP COLUMN ml_dsa_signature;
