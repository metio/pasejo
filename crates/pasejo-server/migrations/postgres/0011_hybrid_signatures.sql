-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The ML-DSA-65 halves of hybrid keys and signatures, base64url: the key of
-- a session claimed by a hybrid device, the key of an enrolling hybrid
-- device, and the server's half of a hybrid checkpoint signature.
ALTER TABLE sessions ADD COLUMN ml_dsa_key TEXT;
ALTER TABLE enrollments ADD COLUMN ml_dsa_key TEXT;
ALTER TABLE checkpoints ADD COLUMN ml_dsa_signature TEXT;
