-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Whether the account refuses sign-ins with its classic passkeys.
ALTER TABLE users ADD COLUMN refuse_classic BIGINT NOT NULL DEFAULT 0;
