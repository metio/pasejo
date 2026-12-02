-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE founding_grants (
    user_id TEXT PRIMARY KEY,
    granted BIGINT NOT NULL
);
