-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The accounts the operator let found organizations, and since when.

CREATE TABLE founding_grants (
    user_id TEXT PRIMARY KEY,
    granted INTEGER NOT NULL
);
