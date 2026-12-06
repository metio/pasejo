-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Accounts' requests to found organizations, one per account, with the
-- operator's decision once taken. decision is NULL while a request waits,
-- else 'granted' or 'declined'.

CREATE TABLE founding_requests (
    user_id TEXT PRIMARY KEY,
    note TEXT,
    requested INTEGER NOT NULL,
    decision TEXT,
    decided INTEGER
);
