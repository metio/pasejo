-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The D1 directory: which organizations exist, which organizations an
-- account is enrolling in, and server-wide settings. `wrangler d1
-- migrations apply` runs this file; the Worker runs no DDL on D1.

CREATE TABLE orgs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created INTEGER NOT NULL
);

CREATE TABLE enrolling (
    user_id TEXT NOT NULL,
    org TEXT NOT NULL,
    PRIMARY KEY (user_id, org)
);

CREATE TABLE settings (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
