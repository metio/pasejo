-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE org_webhooks (
    org TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    sealed_secret BYTEA NOT NULL,
    created BIGINT NOT NULL,
    rotated BIGINT NOT NULL
);
