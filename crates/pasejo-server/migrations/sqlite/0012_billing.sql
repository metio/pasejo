-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

ALTER TABLE plans ADD COLUMN seats BIGINT;

CREATE TABLE subscriptions (
    provider TEXT NOT NULL,
    id TEXT NOT NULL,
    customer TEXT NOT NULL,
    account TEXT,
    org TEXT,
    status TEXT NOT NULL,
    plan TEXT NOT NULL,
    seats BIGINT,
    occurred_at BIGINT NOT NULL,
    event TEXT NOT NULL,
    PRIMARY KEY (provider, id)
);
CREATE INDEX subscriptions_account ON subscriptions (account);
CREATE INDEX subscriptions_org ON subscriptions (org);
