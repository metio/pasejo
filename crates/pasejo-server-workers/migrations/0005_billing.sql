-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Subscriptions bought from payment providers, as the newest event folded
-- into each left them (record holds the subscription as JSON), and when
-- the daily reconciliation last asked the provider about each.

CREATE TABLE subscriptions (
    provider TEXT NOT NULL,
    id TEXT NOT NULL,
    account TEXT,
    org TEXT,
    occurred_at INTEGER NOT NULL,
    event TEXT NOT NULL,
    record TEXT NOT NULL,
    checked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (provider, id)
);

CREATE INDEX subscriptions_account ON subscriptions (account);

CREATE INDEX subscriptions_checked ON subscriptions (checked);

-- The plan record each organization's subscription gives it, as JSON; the
-- organization's object holds a copy it enforces.

CREATE TABLE org_plans (
    org TEXT PRIMARY KEY,
    record TEXT NOT NULL,
    updated INTEGER NOT NULL
);
