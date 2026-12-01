-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- Signed tree heads over the heads of every audit chain. Existing chains
-- keep their events and checkpoints: the server chain stays the operator's
-- chain with its history, and the first tree head, signed at the next
-- maintenance run, covers every chain as it stands.
CREATE TABLE audit_trees (
    seq BIGINT PRIMARY KEY,
    payload BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    time BIGINT NOT NULL
);

-- The leaves of the latest two tree heads, in tree order. The one before
-- the latest stays so a reader that read the latest tree head just before
-- the next one was signed still finds its leaves.
CREATE TABLE audit_tree_leaves (
    tree BIGINT NOT NULL,
    position BIGINT NOT NULL,
    chain TEXT NOT NULL,
    seq BIGINT NOT NULL,
    hash BYTEA NOT NULL,
    PRIMARY KEY (tree, position)
);
