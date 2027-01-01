-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- The binding in an organization's log that started a session: the
-- organization the session is confined to, the SPIFFE ID, and the sequence
-- number of the entry that made the binding. Other sessions have none.
ALTER TABLE sessions ADD COLUMN org TEXT;
ALTER TABLE sessions ADD COLUMN spiffe_id TEXT;
ALTER TABLE sessions ADD COLUMN bound_seq BIGINT;
