-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

-- When a session last made a request, and the sign-in route that created
-- it. Sessions stored without them keep NULL.
ALTER TABLE sessions ADD COLUMN last_used BIGINT;
ALTER TABLE sessions ADD COLUMN source TEXT;
