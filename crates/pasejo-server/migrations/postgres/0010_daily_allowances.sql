-- SPDX-FileCopyrightText: The pasejo Authors
-- SPDX-License-Identifier: AGPL-3.0-or-later

CREATE TABLE daily_allowances (
    org TEXT NOT NULL,
    day BIGINT NOT NULL,
    used BIGINT NOT NULL,
    PRIMARY KEY (org, day)
);
