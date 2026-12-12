-- SPDX-License-Identifier: AGPL-3.0-only
-- scrim state schema 5. The sets of repository config files `scrim run`
-- sessions named at mint, so a restarted daemon hides their files and
-- redacts their stores' values for every session. files is a JSON array of
-- absolute paths; no content and no value is stored. Times are UTC Unix
-- nanoseconds.

CREATE TABLE session_configs (
  key     TEXT    PRIMARY KEY,
  files   TEXT    NOT NULL,
  seen_at INTEGER NOT NULL
);
