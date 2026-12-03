-- SPDX-License-Identifier: AGPL-3.0-only
-- scrim state schema 4. The chained upstream a `scrim run` session chose when
-- it was minted (scrim run --chain or --no-chain): empty for the configured
-- chain, `none` for no chain, else the URL. Additive: existing rows take the
-- configured chain.

ALTER TABLE sessions ADD COLUMN chain TEXT NOT NULL DEFAULT '';
