## Why

The refresher starts a store's watches after the first load, and starts a watch again after it
fails. A secret added or rotated between the load and the moment a watch is on is in no event, so it
reached the redaction set only at the next full refresh (five minutes by default). CI caught it as
`TestWatchedChangeIsPublished` timing out.

## What Changes

- Each time a watch begins, the refresher reads the store once more, so a change made before the
  watch is loaded within a refresh instead of a refresh interval.

## Impact

- `internal/stores/refresh/refresh.go`, a regression test in `refresh_test.go`.
