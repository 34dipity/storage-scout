---
date: 2026-12-25
status: proposed
---

# Confirm releases by write counts on macOS

## Context

A [checkout release](release-checkouts-with-live-witnesses.md) ends at the first write, even when a second write restores the bytes.
On macOS, file events can arrive late, out of order, or never, and a flush doesn't wait for them.

## Decision

Hash the [write count](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/man/man2/getattrlist.2) that the Apple File System keeps for each file and directory into the release fingerprint.
Let a file event only trigger a new reading of the checkout.
Refuse a checkout while a shared memory mapping can change one of its files, because the count is then invalid.
Tag the record anew, so a process of an earlier version confirms nothing.

## Alternatives

The event of a marker file can overtake the event of an earlier write.
Change times depend on a clock, and this project accepts no clock as evidence.

## Consequences

A check covers each write that finished before the check.
New times or extended attributes alone no longer end a release on macOS.
Linux keeps its event barrier, and Windows still refuses a release.

## Confirmation

Tests cover a restored write, a removed file, a new file mode, a mapped file, and a late event.
