# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/), versions follow [SemVer](https://semver.org/).

## Unreleased

### Added
- `invite_no_common_codec`: an INVITE whose SDP offers only G.722 to an endpoint that allows alaw and ulaw must get
  `488` and never reach the dialplan. New mutant `allows-any-codec` (endpoint 101 also allows G.722) must be caught by it.
- `--list --json`: the checks as a JSON array (`name`, `group`, `title`, `needs_raw`), for tools. `--json` without
  `--list` is refused.
- `docs/design-notes.md`: why the suite is built the way it is, how it was checked, and the questions this design
  usually draws.
- `ROADMAP.md`: the next small steps, in order.

## Before this file

There were no releases. The suite has 22 checks and ten mutants, and runs on Asterisk 18 and 20.
