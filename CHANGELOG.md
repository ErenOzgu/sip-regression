# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/), versions follow [SemVer](https://semver.org/).

## Unreleased

### Added
- `register_over_tcp`: a phone registers and unregisters over TCP (SIPp `-t t1`) on the same loopback address and
  port as UDP, and the trace must show the REGISTER really went over TCP. The test PBX gets a `[transport-tcp]`
  section; `listens_only_where_expected` now expects exactly `udp` and `tcp` on `127.0.0.1`. New mutants
  `no-tcp-transport` (caught by `register_over_tcp`) and `tcp-on-all-interfaces` (caught by the listener check).
- A unit test that applies every mutant edit to the templates, so a reworded template breaks the unit tests and not
  only the mutants job.
- `invite_no_common_codec`: an INVITE whose SDP offers only G.722 to an endpoint that allows alaw and ulaw must get
  `488` and never reach the dialplan. New mutant `allows-any-codec` (endpoint 101 also allows G.722) must be caught by it.
- `register_replaces_contact`: a second REGISTER from the same endpoint at another address leaves exactly one contact
  (the newer one), as `max_contacts = 1` with `remove_existing = yes` promises. New mutant `contacts-pile-up`
  (`max_contacts = 5`, `remove_existing = no`) must be caught by it.
- `--list --json`: the checks as a JSON array (`name`, `group`, `title`, `needs_raw`), for tools. `--json` without
  `--list` is refused.
- `docs/design-notes.md`: why the suite is built the way it is, how it was checked, and the questions this design
  usually draws.
- `ROADMAP.md`: the next small steps, in order.

### Fixed
- README: the mutant table now lists `allows-any-codec`, and the check and mutant counts are 24 and twelve.

## Before this file

There were no releases. The suite has 22 checks and ten mutants, and runs on Asterisk 18 and 20.
