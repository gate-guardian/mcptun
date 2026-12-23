# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/gate-guardian/mcptun/releases/tag/v0.1.0) - 2026-12-23

### Added

- add host-selected execution modes and trusted checkout environments
- run at real checkout paths with scoped HOME and reviewed explicit mounts
- review HTTPS destinations in the dashboard and unify logs behind read_files and search
- extract mcptun-runtime, adopt wire v4, and expand file tool capabilities
- rebuild on protocol v2 with typed registry, sandbox detection, and job persistence
- initial mcptun remote MCP gateway MVP

### Other

- link packages to the GitHub repository
- add release-plz pipeline and crates.io package metadata
- note Linux and Bubblewrap requirements and license for 0.1.0
- tighten tooling, tests, and docs for the 0.1.0 release
- consolidate nine-crate architecture and publish ten typed tools
