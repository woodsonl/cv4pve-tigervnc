# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.8.1] - 2026-12-09

### Added
- `build.sh`, `install.sh`, and `release.sh`: build the wrapped bundle from the pinned upstream binary (or a local override binary), install it with a verified swap, and publish it as a GitHub release. See the README section "Building, installing, and releasing the bundle".

The wrapped application is still upstream cv4pve-vdi 1.8.1 in this release. Its macOS name shows as "Avalonia Application" until an upstream release carrying the name fix is wrapped here by `sync_upstream.py`.
