# Contributing to the P0 CLI

Thank you for your interest in contributing to the P0 CLI!

## CLA

All contributors must first sign P0's contributor license agreement. This ensures
that your contribution is properly licensed under the CLI's open-source license
agreement.

Send an email to support@p0.dev, or submit a PR via a GitHub user with a valid email
address, and we'll hook you up.

## Guidelines

Since this project is a user-consumable command-line interface, we ask that contributions
follow certain guidelines, in order to ensure usability of the CLI:

- All console text not meant to be consumed by a machine should be emmitted via `console.error`
  - Text that will be consumed by a machine, or either a machine or a human, should be emmitted
    via `console.log`
- Client-usage errors (that is, errors that provide feedback to the user of expected CLI misuse)
  should be emmitted using `throw <message>`; this prevents a stack trace from being shown

## Single-Artifact Binary

Standalone releases use the Node.js 24 version pinned in `.nvmrc`. Generate the SEA blob
with the same Node.js binary that will run it. The npm CLI still supports Node.js 22.

On Debian, run `nvm install`, `yarn install --frozen-lockfile`, `yarn build:debian`,
then `./debian/build-debian.sh`. Check the result with `./build/sea/p0 --version`.

For Windows and macOS, see [the standalone workflow](.github/workflows/build-standalone.yml).
The macOS release builds Node.js from source against the shared OpenSSL 3.1.2 libraries
and FIPS provider. It does not use the OpenSSL bundled with stock Node.js 24.
