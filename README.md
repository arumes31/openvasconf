<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
    <img src=".github/assets/banner-light.svg" width="100%" alt="openvasconf: A control plane for authorized, recurring Greenbone assessments.">
  </picture>
</p>

<p align="center"><strong>A control plane for authorized, recurring Greenbone assessments.</strong></p>

# openvasconf

openvasconf is a single-admin control plane for planning and recording
recurring, authorized Greenbone assessments. It tracks desired state in a
local database and connects to an existing Greenbone service through GMP.

> [!IMPORTANT]
> Use only explicitly authorized scope. The Greenbone Community Container
> setup linked below is for test and familiarization, not production
> deployment.

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img src=".github/assets/features-light.svg" width="100%" alt="Scope planning, Target previews, Scheduling, Reconciliation, Report snapshots, Audit history">
</picture>


- Review a scope plan before changing the scanner's configuration.
- Reconcile known state with Greenbone and inspect the resulting audit history.
- Retain report snapshots and export them for defensive asset management.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img src=".github/assets/how-it-works-light.svg" width="100%" alt="Review the desired scope; Reconcile via GMP; Record reports">
</picture>


The UI, local state store and Greenbone deployment are separate components.
The app UI should stay on a trusted network; the Compose integration shares
a GMP Unix socket rather than exposing the scanner database.

## Quick start with Greenbone

Use the [quick-start guide](docs/operations-guide.md#quick-start-with-greenbone)
to review requirements and prepare distinct credentials before starting the
test stack. The repository ships a [complete Compose stack](deploy/greenbone-compose.yaml)
for that supported integration; starting the app image alone is not equivalent.

| Path | What it is for |
| --- | --- |
| [Published image](https://github.com/arumes31/openvasconf/pkgs/container/openvasconf) | `ghcr.io/arumes31/openvasconf:latest` serves Linux amd64/arm64; pin a verified digest for a repeatable deployment. |
| [Bundled stack](deploy/greenbone-compose.yaml) | Use the documented Greenbone test integration and separate credential files. |
| [Local development](docs/operations-guide.md#development) | Build and test a source change without changing an existing deployment. |

## Documentation

- [Architecture and prerequisites](docs/operations-guide.md#architecture)
- [First-run configuration](docs/operations-guide.md#first-run-configuration)
- [Configuration reference](docs/operations-guide.md#configuration-reference)
- [Operations, backup and recovery](docs/operations-guide.md#backup-restore-and-upgrades)
- [Troubleshooting](docs/operations-guide.md#troubleshooting)
- [Security and limitations](docs/operations-guide.md#security)
- [Builds and provenance](docs/operations-guide.md#github-automation-and-releases)

## Contributing

See [the development guide](docs/operations-guide.md#development).

## License

This repository does not currently have a `LICENSE` file. Do not assume
permission to redistribute or reuse the code without an explicit license.
