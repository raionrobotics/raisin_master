# RAISIN: Raion System Installer

RAISIN is a Python-based build-system wrapper designed to simplify dependency management and project compilation for CMake-based projects at Raion Robotics. It automates the process of fetching dependencies, configuring the build environment, and compiling the source code.

---

## License and Disclaimer

This software is proprietary and is licensed under the terms detailed in the `LICENSE` file. **Its use is exclusively permitted for products and projects developed by or for Raion Robotics Inc.**

---

## Prerequisites

Before you begin, ensure your system meets the following requirements.

### Supported Operating Systems
* **Windows**: 10 / 11
* **Linux**: Ubuntu 22.04 / 24.04 (x86_64, ARM64)

### Dependencies

#### For Windows
You will need to manually install the following software. Please ensure that the executables for **Git**, **Git CLI**, and **Ninja** are available in your system's `Path` environment variable.

* [Python](https://www.python.org/downloads/) (version 3.8 or newer)
* [Git](https://git-scm.com/download/win)
* [Git CLI](https://github.com/cli/cli/releases)
* [Ninja](https://github.com/ninja-build/ninja/releases)
* [Visual Studio 2022](https://visualstudio.microsoft.com/vs/) (with the "Desktop development with C++" workload)

Once the above dependencies are installed, complete the following steps in your terminal:

**Initialize Git Submodules:** This project uses `vcpkg` as a git submodule for C++ package management.
    ```bash
    git submodule update --init
    ```

---

## Getting Started

Follow these steps to configure and build your project.

### 1. Install RAISIN CLI and System Dependencies

Run the install command to set up the RAISIN command-line tool. This:
- Creates a Python virtual environment
- Installs the build tools declared in `deps/apt.build*.txt` that are missing (Ubuntu only)
- Installs the Python packages pinned in `requirements.txt` (pre-commit, documentation tools) into the virtual environment. To change them, edit `requirements.in`
- Enables the raisin_master commit hook (links `.git/hooks/pre-commit` to `.githooks/pre-commit` when no pre-commit hook is there; a hook already there is left as it is, and `--install` prints the line that runs the raisin_master hook from it), which regenerates `requirements.txt` when a commit changes `requirements.in`. It finds pre-commit at every commit; where pre-commit is missing it warns and lets the commit through
- Adds a shell function for auto-activation

```bash
./raisin --install
```

After installation, **restart your terminal** (or run `source ~/.bashrc`) to enable the `raisin` command.

> **Note:** The installer prompts for sudo only when a build tool is missing. To install them separately, run `bash install_system_deps.sh`. On systems other than Ubuntu, install the tools listed in `deps/apt.build.txt` yourself.

### 2. Project Configuration

Create your local configuration file by copying the provided example.
```bash
cp configuration_setting_example.yaml configuration_setting.yaml
```
Next, open **`configuration_setting.yaml`** and edit the following fields:
* **`gh_tokens`**: (Optional) GitHub Personal Access Token for each organization (e.g., `"raionrobotics": "ghp_your_token"`). Used to authenticate git over HTTPS when cloning private repositories.
* **`user_type`**: Set to `"user"` for stable releases or `"devel"` for development builds.
* **`robot.api_key`**: (Optional) Robot API key for robot-authenticated OTA downloads. Prefer `RAISIN_ROBOT_API_KEY` for deployments.
* **`robot.node`**: (Required when using a robot API key) Robot-local node key registered on the OTA server, e.g. `"jetson"` or `"primary"`.
* **`packages_to_ignore`**: (Optional) List of packages to exclude from the build process.
  A name excludes all copies. Use a path relative to `src/`, such as
  `raisin_plugin/raisin_mcap_recorder_plugin`, to exclude only that copy. Select
  one provider when two source directories have the same CMake package name.
  To build the production gimbal alongside the firmware repository, exclude
  `EE200_RT_Gimbal/firmware/GimbalHat/rpi_firmware_sample`. Both define
  `raisin_gimbal_plugin`. Setup checks these targets before cleaning the workspace.
* **`repos_to_ignore`**: (Optional) List of repositories to exclude (uses prebuilt binaries instead).

### 3. OTA Server Configuration

RAISIN downloads packages from the OTA (Over-The-Air) server. The default endpoint is `https://raisin-ota-api.raionrobotics.com/api`.

```bash
# (Optional) Override the default OTA endpoint
export RAISIN_OTA_ENDPOINT="https://your-custom-ota-server.com/api"

# (Optional) Specify SSH key path for authentication
export RAISIN_SSH_KEY="~/.ssh/my_key"

# (Optional) Custom archive name prefix (default: raisin-robot)
export RAISIN_ARCHIVE_NAME="raisin-robot"

# (Optional) Robot-authenticated OTA downloads and snapshot reporting
export RAISIN_ROBOT_API_KEY="rk_..."  # pragma: allowlist secret
export RAISIN_ROBOT_NODE="jetson"
```

#### Local development transport

OTA requires HTTPS with certificate/hostname validation. For a disposable test
server on the same machine only, set `RAISIN_DEV_ALLOW_LOOPBACK_HTTP=1` and use
`http://127.0.0.1:PORT/api` (or literal `[::1]`). `localhost`, LAN/DNS HTTP,
redirects and disabling TLS verification are rejected. HTTP ignores environment
proxies and `.netrc`. Use a separate development identity and credential cache.
The setting is process-scoped and never enables an automatic HTTPS downgrade.

For a NUC/fleet connecting to a development host, use the [reusable TLS ingress](https://github.com/raionrobotics/raisin-package-manager/blob/main/docs/development-transport.md)
and `REQUESTS_CA_BUNDLE=/absolute/path/to/ca.pem`. Keep the generated CA and reuse
its public certificate across sessions. This does not update an installed
`raisin-ota-agent` release pin; it must adopt a subsequent core release.

#### Archive extraction safety

Client downloads and build-machine fetch share ZIP name/permission checks.
Absolute, parent-traversal and ambiguous member names are refused; builder
extraction also refuses pre-existing aliased targets. Executable bits are restored
with a `0755` ceiling. Callers must own a stable extraction prefix and exclude
concurrent writers. See [the safety contract](docs/ota-archive-confinement.md) for
guarantees and limitations; review evidence is linked there separately.

#### SSH Key Authentication

OTA authentication uses SSH key-based challenge-response. The following key types are supported:
- **Ed25519** (`id_ed25519`) - Recommended
- **ECDSA** (`id_ecdsa`) - nistp256, nistp384, nistp521 curves
- **RSA** (`id_rsa`)

If `RAISIN_SSH_KEY` is not set, RAISIN auto-detects existing keys in `~/.ssh/` in the order above.

> **Note:** Ensure your SSH public key is registered with the OTA server before using OTA features.

#### Robot API Key Authentication

A robot registered on the OTA server can be issued an API key (`rk_<uuid>_<secret>`). When both `RAISIN_ROBOT_API_KEY` and `RAISIN_ROBOT_NODE` are set — or `robot.api_key` and `robot.node` in `configuration_setting.yaml` — the install flow additionally:

- downloads package blobs through the robot-authenticated endpoint, so downloads are attributed to this robot and node;
- verifies each download against the server's `X-Content-Hash` and aborts on a mismatch;
- asks the server for this node's **desired state**, honouring an assigned archive target and stopping the install entirely when a halt is in effect;
- reports an installed-software snapshot after the install so the fleet view reflects what the robot is actually running.

An archive name or version passed explicitly (`--archive-version`, `RAISIN_ARCHIVE_NAME`) is treated as a deliberate pin and takes precedence over the server's desired state.

A machine holding **only** an API key can install what it was assigned: the desired-state response carries the package list, so nothing on that path needs a manifest route and none of them are open to a robot credential anyway.

> **Limitation:** that list is the only one such a machine can read. An archive it was *not* assigned cannot be enumerated — every manifest route needs a user token — so an explicit `--archive-name`/`--archive-version` pin still requires one. An assignment that cannot be used (another platform, no target, a credential the server refuses) is reported as a failure naming what was assigned and why, rather than resolved to something else.

The key is read in this order: `RAISIN_ROBOT_API_KEY`, `RAISIN_ROBOT_API_KEY_FILE`, `configuration_setting.yaml`/`secrets.yaml`, then `~/.config/raisin/robot-api-key`. File-backed keys are ignored on POSIX systems unless they are `chmod 600`.

### 4. Add Source Packages

Clone the RAISIN manifest repository into the `src` directory at the root of the workspace, check out the branch you want, and run its setup script.
```bash
git clone https://github.com/raionrobotics/raisin-manifest.git /path/to/raisin_master/src
cd /path/to/raisin_master/src
git checkout <branch-name>
./setup.sh
```

### 5. Install Release Packages

Run the `install` command to download packages from the OTA server.

```bash
# Resolve dependencies of all active local source packages
raisin install

# Install every package in the selected OTA archive and its dependencies
raisin install --all

# Install a specific package and its dependencies
raisin install raisin_network

# Upgrade binaries in this package's dependency closure from the latest tag
raisin install raisin_network --upgrade

# Upgrade every package in the latest archive
raisin install --all --upgrade

# Also resolve dependencies of unrelated local source packages
raisin install raisin_network --include-local

# Install with specific version
raisin install raisin_network==1.1.0

# Install debug version
raisin install raisin_network --type debug

# Install both debug and release (separate invocations)
raisin install raisin_network --type debug
raisin install raisin_network --type release

# Install multiple packages
raisin install package1 package2 package3
```

#### Advanced Install Options

```bash
# Install from a specific archive version (overrides --tag)
raisin install --all --archive-version v2024.01

# Install from the archive tagged with a different name
raisin install --all --tag beta      # opt into a non-stable tag
raisin install --all --tag rollback  # restore a previously-promoted archive

# Fall back to the legacy latest-by-time selection (no tag required)
raisin install --all --tag none

# Install from a specific archive name
raisin install --all --archive-name team-robot

# Install packages at a specific timestamp (time-travel)
raisin install raisin_network --at 2024-01-15
raisin install raisin_network --at 2024-01-15T10:00:00Z

# Combine options
raisin install raisin_network --type debug --archive-name team-robot --archive-version v2024.01
```

> **Local packages:** Active `src/` packages always take precedence, matching `setup`/`build`. Their version mismatches warn and continue resolving dependencies; use `--strict-local-version` to fail instead. Compatible installed binaries are reused and logs identify why OTA lookup was skipped. Without targets, `install` resolves source dependencies; if there are no sources it fails with guidance to use `--all`. Explicit targets and `--all` include unrelated sources only with `--include-local`.
>
> **Upgrades:** `--upgrade` queries the **`latest`** tag unless `--tag` selects another channel. It retains newer installed binaries, checks immutable content hashes before reusing equal versions, and resolves dependencies of retained packages. It fails if constraints require a downgrade; use an explicit install without `--upgrade` to restore a pinned version. `--upgrade` cannot be combined with `--archive-version` or `--at`. `--all` cannot be combined with package targets or `--at`; it uses the selected build type and retains unrelated installed packages.
>
> **Activation:** Downloads and their ZIP-declared dependencies are prepared in `release/versions/`. The `release/install` symlink switches only after successful resolution and validation, preserving the previous package tree on failure. Prior versions follow the existing retention policy.
>
> **Package metadata:** When an archive or timestamp manifest omits the package version, it is read from the ZIP's `release.yaml` before checking version constraints. An equal-version upgrade compares the immutable manifest hash (and `blobHash` when supplied). Identical content is reused across archives, with archive references and snapshot metadata updated only after the full dependency closure succeeds. The downloaded ZIP digest is recorded even when the archive response omits `blobHash`.
>
> **Archive selection:** Use `--archive-name` to override `RAISIN_ARCHIVE_NAME` for a single install command. For debug installs, `-debug` is added only when the provided archive name does not already end with `-debug`.
>
> **Tag selection:** By default `raisin install` resolves the archive through a tag derived from `configuration_setting.yaml`:
> - `user_type: devel` → defaults to **`latest`** (newest archive available, including pre-releases)
> - anything else (e.g. `user_type: user`) → defaults to **`stable`** (the promoted/blessed archive)
>
> **Fallback** when the requested tag is missing on OTA (or the server is unreachable):
> 1. Try the requested tag (e.g. `latest`).
> 2. Fall back to **`stable`** on OTA — so a devel user lands on the blessed archive when `latest` hasn't been promoted yet.
>
> If neither resolves, required OTA downloads fail and the previous package tree remains active. Each fallback prints a warning. Pass `--tag <name>` to override (e.g. `beta`), or `--tag none` to skip the tag and use the legacy latest-by-time selection on OTA. Explicit tag/archive/timestamp selection refreshes binaries while retaining active sources.

#### Logging compatibility when upgrading to Raisin 0.6.7

Upgrade the installer on the deployment machine and the OTA client on each robot first.
Select matching versions of the installed components in a single transaction. Raisin 0.6.7
requires robot packages 0.1.29 or later and GUI 0.2.30 or later when present.
Roll these components back together. A bridge-only installation needs neither application.

Filtered OTA updates and individual package downloads check the selected consumer's
requirements for the core, GUI, robot packages and `raisin_third_party_common`
before activation. Changing one of these providers also checks retained binaries
that depend on it. Use one comparison per published dependency,
for example `dependencies: [raisin>=0.6.7]`. When reading a local YAML flow list,
quote a compound constraint such as `["raisin>=0.6.7,<0.7"]` so the comma stays
inside the requirement. A comparison without a package name stops activation. A local source can provide a missing dependency for
development, but an existing cached binary must also satisfy the new requirements.

If you have both evaluation and test plugins at 0.0.4, explicitly refresh them from a channel
containing 0.0.5 or later. Reusing the older manifests pins the common libraries to 0.1.2.
The following example assumes that the stable channel contains the matching packages.

```bash
raisin install raisin_eval_plugin raisin_test_plugin --upgrade --tag stable
```

Include any other installed components that need upgrading in the same command.
For a source build, update active checkouts too. Setup prioritizes them over cached packages.
When activating new binaries, the cached core and apps must also work together without those
checkouts. If an older cached core blocks a compatible app upgrade, temporarily exclude the
corresponding checkouts via `repos_to_ignore`, upgrade the cached core and installed apps
together, then restore the checkout selection. Installing unrelated packages does not
validate unselected source pairs.

When two packages ship the same plugin, setup prefers the dedicated library
for each build type. If only the bundle supplies the other build type, its
library stays installed if both variants have the same shared headers,
configuration, scripts, resources and CMake files. Conflicting files or
different core logging headers stop setup before it replaces the existing
installation. Install matching versions for both build types and retry.
Shared files and companion tools prefer the dedicated package, then Release
within that package. The managed OTA agent
selects one build type at a time. Other plugins in the bundle stay installed.

| Plugin | Preferred binary package | Fallback package |
|---|---|---|
| `raisin_mcap_recorder_plugin` | `raisin_mcap_recorder` | `raisin_plugin` |
| `raisin_locomotion_eval_plugin` | `raisin_eval_plugin` | `raisin_test_plugin` |

For a source build, a plugin selected directly or as a dependency takes
precedence over either binary. An unselected plugin in a different repository
does not replace the installed binary or its configuration.
If both source copies are present, use `packages_to_ignore` to select one.

### 6. Install Package Dependencies

Run the package dependency installer to install package-specific dependencies (e.g., vcpkg packages, ROS packages, custom libraries).
```bash
sudo bash install_dependencies.sh
```

> **Note:** This script runs `install_dependencies.sh` files directly from source packages (`src/`) and release packages (`release/install/`).

### 7. Setup and Generate Build Files

Run the `setup` command to configure the CMake environment and generate interface files.
You can combine aliases from `RAISIN_BUILD_TARGETS.yaml`, directories relative
to `src/`, and package names. Setup checks each argument before clearing the
existing installation. An alias can include optional patterns. A directory
takes precedence over a package with the same name, so use an explicit path
such as `raisin/raisin_plugin` to select just the core plugin package.

```bash
# Setup all packages
raisin setup

# Setup specific packages
raisin setup raisin_network
```

### 8. Build the Project

Use the `build` command to compile the project. You must specify the build type using `--type` (or `-t`).

```bash
# Build release version
raisin build --type release

# Build debug version
raisin build --type debug

# Build and install artifacts
raisin build --type release --install

# Short form
raisin build -t release -i

# Build specific target
raisin build -t release raisin_network
```

Alternatively, advanced users can use standard CMake commands in the `cmake-build-debug/` or `cmake-build-release/` directories.

#### Using raisin Python Packages (e.g. `raisin_network_py`)

Pass `--raisin-py-exec` to target a specific Python interpreter when building Python extension modules:

```bash
# Build and install — uses the raisin venv Python by default (~/.venvs/raisin_master/bin/python3)
raisin build -t release --install

# Target a specific Python interpreter (e.g. your own virtualenv)
raisin build -t release --install --raisin-py-exec /path/to/myvenv/bin/python3
```

When `--install` is used, a `raisin.pth` file is automatically written to the target Python's `site-packages` directory. This makes raisin Python packages (such as `raisin_network_py`) importable without setting `PYTHONPATH`:

### 9. Run Tests

Use the `test` command to run the test suite. Build first with the matching flag, then run the tests.

```bash
# Unit tests with cppcheck static analysis and coverage
raisin build -t debug --test && raisin test debug --cppcheck --coverage --unit

# Unit tests with AddressSanitizer+UndefinedBehaviorSanitizer
raisin build -t debug --asan && raisin test debug --asan --unit

# Unit tests with ThreadSanitizer
raisin build -t debug --tsan && raisin test debug --tsan --unit
```

### 10. Additional Commands

#### Publish a Release
Build a package and archive it into `release/`:
```bash
# Build and archive
raisin publish raisin_network

# Release build only
raisin publish raisin_network --type release

# Debug build only
raisin publish raisin_network --type debug
```

> **Note:** This command does not upload. The OTA server accepts a manifest only with `sourceType: jenkins` — the field records whether a build came from CI or from someone's machine, and those are different things to trust — so uploading is done by CI (`raisin_package_builder/ota-upload.groovy`) against the archives this produces. `--dry-run` is accepted and ignored; it has nothing left to suppress.

#### Build an SDK

Build an SDK for use by other projects. Currently supports Android.

The Android Lite build uses the version in `src/raisin/release.yaml`. Up to 0.6.6
it uses logging from `raisin_compat` and copies the time headers. From 0.6.7 it
packages `libraisin_util.so` and the public logging and time headers. The two
profiles install to separate SDK directories.

| Dependency | Required location |
| --- | --- |
| `raisin_third_party_common` | `src/` |
| `raisin_ros2_messages` | `src/` or installed release (active source takes precedence) |
| `raisin` | `src/` |
| Android NDK | Installed; optionally specify with `--ndk` |

```bash
# Build the Android SDK (arm64-v8a, API 24, RelWithDebInfo)
raisin build_sdk android

# Specify the NDK directory
raisin build_sdk android --ndk /path/to/android-ndk

# View available options
raisin build_sdk android --help
```

SDK files are written under `sdk/android/`, with archives in `sdk/android/archives/`.

#### Cross-Architecture Build Support

RAISIN uses portable CPU architecture flags by default on Linux so generated and published binaries work across different machines within the same architecture family.

**Default targets:**
| Architecture | Default `-march` | Compatible Targets |
|---|---|---|
| x86_64 | `x86-64-v3` | Intel (Haswell+), AMD (Zen 2+), Steam Deck |
| ARM64 | `armv8.2-a+crypto+fp16+dotprod` | Raspberry Pi 5, Jetson Orin AGX/NX |

**Override the default with the `RAISIN_MARCH` environment variable:**
```bash
# Use a specific architecture
RAISIN_MARCH=znver2 raisin build -t release
RAISIN_MARCH=znver2 raisin publish my_package -t release

# Use native for machine-specific local builds
RAISIN_MARCH=native raisin setup
RAISIN_MARCH=native raisin build -t release
RAISIN_MARCH=native raisin publish my_package -t release
```

This default applies to `raisin setup`, `raisin build`, `raisin build --install`, and `raisin publish` unless `RAISIN_MARCH` is set explicitly.

> **Warning:** Do not mix packages published with different `-march` flags on the same target machine. While the ABI is compatible, individual binaries may contain instructions unsupported by the target CPU, causing "Illegal instruction" crashes at runtime.

#### Architecture-Conditional CMake Args (release.yaml)

Third-party packages that need different CMake arguments per architecture can use the `cmake_args` field in `release.yaml`:

```yaml
pure_cmake:
  - name: depthai-core
    cmake_args:
      aarch64: [-DDEPTHAI_BOOTSTRAP_VCPKG=OFF]
```

Keys under `cmake_args` are matched against `platform.machine()` (e.g., `x86_64`, `aarch64`). Omitted architectures receive no extra flags.

#### List Packages
View available packages:
```bash
# List local packages
raisin index local

```

#### Git Operations
Manage multiple repositories:
```bash
# Show status of all repositories
raisin git status

# Pull all repositories
raisin git pull

# Pull from specific remote
raisin git pull --remote upstream

# Fetch from a remote for all src repositories (default: origin)
raisin git fetch --remote origin

# Checkout or create a branch across all repositories in src
raisin git checkout --branch feature-branch

# Delete a local branch across all repositories in src (use -f to force)
raisin git delete-branch --branch old-feature
raisin git delete-branch -b old-feature -f

# List local branches for all repositories in src
raisin git list-branches

# Push the current branch to the same branch name on a remote for all src repositories
raisin git push-current --remote origin

# Setup git remotes
raisin git setup origin:raionrobotics dev:yourusername
```

#### Get Help
View help for any command:
```bash
# Main help
raisin --help
raisin -h

# Command-specific help
raisin build --help
raisin publish -h
```

> **Note:** If you have multiple RAISIN repo clones, `raisin` prefers the clone that contains your current working directory (walks up to find `raisin.py`). You can also use `python3 raisin.py` directly if needed.

---

## Quick Reference: Workflow Summary

```bash
# 1. Install RAISIN CLI and system tools
./raisin --install

# 2. Configure your settings
cp configuration_setting_example.yaml configuration_setting.yaml
# Edit configuration_setting.yaml (gh_tokens are for cloning private repos over HTTPS)

# 3. (Optional) Configure OTA server
export RAISIN_OTA_ENDPOINT="https://your-ota-server.com/api"

# 4. Clone source packages
git clone https://github.com/raionrobotics/raisin-manifest.git /path/to/raisin_master/src
cd /path/to/raisin_master/src
git checkout <branch-name>
./setup.sh
cd ..

# 5. Download release packages
raisin install                        # Dependencies of local source packages
raisin install --all                  # All packages from the selected archive
raisin install <package_name>         # Specific package and its dependencies
raisin install <package_name> --upgrade # Query latest and upgrade its binary dependencies

# 6. Install package-specific dependencies
sudo bash install_dependencies.sh

# 7. Generate build files
raisin setup

# 8. Build
raisin build -t release

# 9. (Optional) Cross-compile the Android SDK
raisin build_sdk android
```

---

## Documentation

For more detailed information and API references, please visit our official documentation:

**[https://raionrobotics.com/documentation](https://raionrobotics.com/documentation)**
