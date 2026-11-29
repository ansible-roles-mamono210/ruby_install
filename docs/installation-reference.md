# Installation reference

Use this reference with the [role contract and public variables](../README.md#role-contract).
It covers the decisions the role makes before changing a host, what a completed
installation records and how to respond when a check stops the play.

## Source selection and acquisition

The controller derives `https://cache.ruby-lang.org/pub/ruby/MAJOR.MINOR/ruby-VERSION.tar.gz`
from a stable `3.4.N` or `4.0.N` version. Preview versions, ranges and `latest`
are invalid. An unregistered patch needs a caller-supplied digest and compatible
configure controls. The release matrix covers the [four registered archives](../README.md#source-selection-and-acquisition).

An explicit URL must use HTTPS, contain no embedded credentials, and serve the
archive directly. Even an explicit copy of the official URL requires an explicit
checksum. An explicit checksum for a registered archive at its official URL
must agree with the registered digest. The caller chooses and verifies the
provenance of any alternative source.

1. The target fetches the archive with `ansible.builtin.uri`. It requires HTTP
   200, validates the certificate and hostname, refuses redirects and disables
   proxies, netrc and automatic decompression. A network that requires a proxy
   cannot use this download path.
2. `ansible.builtin.stat` and `ansible.builtin.assert` verify a regular file
   and the expected SHA-256 without following a symlink.
3. The build module validates archive members under `ruby-VERSION` before
   extracting them. It rejects absolute paths, parent traversal and links that
   would escape the build tree.
4. After extraction, the module configures, builds and installs Ruby, checks
   the installed runtime, then publishes the completed installation record.

A failed archive check stops before extraction. Packages or CRB settings already
changed during dependency preparation can remain in place.

## Paths, workspace and capacity

Supply absolute prefix and workspace paths without parent traversal or control
characters. They must be distinct and neither may contain the other. The prefix
must be dedicated to one Ruby. Shared bases such as `/`, `/usr`, `/usr/local`
and `/opt` are rejected, as are a regular file and a final-component symlink.
The role verifies ownership and permissions on the prefix, its trusted parents,
the record and the paths it uses to run Ruby, including loaded code and libraries.
A safe existing installation or suitable empty prefix is owned by root and
protected from group and other writes. Parent symlinks require a trusted link
location and resolved path. A loop, unresolved link or changed identity stops
inspection before existing Ruby executes as root.

Only a fresh installation needs a pre-existing, writable, searchable workspace
on a filesystem that permits execution. A root-owned sticky directory such as
`/tmp` can hold the private build directory. The role uses `statvfs` at the
actual directory to check `ST_NOEXEC` and available space. It leaves mount
options and older workspaces alone.

| Filesystem layout | Available space required for the build |
| --- | --- |
| Workspace and prefix have the same device ID | 2 GiB total |
| Different device IDs | 2 GiB at the workspace and 512 MiB at the prefix |

For an absent prefix, the role checks the existing destination parent. It
checks capacity before dependency changes and again before the download.
Allow additional space for RPMs, DNF caches, retained workspaces and other
processes. Quotas, overlay storage, tmpfs and host policies can impose tighter
limits. A healthy rerun still checks path inputs and the managed installation,
but can proceed even if the configured build workspace has since been removed.

Each fresh installation gets its own private child directory. On success the
role removes that child unless `ruby_install_keep_build_workspace` is true.
On failure after workspace creation it reports the stage and workspace path.
Save any available `configure.log`, `build.log` and `install.log` before cleanup.

## Dependencies and build policy

For a new install the direct target packages are `gcc`, `make`, `tar`, `gzip`,
`ca-certificates`, `openssl-devel`, `libyaml-devel`, `zlib-devel` and
`libffi-devel`. When packages are missing, DNF checks resolution with CRB disabled
first. If resolution requires CRB, the role checks the transaction with CRB,
installs `dnf-plugins-core` when needed and enables CRB. The setting persists.
A healthy identical rerun leaves installed RPMs and repositories alone.

| Build choice | Configure settings |
| --- | --- |
| All registered versions | `--prefix`, `--enable-shared`, `--enable-rpath`, `--enable-option-checking=fatal`, `--disable-install-capi` |
| Ruby 3.4 | `--disable-yjit`, `--disable-rjit` |
| Ruby 4.0 | `--disable-yjit`, `--disable-zjit` |
| Documentation enabled | `--enable-install-doc`, `--enable-install-rdoc` |
| Documentation disabled | `--disable-install-doc` |

The role controls the build environment, including inputs such as `CONFIGURE_ARGS`
and `MAKEFLAGS`. The managed Ruby must load the shared library and required
extensions by absolute executable path without `LD_LIBRARY_PATH` or changes to
the system dynamic-linker configuration. Checks also isolate Ruby and gem
environment variables. The same build policy applies on a host with Rust present.

The documentation flag controls installed standard RDoc/ri data. Both settings
install the `rdoc` and `ri` commands. The setting belongs to the installation
record. For example, a Redmine deployment that wants documentation off should
set `ruby_install_documentation: false` before the initial build. Changing it
on an existing prefix stops with `BUILD_CONTRACT_MISMATCH:`.

## Installation-state decisions

The role inspects the requested prefix and its `bin/ruby` by absolute path.
An OS-provided Ruby can coexist elsewhere. A completed installation has a
[schema-1 record](releases/v0.2.0.md#installation-record) with the version,
resolved prefix, source digest, shared-library policy, JIT settings and
documentation choice. A record alone cannot establish health.

| When | Checks |
| --- | --- |
| Immediately after installation | Ruby identity and placement, all nine commands, shared libraries, OpenSSL, Psych, zlib, Fiddle, build/runtime JIT state and documentation on/off. With documentation enabled, the managed `ri` must read standard class documentation. |
| On a matching rerun | Recorded inputs, observed Ruby identity and RbConfig paths, shared library, OpenSSL/Psych/zlib, JIT and standard-documentation build settings. Installing an application gem does not by itself invalidate the prefix. |
| Before publishing links | The selected source commands and every corresponding destination, including conflicts and residual links. |

When more than one condition applies, inspection proceeds in this order.

| Order | Observation | Result |
| --- | --- | --- |
| 1 | Invalid prerequisites, privileges, inputs or visible legacy names | Report the applicable prerequisite or input error. |
| 2 | Unsafe or unobservable required path | Stop before executing existing Ruby. |
| 3 | Absent or suitably owned empty prefix | Check workspace, capacity and public paths for a fresh installation. |
| 4 | Nonempty prefix without a record | Report an invalid record if Ruby exists, otherwise an incomplete installation. |
| 5 | Unreadable or malformed record | Report an invalid record. |
| 6 | Valid record but the managed Ruby is missing or cannot execute | Report an incomplete installation. |
| 7 | Recorded version differs | Report a version mismatch. |
| 8 | Recorded source, placement or build settings differ | Report a build-contract mismatch. |
| 9 | Executable observation fails, times out or returns invalid data | Report a health-check failure. |
| 10 | Observed version differs | Report a version mismatch. |
| 11 | Observed placement or build settings differ | Report a build-contract mismatch. |
| 12 | Required library or function fails | Report a health-check failure. |
| 13 | Record and runtime agree | Check publication. Reuse the healthy installation. |

The role writes a completed record only after a successful build and its checks.
A failed build can leave a partial prefix. To recover, save the logs and needed
application files, inspect consumers and links, and move only the identified
prefix aside before retrying. Concurrent installations into the same prefix are
unsupported. For an intentional version or build-setting change, a fresh prefix
lets you test the new Ruby before switching the application.
[Worked recovery examples](releases/v1.0.0.md#recover-from-a-stop)

## Command publication

By default use executables from `<prefix>/bin`. With publication enabled, the
role checks the full selected set and then creates missing links under
`/usr/local/bin` in the requested order. A link that resolves to the right
executable is reusable. Files, broken links, another Ruby's links and missing
or unsafe source commands stop publication. For a new prefix the role can check
destinations before the build and verifies the installed sources afterwards.

On a healthy prefix, check mode lists missing links in `would_create`. If
publication fails midway, inspect `created` and `not_created`, resolve the
conflict and rerun. When disabling links or shortening the list, the role
checks all nine public names for links still pointing into this prefix.
Reassign consumers and remove only the confirmed residual links yourself.

The role leaves PATH, shell profiles, sudoers and `secure_path` under the
operator's control. A gem-installed command such as `passenger-install-apache2-module`
is outside the set of nine. Configure absolute paths in consuming services.
[Selected command example](../README.md#command-publication)

## Variable visibility and compatibility

The [five legacy names](../README.md#migration-from-earlier-names) are rejected
wherever visible to the role, including inventory values, registered results
and variables from another role. Five names from early design drafts
(`ruby_download_checksum`, `ruby_create_symlinks`, `ruby_symlink_commands`,
`ruby_build_jobs`, `ruby_keep_build_workspace`) have no effect. Use the
public `ruby_install_` names to configure the role.

Since v1.0.0, incompatible changes to the public inputs, target support,
installation-state decisions or failure boundaries require a major role
release. Compatible additions and deprecation notices use a minor release.
Compatible fixes use a patch release. A new default Ruby can stop an existing
prefix and requires its own compatibility decision.
