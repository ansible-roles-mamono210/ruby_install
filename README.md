# ruby_install

[![CircleCI](https://dl.circleci.com/status-badge/img/gh/ansible-roles-mamono210/ruby_install/tree/main.svg?style=svg)](https://dl.circleci.com/status-badge/redirect/gh/ansible-roles-mamono210/ruby_install/tree/main)

Build Ruby from a verified source archive on **CentOS Stream 9 x86_64**. By default
the role installs **Ruby 3.4.12** in `/opt/ruby`. Run `/opt/ruby/bin/ruby` directly.
Each installation directory (prefix) holds one Ruby version.

<a name="installation-example-for-v020"></a>

## Installation example

In your playbook directory, fetch the role at the v1.1.1 tag.

```sh
git clone --branch v1.1.1 --single-branch https://github.com/ansible-roles-mamono210/ruby_install.git roles/ruby_install
```

Save this as `install.yml` beside `roles/`. Put your intended targets in the
`ruby_hosts` group of your inventory.

```yaml
---
- name: Install Ruby
  hosts: ruby_hosts
  gather_facts: true
  become: true
  roles:
    - role: ruby_install
```

Run `ansible-playbook -i inventory.ini install.yml` on the controller. On a target,
run `/opt/ruby/bin/ruby --version`. An identical rerun checks the installed Ruby
and reports no changes when the installation and the selected links are healthy.

To install another registered Ruby alongside the default, add these variables
under the role and invoke `/opt/ruby-3.4.13/bin/ruby`. A request for a different
version in an existing managed prefix stops with `VERSION_MISMATCH:`.

```yaml
      vars:
        ruby_install_version: "3.4.13"
        ruby_install_prefix: /opt/ruby-3.4.13
```

<a name="v100-contract"></a>

## Role contract

### Scope and execution requirements

The target must report CentOS Stream 9 and x86_64 facts. The role needs effective
UID 0 on the target. The controller minimum in the role metadata is ansible-core
2.21.6. The adopted execution baseline includes `community.general` 13.5.1.
The shipped tasks use Ansible built-ins and the role's bundled modules. Published
CI tested that baseline with the collection installed. [Test environment](docs/verification.md#test-environment)

### Installation-state decisions

On a normal run, the role takes the following path. Inspection also checks the
public command paths for conflicts or links left from a previous configuration.

```mermaid
flowchart TD
    inspect["Validate inputs and inspect paths"] --> state{"Prefix state"}
    state -->|Absent or safely empty| build["Verify archive, build and check Ruby"]
    build --> record["Write the completed record"]
    record --> links["Publish selected links if enabled"]
    state -->|Matching record and healthy Ruby| links
    state -->|Unsafe, incomplete or mismatched| stop["Stop with a reason"]
```

A completed installation has a schema-1 record at `<prefix>/.ruby-install-state.json`.
The role checks the actual Ruby as well as that record. A different source
digest or documentation setting stops with `BUILD_CONTRACT_MISMATCH:`.
An incomplete or unmanaged prefix needs operator attention. Check mode inspects
inputs and the current state. A fresh build and archive verification require
a normal run. [State checks and recovery](docs/installation-reference.md#installation-state-decisions)

### Public variables

| Variable | Default | Use |
| --- | --- | --- |
| `ruby_install_version` | `"3.4.12"` | Full stable version in the `3.4.N` or `4.0.N` series, as a string. |
| `ruby_install_prefix` | `/opt/ruby` | Dedicated absolute installation directory. |
| `ruby_install_download_url` | `""` | Empty selects the official tar.gz URL. An explicit HTTPS URL requires an explicit checksum. |
| `ruby_install_download_checksum` | `""` | `sha256:` followed by 64 hex digits. May be omitted for a registered version using its automatic URL. |
| `ruby_install_documentation` | `true` | Install standard RDoc/ri data. Choose before the first build. |
| `ruby_install_create_symlinks` | `false` | Publish the selected commands under `/usr/local/bin`. |
| `ruby_install_symlink_commands` | `[ruby, gem, bundle, bundler, irb, erb, rdoc, ri, rake]` | List of distinct names from these nine. At least one is required when publication is enabled. |
| `ruby_install_build_jobs` | `1` | Positive integer passed to the build. Installation runs sequentially. |
| `ruby_install_workspace` | `/tmp` | Existing writable directory for a private build directory. |
| `ruby_install_keep_build_workspace` | `false` | Keep the private directory on success. A failed build retains the directory and available logs. |

Supply booleans and integers as native YAML or JSON values. For example,
`-e '{"ruby_install_build_jobs":4,"ruby_install_documentation":false}'`
preserves both types. Ansible passes `-e ruby_install_build_jobs=4` as a string
and the role rejects it.

### Source selection and acquisition

These are the four official tar.gz archives available by version alone. A custom
URL or an unregistered patch release requires an explicit SHA-256. For a
registered version at its official URL the digest must match this table.

| Ruby | Use | URL | SHA-256 |
| --- | --- | --- | --- |
| 3.4.12 | Default | https://cache.ruby-lang.org/pub/ruby/3.4/ruby-3.4.12.tar.gz | `5e5d85ad93b0adcccbad47733680f4892bd0078e3342437f7babce01c1872479` |
| 3.4.13 | Registered | https://cache.ruby-lang.org/pub/ruby/3.4/ruby-3.4.13.tar.gz | `d0d3bf3dd8c224a3c3b7ecd816a0f1b2cbcf4f87b5afcbdbe91d3fef177f351a` |
| 4.0.9 | Registered | https://cache.ruby-lang.org/pub/ruby/4.0/ruby-4.0.9.tar.gz | `c35350682ff050b79702d57ade4516e7336063f510155d19fb2fb5b3f3909511` |
| 4.0.10 | Registered | https://cache.ruby-lang.org/pub/ruby/4.0/ruby-4.0.10.tar.gz | `b53eef3371fa5d3e3b74340edcd015f06d5d8853968d4e539a5264fce41ed9f1` |

The target needs direct HTTPS access to the archive. The download verifies the
certificate, refuses redirects and bypasses proxies. The role checks the file
digest and archive members before extraction. [Download policy](docs/installation-reference.md#source-selection-and-acquisition)

### Paths, workspace and capacity

Choose separate, non-overlapping prefix and workspace paths. A fresh build needs
2 GiB free if they share a filesystem. On separate filesystems it needs 2 GiB
for the workspace and 512 MiB for the prefix. The workspace must permit execution.
A healthy identical rerun does not use a build workspace. [Ownership, capacity and cleanup](docs/installation-reference.md#paths-workspace-and-capacity)

### Dependencies and build policy

Only a new installation installs missing build packages. It enables CRB when
needed to resolve them. Ruby is built with shared libraries and JIT disabled,
including on hosts with Rust installed. Post-install checks cover all nine
commands, OpenSSL, Psych, zlib, Fiddle and the requested documentation.
[Packages, configure flags and health checks](docs/installation-reference.md#dependencies-and-build-policy)

### Command publication

To publish only Ruby and RubyGems, use these role variables.

```yaml
ruby_install_create_symlinks: true
ruby_install_symlink_commands: [ruby, gem]
```

The role checks all selected names first, reuses matching links and stops on a
conflict. Turning publication off or removing a name while its link still points
to this prefix stops with `RESIDUAL_LINK:`. Inspect consumers before removing a
link. Use absolute paths for services and commands installed by application gems.
[Link behavior](docs/installation-reference.md#command-publication) · [Recovery examples](docs/releases/v1.0.0.md#recover-from-a-stop)

### Migration from earlier names

The role stops if any of these legacy variables is visible, even with a null value.

| Legacy variable | Action |
| --- | --- |
| `workspace` | Use `ruby_install_workspace`. Each new build creates its own child directory. |
| `ruby_version` | Use `ruby_install_version`. |
| `ruby_download_url` | Use `ruby_install_download_url` and supply its checksum, or use the automatic URL. |
| `ruby_make_prefix` | Choose a dedicated directory with `ruby_install_prefix`. |
| `ruby_source_configure_command` | Remove this variable. The role controls configure flags. |

For an existing installation, keep its original version, prefix and documentation
choice. For a different version, select a vacant prefix, test the absolute
executable path in the application, then switch consumers. [Migration examples](docs/releases/v1.0.0.md#migrate-an-existing-installation)

<a name="evaluation-completed-before-role-implementation"></a>

### Validation baseline and evidence boundaries

The Molecule controller uses `ansible.posix` 2.2.2 for profiling and
`community.docker` 5.4.0 for Docker tests. CI uses separate controller, target
and lint images. [CI workflows, pinned images and coverage](docs/verification.md)

### Release and compatibility

Role versions are independent of Ruby versions. The changelog tracks changes to
the role and its public inputs. [Changelog](CHANGELOG.md) · [v1.1.1 documentation changes](docs/releases/v1.1.1.md) · [v1.1.0 release and CI results](docs/releases/v1.1.0.md)

<a name="v010-development-snapshot"></a>
<a name="earlier-implementation-snapshot"></a>

The v0.1.0 development snapshot packaged the legacy role. v0.2.0 introduced the
installation record, v0.3.0 added link publication and v1.0.0 was the first stable
release. [v0.1.0 snapshot](docs/releases/v0.1.0.md) · [v0.2.0 record](docs/releases/v0.2.0.md#installation-record) · [v1.0.0 guide](docs/releases/v1.0.0.md)

## License

[BSD-3-Clause](LICENSE). Copyright (c) 2021 mamono210.
