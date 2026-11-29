# Testing and release verification

## Workflows

CircleCI's normal `build` workflow starts with trailing-whitespace, yamllint and
ansible-lint. The lint job also checks role variable names in the actual files.
The Molecule jobs run after lint. On `main` the workflow has five jobs.
[Workflow definitions and branch filters](../.circleci/config.yml)

| Normal CI job | Coverage |
| --- | --- |
| Molecule `default` | Installs the default Ruby using the published v0.2.0 role, then uses the candidate on that prefix. Checks a healthy rerun and adding command links. |
| `preflight` | Runs target-side unit tests, controller input cases and the `preflight` and `preflight-healthy` scenarios. Covers absent and protected prefixes, unavailable and noexec workspaces, acquisition failures and healthy reruns. The normal workflow enables this job on the branches listed in its filter. |

The release workflow starts when `run_v020_release_matrix=true` on an eligible
branch with the other workflow flags at their defaults. The parameter and
workflow name `v020-release-matrix` date from v0.2.0. They are also the names
used for the four-version matrix introduced in v1.1.0.

| Condition for each Ruby | Prefix | RDoc/ri data | Rust on target |
| --- | --- | --- | --- |
| Default | `/opt/ruby` | Installed | Absent |
| Custom | `/opt/ruby-custom` | Omitted | Absent |
| Rust | `/opt/ruby` | Installed | Present |

The twelve fresh builds cover 3.4.12, 3.4.13, 4.0.9 and 4.0.10. Within a
version the three conditions run in the order shown. Different versions can run
concurrently. Each target gets one CPU, 2 GiB of memory and one make job. The
container run for each condition has a 20-minute limit. For a Rust-present
case the fixture compiles an object before the role runs.

Release CI starts two compatibility jobs after lint and preflight.

- `upgrade-from-v0.3.0` installs Ruby 4.0.9 with documentation off and links
  for `bundle` and `rake`. The candidate reuses the installation, preserves
  those links and adds `ruby` and `gem`. This job gates all four fresh-build chains.
- `upgrade-from-v1.0.0` starts from the default Ruby and links for `ruby`
  and `gem`. The candidate reuses the installation, then must report
  `VERSION_MISMATCH:` when asked to install 3.4.13 in the same prefix.
  The job compares the prefix, public commands, RPMs and repository settings
  across that request.

Fresh-build cases check the schema-1 record, runtime, nine commands, native
libraries, JIT policy and documentation. Check mode and an identical normal
rerun must report zero changes. The verifier compares the prefix, public
commands, RPM inventory and repository settings. The 3.4.12 default case uses
a separate checkout of the candidate SHA. Successful case artifacts include
`case.json` and `result.json` under `ruby-install-default`. Results identify
the candidate and installer revisions. [Scenarios](../molecule) · [Matrix assertions](../tests/test_release_matrix.py)

### Verifying a release revision

Record the full candidate commit and its workflow URLs. A normal run on a
new branch can have four jobs because of the `preflight` branch filter.
On `main`, check the five-job normal workflow at the intended release commit.
The release matrix also identifies its candidate by SHA. Keep earlier runs
attributed to the release they tested.

Check the distribution from a separate checkout. Create the release tag on
the authoritative Git server, then verify that the mirrored tag on GitHub
resolves to the tested `main` commit. Publish the GitHub Release for that tag.

## Test environment

| Purpose | Pinned image | Versions used |
| --- | --- | --- |
| Role, Molecule and syntax controller | `ghcr.io/docker-images-mamono210/circleci-executors/molecule-docker@sha256:a80f2c478e9e183cdd782f8cdff79d1025cdc5291190e360898738fd8e6f7f41` | Python 3.14.10, ansible-core 2.21.6, Molecule and molecule-plugins 26.11.0, community.general 13.5.1, ansible.posix 2.2.2, community.docker 5.4.0 |
| Target | `ghcr.io/docker-images-mamono210/ansible-test/centos-stream9@sha256:96fbd1eac7c972466192da5183e80deeacd226332265d1698b2581bf7666ccd2` | CentOS Stream 9 x86_64, Python 3.9.19 |
| Ansible lint | `ghcr.io/docker-images-mamono210/circleci-executors/ansible-lint@sha256:4ea7fe7ebbe7fd06bd5a7fc61b8931c3303a11c9bd4eb06431a810f5914b8718` | Python 3.14.3, ansible-core 2.20.3, ansible-lint 26.1.1, ansible-compat 25.12.0, ruamel.yaml 0.19.1, yamllint 1.38.0 |

The adopted role execution environment includes `community.general` 13.5.1.
The shipped role tasks call Ansible built-ins and the bundled `ruby_install_inspect`,
`ruby_install_build` and `ruby_install_links` modules. The published release
workflows ran with the collection present. Running the full role on a controller
without that collection is outside the published verification. The empty
`dependencies` list in role metadata refers to other roles. Molecule uses
`ansible.posix` for profiling and `community.docker` for Docker tests.
[Role entry point](../tasks/main.yml) · [Role metadata](../meta/main.yml) · [Molecule configuration](../molecule/default/molecule.yml) · [Python test requirements](../molecule/requirements.txt)

Normal and release CI share the ansible-lint job and the whole-role
variable-name check. The checker uses a temporary `roles/ruby_install`
layout and exercises the actual role files with the normal rules.
[Variable-name checker](../scripts/check_role_variable_names.py) · [YAML lint configuration](../.yamllint)

## Contract coverage

| Checks | Scope |
| --- | --- |
| T01–T03 | Registered Rubies, prefix and RbConfig identity, healthy identical reruns. |
| T04–T05 | Different, unmanaged, partial and unhealthy installations, and coexistence with OS Ruby. |
| T06 | URL and checksum rules, byte verification and refused redirects. |
| T07–T08 | Link creation, reuse, conflicts, partial publication, disabling and residual links. |
| T09 | Nine commands, gem basics and standard ri data with documentation enabled or disabled. |
| T10–T11 | Required extensions and shared libraries, runtime and build JIT settings with and without Rust. |
| T12–T14 | Private workspaces, failure diagnostics, fixed-revision distribution and container cleanup. |
| T15 | Legacy names, strict input types and target/workspace preflight, including healthy reruns. |

## Repository layout

| Path | Purpose |
| --- | --- |
| `defaults/`, `meta/`, `tasks/` | Public inputs, role metadata and the tasks Ansible runs. |
| `filter_plugins/` | Controller-side validation and resolution of version, source and paths. |
| `library/`, `module_utils/ruby_install_preflight/` | Bundled modules and shared Python code for prefix inspection, archive checks, installation, health checks and command publication. |
| `molecule/`, `tests/` | Integration scenarios, unit tests, regression tests and fixtures. |
| `scripts/p1/` | Early environment and feasibility probes. The role's task entry does not invoke them. |
| `docs/releases/`, `.circleci/config.yml` | Version-specific release notes and CI definitions. |

## Published results

The [v1.1.0 release record](releases/v1.1.0.md) links to normal pipelines #489
and #491 and the 18-job release pipeline #490. The [v1.0.0 guide](releases/v1.0.0.md#release-verification)
records its six-build matrix and compatibility results. Read the results at
the commit identified by each release.

### Evaluation completed before role implementation

The [Phase 1 evidence ledger](p1-evidence.md) records source acquisition,
noexec, dependency, controller and lint experiments at their own revisions.
For the original contract, decision history and planning estimates, see the
[README archived at v1.1.0](https://github.com/ansible-roles-mamono210/ruby_install/blob/fe2f06b401015d4f37cecadf9fcd6cf7439af605/README.md#v100-contract).
