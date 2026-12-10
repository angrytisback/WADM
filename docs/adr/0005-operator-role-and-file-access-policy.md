# ADR 0005: Operator Is Root-Equivalent; File Access Is Denylisted and Optionally Confined

## Status

Accepted

## Context

The `Operator` role can control containers, install packages, restart services and use the file API. Containers (docker group), package managers and service managers all run with host privileges, so an Operator can already reach root by other means. The file API is therefore not the only boundary and cannot make the role "safe".

The file API protected only a short denylist (shadow files, SSH keys under `.ssh`, WADM's own secrets). Everything else was readable, including OpenSSH host keys, cloud and registry credentials, and shell history, which would let a lower-privileged operator harvest secrets for *other* systems.

## Decision

1. **Name the role honestly.** Documentation states that Operator is root-equivalent and should be granted accordingly.
2. **Extend the denylist** (read *and* write, every role) to credential stores that are never legitimately edited through a web file manager: host private keys, Let's Encrypt/WireGuard/PKI private material, `~/.aws/credentials`, `~/.docker/config.json`, `~/.kube/config`, `~/.gnupg`, `~/.config/gcloud`, token files (`.netrc`, `.git-credentials`, `.pgpass`, `.npmrc`, `.pypirc`) and shell/DB history.
3. **Add optional confinement:** `WADM_FILE_ROOTS` (`:`-separated absolute directories) confines Operators; Admins are exempt because they can reach the host through the terminal. Paths are canonicalized (symlinks resolved) before the check, and a configured but unusable value fails closed.

`.env` files are deliberately **not** denied: they are routinely edited by operators for the applications they manage, and the denylist is defense in depth, not the primary boundary.

## Consequences

- Cheap, testable hardening with no change to default workflows; hosts that want a tighter file surface set `WADM_FILE_ROOTS`.
- `WADM_FILE_ROOTS` does not restrict Docker, package or service operations; it narrows only the file API. It must not be presented as a sandbox.
- Further tightening (per-capability roles instead of one Operator tier) belongs to the identity work in ADR-0007.
