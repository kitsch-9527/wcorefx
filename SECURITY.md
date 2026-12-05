# Security policy

## Scope of the library

WCoreFx wraps Windows APIs that inspect and manage the local system. Some of
its functions read the memory of other processes, dump processes, adjust
privileges, suspend and terminate processes, write the registry and close
handles that belong to other processes. Each of these functions does exactly
what its documentation says and requires the rights that Windows demands for
the operation; the library does not elevate privileges on its own.

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
private vulnerability reporting (the **Report a vulnerability** button on the
Security tab) so that the report reaches the maintainers without public
disclosure. You can expect a first reply within a week.

## What counts as a vulnerability

Reports are in scope when the library, used as documented, does harm that its
documentation does not announce. Examples:

- A parser of files or registry values from another machine (PE files,
  shortcut files, prefetch files, ShimCache data, event records) crashes or
  corrupts memory on crafted input.
- A function leaves a privilege enabled, a handle open or a process suspended
  after it reports success or failure.
- A documented operation destroys data that it was not supposed to touch.

Not in scope: using a documented function for something the caller's own
rights already permit; the way security products classify programs built
with this library; vulnerabilities in Go itself or in its dependencies, which
belong to the projects upstream.
