# Roadmap

Cloak is in beta. The npm package is published, the Windows test suite runs on Node.js 22 and 24, and the dashboard is documented with a walkthrough.

## Done

- Installer, service lifecycle, upgrade and removal scripts.
- Windows test suite split into balanced groups, with separate quick and standard lanes for local work.
- Published beta on npm with reproducible package checks.
- README rewritten for first-time users, with a dashboard capture and a Playground simulation.

## Next

1. Run the installer acceptance script on a clean Windows machine, covering fresh install, restart, upgrade, uninstall and credential restoration.
2. Publish a tested Windows installer as a GitHub prerelease with checksums and a note that the build is unsigned.
3. Publish a compatibility table for the apps Discover Apps currently recognizes.

## Later

- Code signing, if a free option for open-source projects becomes available.
- WinGet packaging.
- A stable 1.0 release.

Dates are undecided. Nothing here is a commitment to a schedule.
