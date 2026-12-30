# WallForge v0.4.0

Storage is a new read-only workspace for native Ubuntu 22.04/24.04 LTS x86_64. View root and mounted filesystem capacity (total, used, free, available and reserved), known alias paths, inode counts when available, and attached devices with parent/slave topology. Unsupported, remote, hidden and inaccessible storage is explicitly unavailable rather than guessed. Devices cannot be formatted, mounted, partitioned or deleted through WallForge.

The native installer reports fixed progress phases, elapsed waiting time during APT and actionable errors. Before reporting success it verifies active units, loopback HTTPS trust and the exact installed build version and source identity. The interface describes a versioned build without inferring publication status.

Use the version-specific installation guides and CI-GATES.json. No independent security audit or production deployment is claimed. This candidate may be released only after the required GitHub Actions and independent exact-source checks pass.
