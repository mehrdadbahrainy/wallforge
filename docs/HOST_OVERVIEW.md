# Host Overview — development candidate #52 (not public or production-qualified)

The Overview retains firewall, rule, local-user and account summaries and adds System information.
Both admin and viewer sessions may read this resource. The authenticated endpoint
`GET /api/host/overview` returns a no-store timestamped JSON sample; it never mutates
or extends the session, invokes shell commands, sends telemetry, or reads user-supplied paths.

| Field | Native Linux | Isolated Docker lab |
| --- | --- | --- |
| OS | /etc/os-release name/version | Container userspace name/version |
| Architecture/kernel | OS architecture and running kernel release | Shared kernel release explicitly labelled |
| Host name | Native hostname | Withheld (no Docker identifiers) |
| CPU | Logical online CPUs; 150 ms sampled busy cores from aggregate kernel counters | Effective cpuset and quota; 150 ms average charged CPU cores from cgroup v2 |
| Memory | MemTotal minus MemAvailable; total physical bytes | Cgroup charged bytes and explicit memory.max |
| Uptime | Kernel uptime | Container PID 1 lifetime |
| Root filesystem | Capacity and space available to API, fixed / filesystem | Visible backing filesystem capacity, not an isolation/storage quota |

An explicitly unlimited cgroup reports “No explicit limit”, not the host capacity or a fictitious
percentage. Cgroup v1 and shared/unverified hierarchies report resource counters unavailable;
container metrics never fall back to host-wide procfs values. Restricted/unknown deployment
shows OS identity only with resource usage withheld. Missing, malformed or unreadable data
is unavailable, not zero. Host and container metrics measure different things and must not be
compared as identical semantics.

One concurrent sample is allowed; excess requests return 429. The UI refreshes every 30 seconds
only while Overview is visible, cancels in-flight calls on leave or hidden tabs, offers manual
refresh, and reports errors honestly. No permanent background sampler or privileged agent
operation is introduced. Session lifecycle is separately tracked in #50.

## Candidate gates

- Synthetic parser/authorization and missing/unlimited/shared/v1 fixtures:
  `dotnet run --project tests/WallForge.SmokeTests -- --host-overview-only`, plus full smoke suite.
- UI state: `cd frontend && npm test`; Angular typecheck and production build.
- Chromium against the built application and synthetic HTTP fixture:
  `node host-overview-browser.mjs` (Playwright installed, optionally WF_LOCAL_CHROMIUM).
- Actual installed native Ubuntu and isolated Docker samples must be compared against
  corresponding fixed source values, both roles; resource, security, and exact integration
  gates remain mandatory. No deployment/public release is authorized by this document.
