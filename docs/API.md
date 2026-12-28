# WallForge HTTP API (v0.1 read-only and v0.2 Safe Apply)

All user-specific routes require a `__Host-wallforge-session` HTTPS-only cookie, Linux PAM authentication, and membership in `wallforge-admin` or `wallforge-viewer`. Membership is rechecked on every request.

| Method | Path | Permissions | Description |
|---|---|---|---|
| GET | `/api/health` | public | Service health without host details |
| GET | `/api/auth/csrf` | public, rate limited | Antiforgery token; candidate v0.3.9+ also returns the current validated lease’s public `instance` (or `null`) |
| POST | `/api/auth/login` | public, rate limited + CSRF | Body `{userName,password}`; returns `{userName,role}` |
| GET | `/api/auth/me` | authenticated | Current account and up-to-date role |
| POST | `/api/auth/logout` | authenticated + CSRF | Terminates the session; candidate v0.3.9+ requires `{instance}` |
| POST | `/api/auth/renew` | authenticated + CSRF, candidate v0.3.9+ | `{instance}` matching current validated lease; returns updated server metadata |
| GET | `/api/host/firewall` | admin or viewer | UFW availability, active/inactive status, raw numbered rules |
| GET | `/api/host/firewall/rules` | admin (candidate only) | authoritative active UFW structured rows, snapshot and identity |
| GET | `/api/host/users` | admin or viewer | Read-only local users and groups |
| GET | `/api/audit` | admin only | Bounded in-memory activity records |

The v0.1.0 release has no write endpoints. v0.2.0 adds the narrow Safe Apply routes below; `POST /api/host/firewall` remains unsupported, and Linux accounts, SSH and sudo stay read-only.

## v0.2.0 Safe Apply API

Every route below is admin-only and rechecks authorization. Every POST requires same-origin HTTPS and identity-bound antiforgery header. The root agent must be installed with native systemd, active UFW and a recoverable management path.

| Method | Path | Payload | Result |
|---|---|---|---|
| GET | `/api/host/firewall/changes/history` | none | Admin-only last 100 durable host event summaries, UTC/actor/event/change ID |
| GET | `/api/host/firewall/changes/pending` | none | `{pending:false}` or pending change ID, actor, epoch-seconds `deadlineUtc`, before/after rule lists |
| POST | `/api/host/firewall/changes/preview` | `{operation,index,rule}` (create/global state); update/delete also `snapshot,identity` | actor-bound preview with `changeId`, old/new rule, expiry and protected ports |
| POST | `/api/host/firewall/changes/apply` | `{changeId}` | pending change, before/after and confirm deadline |
| POST | `/api/host/firewall/changes/confirm` | `{changeId}` | `{pending:false}` after committing unchanged post-image; initiating actor only |
| POST | `/api/host/firewall/changes/rollback` | `{changeId}` | `{pending:false}` after restore; any authorized admin |

`operation` is `create`, `update` or `delete`. For create, `index` is null; for update/delete, use current 1-based UFW numbered rule **and** the snapshot and identity from the structured GET. Stale values are rejected. `rule` is null for delete, otherwise a strict object: integer `family` 4 or 6, `action` `allow`/`deny`/`reject`, `protocol` `tcp`/`udp`, explicit `source`/`destination` IP/CIDRs of the chosen family, integer `portStart`/`portEnd`. Do not send shell text or unrecognized fields. Preview cannot mutate host state; it expires after 120 seconds. Apply first writes an independent durable snapshot and opens a 90-second confirmation window. Check pending after interruptions. 401 unauthenticated/revoked, 403 forbidden, 400 malformed/CSRF, 409 conflict/validation/expired/busy, 503 agent unavailable/interrupted. Never retry applying an uncertain operation blindly: read pending and wait/recover. No externally exposed agent port. See [security boundary and test scope](V0.2.0_VALIDATION.md).

## Antiforgery flow

```text
GET /api/auth/csrf -> {"token":"..."}
POST /api/auth/login
  Cookie: __Host-wallforge-xsrf=...
  X-WallForge-CSRF: ...
  Content-Type: application/json
  {"userName":"alice","password":"..."}
```

For candidate v0.3.9+ (unpublished), `/api/auth/login` and `/api/auth/me` return `{userName,role,mode,instance,issuedAtUtc,expiresAtUtc,absoluteExpiresAtUtc,serverTimeUtc}`. After login, obtain a fresh `/api/auth/csrf` response `{token,instance}`. Only accept that token when the response's public `instance` matches the accepted session. The label is not a credential. Both `/api/auth/renew` and `/api/auth/logout` require same-origin HTTPS, the protected cookie, identity-bound CSRF, and JSON `{instance}` matching that cookie's live server lease. A stale/invalid instance cannot renew or revoke a replacement lease. Passive reads never renew; renewal is limited to 20 minutes idle and the original 8-hour maximum. Revocation/expiry/server restart invalidates the lease; unavailable status checks fail closed (503), and logout may still revoke its own live cookie-bound lease. No mutation is replayed automatically.

Use same-origin HTTPS access (or a trusted local TLS reverse proxy). Avoid recording passwords in proxy logs or command history.

## v0.3.0 native services (admin only)

| Method | Path | Contract |
| --- | --- | --- |
| GET | `/api/host/services/inventory` | `units[]` with unit/load/active/sub/boot/actions; `catalog[]` with package/unit/installed/candidate/job |
| GET | `/api/host/services/logs?unit=nginx.service` | bounded `entries[]` (timestamp/message); allowed units ufw.service, ssh.service, nginx.service |
| POST | `/api/host/services/action` | `{unit,action,acknowledged:true}`; admin plus CSRF; response means accepted/dispatched, not independently verified final state |

Operations: nginx.service start/stop/restart/enable/disable; ssh.service start/enable; `install` uses package name rather than unit (`nginx`, `openssh-server`, `ufw` only). `enable`/`disable` of UFW engine use existing Safe Apply preview with null index/rule, apply and confirm/rollback. Boot enable/disable runs a separate fixed native helper with scoped systemd/SysV link directories. Package operations run fixed native systemd units and block other mutations during installation. Unknown/unsafe operations refused; no arbitrary APT options or service names. Journal has bounded size and heuristic redaction, not a guarantee of no sensitive content. Read-only viewers cannot access the service administration endpoints.

### Unpublished candidate deployment mode

The session mode can also be `docker-writable-lab` only with the host launcher attestation. Role/CSRF checks and the root protocol remain identical; operations apply only to the container. See [contract](DOCKER_LAB_WRITABLE.md).

## Unreleased candidate: dynamic local APT catalogue (#19)

`GET /api/host/services/packages?q=nginx&limit=20` — admin only; catalogue listing read-only on supported native Linux, standard explicitly enabled read-only Docker lab and separately attested writable Docker lab. Literal name substring, max 64 normalized ASCII chars; limit 1–25 (default 20). Next page: send the same `q` and `limit`, `after` from `nextCursor` and `cacheVersion` from the last successful response. No total count or unlimited page.

Response: `query, limit, items, nextCursor, cacheVersion, indexCount, oldestIndexUtc, newestIndexUtc, observedAtUtc, readOnly`. Each item: `name, description, installedState, installedVersion, candidateState, candidateVersion, installationSupported, serviceEvidence, units, unitsTruncated`. Nullable versions/descriptions signal unknown/none according to their respective state; installed state is installed/not-installed/unknown, candidate available/none/unknown. Service evidence installed-package-file-list/no-unit-in-installed-file-list/unknown; ownership evidence is not runtime membership. At most 12 directly owned unit-file names. Installation support is a legacy selected allowlist indicator when deployment mode CanMutate (native or attested writable lab), never for standard read-only or restricted lab. It is not approval for the general transaction preview; that separate endpoint evaluates exact graph eligibility. Listing itself does not mutate.

400 invalid query/cursor, 401/403 unauthorized, 409 busy/cache generation changed (restart search), 429 bounded read rate, 503 unavailable or resource-limit failure. No network refresh, mutation or privileged fallback. See [catalogue help](APT_CATALOGUE.md). Not present in published 0.3.0.

### Selected package metadata failure — development candidate (#25, not shipped)

Native and attested writable-lab `catalog[]` add `metadataState`: `ready`, `retryable` (known APT exit-100 cache synchronization race persisted after one bounded retry), or `unavailable` (other read/parse failure). Non-ready versions are `unknown`, not `(none)`; actual systemd units and install job states remain visible, and the UI has no install affordance until reliable versions are available and no package job is active. Refresh is an explicit new inventory read, not `apt update`. APT policy is one fixed eight-second read of the three allowed package names with binary cache writes disabled, at most one retry after 100ms for the specific known race. Root journal retains bounded diagnostics; the API does not expose stderr. No new mutation permissions, recovery lock or automatic package retry. A persistent failure is not a successful install; inspect APT/agent locally.

## Candidate-only reviewed APT package transactions (#31/#32)

See [APT transaction contract and safety policy](APT_TRANSACTIONS.md) for role/CSRF, installed upgradable inventory, preview/confirmation, persistent actor-scoped jobs and exact signed package validation. Not available in the published 0.3.0 or existing read-only lab; no package rollback is implied.

The fixed selected legacy action install (only absent nginx/ufw/openssh-server) is a separate named, explicit acknowledgement flow. The root worker verifies signed fresh-only dependencies under APT locks; any existing-package upgrade/removal/held change is refused. No generalized protected package exception.
### Candidate agent response allocation path (#17, not shipped)

HTTP success data and conflict/unavailable status contracts are unchanged. Bounded pooled response buffers are cleared on return; only independently owned validated JSON bytes are sent to the response, after disposal of the parser and buffer. The original 524,288-byte framed limit, 45-second deadline, single in-flight broker, role/CSRF checks and independent recovery stay unchanged. See [evidence and qualification limits](AGENT_RESPONSE_ALLOCATION.md).

## Unreleased structured firewall rows (#47)

See [FIREWALL_RULE_INVENTORY.md](FIREWALL_RULE_INVENTORY.md) for GET /api/host/firewall/rules, snapshot/identity-bound update/delete, read-only limitations and pending per-rule toggle.

## Unreleased protocol capability P0 (#61)

Structured rule inventory includes optional ruleCapabilities with qualified/observed UFW version, protocol/family/selector availability. Existing normalized rule schema keeps integer bounds for bounded TCP/UDP and single-port any; both null for supported portless protocols. Broad any/TCP/UDP with no destination port protected; any range/list rejected before dry-run/apply. See [UFW_CAPABILITIES.md](UFW_CAPABILITIES.md) for precise version gate and limitations. No arbitrary CLI protocol or framework change.

## Unreleased typed TCP/UDP port selectors P1 (#70)

`ruleCapabilities.portSelectors`: `available` only for exact qualified package, `protocols:["tcp","udp"],maxUnitsPerSelector:15,rangeUnits:2,sourceOptional:true,destinationRequired:true,numericOnly:true`. A new extended rule carries all seven old keys, but `portStart` and `portEnd` are null, plus both `sourcePorts` and `destinationPorts` arrays of numeric inclusive pairs `[[start,end],...]`. Empty source means any; destination must be bounded and exclude SSH/management ports. Sorting is canonical, duplicate/overlap intervals rejected; ranges count two units. No named services or generic multiport. A source-any single destination interval canonicalizes to the old normalized keys instead. Inventory display fields `sourcePort` and `destinationPort` are authoritative numeric strings, never reparsed as requests. Existing row snapshot/identity and preview/apply/pending/confirm/rollback contract unchanged; selected/resultRule can contain the extended shape. See [exact semantics and safe migration](UFW_CAPABILITIES.md). An old UI must not be used to edit these extended rows. No public release or current installation change.

## Unreleased host direction and interface P2A (#75)

`ruleCapabilities.directionSelectors`: `available,directions:["in","out"],outboundRequiresBothPorts:true,routeAvailable:false,interfaceAvailable,interfaces:[{name,index}]`. Only existing kernel names satisfying the bounded safe-name policy are exposed to admin. Rules may include the additional pair `direction` and `interface` (null means any interface). Both must be supplied together. Missing or `in/null` is canonical legacy/P1 inbound. Host OUTPUT requires explicit TCP/UDP with both P1 numeric port arrays nonempty and excluding every protected management/SSH port on both sides; no source-only, wildcard, any or portless outbound mutation. Incoming protections remain unchanged. Rows expose authoritative `direction` and `interface`, null if unknown. Interface-specific row snapshot binds relevant kernel index; preview and pending additionally expose bounded `interfaceBindings` mapping name to observed index, and apply/confirm fail closed on changed index. Selected/resultRule can contain new pair; older pending journals omit it. No shell, interface/route modification, forwarding enable, default policy change or route/FORWARD support in P2A. Older UI must not edit new scoped rows. See [capabilities and limits](UFW_CAPABILITIES.md). Not shipped.

## Unreleased routed/FORWARD P2B (#78)

`ruleCapabilities.routeSelectors` independently reports `available,protocols:["tcp","udp"],requiresDistinctInterfaces:true,requiresBothPorts:true,requiresExplicitNetworks:true,forwardingReadOnly:true,reloadPolicyQualified,liveReloadQualified,reloadPolicyDigest,configuredDefaultPolicy,families:[{family,forwarding:"enabled"|"disabled"|"unavailable",available,eligibleInterfaces:[{name,index}]}]`. `directionSelectors.routeAvailable` mirrors the route capability; host `directions` remains in/out. Available requires at least two actually forwarding-enabled eligible interfaces for that family but does not approve any selected rule. The normalized route rule carries existing seven keys with null old bounds, both nonempty P1 numeric port arrays, `direction:"route",interface:null,inputInterface:string,outputInterface:string`. Explicit distinct eligible existing interfaces, non-wildcard non-overlapping source/destination networks, both selectors exclude protected ports. Route row `direction:"route",inputInterface,outputInterface`; host rows have null route fields. Preview/pending `routeBindings:[{family,inputInterface,outputInterface,forwarding:true,reloadPolicyDigest}]` plus existing interfaceBindings; actual forwarding on global+both links and qualified reload policy digest revalidated throughout. Existing UFW global toggle blocked if route tuple/body exists, disabled desired state guard retained. No route/sysctl/global/default/bridge/NAT write capability. Exact active stock dual-stack default/ufw.conf config and active sysctl values from qualified Ubuntu UFW 0.36.2-6 required (IPv6=yes, INPUT/FORWARD DROP, OUTPUT ACCEPT, application SKIP, MANAGE_BUILTINS=no, fixed stock path, empty modules, ENABLED=yes, LOGLEVEL=low); alternate settings unavailable. Whole-line comments/blank lines and equivalent all-dot sysctl keys qualify; raw config bytes digest-bound. Existing stock init hooks must be regular root-owned, non-executable and byte-identical to distro templates (absent hooks allowed and digest-bound); exact installed stock framework required. Live stock sysctls and both-family built-in/default-policy chains must match configuration. Every pending mutation involving a routed rule **or any persisted routed snapshot**, including host-only edits, binds qualified live ordered FORWARD preimage; opaque/unverified routed records refuse mutation. Even if no native routed records exist, ordinary host/global-toggle mutation and recovery require a fixed both-family filter listing proving no direct live-only entries in the owned user-forward chains; unobservable or external direct entries fail closed and drift while pending retains durable preimage/journal. Recovery checks current policy and live stock values before reload, refuses external live route changes outside a completed Apply’s exact images, and verifies exact restored ordered FORWARD body alongside durable preimage; on drift or failed proof restore durable records, refuse unsafe reload or false verified recovery, retain journal. Old routed journals without proof need local recovery. Missing prerequisites read-only/unavailable. No arbitrary shell, deployment or production. [Details](UFW_CAPABILITIES.md).

## Unreleased native per-rule logging and comments (P2C, #89)

Provisionally integrated P2C backend/UI, exact Ubuntu UFW 0.36.2-6. `ruleCapabilities.annotationSelectors` reports `available,logModes:["none","log","log-all"],commentMaxUtf8Bytes:96,protocols:["tcp","udp"],directions:["in","out"],rateLimitPerMinute:3,rateLimitBurst:10,commentMetadataOnly:true`. Availability requires the same qualified stock active dual-stack reload configuration and live policy as P2B, plus an exact bounded ordered match of all UFW-owned host primary/logging chains with the persisted tuples and numbered projection. It is not approval for any individual rule.

A host bounded TCP/UDP normalized rule optionally carries **both** `logMode` and `comment`. The latter is null or nonempty NFC plain text (Unicode letters/numbers, ASCII spaces and `.,_-:()`, max 96 UTF-8 bytes, no outer spaces or reserved whole-token UFW parser words). `none` + null canonicalizes to the legacy shape. No route annotations, portless/any protocol, raw rule, named application, arbitrary text/shell, or arbitrary logging rate. Existing protected ports and both outbound selectors remain protected. Updating an existing annotated rule requires both explicit fields, including when removing both, so a legacy client cannot silently erase annotations. The provisional integrated UI explicitly shows and compares these fields and canonical host networks; an annotated apply requires verified non-authorizing recovery marker storage before dispatch. Inconsistent or lost pending proof remains recovery-only, no POST replay. No production release or combined native qualification yet.

The UFW CLI receives fixed argv and the comment as one token; authoritative metadata is UFW UTF-8 hex `comment=`, not a kernel comment. `log` adds NEW-only match, `log-all` does not add that filter: both log only traffic reaching this rule, at stock per-rule 3/minute burst 10, not every host packet. Kernel logs may contain packet metadata and increase journal volume; no global logging changes are made. Both families' actual ordered primary and logging chain images are checked before/after mutation and before confirmation; all native/opaque annotation references require qualified reload or rejection. Direct live-only logging rules, even bare RETURN or direct goto references, block unguarded host or global toggle changes. Global logging-off sentinels are deliberately unqualified rather than guessed; use local console in that state. Global toggle is blocked while native annotations are persisted. Unqualified rollback restores durable file and disabled desired-state preimage, retains journal and does not claim live recovery. New persisted annotations during an originally unguarded pending mutation (including comment-only external edits) set a sticky journal marker before durable restoration, never trigger automatic live reload or permit confirmation even if the old afterimage returns, and can clear only when a read-only exact owned preimage proof passes after console/boot recovery. No product forwarding/sysctl/route/default/NAT/global logging changes. Existing earlier external chains are not certified; no guarantee of zero UFW stop/start transient or restoration of dynamic counters/rate tokens. P2C remains unreleased until exact native gates and independent review.
