# IronSuite — Codebase Audit & Implementation Map

_Generated: 2026-08-26 · Scope: full read-only audit of `src/main` (~18,900 LOC, 93 Java files) · Source of truth: the code itself, not documentation._

---

## 1. Executive summary

IronSuite is a **FlatLaf Swing shell around a set of Java backend engines**. The audit's single most important finding is a large, systemic gap between **what the UI advertises** and **what is actually wired and functional**:

- The **passive / observational tooling is genuinely real and correctly threaded**: Proxy (Netty HTTP + HTTPS MITM), Crawler, Repeater, Parameter Discovery, Decoder, Scope, Site Map, Logger, AI chat, and the reporting stack all do real work.
- The **active / offensive tooling is largely a facade**: Scanner, Intruder, Sequencer, JWT, GraphQL, Smuggling, Race Condition, Collaborator, and Extensions have **real backend engines that are never invoked** ("orphaned"), behind UI panels whose buttons often have **no action listeners** and whose tables show **hardcoded sample data**.
- Two flagship engines are **stubs even in the backend**: `IntruderEngine` builds requests but **never sends them** (returns simulated results), and `ScannerEngine.scanActive` **sends zero requests** (it reflects existing params and mislabels that as active scanning).

The good news: much of the orphaned backend code is competent (correct CVSS v3.1 math, real BouncyCastle certificate generation, a working DNS/HTTP OOB server, parameterized SQL with no injection). The core remediation is therefore less "write from scratch" and more **"wire the real engines to the UI, replace the handful of genuine stubs with real logic, and harden threading/security."**

### Severity headline counts
- **Critical:** 4 (2× extension-loader RCE, active-scan stub, intruder no-op) + the systemic "offensive tools are non-functional" gap.
- **High:** ~20 (security: API-key leak, trust-all TLS, secret logging, CA race; correctness: sequencer entropy, smuggling detection; many placeholder panels; EDT-blocking startup).
- **Medium/Low:** ~80 across all subsystems (resource leaks, unbounded memory, charset bugs, dedup gaps, false-positive-prone checks).

---

## 2. Build environment reality (blocker for local `mvn`)

| Aspect | Finding |
|---|---|
| Toolchain (this sandbox) | **JRE 11 only, no `javac`** — cannot compile here |
| Network | **Egress blocked** (HTTP 403 at proxy) — Maven cannot download dependencies |
| Bundled JDK (`tools/jdk-17.0.2`) | **Windows build** (`.dll`/`.exe`) — won't run in Linux sandbox |
| Dependency cache | **No `~/.m2`** present in sandbox |
| Existing build output | `target/ironsuite-2.1.0.jar` (58 MB fat jar) + `original-…jar` — proves it built before, on the user's machine |
| Tests | **None** — no `src/test`, no JUnit/surefire in `pom.xml` |

**Consequence:** `mvn clean test` / `mvn package` must be run on the user's Windows machine (which has the real JDK 17, bundled Maven 3.9.6, and network). Code changes are made here; the user runs the build and reports errors for iterative fixing.

---

## 3. Implementation map (module → status)

Legend: **REAL** = works · **PARTIAL** = works with real gaps · **STUB** = placeholder/no-op · **ORPHANED** = code exists but nothing calls it · **PLACEHOLDER-UI** = panel with no backend wiring.

### Core networking
| Module | Status | Notes |
|---|---|---|
| HttpParser | REAL | Solid stateless parsing |
| HttpRequestResponse | REAL | Minor char-vs-byte body-offset bug |
| ProxyServer (Netty) | PARTIAL | Real HTTP + CONNECT MITM; interception runs on event-loop thread; per-request backend connect (no pooling); no read/idle timeout |
| SSLContextManager | PARTIAL | Real BC CA/leaf gen; **CA-generation race**, **trust-all upstream**, **CA key under hardcoded password**, unbounded cert cache |
| WebSocketHandler | STUB-ish / ORPHANED | In-memory model only; replay/modify have no transport; not wired to proxy pipeline |
| SessionHandler | PARTIAL | Cookie jar solid; **login-macro execution is a stub** |

### Discovery & persistence
| Module | Status | Notes |
|---|---|---|
| CrawlerEngine | REAL (wired) | Functional BFS but **effectively serial** (blocks on each future), **ignores ScopeManager**, raw-string dedup (no canonicalization) |
| ParamDiscoveryEngine | PARTIAL | Length/status-only heuristic (FP-prone); new HttpClient per request |
| TechFingerprinter | REAL | Loads JSON, real regex matching, ~35 signatures |
| ScopeManager | REAL | Correct default-deny, thread-safe; unanchored `find()` matching |
| ProjectDatabase | REAL | **Fully parameterized SQL, no injection**; missing migrations; single-connection locking |
| LoggerEngine | PARTIAL | Real ring buffer; **logs secrets verbatim**; O(n) trim; doc claims SQLite persistence that doesn't exist |
| OrganizerStore | PARTIAL | In-memory only; **no persistence** despite being in the persistence layer |

### Vulnerability scanner
| Module | Status | Notes |
|---|---|---|
| **Entire scanner subsystem** | **ORPHANED** | Nothing imports/constructs `ScannerEngine`, any `*Check`, or `PayloadMutator`. It never runs. |
| ScannerEngine.scanActive | **STUB** | Sends zero requests; reflects existing params and calls it active scanning |
| 25 `*Check` classes | ~17 REAL / ~8 PARTIAL | Individually decent methodologies; but URL-only injection (POST body untested), payloads not URL-encoded, **no scope gating, no rate limiting** |
| Overclaiming checks | PrototypePollution, CachePoisoning, FileUpload, RequestSmuggling | Report HIGH from reflection / client-side markup that can't confirm the vuln |
| Issue model | Split | Two divergent `ScanIssue` types; **no CVSS carried anywhere** |

### Manual tools
| Module | Status | Notes |
|---|---|---|
| IntruderEngine | **STUB / ORPHANED** | Builds requests, **never sends** ("simulated response"); Sniper deletes original value; O(n²) result list; pool leak |
| SequencerEngine | PARTIAL / ORPHANED | **Entropy math invalid** (per-token char freq, not cross-sample); pool leak |
| RaceConditionEngine | REAL / ORPHANED | Genuine latch barrier + raw sockets; only thread-release sync (not packet sync); unbounded read; no await timeout |
| JwtAnalyzer | REAL / ORPHANED | Genuine none/alg-confusion/brute/re-sign; RS256 claim-edit path throws |
| GraphQLAnalyzer | REAL / ORPHANED | Real introspection for simple schemas; single-level type unwrap; NPE when introspection disabled |
| SmugglingEngine | PARTIAL / ORPHANED | Real raw-socket probes; **detection is timing-only, discards response, leaks socket on timeout** |
| CsrfPocGenerator | REAL / **WIRED** | Functional (via EngagementToolsPanel) |
| ClickjackPocGenerator | REAL / **WIRED** | Functional (via EngagementToolsPanel) |

### API / Collaborator / AI / Extensions / Reporting
| Module | Status | Notes |
|---|---|---|
| ApiImporter | PARTIAL / WIRED | Real OpenAPI 2/3 + Postman **JSON**; **no YAML, no GraphQL, no `$ref`** (crashes on real specs) |
| ApiTestingPanel | PARTIAL | Import+view works; Fuzz/Scan/Auth dead |
| CollaboratorServer / DnsServer / PayloadGenerator | REAL / **ORPHANED** | Working HTTP + UDP-DNS OOB with correlation; **never started** (panel toggle just flips a label) |
| AISecurityAssistant | REAL / partially wired | Real HTTP to Ollama/OpenAI/Anthropic/Google; **Google API key leaked in URL**; **UI never applies cloud config** (stuck on local); does NOT auto-execute (good) |
| ExtensionLoader / ExtensionAPI | REAL / **ORPHANED** | Working URLClassLoader loader; **latent RCE** (loadClass on untrusted JAR during detection; no sandbox); panel is hardcoded mock |
| ReportGenerator | REAL / WIRED | Real escaped HTML + PDF (openhtmltopdf); no Markdown |
| CweDatabase | PARTIAL / WIRED | 23 built-in CWEs; external JSON not bundled |
| CvssCalculator | REAL / WIRED | **Correct CVSS v3.1 base-score math** |

### UI layer (31 files)
- **REAL & correctly threaded:** ProxyPanel, CrawlerPanel, RepeaterPanel, ParamDiscoveryPanel, SiteMapPanel, DecoderPanel, LoggerPanel, ScopePanel, OrganizerPanel, ResponseViewer, HexViewer, StatusBar.
- **PLACEHOLDER-UI (no backend wiring):** ScannerPanel, IntruderPanel, JwtPanel, GraphQLPanel, SequencerPanel, SmugglingPanel, RaceConditionPanel, ExtenderPanel.
- **PARTIAL:** MainFrame (proxy started on EDT; New/Open/Save stubs), DashboardPanel (hardcoded stats), SettingsPanel (Save/Reset persist nothing), ReportPanel (PDF on EDT), CollaboratorPanel (toggle no-op), ComparerPanel (loaders unwired), AIAssistantPanel (test on EDT), RequestEditor (Headers/Params tabs static).
- No use of `SwingWorker` anywhere; background work uses raw threads (correct where present, but no cancellation/progress plumbing for the features that need it).

---

## 4. Prioritized issue register (the ones that matter)

### CRITICAL
1. `ExtensionLoader.java:182` — RCE: `loadClass` on every class in an untrusted JAR during detection runs static initializers before any confirmation. _(latent — orphaned today)_
2. `ExtensionLoader.java:137` — RCE: instantiate untrusted extension with full app privileges; no sandbox/signature. _(latent)_
3. `ScannerEngine.java:383-406` — Active scan is a stub that sends no requests but reports "Reflected Parameter" HIGH.
4. `IntruderEngine.java:302-323` — Fuzzer never sends the built request; returns simulated `status=0,length=0`.

### HIGH — security
5. `AISecurityAssistant.java:236` — Google API key placed in URL query string → leaks to logs/history. FIX: `x-goog-api-key` header.
6. `ProxyServer.java:544` / `SSLContextManager.java:178` — upstream TLS uses trust-all (`InsecureTrustManagerFactory`) / empty trust manager → MITM undetectable. FIX: verify against system trust store by default; opt-in only.
7. `SSLContextManager.java:39` — CA private key persisted under hardcoded password `"ironsuite"`. FIX: per-install secret / OS keystore / restrictive file perms.
8. `LoggerEngine.java:66-80,130-141` — Authorization/Cookie/token material stored verbatim in 50k buffer and exported as plaintext. FIX: scrub secrets before buffering/export.

### HIGH — correctness / threading
9. `SSLContextManager.java:395` — `ensureCAGenerated()` unsynchronized → concurrent first HTTPS requests mint conflicting CAs. FIX: synchronize / eager init at startup.
10. `ProxyServer.java:597` — interception listeners run synchronously on the Netty event loop → a blocking (interactive) intercept freezes the whole proxy. FIX: dispatch off event loop.
11. `SequencerEngine.java:174-201,333-336` — entropy computed per-token (invalid); constant token can score EXCELLENT. FIX: cross-sample estimator + recalibrated thresholds.
12. `SmugglingEngine.java:33,102-124` — detection is timing-only, discards response, leaks socket on timeout. FIX: baseline + differential confirmation + close in `finally`.
13. `CrawlerEngine.java:278-288,176-192,453-464` — ignores ScopeManager; effectively serial; no URL canonicalization → can hit excluded endpoints and re-crawl traps. FIX: scope-gate, concurrent dispatch, canonicalize.
14. `MainFrame.java:41` — proxy bound on the EDT (blocks; throws on EDT if port busy). FIX: start on background thread.
15. **All placeholder attack panels** (Scanner/Intruder/JWT/GraphQL/Sequencer/Smuggling/Race/Extender) — buttons without listeners, hardcoded results. FIX: wire to engines via SwingWorker.

### MEDIUM/LOW (representative — full list in agent reports)
- Resource leaks: `ParamDiscoveryEngine` (HttpClient/request), `IntruderEngine`/`SequencerEngine` (pools not shut down), `TechFingerprinter` (InputStream).
- Unbounded memory: ProxyPanel history, LoggerEngine buffer, SiteMap node map, Intruder `CopyOnWriteArrayList` (O(n²)).
- Charset: pervasive `new String(bytes)` with platform default → use UTF-8.
- ApiImporter `$ref`/YAML/GraphQL gaps; CweDatabase external JSON missing; ReportGenerator no Markdown.
- Many EDT-blocking heavy ops (PDF gen, API import, AI test, CA keygen).

---

## 5. Recommended remediation roadmap

**Track A — Baseline & safety (foundation):**
- Add JUnit 5 + surefire to `pom.xml`; write unit tests for the solid pure-logic units (HttpParser, ScopeManager, JWT, CVSS, TechFingerprinter, PayloadMutator, URL normalization).
- Fix critical/high security issues (extension-loader RCE guardrails, AI key header, TLS trust default, CA key protection, secret-scrubbing logger).

**Track B — Close the fake-vs-real gap (highest user-visible value):**
- Replace genuine stubs: `IntruderEngine` (send real requests), `ScannerEngine.scanActive`, `SmugglingEngine`, `SequencerEngine` entropy.
- Build a real scan scheduler (bounded, cancellable, scope-gated, rate-limited) and register the 25 checks; wire `ScannerPanel`.
- Wire orphaned engines to panels via SwingWorker: Intruder, JWT, GraphQL, Sequencer, Smuggling, Race Condition, Collaborator, Extender.

**Track C — Robustness & performance:**
- Thread-safety (CA race, WS map → concurrent, AtomicLong/Boolean, executor lifecycle).
- Resource-leak fixes and connection reuse.
- Bound unbounded data (ring buffers / pagination) and move EDT-blocking work to SwingWorker.
- URL canonicalization + scope gating in crawler/scanner; charset correctness.

**Track D — Feature completion (per spec, incremental):**
- ApiImporter YAML/`$ref`/GraphQL; ReportGenerator Markdown; OrganizerStore + ProjectDatabase persistence/migrations; WebSocket transport; extension sandboxing.

Each track ends with the user running `mvn clean test` + `mvn package` locally and reporting results for iterative fixing.
