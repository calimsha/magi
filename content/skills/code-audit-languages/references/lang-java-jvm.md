
# Code Audit — Java / Kotlin / Scala (JVM)

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: the analyser needs a **working build**: a CodeQL database for Java is
build-traced, so if the project does not compile you have no database. Budget for that first.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| Spring MVC / Boot | `@RestController`, `@Controller`, `@RequestMapping`, `@GetMapping`… | yes |
| Spring WebFlux | `RouterFunction`, `@RequestMapping` on reactive types | yes |
| Jakarta / JAX-RS | `@Path`, `@GET`/`@POST`, `@Provider` | yes |
| Servlet | `doGet`/`doPost`, `web.xml`, `@WebServlet`, `Filter` | yes |
| Struts | `struts.xml`, `ActionSupport` subclasses | partly |
| JSF | `@ManagedBean`, `faces-config.xml`, ViewState | partly |
| Micronaut / Quarkus / Vert.x | `@Controller`, `@Route`, `router.route(...)` | partly |
| Kafka / JMS consumers | `@KafkaListener`, `@JmsListener` — the queue is the source | partly |
| Spring Boot Actuator | nothing in the app's routes — `spring-boot-starter-actuator` on the classpath registers them | **no** |
| gRPC | generated `*ImplBase` subclasses, `ServerInterceptor` registration | partly |
| Android | `Activity`/`Service`/`Receiver` in the manifest, exported components, `@JavascriptInterface` | partly: the Java extractor reads Kotlin/Java app code; calibrate on a known positive, and see `references/mobile-native-source.md` for the platform entry points and `mobile-methodology` for the manifest workflow |

Parameter binding matters as much as the route: `@RequestParam`, `@PathVariable`,
`@RequestBody`, `@RequestHeader`, `@ModelAttribute` — and `@ModelAttribute` in
particular binds a whole object graph, which is where mass assignment lives.

Three rows are not routes: queue listeners run under the worker's identity and actuator
endpoints are registered by a dependency, so a route grep sees neither
(`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`); gRPC and its interceptor coverage are
`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`.

## Building the database

```bash
# Buildable project — let CodeQL trace the real build (job_start; log: /workspace/tmp/db.log):
codeql database create /workspace/recon/db --language=java \
  --source-root=/workspace/<name> \
  --command='mvn -B clean compile -DskipTests'
# Gradle:  --command='./gradlew --no-daemon clean compileJava'
```

Maven and Gradle are in My-Resources; a JDK ships with the image. Set `JAVA_HOME` to a version the project
builds with (a Java 8 project against JDK 21 fails in ways that look like CodeQL failures).

**Read the build log before trusting the database.** A partial build produces a partial
database, and a partial database produces zeros that mean nothing:

```bash
codeql database print-baseline /workspace/recon/db     # what actually got extracted
grep -ciE 'error|BUILD FAILURE' /workspace/tmp/db.log
```

If the project will not build, options in order: fetch the vendor's own build container;
extract from a released JAR/WAR by decompiling (`jadx`, installed) and auditing the
decompiled tree with semgrep, accepting reduced fidelity; or drop to grep + semgrep and
say in the write-up that no interprocedural analysis was performed. Do not pretend a
failed build produced a clean.

## Sink catalogue

**Deserialization** — `ObjectInputStream.readObject`, `XMLDecoder.readObject`,
`XStream.fromXML`, Kryo, SnakeYAML `new Yaml().load()`, Jackson with
`enableDefaultTyping`/`@JsonTypeInfo` on a polymorphic base, Fastjson `autoType`. The
gadget chain is the exploit; the audit question is whether untrusted bytes reach any of
them and what is on the classpath.
→ `web-injection-deserialization`

**A data file that names classes.** The assumption "a record file is data, so reading it is not
deserialization" fails when the reader builds objects from a schema embedded in the file: Parquet
read through Avro (`parquet-avro`, `AvroParquetReader`). Where: `mvn dependency:tree
-Dincludes=org.apache.parquet:parquet-avro`, then uploads, lake ingestion and bucket readers. Test
on a local JVM: a marker class whose public constructor takes one `String` and prints `MARKER`; your own
Parquet file, one row, whose embedded Avro schema names it in a string field's `java-class` property;
read it with `AvroParquetReader`. Proof: `MARKER`. Not it: a Parquet reader that does not go through
Avro, or one that refuses the class as "not trusted" (the fix's package list,
`org.apache.parquet.avro.SERIALIZABLE_PACKAGES`; `*` turns it off).

**Expression languages** — SpEL (`SpelExpressionParser().parseExpression(userInput)`,
`@Value`, `@PreAuthorize` with a concatenated expression), OGNL (Struts), MVEL,
Jakarta EL, Thymeleaf fragment expressions (`th:fragment` from a variable). All are RCE.
→ `web-injection-ssti`

**JNDI** — `InitialContext.lookup`, `@Resource` with a dynamic name, and any logging of
attacker-controlled data on a vulnerable Log4j (`${jndi:...}`, CVE-2021-44228). Check
the Log4j version even when the sink looks unreachable — the sink is *every* log call.
→ `web-injection-other`

**Reflection** — `Class.forName`, `ClassLoader.loadClass`, `Method.invoke`,
`Constructor.newInstance` with an attacker-influenced name; Spring's
`BeanUtils.copyProperties` / `WebDataBinder` without an allowlist (mass assignment, and
Spring4Shell via `class.module.classLoader`).

**SQL** — string-concatenated JDBC `Statement`, JPQL/HQL built with `+`, MyBatis `${}`
(interpolated) versus `#{}` (parameterized). `@Query` with SpEL/concatenation in Spring Data.
→ `web-injection-sqli`

**XXE** — `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `Transformer`,
`Unmarshaller`, `SAXReader` without `disallow-doctype-decl` / external-entity features
disabled. JVM defaults are unsafe; the absence of hardening calls *is* the finding.
→ `web-injection-xml`

**Path traversal / zip slip** — `new File(base, userPath)`, `Files.newInputStream`,
`ZipEntry.getName()` used unvalidated during extraction, `ResourceUtils.getURL`.
→ `web-authz`

**SSRF** — `URL.openConnection`, `HttpClient`, `RestTemplate`, `WebClient`, `OkHttp`
with a caller-supplied URL.
→ `web-injection-ssrf`

**Command** — `Runtime.exec`, `ProcessBuilder`. `Runtime.exec(String)` tokenizes
naively and `ProcessBuilder(List)` does not — the second is safer but still exposed to
argument injection, and on Windows to the batch-file shape in the spine.
→ `web-injection-other`

**Authorization** — `@PreAuthorize`/`@Secured`/`@RolesAllowed` present or absent per
method; Spring Security `HttpSecurity` matcher order (first match wins, so a broad
`permitAll()` above a specific `authenticated()` silently opens it); `@Transactional`
and security annotations on non-public or self-invoked methods, where **Spring's proxy
does not apply them at all**.
→ `web-authz`

Spring Security's CSRF and session settings (`csrf.disable()`, `ignoringRequestMatchers`,
`sessionFixation()`, cookie flags) and JWT libraries (`JWT.decode` versus `verify`, jjwt `parse` before 0.12,
`NimbusJwtDecoder` audience/issuer validators): `skill_ref('code-audit-methodology', 'session-csrf-review')`,
`skill_ref('code-audit-methodology', 'crypto-token-validation')`.

## JVM-specific footguns

**Self-invocation defeats proxies.** `this.securedMethod()` inside the same bean bypasses
the Spring AOP proxy, so `@PreAuthorize` and `@Transactional` do not run. A grep for the
annotation shows a protected method; the call path shows it unprotected.

**Matcher and filter ordering.** Security config is ordered, and the audit question is
the order, not the presence. Same for servlet filters and `@Order` beans. A page framework whose
request names a page and a service or action (Tapestry): `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')` § A second selector names another handler.

**`equals`/`hashCode` and secret comparison.** `String.equals` on a token is
timing-variable; `Arrays.equals` on a MAC likewise. Look for `MessageDigest.isEqual`.

**Integer overflow in size checks.** `if (offset + length > buffer.length)` overflows;
the JVM does not trap it.

**Serializable classes with `readObject`.** Any custom `readObject`/`readResolve` in the
first-party tree is a potential gadget in someone else's chain — relevant even when
you cannot reach it, because it widens the target's own exposure.

**Kotlin/Scala do not change the sinks.** They change what the source looks like
(`@RestController` on a Kotlin class, Play's routes file) but every JVM sink above still
applies, and CodeQL's Java extractor handles Kotlin.

**No in-JVM sandbox from JDK 24.** The assumption "a policy confines the plugins, scripts or tenant
code this JVM runs" fails: the Security Manager cannot be enabled, `-Djava.security.manager`
(`=allow` too) fails at startup and `System.setSecurityManager` throws
`UnsupportedOperationException`. Signal:
`java.security.manager`/`java.security.policy` in launch scripts or docs; `System.setSecurityManager`,
`AccessController`, `Policy` in source; and a deployment on 24+ that started by dropping the flag.
Test: `jshell`, `System.setSecurityManager(new SecurityManager())`. Proof: the deployed version, the
policy the product relies on, and locally a confined plugin doing what the policy denies. Not it:
isolation by container or seccomp; JDK 17-23 with the manager enabled, which still enforces.

## Analysers

If CodeQL is missing, hand back the prerequisite, continue Semgrep/manual review and record the coverage gap.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — the right tool here, given a working build. Stock query suite:
  `codeql/java-queries:codeql-suites/java-security-extended.qls`.
- **`semgrep`** (installed) — no build needed, so it is the fallback when the project
  will not compile, and the best tool for annotation-presence questions
  (`@PreAuthorize` missing on a controller method).
- **`jadx`** (installed) — decompile a JAR/WAR/APK when there is no source.
- Optional, operator-provisioned: `dependency-check` for CVE-bearing dependencies.
  If missing, hand back the exact prerequisite.

## Next steps

- The build will not succeed, or the framework is in-house → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Triaging a large `java-security-extended` result set → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving a gadget chain actually reaches → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- The entry point is a Kafka/JMS listener or an actuator endpoint → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`; a gRPC method → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`
- `MultipartFile.getOriginalFilename()`, `spring.servlet.multipart.*` limits, zip slip → `skill_ref('code-audit-methodology', 'upload-pipelines')`; `server.error.include-*`, actuator exposure, logged secrets → `skill_ref('code-audit-methodology', 'error-handling-logging')`; `@Transactional` isolation, `@Version`, shared singleton state → `skill_ref('code-audit-methodology', 'resource-exhaustion')`, `skill_ref('code-audit-methodology', 'concurrency-races')`
- Kotlin on Android → `references/mobile-native-source.md`
- Gadget chains and exploitation → `web-injection-deserialization`; EL/SpEL → `web-injection-ssti`
