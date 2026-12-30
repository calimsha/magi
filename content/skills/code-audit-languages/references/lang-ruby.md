
# Code Audit — Ruby / Rails

Scope/ROE and severity caveats: see `code-audit-methodology`.

File-specific: Rails is convention-driven, so most findings are *absences* (a missing `strong_parameters`
call, authorization check or scope). Grep for what is there; audit for what is not.

## Entry points

| Framework | Declaration to grep | Modelled by stock CodeQL |
|---|---|---|
| Rails | `config/routes.rb`, controller actions, `ActionCable` channels | yes |
| Sinatra | `get '/x' do ... end` | partly |
| Grape | `resource`/`get`/`post` blocks | partly |
| Sidekiq / ActiveJob | `perform` methods — the queue is the source | partly |
| Rack middleware | `call(env)` | partly |

`rails routes` (or `config/routes.rb`) is a reliable entry-point inventory, but `resources :x` generates seven
actions at once and wildcard/glob routes (`get '*path'`) are easy to under-count.

Sources: `params` (which merges query, body and route segments — so a route segment can
shadow a body key), `request.headers`, `cookies`, `session` where it is client-side,
uploaded files, and `ENV` where influenced.

Two rows sit outside that inventory: Sidekiq/ActiveJob `perform` methods run under the
worker with no principal (`skill_ref('code-audit-methodology', 'entrypoints-async-operational')`), and ActionCable channels
dispatch many actions behind one connection check, with `stream_from` taking the stream
name as the authorization object (`skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`).

## Sink catalogue

**Code execution** — `eval`, `instance_eval`, `class_eval`, `binding.eval`, `send`/
`public_send` with a caller-supplied method name, `constantize`/`safe_constantize`/
`const_get` on user input (turns a string into a class, then often into a call),
`Kernel#open` with a `|` prefix (`open("|cmd")` executes), `%x{}`, backticks, `system`, `exec`.
→ `web-injection-other`

**Deserialization** — `Marshal.load` (arbitrary code execution; universal gadget chains
are public), `YAML.load` on old psych versions / `YAML.unsafe_load`, `Oj` in compat mode
with object mode enabled, `Psych.load` with `aliases: true` on untrusted input. A
Rails message forged with a known `secret_key_base` is RCE only where its serializer reads Marshal.
Cookies: `cookies_serializer` `:marshal` (what an unset value means below `load_defaults` 7.0),
`:hybrid` or `:json_allow_marshal`; under `:json` the cookie forges the session and no more. Other
signed messages (`MessageVerifier`, Active Storage ids) follow `active_support.message_serializer`:
`:marshal` before 7.1, `:json_allow_marshal`, which still reads Marshal, from 7.1.
→ `web-injection-deserialization`

**SQL** — `where("name = '#{params[:q]}'")`, `find_by_sql`, `order(params[:sort])`,
`pluck`/`select`/`group`/`joins` with interpolated strings. **`order` and `group` cannot be
parameterized** and are usually concatenated; an allowlist of column names is the only correct pattern.
→ `web-injection-sqli`

**Mass assignment** — a controller without `params.require(...).permit(...)`, or with
`permit!`, or `update_attributes(params[:user])` in old code. `permit!` is a deliberate
"allow everything" and is a finding wherever the model has a role, admin or ownership
attribute.
→ `web-injection-other`

**XSS** — `raw`, `html_safe`, `<%== %>`, `sanitize` with a permissive tag list,
`content_tag` with unescaped attributes, `link_to` with a `javascript:` href, JSON
rendered into a `<script>` block. ERB escapes by default, so the sink is the explicit
`html_safe`.
→ `web-xss`

**Path traversal / file** — `File.read`/`open`/`send_file`/`render file:` with a
caller-supplied path; `render` with a user-controlled template name (also SSTI-adjacent);
`Dir.glob` with injected patterns.
→ `web-authz`

Active Storage (public blob routes, `identify: false`, inline content types) and CarrierWave/Shrine
validation: `skill_ref('code-audit-methodology', 'upload-pipelines')`.

**SSRF** — `Net::HTTP`, `open-uri`, `HTTParty`, `Faraday`, `RestClient` with a
caller-supplied URL. `open-uri` overrides `Kernel#open`, which is how an SSRF becomes
command execution.
→ `web-injection-ssrf`

**SSTI** — ERB/Haml/Slim compiled from a user-supplied template string
(`ERB.new(user_input).result`), `render inline:`.
→ `web-injection-ssti`

**XXE** — Nokogiri with `NOENT`, `LibXML`, `REXML` (also DoS-prone in old versions).
→ `web-injection-xml`

**Authorization** — `before_action :authenticate_user!` present per controller and its
`only:`/`except:` lists; Pundit `authorize` / CanCan `load_and_authorize_resource`
actually called in each action; scoping through the current user
(`current_user.posts.find(params[:id])`) versus a global lookup (`Post.find(params[:id])`),
the standard Rails IDOR shape.
→ `web-authz`

The filter chain, Pundit/CanCan verification after-actions, nested-attributes re-parenting, `permit!` and
hash-condition injection are worked as ordered checks in `skill_ref('code-audit-methodology', 'framework-checks-rails-aspnet-node')`; session
fixation (`reset_session`), `cookies_serializer` and `protect_from_forgery`/`skip_forgery_protection` in
`skill_ref('code-audit-methodology', 'session-csrf-review')`.

## Rails footguns

**`Post.find(params[:id])` without scoping.** The most common Rails authorization bug: fetched globally,
ownership assumed. Check each `Model.find(params` for a preceding authorization call.

**`skip_before_action`.** One line disables an inherited authentication filter for a
controller or an action. Enumerate every occurrence.

**`params` merging.** Route segments, query and body all land in one hash, so a route
parameter can shadow a body key an authorization check reads. Where both are used,
ordering decides.

**`send`/`public_send` with `params[:action]`-ish input.** A dispatcher pattern that
turns a string into a method call; `public_send` limits it to public methods, which is
still a large surface.

**Callbacks with `if:`/`unless:` conditions.** An authorization callback guarded by a
condition that is false in the interesting case is present in a grep and absent in
practice.

**`secret_key_base` in the repo or derivable.** With it, session cookies are forgeable,
and deserializable into RCE under a Marshal-reading serializer (sink catalogue above). Check `config/credentials.yml.enc` and its
key file, and git history per `skill_ref('code-audit-methodology', 'secrets-history')`.
What a `secret_key_base` forges, how to tell a placeholder from a real one, and why a key in the tree is not
exercised against a live host: `skill_ref('code-audit-methodology', 'framework-secrets')`.

**Regex anchors.** Ruby's `^`/`$` match line boundaries: `/^https?:\/\/example\.com/` is bypassable with a
newline; use `\A`/`\z`. Check URL and email validators.

**`to_s` on a hash in a query.** Ruby's implicit conversions make it easy to pass a
structure where a scalar was expected — the Ruby analogue of the NoSQL operator-injection
shape.

## Analysers

- **`brakeman`** (installed) — the right first pass on any Rails tree. Run it as a `job_start` job and triage
  its JSON; do not discard Weak confidence results without reading them.
  For exec/jobs, use the Ruby wrapper invocation in
  `skill_ref('code-audit-methodology', 'tooling-and-reading')`: `brakeman` alone is an interactive zsh alias.

If CodeQL is missing, hand back the prerequisite, continue Semgrep/manual review and record the coverage gap.

- **`codeql`** (operator-provisioned: check `command -v codeql`) — buildless Ruby extractor. Stock query suite:
  `codeql/ruby-queries:codeql-suites/ruby-security-extended.qls`. Better than brakeman at interprocedural
  taint, worse at Rails-convention findings; run both.
- **`semgrep`** (installed) — for the convention greps above (`skip_before_action`,
  `Model.find(params`, `permit!`).
- Optional: `bundler-audit` for dependency CVEs.

## Next steps

- A non-Rails or in-house framework → `skill_ref('code-audit-methodology', 'framework-modeling')`
- Triaging combined brakeman + CodeQL output → `skill_ref('code-audit-methodology', 'taint-triage')`
- Proving an IDOR or a missing-scope finding → `skill_ref('code-audit-methodology', 'dynamic-verification')`
- Mapping which callbacks actually run on a path → `skill_ref('code-audit-methodology', 'authz-mechanism-mapping')`
- The entry point is an ActionCable channel → `skill_ref('code-audit-methodology', 'entrypoints-rpc-realtime')`; a Sidekiq/ActiveJob worker → `skill_ref('code-audit-methodology', 'entrypoints-async-operational')`
- `find_or_create_by` without a unique index, one-time tokens, background-job state → `skill_ref('code-audit-methodology', 'concurrency-races')`; `consider_all_requests_local`, logged params → `skill_ref('code-audit-methodology', 'error-handling-logging')`
- Exploitation: `web-authz` (IDOR), `web-injection-deserialization` (Marshal/YAML), `web-injection-sqli`
