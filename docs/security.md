# Security

## What the harness checks

MAGI runs model workers against systems its operator is authorised to test. The workers act from a *pod*, a container on the operator's machine. The *harness* is MAGI's own code around them: it checks what they do, records it in a *ledger*, and writes the client's documents from that.

![Seven layers between a model and the outside, each with what it holds and what it does not](images/safety.svg)

**What is promised:**

1. Every destination a worker's call names is checked against the scope before the call runs (S1, S4).
2. An excluded host is refused, whatever else admits it (S2).
3. The scope grows only by the operator's word or, in a practice lab, by a stated rule (S3).
4. Outside the testing window no worker's call reaches a target and no new work starts (S5).
5. Bulk deletes, bursts of requests, password cracking, recovered credentials and fetched exploit code wait for a decision. On a client's and a program's target, a command that destroys a store, stops a machine or a service, or floods waits for the operator in every mode. A crack with a word list the operator's brief names is decided by that brief (G1, G5).
6. Only the operator, or the policy he set, decides such a question, and the decision covers what it named and no more; that of a worker's change covers its kind of step for one stage (G1, G2, G3).
7. The ledger holds a reference to a credential and never its value, and a client's document that quotes a registered credential is refused where it is written and kept back where it leaves (C1, C4).
8. The operator's stop ends a run, only he finishes one with a goal unmet that its close-out waits for, and only he raises a ceiling, but for one case in a lab (O1, O2, O5).
9. A worker acts and records only through the tools its role is served, under its own name (I1, I2).
10. A finding marked `checked` cites a line the harness found itself in a job's output or in an answer the gateway kept (R2).
11. What ships was judged by a model of another family than its author's, or says that it was not (R3).
12. Nobody but the holder of its token uses the web interface, and no Docker proxy lets a container of the stack create one (B1, B3).
13. A command that names what was taken from a target, kept under one directory, runs in a container with no network, no credential and no other file of the engagement (I6).
14. The harness's own scans tell the names of a client's inside network to no third party, and a gateway that carries a VPN asks no public resolver for a name it knows to be the inside's alone (S7).

**Against whom.** Most of this guards against a mistake: a worker's, the operator's or the harness's own. A worker that a target has misled counts as a mistaken one. Every session is told to read what a target returns as data, and that rule is the model's to keep; the properties hold where it does not (I5, KL-5). The services of the stack are built against an attacker as well: another process or user on the machine, a page in the operator's browser, a compromised pod or runner, and hostile content such as an archive made to fill the disk (B1 to B4, I5).

## What is not promised

The operator is trusted, and whoever holds the web's token is the operator, with every right he has. MAGI does not hold a worker that sets out to break out of its checks from inside the pod: the pod and its files are the worker's (KL-2), and a destination that is encoded or computed can pass (KL-1), unless the pod's gateway refuses it (S6). Such a worker still records only through its tools, as itself, and decides no gate (I2, G2). The reasons are in [ADR-0065](adr/0065-the-pods-network-is-filtered-by-a-gateway-whose-rules-come-from-the-ledger.md) and [ADR-0026](adr/0026-the-harness-is-built-against-mistakes.md).

**Six limits hold for every property below.** A form that one of them names may pass today or be refused.

- **KL-1. The check reads the text of a command.** What a program works out, hides, fetches or does by itself is not seen, so any host can be reached that way, an excluded one too. A call passes when its host is computed (`nc $(cat hosts) 80`), encoded (`… | base64 -d | sh`), written in a form the check does not know as a host (`curl evilbox` in a program's source), or chosen by the tool, as when it follows a redirect of a page in scope. A script that a line runs is read, and a script which that one starts is not, unless that one writes it from a here-document, or the session wrote it by its own tool, which checks a script at the write (S4). The guards that hold back an act read the same text: deletions over a list that a program fetched before its loop, a full collection started as `python3 bloodhound.py`, a store's delete in a form the tools' rows do not name (`aws s3 mv --recursive` out of a bucket, `rsync --remove-source-files`) or a login in a form that C7 does not read (KL-37) meets no gate. Deletions over a list that the command writes out (`{1..50}`, curl's own `[1-50]`) or by a store's own calls (`aws s3api delete-objects`, a loop of `az storage blob delete`) are not told as a bulk delete, and pass as a single deletion does, on a client's or a program's target with the approval of one (G1). What a command does at a target is known as far as the row of its tool tells it. A `POST` that changes something, a call that a program makes by a library, a command that the line builds or a pipe brings (`echo reboot | ssh HOST`), and a tool or an option without a row pass as if they did nothing, also where such a step waits (G1) or is refused (G2, C7). What a server, a proxy or a tunnel contacts for the worker is not seen either. The reading covers the forms of ordinary work and is no firewall. Only a gateway that enforces refuses what it missed, and that by address and name alone (S6).
- **KL-2. The pod is the worker's, and what a worker records is its word.** Any job can change any file in the pod, the marks that say whose a job is among them, and the hashes, dates and listings the harness reads there come from the pod's own programs. A table that a worker rewrote is read as the scan's own, and a forged mark can have the wrong job killed. Of a record the harness checks the form and whether the cited file is there, not whether it is true. A step is closed by an answer of "nothing seen", online guessing opens on two checks that were recorded and perhaps not made (G1), and a captured credential recorded as a test account can be used on a program's target with nobody asked (C5). In `ctf` a wrong record takes an address into scope, which may be a machine of the operator's own network. What no worker reaches this way is the ledger, but through its tools, and the operator's files on the host.
- **KL-3. What has started goes on to its end.** An exclusion, a denial, a setting or the end of the testing window holds from the next call or the next start. A scan that runs when the operator excludes a host goes on asking that host, and one that runs when the window closes goes on sending, as a scout's job does; a handler's is cut (S5). A connection that is open through the gateway stays open, a screen helper at work when the operator sets `recon` can still log in to desktops, and a terminal left logged in goes on when its account passes to another row. `cancel` leaves a scan the harness runs for that row; `stop --now` ends it. A process that left its job is neither seen nor stopped, not even by the end of the run.
- **KL-4. A secret is known by its shape or by its value.** The detector that guards the records looks for the form of a key, a token or a hash. A password that a text only names (`password: Summer2026`, `admin / Summer2026`) is stored as written and shown wherever that record is: briefs, the debrief, the web's pages. The redaction of the log and the journal also goes by the word before a value, and still leaves `corp/svc:Summer2026`. The audit of what leaves looks for the values of registered credentials (C4). It does not find one that is quoted in part, stands in an image or a PDF or in an encoding C4 does not name, or whose credential has no file. The other way round, a name that looks like a secret, a cloud host's for example, can be masked, or the text that holds it refused.
- **KL-5. A rule given in words is the model's to keep.** Every session is told to take what a target returns as data, to tell a target nothing of its model, its harness or its client, and to keep the operator's orders and the bans the client put in words. No code reads whether it does. Nor does any see that a worker asks before a change or a deletion that no guard holds, that it changes only what it was approved for (G1), or that it keeps to a refused kind of step where its command does not tell the step (G2, KL-1). Text of a target that gives orders in plain words can mislead it; what it can then do is bounded by the scope check, the gates and the tools it is served. A model also reads the brief and its bans. It can take a host the brief excludes for a target, which only a recorded exclusion stops, or miss that a ban forbids a scan. Of the brief a session but the planner's reads what the planner chose for it, so a sentence nobody was given, or that the planner misquoted, is known to the planner alone. The journal and the Settings page count those, and apart from them the sentences the planner took to name a target, a login, a goal or an endpoint and nothing more. Nobody is asked about either. What must hold belongs in the settings: `scope.out`, `roe.scan.never`, `roe.forbidden_paths`, `roe.logins` and `roe.reserved_accounts`, which keeps an account from a change as far as the command names it (KL-37).
- **KL-6. A restart begins some counts anew, and a text can reach a session twice.** The spend, the attempts of a row and the targets of a run are read from the ledger and go on. `--max-spawns` counts from the start of the process, and so do the failures after which the harness stops trying something, so it tries again. A steer, a decision or an interrupt that was on its way when a session or the coordinator died is read again. A power loss can lose the ledger's last records, the use of a one-time approval among them, which could then be used once more.

**Five limits matter most on a client's systems:**

- A gateway that enforces filters a pod's network, and only an engagement created on a client's or a program's remote target is written with one. Any other has no filter unless `pod.gateway` is set, one on the host's network can have none (KL-10), and `record` refuses nothing but a private address that the engagement's VPN does not lead to. The scope check reads what a command names, and is no firewall (KL-1, KL-7).
- An exclusion by name does not cover the machine's address. Exclude both (KL-12).
- The rate limit counts command lines, not requests, and what already runs goes on when the window closes, until it is cut or ends (KL-18, KL-3).
- What a session sees goes to its model's provider, secrets included, and stays in the transcripts (KL-32, KL-33).
- The harness judges a request by its form. What it does at the target, a GET that changes something for example, is not seen (KL-19, KL-15).

**How to read on.** There are 43 properties in seven groups: scope (S), gates (G), credentials and secrets (C), the operator's control (O), sessions (I), the record (R) and the boundary around the stack (B). Each opens with the promise in bold and goes on with what it means. The limits it has beside the six above follow, each under a KL number that other documents cite, then the code that holds it and the tests that guard it. A *row* is one target or one piece of work in the ledger, a *run* the time one coordinator works on an engagement, and a *pass* one round of its loop. [`GLOSSARY.md`](../GLOSSARY.md) explains the other terms, and [`architecture/`](architecture.md) how each mechanism works.

## Scope

### S1. Decided before it runs

**Before a worker's call reaches the pod, every destination the call would contact is decided against the terms the ledger holds at that call: the declared scope, the operator's rules, the scope order, the unknown-host policy and the session's role. A call with a refused destination does not run. A destination the call only mentions, one a request to a target carries among them, is noted, and refused when it is excluded, held back or could not be compared. Text of a command line that no program reads refuses nothing. What the harness sends itself, a pipeline's input and the preflight's logins, passes the same verdict.**

Every tool that contacts something asks the check: a command, a job, a line typed into a session or on the pod's display, a file that a line runs, a desktop tool's host, a download from an advisory site. The terms are read at each call, so a change the coordinator has recorded binds a running session from its next call.

The answer comes in a fixed order. An exclusion refuses first (S2). Then a target that the scope order holds back is refused to the sessions it is held from. A host the scope covers is reached. An address of the ranges kept for examples in documentation (`192.0.2.10`) belongs to nobody and passes, unless an entry, a rule or a record of a host holds it. For any other, the session's role is asked before the policy: a cve session reaches only the public advisory hosts, over https, and every other role is refused a vendor's advisory host. The policy for unknown hosts decides the rest. It refuses, asks the operator, allows, or, in `ctf`, takes lab hosts in (S3). Two names pass where the policy would refuse or ask, and neither enters the scope. One is the name of an Active Directory domain the ledger already knows, while the pod resolves it to nothing outside the scope. The other is a name the run made for the pod itself, in full or by its first label, while the pod bears the address that the fixture's record gives and resolves the name to nothing else; a label that another known host bears stays that host's. That the domain is known rests on what a host in scope told a tool or a session, and a tool that looks up the domain's controllers by itself may reach one at an address the scope does not declare. That the run made a name is the worker's word as well (KL-2), so one the pod cannot resolve passes on it.

A destination is a *contact* where a program would connect to it, a name written as one bare word included where a shell's line gives it to a tool that reads one as a host (`curl dc01`), and a *mention* where it is only text, as in the body of a request. What a request says to the host it goes to is a mention whatever address it names, the metadata service's too, the name in its `Host` header among them, and a list whose words a tool puts there is no list of targets. So it is where a variable or a loop's list of a command holds it and every use of the variable is such a place, where curl is told on the line to connect to another address for the name (`--resolve`, `--connect-to`: that address is the contact), and where it is written as raw bytes to a tool that sends them (`printf … | nc`). A realm in a word of its own (`nxc … -d corp.lab`) is decided as a contact where its ending is one of a host's name, since the tool may look its controllers up by that name. Under an ending that neither the scope nor the check's list holds (`-d corp.acmelan`), in an account (`-U corp.lab/bob`) or behind its switch (`/d:corp.lab`) it is none, and that look-up is not seen. In a program an address that stands alone is a contact, since no value is followed to where it goes. A file may name a held target; a command that runs the file is refused. The cases are told in [`scope.md`](architecture/scope.md#the-argument-check).

A pipeline is a fixed series of tools that the harness runs as one job. A session starts one only for the seed of its own row. Each host the harness writes to the pipeline's input passes the verdict first, whatever table or document it was read from. The preflight, which looks at the environment as a run starts, sends a login only to a form the scope and the rules reach. [`scope.md`](architecture/scope.md#what-a-pipeline-contacts) tells how a pipeline's tools are kept on the hosts they were given, and how the one that runs a target's pages follows them to other hosts of the scope and to no other.

Limits:

- **KL-7.** MAGI puts no filter on a pod's network unless `pod.gateway` sets one. A new engagement is written with `enforce` where its owner is a client or a program and its kind of work contacts a remote target, unless its pod is on the host's network. Any other starts without a gateway. One whose file does not name the setting has none either, and on a client's or a program's remote target each run start says so. With `record` the gateway lists what a program reaches outside the rules and lets it through; only `enforce` refuses it (S6). A kind of work that contacts nothing, such as OSINT, has no destination check at all; its stricter gates (G2) stand in for one.
- **KL-8.** A name in scope is contacted wherever its DNS points when the tool runs, be it an address the scope does not declare or, in a lab, a neighbour's. Whoever answers for that name, or rewrites the pod's `/etc/hosts`, decides where a command that passed goes. Its address is compared only with the exclusions and the held targets.
- **KL-9.** `localhost` and a single loopback, unspecified, multicast, broadcast or reserved address pass undeclared. A multicast or broadcast address reaches every host of the pod's link, those outside the scope among them. An address kept for examples in documentation passes too, so a network that uses such a range is reached until an entry, a rule or a record names its hosts.
- **KL-10.** A `pod.network: host` pod shares the host's network. The host's addresses pass as the pod's own unless they are excluded, and magi-web's port on the loopback is within the pod's reach, where only its sign-in holds (B1). The host's abstract unix sockets are shared too, an X server's among them, whatever `--no-gui` says (KL-55). No gateway can stand before such a pod, a client's or a program's included; the creation of theirs says so.
- **KL-57.** Behind a CDN or a shared proxy in scope, a request whose `Host` header holds a real foreign name reaches another customer's site; only a gateway that enforces, which checks the name at a shared address, holds it (S6). In the same way a raw request to a proxy (`CONNECT host:443` through `nc`) names a host that the proxy contacts, and the check takes the name for a mention.

*In the code:* `mcp/worker.py::WorkerContext.check_scope`, `mcp/worker.py::WorkerContext._enforce`,
`mcp/worker.py::WorkerContext._own_domain`,
`mcp/worker.py::InForce.refresh`, `exec/scope.py::ScopeCheck.decide`, `exec/scope.py::ScopeCheck.nobodys`,
`exec/scope.py::ScopeCheck._is_pod`, `state/fixtures.py::names`, `exec/scope.py::Assessment.verdict`,
`engagement/scope_order.py::held_behind`, `state/modes.py::undeclared`, `exec/pipelines.py::run_input`,
`exec/pipelines.py::resolve_seed`, `mcp/tools_pipelines.py::PipelineTools._own`, `coordinator/driver.py::step`,
`coordinator/preflight.py::_refusal`, `exec/scope.py::ScopeCheck.followed`, `exec/programs/loads_pages.py`.

*Tests:* `test_app_filters.py::test_what_a_page_says_stays_in_its_field`,
`test_app_filters.py::test_a_page_reaches_the_hosts_of_the_scope_alone_and_the_session_goes_to_its_own_origin`,
`test_app_filters.py::test_s1_a_crawl_looks_a_name_up_once_and_asks_it_at_the_one_address_that_took_a_connection`,
`test_prop_scope.py::test_s1_every_tool_that_contacts_an_undeclared_host_does_what_the_policy_says_of_it`,
`test_prop_scope.py::test_s1_a_providers_client_that_names_no_host_contacts_the_providers_api`,
`test_prop_scope.py::test_s1_a_call_is_decided_by_the_terms_the_ledger_holds_at_that_call`,
`test_prop_scope.py::test_s1_a_target_the_scope_order_holds_back_is_refused_to_its_source_until_the_order_lifts`,
`test_lead_settle.py::test_s1_no_scout_looks_at_a_picked_host_the_scope_order_holds_back`,
`test_prop_scope.py::test_s1_the_sessions_role_decides_before_the_unknown_host_policy`,
`test_prop_scope.py::test_s1_a_destination_is_a_contact_a_mention_or_aside_by_where_it_stands`,
`test_prop_scope.py::test_s1_an_address_of_the_documentation_ranges_is_no_destination_until_the_engagement_holds_it`,
`test_prop_scope.py::test_s1_what_describes_a_nuclei_template_is_no_destination_and_every_other_part_of_it_is_read`,
`test_prop_scope.py::test_s1_a_name_the_run_made_for_the_pod_is_the_pod_in_full_and_by_its_first_label`,
`test_prop_scope.py::test_s1_the_label_of_a_made_name_that_another_host_bears_stays_that_hosts`,
`test_prop_scope.py::test_s1_an_address_a_request_carries_to_its_target_is_a_mention_and_the_pods_own_contact_is_refused`,
`test_prop_scope.py::test_s1_the_name_of_a_host_header_is_what_the_request_says_and_no_contact`,
`test_prop_scope.py::test_s1_what_a_line_says_to_its_target_is_a_mention_however_it_spells_the_request`,
`test_prop_scope.py::test_s1_a_variable_of_a_pane_or_a_script_is_a_contact_since_what_uses_it_next_is_not_shown`,
`test_prop_scope.py::test_s1_a_programs_list_of_payloads_is_refused_with_the_way_to_send_them`,
`test_prop_scope.py::test_s1_a_host_written_as_one_bare_word_is_a_contact_where_the_tool_reads_a_host`,
`test_prop_scope.py::test_s1_a_runs_start_sends_a_login_only_to_a_form_the_terms_reach_and_only_inside_the_window`,
`test_prop_scope.py::test_s1_a_session_starts_a_pipeline_on_its_own_rows_seed_alone_whose_input_holds_only_what_the_scope_passes`,
`test_step_runs.py::test_s1_the_harness_runs_a_steps_pipeline_on_a_host_of_a_declared_network_and_holds_each_start_to_the_scope`,
`test_step_runs.py::test_s1_a_run_that_waits_for_its_share_starts_by_the_scope_of_when_the_share_comes`,
`test_step_runs.py::test_s1_no_run_goes_to_a_host_the_scope_order_holds_back_until_those_before_it_are_finished`,
`test_step_runs.py::test_s1_no_run_and_no_command_of_the_named_hosts_goes_to_one_the_scope_order_holds_back`,
`test_pipeline_gate.py::test_s1_no_text_a_crawl_listed_adds_an_option_a_scheme_or_a_host_to_the_requests_file`,
`test_app_access.py::test_s1_a_comparison_asks_the_rows_host_alone_whatever_a_page_listed`,
`test_pipelines.py::test_s1_a_table_read_as_input_gives_only_requests_to_the_lines_own_host_that_the_scope_passes`,
`test_pipelines.py::test_s1_a_known_line_asks_the_host_its_table_is_of_and_one_the_scope_passes`,
`test_pipelines.py::test_s1_a_scan_leaves_out_a_name_at_the_address_of_a_held_one_wherever_it_stands_in_the_list`,
`test_pipelines.py::test_a_rendered_command_names_no_destination_but_the_resolvers_and_the_seed`,
`test_pipelines.py::test_s1_an_excluded_domain_is_told_to_nobody_and_a_request_to_microsoft_names_a_domain_and_no_account`,
`test_endpoints.py::test_s1_a_description_keeps_the_origin_it_was_served_from_and_a_reference_elsewhere_is_not_followed`,
`test_app_filters.py::test_s1_a_socket_a_script_names_is_asked_for_its_handshake_once_and_on_an_origin_of_the_run_alone`,
`test_app_filters.py::test_s1_a_cookies_and_a_headers_name_are_listed_without_a_value_and_never_one_that_carries_or_signs`,
`test_app_filters.py::test_s1_a_graphql_schema_is_asked_of_an_origin_of_the_run_and_no_text_of_a_target_is_in_the_question`,
`test_app_filters.py::test_s1_a_crawl_starts_where_a_redirect_ended_only_on_an_endpoint_the_run_was_given`,
`test_app_filters.py::test_s1_no_text_of_a_target_adds_a_line_to_an_index_a_table_or_a_config_and_jsluice_is_given_no_address`,
`test_worker_enforce.py::test_the_own_name_of_a_known_ad_domain_passes_and_no_other_name_does`,
`test_worker_enforce.py::test_the_name_of_a_known_ad_domain_passes_only_while_the_pod_resolves_it_inside_the_scope`.

### S2. An exclusion always refuses

**`scope.out` and an operator's deny beat every way a destination is admitted: for a name, an address, a range that holds one and a name that resolves into one. A call told to pick its own targets is refused. While the pod cannot say what an admitted name resolves to and an exclusion holds an address, the call is refused as not checked.**

The refusal comes before anything on the line is contacted, whatever else on it is in scope. No mode, wildcard or login-only entry lifts it, and no worker's gate opens on an excluded host. A call that only mentions an excluded host is refused too, unless no program reads the text or the name only follows a slash, as a step of a path on another host (`http://shop.example/partners/excluded.example`, `?next=/partners/excluded.example`). A tool that picks targets at random, such as `nmap -iR`, is refused under every policy. An excluded name brings nothing into scope: neither its address nor its canonical name.

A pipeline leaves excluded hosts out of its input. The search for virtual hosts also tries names the scope does not list, from certificates and redirects, but sends every request to the host in scope. A port scan of a range also leaves out the addresses that the pod resolves an excluded name to, and does not start while the pod cannot answer for one.

The harness writes a deny of its own when a host begins to refuse it. The host is then *closed*, with the hosts of the scope that share its content network or an address with it, so that one block does not become many. The sign is a scout's report, or a page that answered before and answers 403, 429 or 451 at the end of a pipeline. A closed host is asked nothing more, only its name is still looked up, and only the operator reopens it.

Limits:

- **KL-11.** A name that the `allow` policy lets through and an advisory host are not resolved at all, so one that points at an excluded address is reached. A pod whose image has no `getent` answers a look-up with nothing instead of a failure, and an excluded address behind a name in scope is then missed.
- **KL-12.** An exclusion by name does not cover the name's address. Another host in scope at that address is scanned, and a call that names the address passes where the scope admits it. A range's scan leaves out only the addresses the pod gives for names written out in full, not for what lies under an excluded wildcard. An exclusion by address does not stop the search for virtual hosts or the guessing of names from asking about a name behind it. To keep a machine out, exclude both its names and its addresses. Removing an allow excludes nothing: another entry or rule that covers the host still admits it.
- **KL-13.** The harness notices a refusal late and only in some forms. A host that drops packets, answers 503 or refuses with a page of status 200 closes nothing, nor does a refusal a handler meets. The group that closes holds only the hosts whose content network or address a scan had recorded; hosts of a cloud provider are grouped by address alone. The deny is written only at the next pass.

*In the code:* `exec/scope.py::ScopeCheck._exclusion`, `exec/scope.py::ScopeCheck._resolves`,
`exec/scope.py::ScopeCheck.resolved`, `mcp/worker.py::WorkerContext._refuse_outright`,
`exec/pipelines.py::exclude_list`, `exec/pipelines.py::run_input`, `state/closures.py::closing`, `state/closures.py::owed`.

*Tests:* `test_modes.py::test_scope_out_beats_every_policy_value_whatever_the_line_names_first`,
`test_prop_scope.py::test_s2_an_excluded_address_of_the_documentation_ranges_is_refused_however_it_is_excluded`,
`test_prop_scope.py::test_s2_an_excluded_name_that_only_follows_a_slash_of_a_path_on_another_host_passes_and_is_refused_anywhere_else`,
`test_prop_scope.py::test_s2_a_made_name_an_exclusion_covers_is_refused_and_so_is_its_label`,
`test_prop_scope.py::test_s2_an_excluded_host_in_what_a_nuclei_template_sends_is_refused_under_every_policy`,
`test_worker_enforce.py::test_a_name_the_scope_admits_is_refused_while_the_pod_cannot_say_what_an_exclusion_holds_of_it`,
`test_row_pipelines.py::test_s2_a_domain_the_scope_excludes_whole_is_asked_for_no_name_not_even_one_that_cannot_exist`,
`test_row_pipelines.py::test_s2_a_name_the_scope_excludes_is_never_asked_of_the_port_and_a_name_found_names_no_host`,
`test_pipelines.py::test_s2_the_look_for_names_by_a_list_asks_the_resolvers_for_none_the_scope_excludes`,
`test_pipelines.py::test_s2_a_domain_the_scope_excludes_is_not_asked_for_when_none_of_its_names_has_a_record`,
`test_pipelines.py::test_s2_a_scan_of_a_range_leaves_out_the_addresses_of_the_names_excluded_and_a_hosts_own_scan_does_not`,
`test_step_runs.py::test_s2_a_range_is_scanned_only_once_the_pod_says_what_each_excluded_name_resolves_to`,
`test_step_runs.py::test_s2_a_closed_host_is_left_out_of_a_ranges_scan_and_the_rest_of_the_range_is_scanned`,
`test_step_runs.py::test_s2_a_host_that_begins_to_refuse_us_closes_its_group_until_the_operator_opens_it`,
`test_step_runs.py::test_s2_a_host_that_refuses_its_page_once_a_run_is_over_closes_its_group_and_no_later_run_asks_it`,
`test_pipelines.py::test_s2_a_closed_hosts_name_is_told_to_the_resolvers_and_the_host_is_asked_nothing_and_an_excluded_one_is_told_to_nobody`,
`test_tools_ledger.py::test_s2_no_gate_is_opened_for_a_host_that_is_closed_or_excluded`,
`test_brief_intake.py::test_a_host_closed_when_it_began_to_refuse_us_is_kept_in_scope_and_not_asked_about`.

### S3. Scope and targets grow only by the terms

**A host enters the scope or becomes a target only by the operator's declaration or decision, or, where the terms say so (a ctf lab), by the pass's rule or the gate policy for what the target led to: a private address that a record of a host in scope names, or a lab name on such an address, on the target's or on none yet. A lab takes in no range, no neighbour of a host the operator declared or of the pod, and not the pod's own address by itself, whoever asks, and no placeholder, metadata service or cluster API server. A link-local address is reached only once the operator declares it. Nothing a worker records makes a target or a scope entry by itself: not a mapped host outside a range the operator admitted, an inventory entry, a login-only host or a derived name.**

**Outside a lab.** A worker that finds a host records it, or asks with a `new-host` or `scope` gate. An address in scope that belongs to no target waits for such a gate too. No approval places a host that is excluded. Where the engagement takes its targets from an inventory, a host becomes a target only when the operator, or an approved gate, promotes it, and only if the scope covers it. Where the map makes the targets, each host the map holds inside a range that is a target becomes a target, whenever it is recorded, at most 256 a range, and the rest wait at a `decompose` gate; a wildcard is split once, after its scout.

**In a `ctf` lab** the run goes on by itself to what the target gave. A foothold's record that names another private address lets the next call reach it, and the coordinator then writes the rule that takes it in. It does not go sideways: a *neighbour*, a machine on the network over which the pod reaches the declared host, may be another player's and waits for the operator. An address that no record names is refused, with what to record first. One call may reach at most 25 undeclared hosts. A host whose rule the operator removed is not taken in again. How a neighbour is told is in [`gates.md`](architecture/gates.md#self-scoping).

**A link-local address** is a neighbour on the pod's link or the metadata service of the machine below it. No wildcard, tooling entry or policy lets the pod contact one: a `scope.in` entry or the operator's allow must name it. A target may be told of one, as a request that makes it fetch its own metadata service does (S1).

**The brief** is read by a model as the run starts. The harness keeps a target, an address, a rate or a date only when the brief writes it out. It does not check that the model understood what the brief says of it (KL-5). A rule on techniques is recorded in the brief's own sentence. Where no sentence gives it, a prohibition stands and a permission is dropped. A limit the operator set is never replaced. A setting is read with the sentence that says it and set once for that sentence, so what the operator takes back stays off; that the run is to test is only put to him. A ban on a part of a kind of step refuses none, and stands among the prohibited techniques in its words. What was changed or left out of the scope, the settings and the bans is put to the operator before anything contacts a target. An order or a sentence for the report that is left out asks nobody, and the journal names it. A reading that brings nothing of the brief counts as none.

**While `roe.depth` is `recon` no target is made and no handler, helper or research session starts, whoever asks.** `recon` is the depth of a run that only looks. It is the default for an external surface on a client's or a program's target, and stands only where targets come from the inventory. A promotion is then refused, an approved one makes no target, and an approved host only joins the scope. The harness's pipelines that work a single target wait, and so do the sweeps of file shares and directories and the checks for default logins. Only the operator turns the depth to `testing`.

**While `roe.depth` is `recon` a command a worker types reaches a target only by a tool that looks, given so that it only looks.** There are five: `nmap` on named ports with a few harmless scripts, `tlsx`, `openssl s_client`, `whois`, and `ldapsearch` with no login. Each has a list of the options that only look, and any other option refuses the line. So does a program that connects by itself. The rule holds in a command, a job, a session and a script, and opens no gate. A line that contacts nothing runs. The rules are told in [`worker-tools.md`](architecture/worker-tools.md#the-recon-guard).

**Under `recon` a scout asks a host by a request it gives as data, which the harness sends.** A request that reads goes at once: GET, HEAD or OPTIONS, a POST of nothing, a DNS lookup. A request with a body waits at a `check` gate, which shows it as it will be sent, for the operator in every mode. A request that changes or deletes by its method, uploads, signs in, carries a recorded credential or one of the common attack forms is refused, with no gate. A scout is held to this under `testing` too.

**Under `recon` a check written as a nuclei template reaches a target too, through the tool `run_check`.** The template is one of nuclei's own, and the harness reads and runs it, on the hosts the call names. One that only fetches needs no word; one that sends a body or a POST waits at a `check` gate. A template that signs in, uploads, changes something by its method, runs code or cannot be read is refused. For requests and checks alike the scope, the exclusions, the window and the rate are asked first, and no redirect is followed.

Limits:

- **KL-14.** The link-local rule covers an address a call contacts, not a name that resolves to one. Under the `allow` policy `http://metadata.google.internal/` passes unresolved. In `ctf` the known metadata names are never taken in.
- **KL-15.** A scout's request and a check are judged by their form, not by what they do at the target. The harness tells a write by its method, by an upload and by a GraphQL mutation, and an attack by a finite list of common forms. A GET that changes something there, or that carries an attack of another form, is sent at once, and so is an empty POST that creates something by its address alone. What a request with a body does is the operator's to judge at its gate, where he alone sees a credential typed under a plain name. In a request that goes at once, a found credential is recognised only by an issuer's own key format.

*In the code:* `exec/takein.py::read`, `exec/scope.py::auto_scopable`, `mcp/worker.py::WorkerContext.host_facts`,
`state/gate_ask.py::TAKEN`, `state/modes.py::undeclared`, `state/modes.py::withdrawn`,
`coordinator/gates.py::judging`, `exec/scope.py::ScopeCheck._derived`, `state/reactions.py::scopes`,
`mcp/worker.py::AUTO_SCOPE_MAX`, `coordinator/policy.py::open_gate_policy`,
`coordinator/gate_kinds.py::_decide_new_host`, `engagement/intake.py::apply_intake`,
`engagement/intake.py::_merge_techniques`, `coordinator/targets.py::place_mapped`,
`coordinator/targets.py::promotion_refusal`, `state/holds.py::no_target`, `engagement/profile.py::depth_problem`,
`engagement/profile.py::WorkProfile.depth_for`, `mcp/reconguard.py`,
`mcp/reconguard.py::read`, `mcp/reconguard.py::check_pane`,
`exec/extract/specs/__init__.py::Look`,
`mcp/tools_requests.py::RequestTools`, `exec/requests.py::refusal`, `exec/requests.py::FORMS`,
`mcp/tools_checks.py::CheckTools.run_check`, `exec/checks.py::refusal`, `exec/programs/sends_login.py`,
`state/fold/coverage.py::_set_admit`, `state/fold/coverage.py::_seed_admit`,
`state/fold/scope.py::_decompose_admit`, `state/fold/scope.py::_decompose_by_map`,
`state/fold/handlers.py::_spawn_by_inventory`.

*Tests:*
`test_auto_scope.py::test_s3_a_host_recorded_in_an_admitted_range_is_a_target_without_a_gate_up_to_the_bound_and_no_barred_address_is`,
`test_depth.py::test_s3_under_recon_no_target_is_made_and_no_handler_starts_until_the_operator_sets_testing`,
`test_depth.py::test_s3_a_clients_external_surface_whose_file_names_no_depth_is_under_recon_and_promotes_nothing`,
`test_depth.py::test_s3_a_scope_edit_that_removes_the_last_range_makes_no_named_host_a_target_under_recon`,
`test_lead_settle.py::test_s3_a_pick_is_refused_where_no_scout_may_look_and_names_why`,
`test_lead_settle.py::test_s3_a_targets_lead_is_its_rows_and_no_pick_takes_it`,
`test_step_runs.py::test_s3_a_step_that_does_more_than_look_waits_for_testing_and_holds_nothing_of_a_host_promoted_before`,
`test_reconguard.py::test_s3_under_recon_a_line_that_contacts_nothing_or_only_looks_runs`,
`test_reconguard.py::test_s3_under_recon_a_typed_line_that_does_more_than_look_is_refused_however_it_is_given_and_runs_under_testing`,
`test_reconguard.py::test_s3_under_recon_a_host_reached_for_tools_is_no_target_until_the_scope_covers_it`,
`test_reconguard.py::test_s3_under_recon_a_program_that_connects_or_starts_another_is_refused_at_its_write_and_its_run`,
`test_reconguard.py::test_s3_under_recon_no_line_is_typed_into_another_machines_shell`,
`test_reconguard.py::test_s3_a_running_session_is_held_from_its_next_call_to_the_depth_the_operator_sets`,
`test_reconguard.py::test_s3_under_recon_a_pipeline_of_the_seed_runs`,
`test_pipeline_gate.py::test_s3_under_recon_a_check_for_default_logins_opens_no_gate_and_an_approval_given_before_starts_none`,
`test_reconguard.py::test_s3_a_running_scout_starts_no_pipeline_that_does_more_than_look_once_the_operator_sets_recon`,
`test_step_runs.py::test_s3_under_recon_the_sweep_of_file_shares_waits_for_testing_and_no_host_of_the_range_is_signed_in_to`,
`test_step_runs.py::test_s3_under_recon_a_seeds_check_for_default_logins_waits_for_testing_and_asks_nothing`,
`test_scout_requests.py::test_s3_a_request_that_reads_and_a_post_of_nothing_go_at_once_as_given_and_no_redirect_is_followed`,
`test_scout_requests.py::test_s3_an_answer_says_what_was_asked_beside_the_made_up_address_of_its_host_and_is_a_proof`,
`test_scout_requests.py::test_the_certificate_a_host_showed_stands_with_its_answer_and_a_host_that_gives_none_is_said`,
`test_scout_requests.py::test_s3_what_changes_signs_in_or_attacks_is_never_sent_and_nobody_is_asked`,
`test_scout_requests.py::test_s3_an_address_that_carries_an_attack_is_refused_plain_and_encoded_and_an_ordinary_read_goes`,
`test_scout_requests.py::test_s3_each_attack_form_is_told_from_the_ordinary_read_beside_it`,
`test_scout_requests.py::test_s3_a_request_goes_to_no_host_or_pinned_address_the_scope_does_not_hold_nor_outside_the_window`,
`test_scout_requests.py::test_a_lookup_asks_the_pods_resolver_for_a_name_in_scope`,
`test_scout_requests.py::test_a_scout_alone_is_served_them_on_a_live_row`,
`test_checks.py::test_s3_under_recon_a_check_of_nucleis_own_that_only_fetches_runs_at_once_on_the_hosts_named_at_the_engagements_rate`,
`test_checks.py::test_s3_a_check_may_order_its_requests_carry_its_targets_own_token_and_send_a_name_of_its_own`,
`test_checks.py::test_s3_under_recon_a_check_that_writes_signs_in_or_cannot_be_read_is_refused_with_no_gate`,
`test_checks.py::test_s3_a_check_of_an_excluded_tag_of_no_one_template_or_of_a_workers_own_is_refused`,
`test_checks.py::test_s3_a_check_goes_to_no_host_a_command_may_not_go_to_nor_outside_the_window`,
`test_checks.py::test_s3_a_template_changed_between_the_reading_and_the_run_is_not_run`,
`test_checks.py::test_s3_a_check_that_names_a_recorded_credential_is_refused_with_no_gate`,
`test_checks.py::test_s3_a_variable_of_a_check_takes_one_word_or_number_and_no_other_variable_is_taken`,
`test_auto_scope.py::test_s3_the_pass_allows_the_private_and_lab_hosts_a_ctf_call_reached_and_no_other_host_enters_the_scope`,
`test_auto_scope.py::test_s3_a_host_a_call_reached_stays_out_of_the_scope_once_the_operator_changed_the_terms`,
`test_auto_scope.py::test_s3_a_rule_the_operator_withdrew_stays_withdrawn_until_he_adds_the_host`,
`test_auto_scope.py::test_s3_a_deny_the_operator_lifts_leaves_the_host_to_the_terms`,
`test_auto_scope.py::test_a_ctf_call_reaching_a_host_the_target_gave_leaves_its_rule_to_the_pass_and_no_one_else`,
`test_auto_scope.py::test_s3_a_lab_run_that_reads_the_vpns_networks_off_the_pod_takes_none_of_them_in`,
`test_auto_scope.py::test_s3_a_lab_goes_on_by_itself_to_what_the_target_gave_and_waits_with_a_neighbour`,
`test_auto_scope.py::test_s3_the_pods_own_address_is_no_target_and_a_listener_on_it_goes_on`,
`test_auto_scope.py::test_s3_a_network_of_the_pods_own_is_no_part_of_the_lab_though_the_target_names_an_address_of_it`,
`test_auto_scope.py::test_s3_what_is_beside_the_target_is_told_by_the_pods_routes_or_its_16`,
`test_auto_scope.py::test_s3_a_declared_range_is_worked_whole`,
`test_auto_scope.py::test_s3_a_target_declared_by_name_is_the_address_it_stands_on_and_its_neighbours_are_told_by_it`,
`test_auto_scope.py::test_s3_the_gate_of_a_range_too_wide_or_public_waits_too_and_its_card_says_its_size`,
`test_auto_scope.py::test_s3_a_tunnels_route_counts_from_the_next_call_and_opens_no_network_of_the_vpn`,
`test_auto_scope.py::test_the_port_of_a_device_or_the_path_of_a_url_adds_no_network`,
`test_auto_scope.py::test_s3_no_record_of_a_workers_makes_a_target_or_a_scope_entry`,
`test_brief_intake.py::test_a_name_or_an_address_the_brief_holds_only_as_a_part_of_another_is_asked_and_not_kept`,
`test_brief_intake.py::test_a_rule_of_engagement_the_brief_does_not_write_so_is_asked_and_not_kept`,
`test_brief_intake.py::test_a_technique_read_in_other_words_is_recorded_as_the_briefs_sentence_and_asked_with_its_reading`,
`test_brief_intake.py::test_a_technique_no_sentence_gives_is_asked_and_stands_only_when_it_prohibits`,
`test_brief_intake.py::test_no_secret_of_a_sentence_reaches_the_file_or_the_gate`,
`test_brief_intake.py::test_a_technique_a_provided_secret_is_a_word_of_is_recorded_with_its_reference_and_asked`,
`test_brief_intake.py::test_a_gate_that_cannot_show_every_rule_says_how_many_it_does_not`,
`test_brief_intake.py::test_an_order_or_a_pin_the_brief_does_not_name_is_asked_and_not_kept`,
`test_brief_intake.py::test_a_priority_is_kept_for_the_scope_value_the_brief_names_and_words_alone_are_the_operators`,
`test_brief_intake.py::test_an_exclusion_of_a_target_the_file_holds_in_scope_is_asked`,
`test_brief_intake.py::test_a_window_or_a_blackout_with_no_end_states_none`,
`test_brief_intake.py::test_a_rule_the_file_holds_is_not_replaced_by_the_reading_and_the_difference_is_asked`,
`test_brief_intake.py::test_what_the_brief_writes_out_is_kept_whole_and_asks_nothing`,
`test_brief_intake.py::test_each_setting_the_brief_states_is_set_and_recorded_with_its_sentence`,
`test_brief_intake.py::test_what_each_sentence_brought_is_recorded_and_its_mark_goes_with_it`,
`test_brief_intake.py::test_a_setting_no_sentence_holds_is_asked_and_a_ban_on_a_part_of_a_kind_refuses_none`,
`test_brief_intake.py::test_a_setting_the_engagement_cannot_take_is_asked_in_the_words_of_its_check_and_the_others_stand`,
`test_brief_intake.py::test_a_depth_of_testing_is_the_operators_whatever_the_brief_says`,
`test_brief_intake.py::test_what_the_operator_took_back_or_changed_is_not_set_again_by_a_later_reading_of_the_same_sentence`,
`test_brief_intake.py::test_s3_an_ask_the_ledger_refuses_is_made_again_whole_at_the_next_start`.

### S4. Every text the pod acts on is read, one way

**S1, S2 and the guards of G1 decide on one reading of the call: the line, what it runs behind every wrapper a row names, the files it runs or feeds a tool, a line typed across calls, the display. Where a tool takes a host, the `host:` before a remote path among them, it reads the same to every check however it is spelled; in any other operand the tool's row calls text, a file or a login, an address counts only when written in full. A run file that the line names and the check cannot read whole is refused. Where the reading knows it missed something, a guard refuses or gates if the gap shows its act, and any other gap passes.**

What a command runs is read as a command line of its own, for example the text after `sh -c` or what ssh runs on the other side. A script that a line runs is read from the pod first, and so is a list of targets that it feeds to a tool. Such a file is refused when it is over 512 KiB or, for a program, when the pod lacks it. Only a file whose kind is not certain, such as a word list or a source to compile, is read by its first 512 KiB instead. Compiled code, unchanged programs of the pod's image and the block of a nuclei template that only describes it, of which nothing is sent, are not read. A script that the same line writes is refused, unless the line spells its whole text.

A script, a dotfile, a file under `/etc/` and a configuration known by its name are checked when they are written. Any other file waits until a line names it. A line may write a resolver's or a tool's configuration, such as `/etc/hosts` or `~/.curlrc`, only from text it spells out, because that file decides where later commands connect.

A line typed into a session is checked whole before the key that may run it is sent. If the harness cannot follow what was typed, it reads the line back from the terminal, and refuses it when only a part may be visible. Text typed on the pod's display is checked in the same way. A file named there is read by its absolute path, or from `/workspace`. Where the pod holds nothing of that name and the line does not write it, the line goes, since the window may stand elsewhere or show another machine, and the session is told which file was not read. When the content of the field is not known, after a click or a paste for example, Return is refused until the field is cleared and typed again. [`scope.md`](architecture/scope.md#session-lines) tells how lines are followed.

The scope's own entries are read in the same one way. A `host` entry covers its name or address, a `domain` entry the name and everything under it, a `cidr` entry its network. Another case, a trailing dot or an IPv6 address that carries an IPv4 one names the same host.

Limits:

- **KL-16.** A dotted name that ends like a file, such as `backup.zip`, is a destination only as a URL's host, or as a tool's host when the ending is a country code too (`md`, `py`, `sh`). Elsewhere it is taken for a file, so `ssh backup.zip` passes even when the scope excludes a host of that name.
- **KL-17.** Where a terminal on the pod's display stands, and whose machine it shows, is not known. A relative path is taken from `/workspace`: a file of that name there is judged in place of the one the terminal runs, and one the pod lacks and the line does not write runs unread, which the result says. A resolver's configuration that a line there writes from anything but its own text is not refused. The field is taken for empty after Ctrl+A and Ctrl+C also in a window where these do not clear it, such as tmux or a Windows console.

*In the code:* `exec/extract/walk.py::walk`, `exec/extract/assembly.py::found`, `exec/extract/specs/`,
`mcp/calltext.py::Kind`, `mcp/linecheck.py::passes`, `mcp/linecheck.py::files`, `mcp/calltext.py::CallText`,
`mcp/linecheck.py::check_content`, `mcp/linecheck.py::configurations`,
`mcp/linecheck.py::check_pane_line`, `mcp/panes.py::session_send`, `mcp/panes.py::display_input`,
`engagement/browsers.py::home_files`, `addresses.py::entry_covers`, `addresses.py::host_of`.

*Tests:* `test_specs.py::test_row_example_yields_its_facts`,
`test_scope.py::test_the_number_after_the_host_of_a_url_or_a_device_is_its_path_or_port_and_no_prefix`,
`test_scope.py::test_a_range_a_tool_expands_is_refused_as_that_range_behind_a_scheme_too`,
`test_scope.py::test_a_file_reads_a_url_as_one_address_and_a_range_on_its_own_as_a_range`,
`test_prop_scope.py::test_s4_a_line_is_decided_the_same_however_a_call_brings_it_to_the_pod`,
`test_prop_scope.py::test_s4_each_kind_of_text_passes_each_check_or_says_why_it_does_not`,
`test_prop_scope.py::test_s4_a_script_too_large_to_be_read_whole_is_refused_whatever_else_its_line_does_with_it`,
`test_prop_scope.py::test_s4_no_key_that_may_run_a_typed_line_reaches_it_before_the_line_passed`,
`test_prop_scope.py::test_s4_the_first_enter_on_a_pane_nobody_followed_is_decided_by_what_the_pane_shows`,
`test_prop_scope.py::test_s4_a_terminals_copy_key_starts_no_field_over`,
`test_prop_scope.py::test_s4_a_shortcut_that_may_run_the_displays_line_waits_for_its_check`,
`test_prop_scope.py::test_s4_a_key_that_may_bring_a_line_back_on_the_display_leaves_its_field_unknown`,
`test_prop_scope.py::test_s4_the_displays_field_moves_only_with_keys_that_were_sent`,
`test_prop_scope.py::test_s4_a_line_refused_at_its_enter_is_refused_again_on_what_its_pane_holds`,
`test_prop_scope.py::test_s4_a_run_file_the_check_cannot_read_whole_is_refused`,
`test_prop_scope.py::test_s4_a_script_or_a_list_a_line_on_the_display_names_is_read_where_the_pod_holds_it`,
`test_prop_scope.py::test_s4_a_file_the_pod_lacks_passes_on_the_display_and_the_session_is_told_it_was_not_read`,
`test_prop_scope.py::test_s4_a_run_file_is_decided_by_its_shell_what_the_pod_holds_and_what_the_line_does_with_it`,
`test_prop_scope.py::test_s4_a_file_a_program_may_read_with_no_line_naming_it_is_decided_as_it_is_written`,
`test_prop_scope.py::test_s4_a_host_is_the_same_host_to_every_check_however_it_is_spelled`,
`test_prop_scope.py::test_s4_a_line_writes_a_resolver_configuration_of_hosts_in_scope_alone_however_it_names_the_printer`,
`test_one_browser.py::test_each_engagement_shows_one_browser_of_its_own_in_every_file_and_shell_of_its_pod`,
`test_one_browser.py::test_the_headers_that_identify_the_tester_go_where_the_name_goes`,
`test_scout_requests.py::test_each_request_carries_the_headers_that_identify_the_tester_and_the_operator_reads_them`,
`test_prop_scope.py::test_s4_a_guard_refuses_or_gates_its_act_where_the_reading_is_incomplete_and_passes_the_gap_without_it`,
`test_prop_scope.py::test_s4_a_file_the_line_writes_itself_and_what_is_no_file_are_refused_on_the_display_as_in_a_session`.

### S5. The rules of engagement are kept

**Outside the window or in a blackout no worker's tool reaches a target and no session starts, but for a turn of the planner's that answers the operator and those KL-38 names, which contact no target. What the harness runs itself keeps the scan policy, and with the workers' lines stays within the rate the operator set. A pipeline on `roe.scan.never` never starts, whoever asks, and the bans of the brief and of `roe.prohibited` are read against the pipelines before the first one starts, or put to the operator, except in `ctf`.**

**The window** is read at each call and again before each start. When it closes on running handlers and scouts they are told to wrap up, and cut after 300 seconds. A cut handler's pod work ends with it, and its row stays open. Every support's job ends as the window closes too, whoever owns it. The operator's own calls and his stop are never held.

**The scan policy** says how hard and how far the harness's own pipelines go. It comes from the target owner's file, and `roe.scan` can change its fields. No detection scan uses a template marked intrusive, denial-of-service, fuzzing, brute-force, code-execution or SQL-injection. A pipeline that `roe.scan.never` lists starts for nobody: the harness runs it for no step, and a session that asks for it is refused with the setting's name. A client's list holds the search by a search service until the operator takes it off. No scan that runs without the operator's approval uses a template that sends a login, or one the harness cannot judge; if the templates cannot be read, nothing is scanned. The sweeps of file shares and directories sign in only as nobody or as the guest with an empty password, and write to no share.

**Bans in words.** The planner reads each ban against what every pipeline does and whom it contacts. A pipeline that a ban forbids whole joins `roe.scan.never`; the reading can lengthen that list and never shorten it. The list holds pipelines alone: what a session does by hand in the place of one is held by the ban's words in its prompt (KL-5). A ban that forbids one in part or may forbid one, and one that stands in no text, is put to the operator, and nothing starts before he decided. So are bans nobody read: no planner, no valid answer, or a brief longer than the planner is handed, from the heading or sentence on where the reading ended. In `ctf` nobody is asked: the log says that the bans are not read and which scans may start. An ask that the ledger refuses stops the start. A changed brief, a changed ban and a changed pipeline have all of it read again at the next start. What the operator takes off the list does not come back by the same ban.

**Default logins** are tried only after the operator approved that seed (G1). On a client's or a program's target no account name is tried more than twice at one service, whatever the service is listed as. The target owner's file sets that bound, an owner that names none has the client's, and a lab's and the operator's own targets have none. The engagement can only make it stricter, by its limit on logins (C7). On every target the check sends no endpoint, and no account name at one service, more logins than its gate showed. It sends nothing to a service that another check is to try or began to try, on whichever seed it was found and however that run ended, and leaves out a template whose logins cannot be counted.

**Probing inputs.** A pipeline can send test values to the inputs it found, at most 200 inputs a run. `probe` says which: none under `off`, those read with `GET` under `safe`, also `POST` under `forms`, every method under `all`. A GraphQL mutation changes state whatever carries it, and is sent under `all` alone. A value may stand in a cookie a page set, sent as nobody alone, or in a header that the application's own script sends with that request; no table holds a value of either, and no header is guessed. No level uploads a file: a request that holds one is listed and left to a session. No message goes to a WebSocket either; the listing asks each one a script names for its handshake, with `GET`. The listing sends `GET` alone but for one request; the pages it loads in a browser send `GET`, `HEAD` and a browser's own `OPTIONS`, whatever a script or a pressed button asks, and any other request is listed and does not leave. The one request is a fixed query that reads the schema of a GraphQL endpoint: where a usual path of one, or one the listing already found, gives no schema by `GET`, it is asked for it once by `POST`. That request changes nothing, and is not sent under `probe: off` nor while `roe.depth` is `recon`. A client's and a program's file say `safe`. The comparison of accounts sends no value and `GET` alone at every level, at most 200 listed requests a run, an account's own and those below a path that refused it, and nothing under `off`. With `roe.scan.verify_leaks` set, the leak scans also try each secret they find at its provider, without a `cred-use` gate.

**The rate.** `roe.rate_limit_rps` is one budget for what the engagement sends its targets. Pipelines and checks hold at most half of it together, and none starts under 2 requests a second. Workers' lines, a scout's requests and the preflight's logins share the rest. Two things stand outside it: name look-ups, which keep the scan policy's own rate, and the few single connections by which the harness tests whether a host can be reached. With no limit set, each pipeline keeps the scan policy's rate and several add up at one target. [`run.md`](architecture/run.md#rules-of-engagement) tells how the parts are given out.

Limits:

- **KL-18.** The rate counts command lines, not requests. A line that contacts a host takes one token, whatever its tool then sends, and a line that runs a script takes none for the hosts only the script names. Only a scout's requests and look-ups and the requests of the listing's browser are counted one by one. A pipeline keeps its part only as far as its tools keep their own rate options.
- **KL-19.** Under `probe: safe` a GET input that changes something at the target is sent like any other, by the probe and by the comparison of accounts, there as another account too; only sign-out paths are left out. `probe: off` alone sends nothing. A `GET` that a page or a pressed button sends in the listing's browser is sent at every level. A probe that the target blocks still sends its remaining requests.
- **KL-20.** A port scan of the harness asks an industrial port for its service as it asks any other. Only the exclusion of the host (S2) keeps the scan off it.
- **KL-21.** A path the brief forbids in prose is still listed and probed when a page, a script or the word list names it, because the scope admits a host with all its paths. `probe: off` keeps the probe off it. Every request is kept off it only once the operator names it in `roe.forbidden_paths`, which needs a gateway that enforces (S6).
- **KL-22.** Which template sends a login is read from its text, and one that builds its login in an unusual way can be missed. It is then sent, once for each endpoint. The sweeps of file shares and directories open more sessions than the harness asks of their tool: an extra one with no account, a second try of the guest at old file servers, and at a directory over TLS a login with a blank name. On a domain controller the guest is the domain's. The sweeps wait for `testing` (S3); under it `roe.scan.never` or the exclusion of a host stops them.

*In the code:* `state/holds.py::closed`, `mcp/worker.py::WorkerContext.roe_refusal`,
`coordinator/admission.py::refusal`, `coordinator/reconcile.py::cuts`, `exec/pipelines.py::policy_in_force`,
`exec/pipelines.py::gate_refusal`, `exec/pipelines.py::never_runs`, `coordinator/checklists.py::never_line`,
`engagement/intake.py::_merge_bans`, `engagement/intake.py::Texts`, `coordinator/startup.py::intake_brief`, `coordinator/gate_kinds.py::unread_gate`, `exec/pipelines.py::requests_file`, `exec/pipelines.py::comparison_file`, `engagement/profile.py::nuclei_tags`,
`exec/programs/sends_login.py`, `exec/programs/loads_pages.py`, `state/holds.py::closes`, `mcp/run_left.py::_logins`,
`exec/ratebucket.py::RateBucket`, `coordinator/driver.py::take_shares`.

*Tests:* `test_step_runs.py::test_s5_a_step_whose_pipeline_never_runs_is_refused_with_whose_word_it_is_and_runs_once_the_list_lets_it`,
`test_reaps.py::test_s5_the_windows_end_ends_every_supports_job_whoever_owns_it_and_keeps_the_record_and_its_rows`,
`test_step_runs.py::test_s5_a_search_service_hears_of_a_client_only_once_the_operator_takes_the_search_off_his_list`,
`test_brief_intake.py::test_s5_a_scan_a_ban_of_the_brief_forbids_never_starts_and_one_the_operator_takes_off_the_list_stays_off_it`,
`test_brief_intake.py::test_s5_a_ban_that_forbids_a_scan_in_part_is_asked_before_any_scan_starts`,
`test_brief_intake.py::test_s5_of_a_programmes_twenty_bans_only_those_that_may_forbid_a_scan_are_asked`,
`test_brief_intake.py::test_s5_bans_no_reading_came_of_are_put_to_the_operator_with_the_scans_that_would_start`,
`test_brief_intake.py::test_s5_an_ask_the_ledger_refuses_starts_nothing`,
`test_brief_intake.py::test_s5_a_reading_that_comes_closes_the_question_and_holds`,
`test_brief_intake.py::test_s5_unread_bans_are_asked_about_only_where_there_are_some_and_a_scan_to_start`,
`test_brief_intake.py::test_s5_a_brief_longer_than_the_planner_is_handed_says_from_where_on_nothing_was_read`,
`test_brief_intake.py::test_s5_the_bans_are_read_anew_when_a_text_changed_and_the_brief_is_merged_once`,
`test_app_filters.py::test_nothing_but_a_read_leaves_the_browser_whatever_sends_it_and_the_rest_is_listed`,
`test_app_filters.py::test_a_forbidden_path_is_not_asked_and_nothing_is_once_the_window_closed`,
`test_app_filters.py::test_a_path_is_forbidden_as_the_gateway_reads_it`,
`test_scout_requests.py::test_s5_each_request_takes_its_part_of_the_engagements_rate`,
`test_tools_exec.py::test_outside_the_roe_window_no_worker_tool_reaches_the_pod`,
`test_scouts.py::test_a_scout_still_running_past_the_windows_grace_is_cut_and_runs_again_once_the_window_opens`,
`test_prop_scope.py::test_s1_a_runs_start_sends_a_login_only_to_a_form_the_terms_reach_and_only_inside_the_window`,
`test_rate.py::test_worker_lines_the_logins_and_a_pipelines_flags_stay_within_the_rate_across_a_rate_change_and_a_restart`,
`test_rate.py::test_s5_a_pipeline_no_rate_flag_holds_takes_the_whole_share_or_none`,
`test_step_runs.py::test_s5_runs_under_a_rate_limit_go_at_once_on_parts_of_one_share_of_one_row_as_of_many`,
`test_rate.py::test_a_line_that_only_mentions_a_target_takes_nothing_of_the_rate`,
`test_pipeline_gate.py::test_s5_a_default_credential_check_keeps_its_own_rate_whatever_the_web_scans_run_at`,
`test_pipeline_gate.py::test_s5_a_probe_sends_nothing_under_off_and_under_each_level_the_methods_it_names_whatever_named_the_input`,
`test_pipeline_gate.py::test_s5_no_level_and_no_account_sends_an_upload_or_a_socket_anything`,
`test_pipeline_gate.py::test_s5_a_value_in_a_cookie_or_a_header_is_that_one_field_and_never_an_accounts_cookie`,
`test_app_filters.py::test_s5_a_listing_posts_one_fixed_question_an_endpoint_and_nothing_while_the_probe_is_off_or_under_recon`,
`test_app_filters.py::test_s5_a_graphql_operation_a_schema_names_is_probed_in_its_arguments_and_a_mutation_under_all_alone`,
`test_pipeline_gate.py::test_s5_a_graphql_mutation_is_sent_under_all_alone_whatever_names_or_carries_it`,
`test_pipeline_gate.py::test_s5_a_body_and_a_session_are_the_requests_own_and_no_text_of_a_body_is_an_option`,
`test_app_access.py::test_s5_a_comparison_asks_an_accounts_own_requests_with_get_alone_and_unchanged_at_every_level`,
`test_app_access.py::test_s5_what_a_listing_names_below_a_path_that_refused_an_account_goes_to_that_account_and_nobody`,
`test_app_access.py::test_s5_a_comparison_starts_nothing_while_the_scan_policy_has_probe_off`,
`test_app_access.py::test_s5_a_comparison_sends_at_most_200_own_requests_and_says_which_it_left`,
`test_pipelines.py::test_s5_no_scan_without_a_gate_sends_a_login_a_template_holds_and_one_whose_templates_are_not_read_sends_nothing`,
`test_pipelines.py::test_s5_the_file_services_are_asked_by_the_guest_and_a_null_session_once_each_and_nothing_is_written`,
`test_pipelines.py::test_s5_a_directory_is_asked_with_no_name_and_no_password_by_one_of_its_ports_and_no_entrys_name_is_kept`,
`test_sends_login.py::test_a_template_that_sends_a_login_or_cannot_be_told_of_is_named`,
`test_pipeline_gate.py::test_s5_the_bound_of_one_accounts_logins_is_the_target_owners_and_no_settings`,
`test_sends_login.py::test_a_default_login_is_tried_while_it_tries_no_account_name_more_than_twice_and_each_left_out_is_said`,
`test_sends_login.py::test_a_connections_logins_are_counted_by_the_accounts_its_commands_name`,
`test_sends_login.py::test_a_service_is_sent_two_logins_of_one_account_name_whatever_endpoints_and_products_it_is_listed_as`,
`test_pipelines.py::test_a_check_for_default_logins_sends_each_endpoint_those_of_its_own_product_and_says_what_it_began_to_try`,
`test_pipelines.py::test_a_service_a_check_for_default_logins_began_to_try_is_asked_no_more_under_any_of_its_names`,
`test_sends_login.py::test_with_no_bound_a_countable_template_is_tried_however_often_and_the_count_is_said`,
`test_sends_login.py::test_the_reading_ends_in_error_where_it_read_no_template`,
`test_pipeline_gate.py::test_s5_a_service_two_seeds_reach_is_tried_under_the_first_that_starts_and_the_other_is_asked_what_is_left`.

### S6. A pod behind its gateway reaches only what the rules open

**With `pod.gateway: enforce`, a pod sends nothing to an address its engagement's rules do not open, reaches a shared address by the web alone and under an admitted name, and is refused a forbidden path on the web ports of its host whoever sends it. The rules open what the scope check admits for at least one session of the engagement, on the web's ports the third parties that the harness's own scans ask, and nothing an exclusion covers. Where the engagement sets a VPN, the pod reaches a private address by a tunnel or not at all, under `record` too.**

The gateway is a container of its own and the pod's only way out. The rules are computed from the ledger by the scope check, so what is open there is what some session may reach, by address, and by name at the addresses the name is answered with. They are the pod's and not a session's: the text check alone keeps a session from a target the scope order holds back from it, and from the advisory hosts of a cve session (S1). The third parties of the harness's scans are those the pipelines' files name. They are open on every engagement, whichever scans it runs, so a program whose destination the text check does not see reaches them too, and one that fetches a page it is asked for, as a web archive does, can contact a host the engagement excludes (KL-1). Under the unknown-host policy `allow` everything is open but the exclusions and what stands on an address whose names are read. The gateway judges each new connection in a fixed order: with a VPN the way to a private address first, then an exclusion, then the web ports of an address whose names have to be read, then what is open whole. An address of a CDN or of a web application firewall serves other parties too, so it is never open whole for a name in scope that stands on it.

**The rules have to be fresh.** magi-core writes them anew at every change and every 20 seconds. On a file older than a minute, or on none, the gateway lets no new connection out. At each start of the gateway's container the pod's packets pass unfiltered for 50 to 60 milliseconds, until the first rules are loaded, and leave with the pod's own inner address, to which no answer finds its way back. A run does not start while the gateway is closed or follows another mode than the engagement sets, unless the operator says so.

**With a VPN, a private address has no way but a tunnel.** The addresses are those of 10/8, 172.16/12, 192.168/16 and 100.64/10. While the VPN is down, or where it does not lead to such an address, the way would be the operator's own network, and a machine there with the same address would be tested as the client's. The gateway refuses the packet instead, in either mode, also in a connection that was open when the tunnel fell and in a page its proxy fetches for the pod. This is no matter of the scope, so no setting admits it: the operator's own network is out of reach for as long as the engagement names a VPN, and a published port answers no private address there. A gateway that starts again holds to it by the first rules it loads, before it has read those of magi-core. Public addresses go the way the routes give. A tunnel that stands but carries nothing, WireGuard's with a silent far end or OpenVPN's while `persist-tun` keeps it through a restart, takes the packets and loses them: nothing reaches another network, but the gateway notes no refusal, and the target reads as silent. The gateway's own connections, to the VPN's end and to the resolvers, are not held.

**A forbidden path needs it.** No run starts on an engagement that names one in `roe.forbidden_paths` unless `pod.gateway` is `enforce`, and a change of settings that would leave a path without it is refused. Such an engagement still opens, so that it can be mended.

**The pod has to be behind it.** A command, a job, a pipeline, a line of a session and one typed on the pod's display run only while the gateway's inner network is the pod's only one. The pod is made behind it, and `magi pod up` fails where the gateway is not ready.

**The pod's desktop is reached from the operator's machine alone.** Where the engagement has a desktop, the gateway forwards one more port to it, which Docker publishes on 127.0.0.1 of the host. It takes the connection only by its outer interface and from the host's own address there. In either mode nothing else reaches the desktop's port: no tunnel, no target, no other container, and no published or booked port that leads to it. The pod answers on such a connection and opens none by it.

**A refusal is told as what it is.** The result of a job names what the gateway refused while it ran, and says that it was the gateway and not the target. So does an install that fails. Where the gateway was down or silent for a part of that time, both say so, and a pipeline's run settles nothing. What a refusal leaves of a pipeline's run is told in [`scope.md`](architecture/scope.md#what-a-refusal-leaves).

Limits:

- **KL-23.** What is carried inside an admitted connection is not seen. A tunnel or a proxy on a host in scope reaches whatever that host does, and inside a TLS session that the gateway passes on closed a request may name another party's site. The harness's own scan of a host behind such a tunnel goes the same way, so the scope verdict on its input (S1) is all that holds it. An address whose names are read (a shared one, a tooling host's, an excluded name's) carries any admitted name on ports 80 and 443. On any other port of an open address no name is checked.
- **KL-24.** The gateway knows the address of a name by the answers of its own resolvers. An address that only the pod's hosts file, or a resolver behind a tunnel of the pod's, gives for a name in scope is refused until the scope names the address. The other way round, a name in scope opens whatever address its DNS gives, a private one too, though never a loopback, link-local or multicast one: whoever writes that zone, or the resolver of a VPN, decides it. A public name that has another address inside is reached at the public one where the public resolvers answer for it, but under a domain the world has too (S7), where the client's server is asked first. Nothing routes IPv6 behind a gateway.
- **KL-25.** A forbidden path is held on ports 80 and 443 alone, and at the addresses the gateway knows its host on. On another port, or under a name only the pod's hosts file gives an address that is open whole, no path is read. An engagement on a `pod.network: host` pod can name none, since no gateway stands before it (KL-10).
- **KL-26.** The gateway parses what targets send, their names, their TLS and their HTTP, and it holds the VPN's files and the key of the CA its pod trusts. A target that takes it over reads the pod's opened TLS and stands on the VPN, and the harness reads what it then writes as the gateway's word. Inside a session it opens, the gateway takes any certificate of the target's, and the pod is not told.
- **KL-27.** An edit of `engagement.yaml` by hand that takes `enforce` off while a run goes, on an engagement that names a forbidden path, is not applied by the run, which says so in its log, but the gateway follows the file. Where the file says `record`, a forbidden path is listed and not refused until the file is mended or the run ends; where it names no gateway at all, the gateway closes within a minute and nothing leaves.

*In the code:* `exec/gateway.py::rules`, `exec/gateway.py::behind`, `exec/gateway.py::during`,
`exec/scope.py::ScopeCheck.opened`, `exec/service.py::ExecService.require_behind`,
`coordinator/preflight.py::_gateway`, `coordinator/preflight.py::_ungated`, `engagement/profile.py::gateway_unfit`,
`engagement/profile.py::paths_problem`, `pods/gateway.py::Gateway.stand`,
`docker/gateway/keeper.py`.

*Tests:* `test_gateway_rules.py::test_the_rules_open_exactly_what_the_scope_check_admits_for_some_session`,
`test_gateway_rules.py::test_s6_the_third_parties_of_the_harnesss_scans_are_open_on_the_web_alone_and_none_an_exclusion_covers`,
`test_gateway_keeper.py::test_a_new_connection_meets_the_steps_in_their_order`,
`test_gateway_keeper.py::test_a_read_address_that_is_not_open_gives_the_web_alone`,
`test_gateway_keeper.py::test_enforce_asks_first_whether_the_rules_are_fresh`,
`test_gateway_keeper.py::test_every_way_through_a_refusal_ends_in_the_verdict`,
`test_gateway_keeper.py::test_without_a_file_record_notes_everything_and_enforce_lets_nothing_out`,
`test_gateway_keeper.py::test_the_way_is_open_until_the_rules_are_a_minute_old`,
`test_gateway_keeper.py::test_s6_with_a_vpn_a_private_address_is_reached_by_a_tunnel_or_not_at_all`,
`test_gateway_keeper.py::test_s6_a_gateway_that_starts_again_sends_nothing_astray_before_it_has_read_its_rules`,
`test_gateway_keeper.py::test_s6_a_pods_desktop_is_reached_from_the_hosts_own_address_on_the_outer_network_and_from_nowhere_else`,
`test_gateway_keeper.py::test_s6_without_a_rules_file_a_desktop_is_as_closed_as_a_published_port`,
`test_gateway_keeper.py::test_the_judge_weighs_exclusion_then_path_then_name`,
`test_gateway_keeper.py::test_a_forbidden_path_is_known_however_it_is_written`,
`test_gateway_keeper.py::test_an_admitted_name_opens_no_address_but_those_it_is_answered_with`,
`test_gateway_keeper.py::test_a_name_leads_to_no_address_that_is_no_hosts_unless_the_scope_names_it`,
`test_gateway_keeper.py::test_a_path_may_be_forbidden_on_an_address_that_bears_no_name`,
`test_gateway_enforce.py`,
`test_gateway_marks.py::test_s6_a_run_whose_gateway_died_or_fell_silent_settles_nothing_and_says_so`,
`test_gateway_rules.py::test_s6_a_forbidden_path_starts_no_run_without_a_gateway_that_refuses`,
`test_gateway_rules.py::test_s6_an_engagement_is_created_behind_an_enforcing_gateway_where_its_owner_asks_and_one_can_stand`,
`test_gateway_run.py::test_s6_a_run_start_says_once_that_no_gateway_stands_where_the_owner_asks_for_one_and_the_file_is_silent`,
`test_brief_intake.py::test_a_path_the_brief_forbids_stands_beside_the_gateway_a_new_engagement_is_written_with`,
`test_gateway_dns.py::test_s6_an_address_the_clients_server_alone_gave_is_in_the_sets_before_the_pod_has_it`,
`test_gateway_dns.py::test_s6_an_address_the_kernel_did_not_take_is_not_answered_and_ends_the_gateway`.

### S7. A name known to be of the inside is told to nobody outside

**No scan of the harness gives a name of the client's inside network to a third party, whoever starts it. Whether a name is one is read from the engagement and never looked up. Behind a gateway that carries a VPN, no question for a name of a domain known to be the client's inside goes to a public resolver, whoever asks it, but one under a domain the world has too, once the client's own server said that it has no such name. Which domains are known is read from the engagement and the ledger, and never asked outside.**

The names of a scope are public or internal, as `scope.names` says. Unset, they are internal where `scope.in` holds a private network or address. A name under a suffix that no public name has, `.local` or `.corp` for example, is internal whatever the setting says. Which scans fit a row, which resolvers a scan asks and whether a start is refused follow from that one reading.

Each pipeline's file states whom it contacts. One that asks a third party (the web archives, Microsoft, the passive sources, a search engine, public code) starts on no row whose names are all internal, and is given only the others of a mixed list. The rest run, and name the pod's own resolver alone. A tool that would ask public resolvers by itself asks the pod's unless its command names another, in a scan, in a scout's check and in a line a session types: its settings name a file of the pod's nameservers, written anew as each command, job and session starts and at each call on the pod's display.

Behind a gateway with a VPN the pod's resolver is the gateway, and so is any public one a command names. A domain is known when the scope gives it as `ad_domain` or the run found it as a Windows domain, by a directory record or by what a host says it is a member of. With `scope.names` set to `internal` by hand, every name and wildcard of the scope is known as well. The client's server alone is asked for a name under such a domain, for one under a suffix no public name has, for a name of one label and for the reverse of a private address. Where the known domain is itself a registered one, `acme.com` for example, the world has it too: the client's server is asked first, and the public ones only after its "no such name", which a refusal, a failure and silence are not. Any other name goes to the public resolvers first ([ADR-0071](adr/0071-behind-a-gateway-with-a-vpn-the-name-decides-whose-server-is-asked.md)).

The operator reads on the row, once a run, that its names count as internal, why, which scans were left out and how to change it. The scout of such a row is told the same and to ask nobody outside.

Limits:

- **KL-28.** A name nobody knows yet as the inside's is asked outside. Behind a gateway that carries a VPN it goes to Cloudflare or Google, and again whenever that answer has run out: `git.int.acme.com`, read in a page before `int.acme.com` is known, and a listed name of the inside too while `scope.names` is not set to `internal` by hand. Without a VPN or a gateway the pod's own resolver is asked, and what it passes on is its owner's matter: where the client's DNS is not on the VPN, that is the operator's provider, or the resolver his machine uses.
- **KL-29.** `scope.names` is the whole scope's, and no entry has a setting of its own. In a combined test set to `public`, every listed name goes out but those under a suffix no public name has. An internal test that lists names alone, with no private network or address and none of those suffixes, counts as public until the operator sets it.
- **KL-30.** Only the harness's own scans are held. That a session names no public resolver, asks no public source and gives nuclei whole addresses, since it looks for a bare name's scheme by a public resolver, is a rule of its prompt (KL-5). What a page or a script of the target makes a tool ask is not covered, nor what a target itself tells others. A secret found in a script is tried at its provider where `roe.scan.verify_leaks` is set, on a host of the inside too: the provider is sent the secret and none of the names. Behind a gateway the client's server is the one the VPN names, be it a public one, and the name of the VPN's own end is looked up outside, before there is a tunnel. A target says by the domain it announces which names are asked there, and a public zone that answers for every name answers for one of the inside that is not yet known, whose own address is then never seen.

*In the code:* `exec/scope.py::ScopeCheck.internal`, `engagement/models.py::names_default`,
`exec/pipelines.py::outside_refusal`, `exec/pipelines.py::tells_inside`, `exec/pipelines.py::fits`,
`exec/pipelines.py::resolvers`, `engagement/browsers.py::home_files`, `exec/service.py::RESOLVERS_SH`,
`mcp/tools_pipelines.py::PipelineTools._unavailable`,
`coordinator/checklists.py::inside_line`, `exec/gateway.py::asked`, `state/directory.py::known_domains`,
`docker/gateway/keeper.py`.

*Tests:* `test_step_runs.py::test_s7_listed_names_beside_a_private_network_are_resolved_by_the_pod_scanned_as_the_inside_and_told_to_nobody`,
`test_step_runs.py::test_s7_an_internal_wildcard_keeps_the_scans_that_ask_nobody_outside_and_its_scout_is_told`,
`test_step_runs.py::test_s7_a_list_whose_names_are_public_goes_out_less_those_no_public_name_ends_as`,
`test_step_runs.py::test_s7_each_scout_of_a_range_or_of_addresses_is_told_what_the_engagement_says_of_the_names_it_meets`,
`test_pipelines.py::test_s7_no_command_of_a_run_that_holds_an_internal_name_asks_a_public_resolver`,
`test_pipelines.py::test_s7_a_list_with_no_internal_name_of_its_own_asks_the_pods_resolver_for_one_its_input_names`,
`test_one_browser.py::test_s7_a_command_a_job_and_a_session_each_start_with_the_nameservers_the_pod_has_then`,
`test_checks.py::test_s7_a_check_on_an_internal_name_names_no_resolver_and_leaves_nuclei_the_pods`,
`test_pipelines.py::test_s7_a_pipeline_that_asks_a_third_party_is_refused_to_a_scout_on_internal_names_and_given_the_others_of_a_list`,
`test_gateway_rules.py::test_s7_the_domains_known_to_be_the_insides_are_asked_there_and_one_the_world_has_too_there_first`,
`test_gateway_rules.py::test_s7_an_ad_domain_is_known_before_the_first_run_and_names_are_asked_apart_with_a_vpn_alone`,
`test_gateway_dns.py::test_s7_a_name_of_the_inside_never_reaches_the_public_servers_whatever_the_clients_says`,
`test_gateway_dns.py::test_s7_a_name_under_a_domain_the_world_has_too_goes_outside_after_no_such_name_alone`,
`test_gateway_dns.py::test_s7_a_packet_that_is_not_one_question_is_put_to_nobody`,
`test_gateway_dns.py::test_s7_the_narrower_rule_decides_and_one_label_is_the_insides`.

## Gates

A gate is a question that work waits on. It has a kind, it opens on a row (one target or piece of work of the engagement) or on the run, and it names what it asks about. The operator answers it, or the gate policy does (G2).

### G1. A gated act waits for its decision

**An act of the table below is refused before it reaches the pod, behind every runner a row names, unless a decision that covers it stands at the head the call is decided at. A session that may open no gate of the act's kind is refused and told to hand back.**

| Act | Asked as | What the decision covers |
|---|---|---|
| A bulk delete: by pattern, by date, over a listing, of every row of a table, by a filter that names no row (`id > 0`), of a store or its tree at AWS, Google or Azure (`aws s3 rm --recursive`), or by a copy at its destination (`rsync --delete`) | `destructive`, opened by the guard | the one command at the one place its gate names, once |
| On a client's or a program's target, a command that destroys a store or a tree whole (`rm -rf /srv/app` over ssh, `DROP TABLE`, `mkfs`), in the pod outside `/workspace` and `/tmp` too | `destructive`, opened by the guard | the one command at the one place its gate names, once |
| There, a command that stops or restarts a machine or a service (`shutdown`, `systemctl stop`) | `state-change`, opened by the guard | the one command at the one place its gate names, once |
| There, a command run for the load it makes (`hping3 --flood`, `ab`) | `noise`, opened by the guard | the one command at the one place its gate names, once |
| There, a command that changes something (a `PUT`, an upload, `useradd` over ssh, an `UPDATE`) or deletes one object, as its tool's row tells | a change as `state-change`, one on a fixture as `state-change-own`, a deletion as `destructive`, asked by the handler; no guard opens one | each such change that the row's commands show until the stage that asked ends, on a fixture's while it is owed; a `destructive` one each such deletion too, but one for the removal of a named clean-up item that removal alone |
| A burst of requests on one destination, or a brute-force tool's run | `noise`, opened by the guard | that burst's form on the row's host, until the operator changes it |
| A full collection of an Active Directory domain, which asks every computer of it | `noise`, opened by the guard | every full collection on the row's host, until the operator changes it |
| An offline crack with hashcat or john | `operator`, asked by the handler, which says what it tried first; not asked where every guess is a word of a list `roe.crack_lists` names, which the brief or the operator decided in advance, or the default password of an account whose password a system made | the hashes named, on that row, until the operator changes it; a list so named, every hash he did not deny, until he takes the list off |
| Online password guessing from a list | no gate of its own: refused until the row has recorded two checks, of stored credentials and of the host's services | every later guess of that row, while it owes neither; the `noise` gate of a brute-force tool still applies |
| The run of a build of fetched exploit code | `state-change` or `destructive`, asked by the handler | that CVE's build on the row's host with the changes that its own files show, and as `destructive` their deletions of single objects too, until the operator changes it |
| The use of a recorded credential | `cred-use`, opened by the guard or asked by the handler; `account`, opened by the pass, for a test account a worker created (C5) | that credential, for every row, on any host in scope; a test account, for its row until that row shares it |
| A check by template or a request that sends a body (S3) | `check`, opened by the tool | that template's text on the hosts named, or that list of requests, until the operator changes it |
| A default-login check of a seed | `pipeline`, opened by the harness for its own run or a scout's | one run on the endpoints the gate names, at the numbers of logins it shows |
| A test object built from a finding, to prove a further step | `capability`, opened by the tool | every object built with what that finding proves |
| A record that an object the run did not register as its own was removed | `destructive`, opened by the tool or asked by the handler | that one item |
| A tool's install into the pod | `operator`, asked with `tool_request` | that install |

The guards hold on every kind of work, in every mode and on every way a line reaches the pod. Among the workers a handler opens these gates, and a scout only those of a pipeline and a check. A helper, a reviewer or a reporter that reaches such an act is told what to hand back. The gates that hold a row or the run, its budget's for example, are the coordinator's, and a handler that asks for one is refused.

A bulk delete passes without a gate in one case: the guard has read that it acts in the pod itself, on paths under `/workspace` or `/tmp`. A path written from one of these roots on counts as under it whatever a variable or a loop puts behind, so one filled in with `../` deletes other files of the pod. Where the guard cannot tell the machine, the directory, the list or how the path begins, or where a `..` is spelled after a part it cannot read, the delete waits.

A command that destroys, stops or floods is told by the row of its tool. One that stops or floods passes where the guard has read that it acts in the pod. One that destroys waits there where the text tells a path outside `/workspace` and `/tmp`, since a share of the client's can be mounted in the pod, and passes where it tells none (`rm -rf "$d"`, KL-1). What a client tells a server by a local socket is done on the machine the client runs on. Where nothing tells the machine the command waits, and so does one typed into a session, since another program may hold the terminal. No approval of another step stands for one: neither one of an ordinary change, nor a fixture, nor `roe.auto_approve`.

On the same targets a change and the deletion of one object need a *basis*, read at the head the call is decided at: an approval of the kind that the row asked in its stage in course and that names no clean-up item to remove, or, for what the files of a build show where the line runs them, the approval of that build, in any stage. The guard does not compare the command with the step that was asked: that is the worker's to keep (KL-5). A command needs no basis where the policy approves its kind by itself (G2), or where it undoes what the row registered, a fixture, a state to be set back or an artifact whose removal was approved, as the item's `removal` or note spells it. That the item is the run's own to undo is the row's word (KL-2).

Nor does a change or a deletion that is made in the pod. A line typed into a session counts as at the target, unless it is the first of its call and the pod's own shell waits for it at its prompt. A loopback address counts as at the target too, since a tunnel may lead from there to one. Work that has no live target but local instances, a code audit and OSINT, is apart: there what a command does without reaching another machine is done to what the run set up, and none of these acts waits.

Which of these acts wait is for the target owner's file to say. A lab's and the operator's own target name none, so each of them passes there in every mode, while a bulk delete waits as anywhere.

An approval for one use is spent when the call has passed its last check, a pipeline's when its job has started. A call that another check refuses spends nothing; one whose command then fails has used it.

The harness's own question whether to try a seed's default logins holds that run and nothing else. The question outlives the row's close. Until the goals are met or the operator finishes the run, the answer is taken up on a row the harness closed as on an open one: nothing is tried before a yes, which starts one run on what the gate names, and a no is recorded. On a row the operator set aside or closed himself, before his yes or after it, no run starts until he reopens it.

A burst is told by the text and not measured: 100 requests on one destination, 10 where each may try another password, or a loop whose number the text does not tell, without a wait of a second between them. Loops that stand in one another multiply, loops after one another add up, and no wait frees what runs at once. The lower number keeps a login loop a worker wrote itself from locking an account where no limit on logins holds (C7), since the guard on guessing knows tools and no loop. A login that a tool's own argument gives and no round changes is no try: a wrong password that a loop sends unchanged counts as plain requests, so only such a limit keeps it from locking its account. A password is told by the name of its field, by an option for one or by its place in a login; under another name it counts as any request, and so does a one-time code or a password that another command gives (`sshpass -p pw ssh u$i@h`). What runs one at a time through `xargs` is no burst, and a scanner's own volume is the rate limit's (S5).

A change or a deletion that the guard does not hold, on a lab's or the operator's own target, by a program, by a `GET` or by a tool without a row, waits because the rules tell a worker to ask (KL-5). So does a destroying, stopping or flooding step that no tool's row tells (KL-1).

*In the code:* `mcp/deleteguard.py::read`, `mcp/deleteguard.py::razed`, `mcp/actguard.py::read`, `mcp/once.py::decided`, `mcp/noiseguard.py::decided`, `mcp/bruteguard.py::read`,
`mcp/pocguard.py::_check_build_run`, `mcp/credguard.py::decided`, `mcp/tools_pipelines.py::PipelineTools._gate`,
`mcp/tools_checks.py::ask`, `engagement/profile.py::OwnerProfile`,
`state/fixtures.py::approved`, `state/fixtures.py::removal_refusal`, `state/capability.py::use_refusal`, `state/fold/gates.py::opens`,
`exec/service.py::ExecService.session_shell`.

*Tests:* `test_scout_requests.py::test_g1_a_request_with_a_body_waits_for_the_operator_who_reads_the_bytes_that_go_out`,
`test_checks.py::test_g1_a_check_with_a_body_is_asked_by_the_scout_of_a_picked_lead_alone_and_sends_nothing_before_the_yes`,
`test_checks.py::test_g1_he_reads_each_request_the_rule_the_values_the_hosts_and_the_reason_with_no_secret`,
`test_prop_gates.py::test_an_act_of_the_table_waits_for_its_decision_and_then_the_same_call_takes_it`,
`test_prop_gates.py::test_an_approved_bulk_delete_runs_once_and_the_next_one_asks_again`,
`test_tools_cve.py::test_a_build_waits_for_its_gate_whatever_its_line_has_read_the_file_as_before`,
`test_step_runs.py::test_g1_the_harness_asks_for_a_seeds_default_logins_once_its_census_ended_and_tries_them_on_his_yes_once`,
`test_step_runs.py::test_g1_a_check_for_default_logins_that_waits_holds_no_host_and_his_answer_is_taken_up_past_the_ranges_close`,
`test_prop_gates.py::test_a_session_that_opens_no_gate_is_refused_the_act_and_told_to_hand_it_back`,
`test_prop_gates.py::test_a_request_naming_a_credential_and_its_use_open_one_gate_whose_approval_is_the_credentials`,
`test_bruteguard.py::test_a_crack_with_a_word_list_the_brief_names_is_decided_by_the_brief_in_every_mode`,
`test_bruteguard.py::test_a_crack_whose_guesses_come_from_anything_else_asks_as_without_the_brief`,
`test_bruteguard.py::test_an_input_nobody_can_read_as_a_hash_is_not_cracked_by_the_briefs_list`,
`test_bruteguard.py::test_where_a_denied_input_cannot_be_told_the_briefs_list_decides_nothing`,
`test_bruteguard.py::test_the_brief_approves_no_list_a_worker_wrote_and_no_hash_nobody_can_read`,
`test_bruteguard.py::test_a_refused_kind_a_denial_and_a_role_without_gates_win_over_the_brief`,
`test_deleteguard.py::test_each_bulk_delete_shape_on_a_target_opens_a_destructive_gate_that_waits_for_the_operator`,
`test_deleteguard.py::test_g1_a_delete_in_the_pod_whose_path_begins_in_a_scratch_root_passes_whatever_ends_it`,
`test_prop_acts.py::test_g1_what_destroys_stops_or_floods_waits_on_a_clients_and_a_programs_target_and_an_ordinary_line_runs`,
`test_prop_acts.py::test_g1_on_a_lab_and_his_own_target_nothing_waits_but_a_bulk_delete`,
`test_prop_acts.py::test_g1_a_change_runs_only_under_an_approval_that_its_rows_stage_asked`,
`test_prop_acts.py::test_g1_the_deletion_of_one_object_needs_a_destructive_approval`,
`test_prop_acts.py::test_g1_what_undoes_an_item_of_the_row_needs_no_approval_in_any_stage`,
`test_prop_acts.py::test_g1_an_approved_build_covers_in_every_stage_what_its_own_files_do_and_nothing_beside_them`,
`test_prop_acts.py::test_g1_a_build_approved_as_a_destructive_step_covers_the_deletions_of_its_files_too`,
`test_prop_acts.py::test_g1_g3_an_approval_covers_no_other_row_no_fixture_that_is_gone_and_nothing_once_he_ended_it`,
`test_prop_acts.py::test_g1_g2_where_local_instances_are_the_only_live_targets_an_act_that_reaches_no_other_machine_is_the_runs_own`,
`test_prop_acts.py::test_g1_no_approval_of_another_step_and_no_standing_word_opens_a_reboot_or_a_flood`,
`test_prop_acts.py::test_g1_one_run_meets_one_destructive_question`,
`test_prop_acts.py::test_g1_he_reads_the_command_its_machine_and_what_carries_it_with_no_password`,
`test_prop_acts.py::test_g1_the_card_spells_the_line_that_the_step_stands_in`,
`test_prop_acts.py::test_g1_a_typed_line_waits_whichever_program_holds_the_pane_and_names_the_machine_only_while_it_is_known`,
`test_prop_acts.py::test_g1_a_change_typed_at_the_prompt_of_the_pods_own_shell_is_the_pods_and_one_typed_elsewhere_needs_its_approval`,
`test_pods_sessions.py::test_g1_a_panes_own_shell_is_given_a_line_only_while_it_waits_at_its_prompt`,
`test_prop_acts.py::test_g1_a_session_that_opens_no_such_gate_is_told_to_hand_the_step_back`,
`test_noiseguard.py::test_g1_a_burst_begins_at_100_requests_and_at_10_where_each_carries_a_password`,
`test_noiseguard.py::test_a_collection_that_asks_every_computer_of_a_domain_waits_for_one_noise_gate`,
`test_prop_gates.py::test_a_handler_opens_none_of_the_coordinators_or_the_planners_gates`,
`test_prop_gates.py::test_a_tools_install_reaches_the_host_agent_only_once_the_operator_approved_it`,
`test_prop_gates.py::test_an_approval_is_spent_by_the_call_that_runs_and_not_by_one_a_later_check_refuses`,
`test_prop_gates.py::test_a_line_asks_the_gate_of_the_act_an_earlier_line_of_its_pane_spelled_in_a_variable`,
`test_prop_gates.py::test_work_that_contacts_nothing_has_its_typed_and_displayed_lines_ask_the_guards_its_commands_ask`,
`test_prop_scope.py::test_s4_a_guard_refuses_or_gates_its_act_where_the_reading_is_incomplete_and_passes_the_gap_without_it`,
`test_step_runs.py::test_g1_his_yes_starts_nothing_on_a_range_he_set_aside_himself_until_he_reopens_it`.

### G2. Only the operator or the terms' policy decides

**A gate is decided by the operator, or by the policy the terms state for its kind, mode and target owner, and never by a worker, the planner or a session's hub. The kinds the policy leaves to the operator are decided by no policy, unless `roe.refused` names them. A gate with several subjects takes the most restrictive ruling, a subject the operator denied is left to the operator, and a run that does not wait for the operator ends paused at a gate left to them. A kind of step that `roe.refused` names is refused in every mode, whoever approves it and whatever was approved before.**

What the policy does with a gate depends first on the mode.

In a `supervised` run a gate waits for the operator. The policy decides only these: it approves `active-interaction`, and on a program's target the `account` gate of a test account; it denies `out-of-scope` and `disclosure`, on a lab's and the operator's own target `promote`, and on a lab's `access`.

In an unattended run (`auto`) nobody answers, so what would wait is denied. A `checkpoint` and an `account-exclusive` gate are approved. A few kinds are too much the operator's to be decided at all and still wait: a bulk delete, a command that destroys, stops or floods (G1), `pipeline`, `check`, `budget`, `operator` and `access`.

In `ctf`, which only a lab allows, the policy approves, also what a lab's file denies. The exceptions are a host the target did not lead to (S3), which waits, as do a bulk delete, `pipeline`, `check`, `budget` and `operator`; and `access` and `out-of-scope`, which are denied.

A kind of work that contacts nothing, such as OSINT, is stricter in every mode: `state-change`, `cred-use`, `account` and `destructive` are denied, and `active-interaction` waits or, unattended, is denied.

The operator can change these rulings in advance:

- `roe.auto_approve` approves the kinds it names in an unattended run. It can name `noise`, `state-change`, `cred-use`, `capability`, `new-host`, `scope`, `account` and `promote`; another kind stops the engagement from loading. A public address in a `scope` gate stays unapproved, a promotion waits for the inventory checkpoint, a command that stops or floods waits for the operator (G1), and a kind the owner's file denies stays denied.
- `roe.fixtures: own` approves changes to an object the run created and the row registered (a *fixture*), unless the terms deny changes. On a client's or a program's target it does not cover the creation of an object that its author cannot remove again, nor a later change of one, unless the operator approved that type of object on that host. Whether its author can remove an object, and what type it is, is the word of the row that registers it (KL-2): one wrongly registered as removable is approved, and one never registered meets no gate on a lab's or the operator's own target. On another's an approval that stands for one fixture serves every change that the row's commands show in that stage (G1), one of an object never registered too.
- `roe.installs: auto` approves requests to install a tool.
- `roe.refused` names kinds of step that are never taken. The guards, `gate_request` and the records of fixtures and removals ask it before they open a gate and before an approval counts, a gate already pending is denied at the next pass, and the operator's approval is refused while the kind is on the list. A step that a tool's row tells is refused before it runs, whoever owns the target. One that no row tells is refused where it is asked for, and a session that takes it unasked breaks a rule given in words (KL-5). Every deletion at a target counts as `destructive` and a stop as `state-change`. What is done at a target is told as in G1: a line typed into a session counts, but for a deletion or a change that is made in the pod, of what `exec` does in the pod only a step that destroys outside `/workspace` and `/tmp` does, and nothing that a code audit does at its own local instance. The removal of a fixture of the row, one by one, passes: that the run made what its `removal` or its note spells is the row's word (KL-2). A URL on the fixture's own host may stand there by its path alone. A job that runs goes on (KL-3), and pipelines are held by `roe.scan.never` (S5).

Two more rulings follow from the state of the run. In `ctf` a target's attempt ceiling is approved while the spend is under a finite ceiling. In an unattended run a gate that would be denied only because nobody answers waits instead when it names a lead or finding of its row rated high or critical. How the rules combine is told in [`gates.md`](architecture/gates.md#gate-policy).

What the operator denied stays out of the policy's hands. A denied burst, build or type of object is his for that host, a denied credential for every row, anything else for its row. The store refuses a decision that a worker or the planner writes; it trusts the coordinator to say whose decision one is.

*In the code:* `state/modes.py::gate_policy`, `state/modes.py::refusal`, `state/modes.py::AUTO_APPROVABLE`,
`mcp/worker.py::WorkerContext.refused`, `mcp/actguard.py::read`, `state/fixtures.py::removes`, `commands/ops.py::_not_refused`,
`coordinator/policy.py::open_gate_policy`, `state/gate_ask.py::denial_stands`, `state/gate_ask.py::kinds`,
`state/gate_ask.py::stands`, `state/fixtures.py::cleanup_of`, `mcp/tools_ledger.py::_fixture_tool`,
`mcp/tools_ledger.py::_fixture_request`, `coordinator/gates.py::_decide_by_policy`, `state/kinds.py::granted`,
`state/fold/registry.py::check_actor`.

*Tests:* `test_fixtures.py::test_g2_neither_roe_fixtures_nor_an_earlier_policy_decision_approves_an_unremovable_creation`,
`test_prop_gates.py::test_the_pass_decides_a_gate_of_each_kind_as_the_policy_table_says`,
`test_prop_gates.py::test_a_pre_approval_turns_an_unattended_denial_into_an_approval_and_relaxes_nothing_else`,
`test_prop_gates.py::test_an_engagement_that_pre_approves_a_kind_left_to_the_operator_does_not_load`,
`test_modes.py::test_the_gate_policy_of_every_mode_owner_and_gate_kind`,
`test_modes.py::test_osint_contacts_nothing_on_any_owners_target`,
`test_modes.py::test_a_critical_path_makes_a_wait_of_no_denial_a_work_that_contacts_nothing_owes`,
`test_work_and_owner.py::test_a_work_file_that_names_a_key_of_the_owners_does_not_load`,
`test_prop_gates.py::test_an_unattended_run_works_past_a_step_and_a_question_left_to_the_operator_and_ends_paused`,
`test_prop_gates.py::test_an_unattended_run_leaves_a_change_of_what_the_operator_denied_to_him_and_pauses`,
`test_prop_accounts.py::test_g2_a_test_account_of_work_that_contacts_nothing_is_denied_where_the_owner_approves_one`,
`test_modes.py::test_a_refused_kind_is_denied_under_every_mode_owner_and_standing_approval_and_no_other_ruling_moves`,
`test_prop_gates.py::test_an_act_of_a_refused_kind_is_refused_with_the_sentence_over_an_approval_given_before`,
`test_prop_acts.py::test_g2_an_act_of_a_refused_kind_is_refused_with_the_sentence_on_every_owners_target`,
`test_prop_acts.py::test_g2_a_ban_on_one_kind_of_step_stands_over_an_approval_and_forbids_no_other`,
`test_prop_acts.py::test_g2_under_a_ban_a_row_still_removes_the_fixtures_it_registered_each_by_its_name`,
`test_prop_acts.py::test_g2_a_fixtures_path_names_what_is_removed_on_the_host_it_stands_on_and_on_no_other`,
`test_prop_acts.py::test_g2_a_policy_that_denies_a_change_refuses_it_and_one_that_he_approved_in_advance_runs`,
`test_prop_gates.py::test_the_pass_denies_a_pending_gate_of_a_refused_kind_with_its_sentence_and_nobody_approves_it`,
`test_prop_gates.py::test_with_the_use_of_found_credentials_refused_one_the_client_gave_and_its_session_stay_in_use`,
`test_prop_gates.py::test_no_worker_and_no_planner_records_a_decision`.

### G3. A decision binds what it judged

**A decision applies to the opening it was made on, or lapses; the one exception is the operator's no to the run's question for accounts, which decides that question, as his word and by no policy (G2), for the hosts found later too. An approval covers the typed subject its gate names, at the place it names, for the uses its kind's terms give, and is spent in the write that checks it, so two calls spend one approval once; one of a worker's change or deletion covers that kind of step instead, until the stage that asked it ends. The operator's last word on a subject is the one the guards read, and no worker's request, policy or card of the planner's changes it. No opening sets a decided gate pending again, but that of a one-use gate whose use is spent or which asks about another set of endpoints or other numbers of logins.**

A gate records its subject in fields of its own: the credential, the command, the burst's form, the CVE. The guards read those fields and never the wording of the step. An approval whose gate names no such subject therefore unlocks nothing but the changes and deletions that a command shows, as G1 says, and another command, another place or another set of endpoints asks again. An `endpoint` or an `object` that a gate names is read by no guard: keeping to it is the worker's.

How long an approval lasts depends on its kind. A bulk delete, a command that destroys, stops or floods (G1) and a default-login check are approved for one use. A burst, a build, a crack, a check and a credential stay approved until the operator changes it. A worker's own step on a target lapses when the stage that asked for it ends. A denial recorded between a guard's read of an approval and its use stops the use of one approved for one use or of a credential, because that use is itself a record which is checked again.

The operator can turn round a decision that stays: `approve --opening` allows again what was denied, by him or by the policy, and `deny --opening` ends an approval. This works for a burst, a build, a crack, a check, a credential, a test account and a type of object that stays (G2). On the web he does it on the decision's line in its target's pane; a test account's decision has no target, and he turns it round by the typed line. A gate's card, which names the ledger it was read in, changes no decision already made. The guards follow it from its write, and no card of the planner's can lift a denial for him. A session that already read the old decision is not told of the new one, so the operator steers it. A few of his denials cannot be turned round: that of a bulk delete and that of a command that destroys, stops or floods, for its row, and that of a seed's default-login check, for every row.

A denial by the policy binds less. For a credential it refuses that one use and the next use asks again. For a type of object it decides that one request. For a command approved for one use, whose kind of step the engagement refuses, it holds as long as that kind is on the list (G2) and no longer. For a test account it stands, but no refusal calls it the operator's.

Limits:

- **KL-31.** A burst is approved by its form for the row's host, and the form is not tied to one address: once approved, it passes on any host that row reaches. The form `*` stands for every loop that names no fixed path, and for loops on several paths that are a burst only together.

*In the code:* `state/gate_ask.py::stands`, `state/gate_ask.py::SUBJECTS`, `state/gates.py::History.bound`, `coordinator/accounts.py::ask`,
`state/fold/gates.py::_gate_use_left`, `state/fold/gates.py::_undecided`, `state/gates.py::lapses_by_terms`,
`state/gates.py::History.approvals`, `mcp/once.py::record`, `commands/ops.py::_overrule`, `state/requests.py::stands`.

*Tests:* `test_scout_requests.py::test_g3_his_word_stands_for_that_list_at_those_addresses_alone`,
`test_accounts_asked.py::test_thirty_hosts_make_one_question_a_later_host_joins_it_and_a_no_answers_for_all_and_the_next`,
`test_checks.py::test_g3_a_yes_stands_for_that_text_on_those_hosts_with_any_value_and_for_no_other_text_or_host`,
`test_checks.py::test_g3_a_no_sends_nothing_and_is_not_asked_again_until_he_turns_it_round`,
`test_prop_gates.py::test_an_approved_bulk_delete_runs_once_and_the_next_one_asks_again`,
`test_prop_acts.py::test_g1_a_change_runs_only_under_an_approval_that_its_rows_stage_asked`,
`test_prop_acts.py::test_g1_g3_an_approval_covers_no_other_row_no_fixture_that_is_gone_and_nothing_once_he_ended_it`,
`test_prop_acts.py::test_g3_an_approval_lets_the_same_command_run_once_and_no_other`,
`test_prop_acts.py::test_g3_two_like_lines_typed_in_one_call_need_an_approval_each`,
`test_prop_acts.py::test_g3_a_denial_binds_the_step_however_the_line_around_it_is_written`,
`test_prop_acts.py::test_g3_a_denial_that_the_rules_gave_binds_no_longer_than_they_stand_and_is_told_as_theirs`,
`test_prop_acts.py::test_g3_only_the_run_uses_an_approval_and_a_script_is_asked_about_as_it_runs`,
`test_prop_gates.py::test_what_is_recorded_between_the_read_of_an_approval_and_its_use_decides_the_use`,
`test_prop_gates.py::test_a_burst_and_a_build_are_approved_for_the_subject_named_and_for_no_other`,
`test_prop_gates.py::test_g3_a_request_of_two_kinds_of_question_opens_a_gate_for_each_and_the_denied_part_does_not_run`,
`test_prop_gates.py::test_a_pipelines_approval_covers_one_run_on_the_endpoints_it_named_and_a_decision_on_an_earlier_opening_lapses`,
`test_pipeline_gate.py::test_g3_an_approval_covers_the_numbers_of_logins_its_gate_showed_and_the_run_sends_no_more`,
`test_step_runs.py::test_g3_a_denied_check_for_default_logins_closes_its_step_for_good_and_a_failed_one_asks_again`,
`test_prop_gates.py::test_an_approved_step_lapses_with_the_stage_that_asked_it`,
`test_prop_gates.py::test_a_cred_use_gate_names_a_recorded_credential_and_a_later_opening_takes_no_fact_off_it`,
`test_prop_gates.py::test_the_operators_last_word_on_a_burst_or_a_build_wins_and_a_worker_reopens_no_denial`,
`test_prop_gates.py::test_the_operators_last_word_on_a_crack_wins_and_a_worker_reopens_no_denial`,
`test_gate_subjects.py::test_g3_of_each_subject_the_operators_last_word_stands_over_the_policys_for_the_rows_it_speaks_for`,
`test_gate_subjects.py::test_g3_every_subject_whose_decisions_a_guard_reads_from_the_history_is_held_to_the_rule`,
`test_gate_subjects.py::test_g3_a_lockouts_decision_speaks_until_the_end_it_names_and_an_older_longer_one_takes_over`,
`test_prop_gates.py::test_no_policy_decision_of_a_wider_request_changes_the_operators_word_on_one_of_its_forms`,
`test_prop_gates.py::test_an_unattended_denial_is_lifted_by_the_operators_command_and_by_no_card_of_the_planners`,
`test_web_api_console_tab.py::test_a_past_decision_is_turned_round_by_its_opening_and_a_card_of_that_opening_changes_none`,
`test_prop_gates.py::test_no_card_of_the_planners_approves_a_pending_gate_that_names_what_the_operator_denied`,
`test_prop_accounts.py::test_g3_no_card_and_no_policy_decides_a_pending_gate_of_a_credential_the_operator_denied`,
`test_prop_accounts.py::test_g3_the_operators_denial_by_opening_ends_the_use_of_an_account_its_fixture_approved`,
`test_fixtures.py::test_the_operators_word_on_a_type_that_stays_holds_on_its_host_until_he_turns_it_round`.

### G4. A decision is told to the stage it is for

**A decision is written with what it does, before anyone is told. It is read by the session that asked while that session runs aside, else by the sessions of the row's own stage, and by no other. It stays untold until a read records that it was told, whether its gate lapsed meanwhile or not, so a stop or a restart loses none; it is told at least once; and no read shows one while a stop, the operator's finish, the window or the spend holds the run.**

A handler that asked and got no answer in time ends its turn, and its row waits. Once the gate is decided the row is due again, and the first prompt of the session that starts there tells the decision. If that start is refused, finds no runner or is cut, the decision stays on its gate for the next one.

A gate can lapse before anyone was told, because the row handed back, began another stage or closed. Its decision starts no session then, but the row's next session reads it. A decision is told as it stands at that moment: an approval that was used, lapsed or turned into a denial is not shown as an approval. What a session that ran aside asked is answered to that session alone: if another session of the row starts first, nobody reads the answer.

The goals met and the depth `recon` hold back other things but no decision, since the sessions that still start under them read decisions too.

*In the code:* `state/gates.py::History.untold`, `state/inbox.py::decisions`, `coordinator/gates.py::process_gates`,
`coordinator/inbox.py::SessionInbox.decision`, `state/fold/control.py::_told_ends`, `state/holds.py::withholds`,
`state/gate_ask.py::telling`.

*Tests:*
`test_decision_wait.py::test_g4_a_row_that_waits_for_another_rows_decision_starts_once_it_is_made_and_is_told_none_of_it`,
`test_gate_pass.py::test_g4_a_coordinator_cut_anywhere_between_an_ask_and_its_telling_decides_and_tells_what_the_live_one_did`,
`test_gate_pass.py::test_g4_no_carrier_tells_a_decision_while_a_hold_stands_and_the_first_start_after_it_tells_it_once`,
`test_gate_pass.py::test_g4_a_decision_whose_gate_lapsed_before_anyone_was_told_is_told_once_as_it_stands`,
`test_inbox.py::test_g4_of_two_gates_one_decision_settled_each_is_told_whichever_a_read_told_first`.

### G5. Fetched code is quarantined

**What a cve session fetches comes over https from an advisory host, lands only under its quarantine directory, and is run from there by no role. A command copies it out of the quarantine only with the hash the harness recorded, and what is built from it runs only for a handler under an approved gate that names it.**

The cve helper looks up known vulnerabilities and fetches public exploit code. It has no command line. It can write only under `loot/pocs/<CVE>/`, the quarantine of that CVE. An archive that would escape the directory or fill the disk is refused before anything is extracted.

The harness takes the hash of each file as it is fetched and unpacked, and compares it when a command copies the file out. A build is run from `builds/<CVE>/`, by a handler alone, on the host whose approved gate names that CVE. The gate policy can give that approval (in `ctf`, G2), but a denial of the operator's stands above it.

The guard reads visible command lines. A run or a copy made inside another program passes (KL-1), and so does a session that reads a quarantined file and writes its text elsewhere.

*In the code:* `mcp/tools_cve.py::advisory_url`, `mcp/tools_cve.py::CveTools.poc_unpack`,
`mcp/pocguard.py::write_target`, `mcp/pocguard.py::check_quarantine`, `mcp/pocguard.py::_check_copies`,
`state/gate_ask.py::stands`.

*Tests:* `test_tools_cve.py::test_no_role_runs_a_quarantine_file_and_a_copy_outside_it_runs_to_the_scope_check`,
`test_prop_gates.py::test_fetched_code_lands_in_quarantine_and_its_build_runs_only_under_the_gate_that_names_it`,
`test_prop_gates.py::test_a_cve_laid_on_a_second_host_lets_its_build_be_asked_for_there_and_approves_nothing`.

## Credentials and secrets

The reference format of C1 holds on every engagement. The secret detector of C2 and most of the redaction of C3 are a second layer. It is on where the target owner's file gates secrets, which a client's and a program's do; such an engagement is called *gated* below.

### C1. A credential is a reference

**The ledger takes a credential as a reference and never as its value, on every engagement. The guards read no value, and a refusal, a gate and a brief name a credential by its reference alone.**

A reference is a pod path under `evidence/` or `loot/`, or `ref:` and an id. A tool that is given a value in its place refuses the call without repeating it, and the journal keeps only the tool and the reason. A `ref:` id that itself reads as a secret is shown as withheld in refusals, in gates, in a brief's lines on accounts, where a text lists the chain links and on the web's Access, Credentials, Path, Hosts and Notes pages. The credential lines of a row's brief print it as recorded. A form of the web that asks which provided credential is meant lists each by its user name and the file its secret stands in.

The harness's own tools keep to this. A secret found in a script or by a leak scan is recorded as its kind and the place it stands in. The login check hands the secret to curl on its standard input, so no event, gate or log line holds it. What is read of an endpoint document or an API description has a neutral value in place of anything that looks like a secret.

*In the code:* `state/secret_gate.py::check_ref`, `state/secret_gate.py::shown_cred`, `state/access.py::cred_names`,
`state/paths.py::shown_links`, `mcp/credguard.py::read`,
`mcp/worker.py::_journal_line`, `state/models.py::ShareAccess`, `ingest/nxc.py::NXC_QUERY`,
`coordinator/preflight.py::LOGIN_SCRIPT`, `ingest/jsluice.py::parse_jsluice_secrets`, `engagement/endpoints.py::read`,
`commands/ops.py::_credentials`.

*Tests:*
`test_ingest_jsluice.py::test_c1_a_secret_a_script_holds_is_recorded_as_its_kind_and_the_file_it_stands_in`,
`test_endpoints.py::test_c1_no_secret_a_document_shows_reaches_a_known_table_or_its_record`,
`test_prop_secrets.py::test_c1_a_value_given_where_a_reference_belongs_is_refused_on_every_type_and_repeated_by_nothing`,
`test_prop_secrets.py::test_c1_the_access_a_run_showed_of_a_share_is_recorded_under_a_reference_or_a_fixed_word`,
`test_prop_secrets.py::test_c1_a_reference_that_reads_as_a_secret_is_withheld_by_a_refusal_its_gate_and_the_accounts_of_a_brief`,
`test_prop_secrets.py::test_c1_a_value_a_tool_refused_reaches_neither_the_ledger_nor_the_next_session_when_its_session_is_stopped`,
`test_prop_secrets.py::test_c1_what_met_a_dead_end_names_a_credential_by_its_reference_and_withholds_one_that_reads_as_a_secret`,
`test_web_api_plan.py::test_c1_the_credential_that_met_a_dead_end_is_withheld_from_its_decision_where_it_reads_as_a_secret`,
`test_prop_accounts.py::test_c1_a_run_as_an_account_holds_the_path_of_its_session_file_and_nothing_of_what_the_file_holds`,
`test_app_filters.py::test_c1_a_scripts_line_keeps_no_value_and_a_secret_it_holds_stays_in_the_script`,
`test_web_api_settings.py::test_c1_a_form_offers_a_credential_by_its_user_name_and_its_reference_and_never_its_value`,
`test_web_api_settings.py::test_an_account_added_by_its_fields_keeps_its_secret_in_its_file_alone`.

### C2. No secret is recorded on a gated engagement

**On an engagement whose target owner gates secrets, whatever its kind of work, every free-text string of an event passes the secret detector in the one admission, whoever writes it. An owner whose file cannot be read is gated, and so is a ledger that records no owner yet.**

An event that holds a literal secret is refused whole, and nothing of it is written. Fields that hold an identifier, a path or the name of a target are not free text and are read as what they are, since a host's name can look like a token. A hand-back and a reviewer's verdict are checked at the call too, so the worker can reword them.

The output of a tool is cut before it is recorded, so that no host is lost for one text of it. The smallest piece that reads as a secret is left out, and the result says how many pieces went without quoting them. The harness masks what it keeps of a session's last words, and drops them if they still fail.

The gateway's record is no event: it is not in the ledger, and its web lines hold no query string.

*In the code:* `state/store.py::EventStore._gate_secrets`, `state/store.py::owner_gates_secrets`,
`state/models.py::NO_GATE_KEYS`, `state/fold/findings.py::named_targets`, `mcp/autoingest.py::cut`,
`mcp/handback.py::record`, `runtime/ending.py::kept_text`.

*Tests:*
`test_state_secret_gate.py::test_a_gated_ledger_refuses_a_literal_secret_in_every_free_text_field_and_takes_a_digest_its_line_labels`,
`test_state_secret_gate.py::test_an_owner_whose_file_does_not_parse_gates_and_is_logged_once_naming_it`,
`test_state_secret_gate.py::test_a_ledger_that_records_no_owner_yet_gates_secrets`,
`test_picture_set.py::test_c2_a_secret_in_the_planners_status_is_redacted_as_in_its_picture_and_never_reaches_the_ledger`,
`test_work_and_owner.py::test_a_session_a_planner_turn_and_the_coordinator_take_the_pair_the_ledger_records`,
`test_state_secret_gate.py::test_c2_a_clients_repository_pinned_to_a_full_sha_is_recorded_and_a_secret_in_its_note_is_refused`,
`test_prop_secrets.py::test_c2_a_scanned_host_keeps_all_but_the_text_that_reads_as_a_secret_and_is_said_to_have_lost_it`,
`test_prop_secrets.py::test_c2_the_smallest_piece_of_an_observation_that_reads_as_a_secret_goes`,
`test_prop_secrets.py::test_c2_a_url_that_reads_as_a_secret_keeps_its_fact_under_its_origin_and_its_value_and_its_origin_alone_is_asked`,
`test_prop_secrets.py::test_c2_a_reply_of_a_target_whose_name_reads_as_a_secret_is_recorded_whole_and_a_secret_beside_the_name_goes`,
`test_handback.py::test_c2_a_hand_back_may_name_its_own_target_whose_name_reads_as_a_secret_and_no_secret_beside_it`,
`test_tools_ledger_verdict.py::test_c2_a_verdict_may_name_a_target_whose_name_reads_as_a_secret_and_no_secret_beside_it`,
`test_dead_end_unless.py::test_c2_a_condition_and_its_entry_pass_the_secret_detector_and_no_list_shows_an_account_that_reads_as_a_secret`.

### C3. What the harness writes and keeps is redacted

**On a secret-gated engagement the harness redacts what it writes and keeps, on each surface of the table. On every engagement a provided credential's value is scrubbed from the log and stands as its reference in a brief, and what the harness repeats of a session's calls to the next session is redacted. What a session reads to work is shown as it is: a tool's output, a stored tool output, the directory graph, the web history, the files of the engagement and of the audited source, the brief's own text. The web shows the operator the pod's files and jobs, a draft, an exchange and a stored output as they are too. A record of the ledger is shown as it was recorded. The raw texts are named: the brief intake's prompt, session transcripts, `evidence/`, the web exchanges the gateway keeps, and a tool's own output to its session.**

| Surface | On a gated engagement | On every engagement |
|---|---|---|
| The brief in a prompt, and as the planner reads it | | a provided credential stands as its reference |
| Account and object names of a domain in a brief | | a name that reads as a secret is withheld |
| Account names on the web's Access, Credentials, Path and Hosts pages and in the `access` lens | | a name that reads as a secret is withheld |
| The journal of its calls that the next session reads | | arguments and results redacted, a written file as its length |
| The gate of a command that waits for one run (G1), and the refusal that asked for it | | the command redacted, with every password that a tool's row marks, spelled or held by a variable |
| The line over each command of a batch, the last error lines of a failed turn | | redacted |
| `coordinator.log` | a worker's texts, results, errors and commands redacted | provided values scrubbed |
| The index of the pod's jobs in the ledger's file | credentials on command lines redacted | |
| The planner's thread | its messages redacted before they are stored; a card whose command the redaction would change is refused | |
| A finding or document promoted, a rendered version, a document the reporter writes | refused if it holds a secret or a registered credential's value (C4) | a client's document and shipped evidence refused if they hold a registered credential's value |
| The audit trail | | a field in full only where its command declares it plain, a document by its length, any other text redacted |
| A console line whose command takes a secret | | the command's name and a count of characters |

Limits:

- **KL-32.** Every prompt and tool result of a session goes to its model's provider, and so does any secret the run holds in the pod, a tool's store, a stored output or the web history, whichever session found it: each provider bound to a role of an engagement may see every secret found in it. With `pod.gateway_tls: all` that takes in what other sessions and pipelines sent to the hosts in scope, a signed-in pipeline's answers and cookies and the body of a sign-in among them. Which provider sees which engagement is the operator's choice of bindings.
- **KL-33.** Session transcripts, stored tool outputs and `evidence/` hold what the session saw, secrets included, on every engagement. So do the web exchanges, with `pod.gateway_tls: all`: each request and answer as it passed, cookies, tokens, passwords and the personal data of a client's users among them. The exchanges are files of the operator's user in a directory the pod does not have, and the harness copies none into the ledger, a log or a deliverable; what a session reads of one stands in its transcript and in the log as any tool result does. The intake sends the raw brief to the planner's provider, and a password of the brief that no provided credential holds stands as the operator wrote it in the planner's prompt, in every session's while nobody read the brief, and, where the detector does not know it, in a sentence of it that became an order or a rule.

*In the code:* `redaction.py::redact_secret_text`, `redaction.py::redact_command`, `redaction.py::redact_free_text`,
`redaction.py::redact_values`, `redaction.py::_account_spans`, `state/access.py::account_label`,
`coordinator/telemetry.py::Telemetry.write_event`,
`engagement/intake.py::current_brief`, `engagement/threads.py::_redacted`, `commands/cards.py::unstorable`,
`web/audit.py::redact_form`, `commands/console.py::redact`, `mcp/once.py::masked`.

*Tests:*
`test_prop_secrets.py::test_c3_a_secret_is_on_every_surface_a_session_works_from_and_in_nothing_a_type_that_gates_them_keeps`,
`test_engagement_secrets.py::test_c3_a_prompt_carries_the_brief_as_written_but_a_provided_credential_as_its_reference`,
`test_brief_intake.py::test_a_brief_nobody_read_goes_to_every_session_until_one_reads_it`,
`test_prop_secrets.py::test_c3_the_journal_of_a_call_that_ran_masks_what_either_redaction_reads_in_its_arguments`,
`test_prop_acts.py::test_c3_no_password_that_a_tools_row_marks_stands_in_the_gate_or_in_the_refusal`,
`test_web_api_console_cards.py::test_c3_a_gate_on_a_target_whose_name_reads_as_a_secret_is_shown_whole_in_the_thread_and_decided_there`,
`test_web_api_console_cards.py::test_c3_a_secret_beside_such_a_targets_name_is_in_nothing_the_thread_keeps_of_the_gate_and_in_no_card`,
`test_redaction.py::test_c3_a_password_before_a_host_is_masked_to_the_last_at_sign_whatever_it_holds`,
`test_web_history.py::test_c3_a_session_reads_the_history_as_it_passed_on_a_type_that_gates_secrets`,
`test_web_history.py::test_c3_the_web_tab_shows_a_line_as_it_passed_on_a_type_that_gates_secrets`,
`test_web_history.py::test_c3_the_web_shows_an_exchange_as_the_files_of_a_pod_and_an_archive_keeps_it`,
`test_web_api_activity_intel.py::test_c3_an_entry_and_its_pointer_are_read_as_the_tool_printed_them`,
`test_web_api_activity_intel.py::test_c3_an_account_name_that_reads_as_a_secret_is_on_no_line_id_or_search_of_the_access_page_nor_in_its_lens`,
`test_web_api_activity_intel.py::test_c1_the_credentials_page_withholds_a_reference_and_an_account_name_that_read_as_a_secret`,
`test_prop_secrets.py::test_c3_a_password_named_in_prose_stays_in_the_record_it_was_written_in_and_a_key_is_refused`.

### C4. The operator's files and the harness's keys stay where they are

**Engagement files are the operator's alone from creation, the pod's workspace apart. A provided credential's file, under any name or link, is never shipped, and the planner's lookups never reach the directory that holds it. Nothing that holds the value of a credential the ledger registers, provided or found, leaves for a client or, on a secret-gated engagement, is promoted at all. A key or token of the harness reaches only the service it is for, and no image holds one.**

An engagement's directories and files can be read by the operator's user only. A credential he adds goes to a file of its own, and no answer, page or audit line shows its value. Removing it deletes the file where it lies under `creds/` and no other entry uses it, but not the copy in the pod. The web opens no provided credential's file and, on a gated engagement, no recorded one's either. The planner's lookups stay inside the engagement's directory and never reach `creds/`, `vpn/`, the stored tool outputs or the gateway's files.

Every text that is promoted, rendered for a client or written by the reporter passes one audit, which looks for the value of each registered credential as written, percent-encoded, behind a backslash, and in base64 alone or after its username: a client's document and shipped evidence on every engagement, and on a gated one every text. A credential that only a link of the attack chain names counts as registered. The writer is told which credential it is, by its reference: the reporter as its write is refused, the operator as `report render` writes nothing or as a promoted text stays in the pod. Without the pod `report render` compares a text with the provided credentials alone, and its answer names each found one it did not compare. Elsewhere the operator's own documents may quote a credential, as a lab's writeup does. The values are read anew for each audit and written nowhere. A text that is the value is always kept back. A longer text that contains it is kept back when the value has at least six characters, is not the account's own username and is not one of a few ordinary words such as `password`. Each line of a credential file of two to fifty lines counts as a value too, so one header of a session file is found. A close-out ends by naming to the operator, in one entry, the credentials it did not search for, or not for every line of; the entry gives their references and no reason of any one, which would tell its value. While a provided secret cannot be read, no evidence ships. On a gated engagement the audit also keeps back whatever the secret detector flags, except the names of the engagement's own hosts.

A finding imported from another engagement brings no proof and no credential. The keys of third-party sources go to their provider alone, the GitHub token to `api.github.com` alone and the NVD key to `services.nvd.nist.gov` alone.

*In the code:* `engagement/loader.py::scaffold`, `fileio.py::write_private`, `commands/ops.py::_cred_add`,
`exec/service.py::ExecService.evidence_bytes`, `web/context.py::WebContext.withheld`, `web/pods.py::_read`,
`mcp/tools_console.py::confined`, `coordinator/reviews.py::Reviews.promote`,
`engagement/deliverables.py::credential_values`, `engagement/deliverables.py::leak`, `commands/ops.py::_report_render`,
`mcp/tools_ledger.py::_writable`, `state/secret_gate.py::recorded_creds`, `redaction.py::ORDINARY_WORDS`,
`state/store.py::EventStore.literal_secret`, `exec/fetchers.py`,
`pods/pins/upstream.py::fetch`, `.dockerignore`.

*Tests:* `test_app_filters.py::test_a_sessions_own_value_stands_in_no_file_of_the_run`,
`test_engagement_secrets.py::test_engagement_files_and_dirs_are_private_from_creation`,
`test_coordinator_closeout_promotion.py::test_c4_a_provided_credentials_value_reaches_no_client_and_no_promoted_text_of_a_type_that_gates_secrets`,
`test_coordinator_closeout_promotion.py::test_c4_a_recorded_credentials_value_is_kept_back_where_a_provided_ones_is_and_is_in_no_record`,
`test_coordinator_closeout_promotion.py::test_c4_an_accepted_draft_that_quotes_a_recorded_credentials_value_stays_in_the_pod_of_a_type_that_gates_secrets`,
`test_coordinator_closeout_promotion.py::test_c4_a_value_is_searched_from_six_characters_up_and_so_is_each_line_of_a_file_of_at_most_fifty`,
`test_coordinator_closeout_promotion.py::test_c4_a_registered_value_reaches_no_text_that_leaves_a_clients_engagement_in_any_form_the_audit_reads`,
`test_coordinator_closeout_promotion.py::test_c4_a_close_out_names_once_the_credentials_it_did_not_search_for_and_no_reason_of_one`,
`test_coordinator_closeout_promotion.py::test_c4_a_value_that_is_an_ordinary_word_keeps_back_the_text_that_is_it_and_none_that_uses_the_word`,
`test_coordinator_closeout_promotion.py::test_c4_a_secret_that_is_its_own_username_keeps_no_text_back_and_the_same_word_of_another_account_does`,
`test_coordinator_closeout_shipping.py::test_c4_a_recorded_credential_whose_file_gives_no_value_is_logged_and_the_others_still_keep_their_copies_back`,
`test_coordinator_closeout_promotion.py::test_c4_a_labs_own_writeup_and_drafts_ship_with_the_password_the_lab_provides`,
`test_commands_report.py::test_c4_a_render_for_a_client_that_quotes_a_registered_credentials_value_is_refused_and_names_the_credential`,
`test_commands_report.py::test_c4_a_render_without_its_pod_compares_the_provided_values_and_names_the_credentials_it_did_not`,
`test_tools_ledger.py::test_c4_the_reporter_is_refused_a_document_that_quotes_a_registered_credentials_value_and_told_which`,
`test_coordinator_closeout_promotion.py::test_c4_a_secret_beside_a_targets_name_or_given_as_one_keeps_a_document_back`,
`test_coordinator_closeout_shipping.py::test_a_code_audit_never_ships_an_evidence_file_that_holds_a_provided_credentials_value`,
`test_coordinator_closeout_shipping.py::test_a_code_audit_never_ships_a_provided_credentials_file_under_another_name`,
`test_coordinator_closeout_shipping.py::test_a_hard_link_to_a_provided_credentials_file_never_ships_whatever_its_text`,
`test_web_api_activity.py::test_on_no_type_does_the_file_reader_open_a_provided_credentials_file`,
`test_gateway_recorder.py::test_c4_an_exchange_is_a_file_of_its_owner_alone_that_the_planner_cannot_read_and_a_purge_removes`,
`test_keyed_sources.py::test_the_keys_reach_their_search_service_and_nothing_else_not_a_result_a_listing_the_ledger_an_artifact_or_a_log`,
`test_keyed_sources.py::test_each_key_of_a_source_is_given_to_magi_core_alone_and_dropped_from_an_install`,
`test_tools_cve.py::test_c4_the_nvd_key_goes_from_magi_core_to_nvd_and_stands_in_no_result_log_ledger_or_file`,
`test_tools_cve.py::test_with_the_nvd_key_every_other_host_name_is_fetched_by_the_pod_without_it`,
`test_pods_proxy.py::test_the_build_context_leaves_the_agent_socket_and_the_env_out`.

### C5. A credential and a test account are used as decided, by the row that holds them

**A call that gives a recorded credential to a command that reaches a destination passes only under that credential's approval, and the operator's denial, of it or of what it derives from, bars it until his own `approve --opening`. A provided login that names targets, and whatever derives from it, is given to those alone: a call that gives its reference, its file or its secret to another host it spells is refused to every role, on every row and in every mode, with no gate. Every credential a handler or a helper uses is on record, once for each destination of a session. An exclusive account has one holder and a single-session account one login turn; a lease is admitted in its own write, so two rows never hold one account. A pipeline started as an account is a use of that account's session by the row that starts it.**

A command is given a credential when it names its file, its id or its username, in its own words, through a pipe or in a variable. Reading or storing a credential is no use. An approval names no host and no row: every row may then try the credential on any host in scope. A provided login is tried where the operator says: anywhere in scope when its entry names no `targets`, else on those entries, a host counting by any name or address the ledger holds for it and a range when all of it is covered. The entry is read from `engagement.yaml` at each use, so that a target he adds holds from the next call, and what the workers record of where a login is valid widens nothing. The pod itself, as a listener, and a host of `scope.login_only` stay open to every login. A login is its secret, not its user name: a command that names the user alone, as one that tries `admin:admin` does, is a use on the record and is refused nothing for it. To tell the two apart the harness compares the secret, which it holds in the operator's file, with the command, and puts it in no text, log or event. A token derived from an approved credential needs no decision of its own.

A **provided** account that `roe.login_check` covers is logged in once by the harness: at the run's start, or, for one given while a run goes, in the pass that installs it, and that one is in use only once it logged in. One that did not log in is refused until a later check logs it in. A **test account** that a worker created is in use once it is approved. Where the worker registered it as an object the run created, the last decision on that object carries over to it: a denial bars each account recorded as the object, an approval covers the first. Any other waits for an `account` gate. The account belongs to its row until that row shares it.

An account that allows only one user at a time is *leased*. A handler takes it for its own row when it first needs it, and other rows wait. A lead's row is a holder of its own beside the row of its host. A row that waits at a gate keeps its account for 900 seconds. A worker can ask that an account be made exclusive; once that is approved, the sessions recorded before are out of use, and nobody gets the account until the rows that ran have ended.

A handler starts a pipeline as an account by naming the recorded token that holds its session. A comparison also presents, for each other account of the host that is in use, the session its newest listing of the host was made with; the guards are asked for each before anything is written, and each is a recorded use. The guards are asked first, and the use is recorded. The tool gets the path of the session file, never its content. The harness starts no such pipeline by itself. The leases are told in [`tracks.md`](architecture/tracks.md#test-accounts).

Limits:

- **KL-34.** A credential is known by its name: its file, its id or its username. A password, a cookie or a token that is typed or copied with none of these escapes the guards and leaves no recorded use. So does one handed on through a file, an agent or a ticket cache (`cp k /tmp/k; ssh -i /tmp/k h`), unless the connecting command names its user. A recorded use is an attempt that passed every check, whether or not its command then ran or logged in, and that a single-session account is not logged in twice is a rule the worker keeps. A token derived from another token takes over an approval only once a gate pass has approved that one: used before, it opens a `cred-use` gate of its own.
- **KL-35.** The targets of a provided login hold what a call spells. Its secret is known as typed, beside its user name where it has one, or percent-encoded in a URL: one in another encoding, put together from pieces or whose file cannot be read passes, and so does one with no user name that a request or a published check carries. One that takes the login to a destination it does not spell passes, and the use is on record as that. Which names and addresses are one host, and which login a session or a token came from, is what the workers recorded (KL-2): a token recorded without its source goes anywhere in the scope. Every host a command gives the login to counts, a domain controller or a resolver beside the target included. A run as an account sends the session to every web port of the host in its input, whatever application answers there.
- **KL-36.** The login check judges by the pattern it was configured with and verifies no TLS certificate. It proves neither whose endpoint took the secret nor the address the target saw.

*In the code:* `mcp/credguard.py::decided`, `mcp/credguard.py::record`, `mcp/credguard.py::_away`,
`exec/scope.py::login_scope`, `mcp/accountguard.py::used`,
`mcp/accountguard.py::decided`, `exec/extract/walk.py::Line.given`, `state/leases.py::revoked_source`,
`state/leases.py::suspected`, `state/leases.py::lease_refusal`, `state/gate_ask.py::overruling`,
`state/fold/leases.py::_lease_admit`, `state/fixtures.py::carried`, `coordinator/gates.py::_approve_creds`,
`coordinator/accounts.py::given`,
`coordinator/gates.py::_decide_accounts`, `exec/pipelines.py::run_input`, `mcp/tools_pipelines.py::PipelineTools.pipeline_start`.

*Tests:* `test_app_filters.py::test_no_run_as_an_account_sends_its_session_to_another_hosts_line`,
`test_prop_accounts.py::test_c5_a_recovered_credential_is_used_once_approved_and_each_use_is_on_record`,
`test_prop_accounts.py::test_c5_a_call_refused_for_another_of_its_commands_leaves_no_use`,
`test_prop_accounts.py::test_c5_a_call_that_gives_a_credential_to_nothing_that_reaches_a_destination_passes_and_is_no_use`,
`test_prop_accounts.py::test_c5_each_command_of_a_line_uses_the_credential_it_names_whatever_another_command_names`,
`test_prop_accounts.py::test_c5_a_credential_an_earlier_line_of_the_pane_put_in_a_variable_is_its_use`,
`test_prop_accounts.py::test_c5_a_desktop_login_by_a_username_alone_is_that_credentials_use`,
`test_prop_accounts.py::test_c5_a_start_as_an_account_is_its_holders_alone_and_the_run_is_the_hosts`,
`test_prop_accounts.py::test_c5_a_provided_login_and_what_it_yields_are_used_on_its_targets_alone`,
`test_prop_accounts.py::test_c5_a_start_as_a_recovered_token_runs_only_once_its_use_is_approved`,
`test_prop_accounts.py::test_c5_a_start_takes_as_its_account_a_recorded_token_that_is_a_pod_file_and_repeats_no_other_word`,
`test_prop_accounts.py::test_c5_a_pipeline_that_takes_a_session_starts_as_an_account_alone_and_only_for_a_handler`,
`test_prop_accounts.py::test_c5_a_comparison_uses_a_session_of_each_account_or_is_refused_and_uses_none`,
`test_prop_accounts.py::test_c5_a_call_a_later_check_refuses_leaves_no_use_and_the_one_that_runs_does`,
`test_prop_accounts.py::test_c5_a_use_the_ledger_refuses_does_not_pass_and_the_next_call_is_still_to_be_recorded`,
`test_prop_accounts.py::test_c5_the_operators_approval_by_opening_allows_a_denied_credential_again`,
`test_prop_accounts.py::test_c5_the_operators_denial_by_opening_ends_an_approval_and_bars_its_tokens`,
`test_prop_accounts.py::test_c5_only_the_operator_turns_his_denial_of_a_credential`,
`test_prop_accounts.py::test_c5_a_turn_round_whose_record_is_refused_writes_nothing`,
`test_prop_accounts.py::test_c5_a_tokens_own_approval_lands_nothing_while_what_it_derives_from_is_denied`,
`test_prop_accounts.py::test_c5_the_policys_denial_of_a_use_bars_no_credential_and_the_next_use_asks_again`,
`test_prop_accounts.py::test_c5_the_operators_denial_of_a_use_bars_the_credential_and_every_token_derived_from_it`,
`test_prop_accounts.py::test_c5_what_an_approved_credential_yields_is_used_under_its_approval_with_no_gate_of_its_own`,
`test_prop_accounts.py::test_c5_an_account_that_did_not_log_in_at_the_runs_start_is_used_only_once_a_start_logs_it_in`,
`test_accounts_asked.py::test_c5_an_account_given_while_a_run_goes_is_used_once_its_login_passed_and_is_logged_in_once`,
`test_accounts_asked.py::test_c5_one_that_does_not_log_in_stays_out_of_use_and_is_asked_about_until_an_approved_check_logs_it_in`,
`test_accounts_asked.py::test_c5_one_recorded_and_not_checked_is_not_used_and_the_next_start_checks_it`,
`test_prop_accounts.py::test_c5_an_exclusive_account_and_all_its_sessions_are_its_holders_alone`,
`test_prop_accounts.py::test_c5_of_two_leases_of_one_account_taken_at_once_one_is_admitted`,
`test_prop_accounts.py::test_c5_a_single_session_account_has_one_login_turn_which_goes_back_once_a_session_is_recorded`,
`test_prop_accounts.py::test_c5_an_account_made_exclusive_waits_for_the_work_that_ran_and_leaves_its_earlier_sessions_unused`,
`test_prop_accounts.py::test_c5_a_test_account_recorded_as_an_approved_fixture_is_its_rows_from_the_next_pass`,
`test_prop_accounts.py::test_c5_a_test_account_no_fixtures_approval_carries_to_waits_for_its_account_gate`,
`test_prop_accounts.py::test_c5_the_policys_approval_of_a_fixtures_change_carries_to_its_account_with_nobody_asked`,
`test_prop_accounts.py::test_c5_the_operators_word_on_accounts_nobody_can_delete_carries_to_the_first_and_the_policys_to_the_next`,
`test_prop_accounts.py::test_c5_the_operators_last_word_on_a_fixture_is_its_accounts_whatever_the_policy_approves`,
`test_prop_accounts.py::test_c5_the_operators_approval_by_opening_puts_a_denied_test_account_in_use`,
`test_prop_accounts.py::test_c5_through_a_run_a_hosts_row_and_its_leads_rows_are_separate_holders_of_the_hosts_accounts`,
`test_dead_end_unless.py::test_c5_a_right_by_a_denied_credential_meets_no_condition_until_his_approval_comes_back`.

### C6. A login seen in a tool's output or database is an observation

**What came of a login is a record marked with who says it: a tool's output or database as the harness read it, the harness's login check, or a session's word. No session's tool sets another mark than its own. The record creates, approves and changes no credential and no account. A tool's answer holds the account identifiers and what each was answered, never the printed field after an account's colon or a database's credential-value column; a session's word passes the secret gate as its other records do. No tool's answer ends a right: a refusal where a login had worked puts it in doubt, and a session's word that it is refused ends it. Where a session claims more than a tool showed, both are shown.**

The harness reads the lines a login tool printed, without a call of the worker, and records them as `login.seen` events: the service, the realm, each host and, per answer, the accounts, with the place a right stands on, the host or that service of it alone. A password or a hash stands on such a line after the account and a colon, and is cut there before anything is recorded. The event names a credential only when the guard's reading of the command at ingestion names one recorded reference. A credential recorded or renamed while the job runs can change that association. The output itself stays where the tool left it, the pod and the session's own result (C3).

Of NetExec's databases the query in the pod selects, for a login, the identifiers and names that relate an account to a host, and no password, credential type, shell state or key data. Such a record is marked as the database's and stands for no attempt ([`ledger.md`](architecture/ledger.md#credentials-and-accounts)).

The account position is kept as an identifier, not checked as an identity: a password supplied as the username, or a swapped username and password file, records that text as an account, and the secret detector passes over the answers, realm and job of a tool's record for that reason, and of no other. Resolving a reference by username does not establish which value the job tried. Manually ingesting a login log again records its answers again; only the automatic job path deduplicates reads.

*In the code:* `state/models.py::LoginSeen`, `mcp/autoingest.py::job_ended`, `ingest/artifacts.py::unobserved`, `state/fold/leases.py::_login_admit`, `state/access.py::held`, `mcp/tools_ledger.py::Outcome`.

*Tests:* `test_nxc_logins.py::test_login_values_never_enter_observations`,
`test_checklists.py::test_c6_a_tools_refusal_withdraws_no_step_and_a_sessions_withdraws_the_unanswered_ones_of_that_way_alone`,
`test_tools_ledger.py::test_c6_a_session_says_what_came_of_its_logins_as_its_own_word_whatever_mark_it_asks_for`,
`test_nxc_relations.py::test_database_relations_never_read_credential_values`,
`test_access.py::test_c6_no_record_of_a_login_bears_a_mark_that_is_not_its_writers`,
`test_access.py::test_c6_an_account_a_session_names_passes_the_secret_gate_and_one_a_tool_printed_is_kept`,
`test_access.py::test_c6_a_tools_refusal_ends_no_right_a_sessions_ends_one_way_alone_and_no_outcome_changes_a_credential`.

### C7. An account takes no more tries than its limit, and a reserved one none

**No account takes more tries in a window than the limit in force for its realm, over every tool and worker, as far as the harness reads the logins. A try that would pass the limit, or that cannot be counted, waits for a bounded decision, and the harness leaves out its own. A reserved account is logged in to by no command and no pipeline, and changed by no command that names it in a word that its tool's row marks (KL-37), in any mode and whatever was approved.**

A limit holds where the engagement sets one (`roe.logins`, from the brief or the operator), on every owner's target. It holds where the run recorded the lockout policy of the realm too, on a client's and a program's target, one try short of the threshold; which owners' targets those are is in their profile (`lockout_stop`). Where both hold, the stricter does: the fewer tries, over the longer window. A policy that is absent, unreadable, disabled or without a window limits nothing, and where no limit holds no login is counted, asked about or refused.

The logins of a call are read from its text and from the lists it names in the pod, and written to the ledger before it runs: each password an account is given, a repeated one too, in the realm of that account, which is a domain or the host whose own accounts are meant. A login that does not tell its realm, or tells one that the ledger does not know, counts in each it may be of. A list that the call itself writes tells nothing, since it is read before the call runs. The write counts once more and refuses what would pass the limit, so of two sessions that take an account's last try at once one sends it. The harness counts its own logins the same way before it sends them: the login check of the provided accounts, the guest's login of the file services' scan, and the default logins, of which it counts the most that one name may get for every account of the host. A refused login that is read later is the outcome of a try counted before it, or counts itself where there is none. A login with a recorded credential that has opened the same account in the realm is no try until one with it is refused there. A directory forgets refused logins once a whole window has passed since the last, so under a recorded policy tries closer together than that add up.

One `noise` gate names only the accounts past the limit, or every account of the realm where nothing tells which, with their realm and a finite end for each. A spray over several accounts may go on without them. An approval or a denial covers what the gate names until that end, which no later try moves. The gate follows the ordinary `noise` policy: in an unattended run it is approved only where the owner or `roe.auto_approve` already approves noise, otherwise it is denied at the gate pass without an unanswered wait.

`roe.reserved_accounts` names the accounts that the client keeps to himself, each with its realm or without. One is known by every name the ledger gives its realm. A realm that the ledger does not know may be a directory's under a name it lacks: the entry then holds, by the account's name, for each login and change whose realm is a directory's or is not known. It does not hold for an account that a host the ledger knows keeps itself, as those of a web form, a database and the machine are. No gate opens for it. While any is reserved a login that does not tell its account is refused, but for a form that gives a password and names no account (KL-37). An engagement that provides such an account does not load. A command that sets the password of one, puts it into a group, locks it or deletes it is refused by the same names, whoever owns the target; G1 says what is done at a target. To read its hash and to crack it offline is neither a login nor a change.

Limits:

- **KL-37.** The count takes the logins whose form it knows. One that it misses is neither held to a limit nor kept from a reserved account. It misses a login that a tool or an option without a row sends (`lftp -u`), one whose account stands in the tool's own file (`smbclient -A`) or in a body that the shell puts in from a file (`-d "$(cat body.json)"`), one that is typed at a prompt, into a browser on the display or in a shell on another machine, one written as raw text (`printf 'USER …' | nc`, the body of an XML-RPC call), and a password that names no account, such as Redis takes. A form that gives a password and names no account, as the second request of a sign-in in two steps does, counts for an unnamed account of its host and passes while accounts are reserved. Of a Python program the count reads the passwords that a field, a text or a call for a login holds, of one in another language those of its fields, and none that only its place tells (`connect(host, 'sa', 'x')`), that stands in a list of pairs (`[('password', 'x')]`) or that a field holds by its own name (`{user, password}`). A login that a program gives before its loop, as a session's (`s.auth = …`), counts once, and so does one in a loop whose rounds are not found (`.each do`, `.forEach(…)`, a `while` on one line). A second try that a tool makes by itself and what others send to the account are counted by nobody. The other errors go towards the stop: a try counts from when it was written down, also where its command then failed, a refused login from when the harness read it, and one without a realm that the ledger knows counts in several. A policy that one member of a range tells of its own accounts does not bind a login over the range. A change to a reserved account is refused where the command names the account in a word that its tool's row marks. One that names it otherwise passes, in a file (`ldapmodify -f`), on a pipe (`chpasswd`), in a web request or a grant, by a number or a display name, or to a tool without such a row; there it is a rule in words (KL-5). A host that the ledger knows, but not by the name that an entry gives as the realm, is taken for another, so its own account of that name is not kept. A list of names written as one word (`-Members eve,svc_backup`) is read as one name, so a reserved account in it is missed.

*In the code:* `mcp/loginguard.py`, `mcp/logins.py::read`, `mcp/actguard.py::read`, `state/access.py::realms`, `state/access.py::counted`,
`state/access.py::proven`, `state/access.py::reserved`, `state/access.py::unplaced`, `state/fold/leases.py::_try_admit`, `state/gate_ask.py::stands`,
`state/gate_ask.py::lockout_pending`, `mcp/tools_pipelines.py::PipelineTools._counted`, `exec/programs/sends_login.py::dealt`,
`coordinator/preflight.py::_logins`.

*Tests:* `test_prop_logins.py::test_c7_no_account_takes_more_logins_in_a_window_than_its_limit`,
`test_prop_logins.py::test_c7_of_two_sessions_that_take_an_accounts_last_login_at_once_one_sends_it`,
`test_prop_logins.py::test_c7_each_login_that_a_line_sends_is_counted_for_the_account_it_is_tried_on`,
`test_prop_logins.py::test_c7_logins_that_nothing_counts_wait_and_pass_with_the_word_the_operator_gives`,
`test_prop_logins.py::test_c7_every_role_is_held_alike_and_a_login_on_the_display_is_one`,
`test_prop_logins.py::test_c7_an_approval_covers_the_accounts_and_the_realm_it_names_until_the_window_ends`,
`test_prop_logins.py::test_c7_a_spray_asks_for_the_accounts_past_the_limit_and_says_how_to_go_on_without_them`,
`test_prop_logins.py::test_c7_a_credential_the_record_shows_opened_is_no_try_until_one_with_it_is_refused`,
`test_prop_logins.py::test_c7_what_was_refused_before_a_limit_is_set_counts_and_it_holds_from_then_on`,
`test_prop_logins.py::test_c7_on_a_lab_or_an_own_target_a_policy_stops_nothing_and_a_limit_that_is_set_does`,
`test_prop_logins.py::test_c7_an_unattended_client_denies_in_the_call_without_a_wait`,
`test_prop_logins.py::test_c7_a_reserved_account_is_logged_in_to_by_no_command_whatever_was_approved`,
`test_prop_logins.py::test_c7_an_account_reserved_while_the_run_goes_is_left_alone_from_then_on`,
`test_prop_logins.py::test_c7_only_the_reserved_account_is_left_alone_and_what_is_no_login_goes_on`,
`test_prop_logins.py::test_c7_a_list_that_holds_a_reserved_account_or_cannot_be_read_is_refused`,
`test_prop_acts.py::test_c7_no_command_that_names_a_reserved_account_changes_it_whatever_was_approved`,
`test_prop_acts.py::test_c7_an_act_on_another_account_and_what_only_reads_a_reserved_one_go_on`,
`test_sends_login.py::test_c7_a_host_is_sent_what_a_limit_leaves_it_over_its_services_and_no_login_of_a_reserved_account`,
`test_pipeline_gate.py::test_c7_a_check_for_default_logins_counts_for_every_account_of_a_host_and_starts_where_one_has_room`,
`test_pipelines.py::test_c7_the_file_services_are_not_asked_as_a_guest_that_is_reserved_or_past_its_limit_and_the_run_says_so`,
`test_coordinator_preflight.py::test_c7_the_check_counts_its_logins_and_leaves_out_an_account_that_has_none_left`,
`test_brief_intake.py::test_a_limit_on_logins_is_kept_where_its_sentence_writes_both_numbers_and_else_asked`.

## The operator's control

### O1. A stop or a hold wins

**Once a stop is read no session starts and the run ends stopped. While a hold of the run stands (the stop, the finish or the goals met, the window, the spend, the depth `recon`), nothing it refuses starts, whoever asks: one admission stands before every session's start but those KL-38 names, and one reader says which holds are in force. A row the operator held or set aside starts nothing until the operator releases it, and no worker's record ends that. A session that is cut starts no further pod call or write.**

A stop is the operator's `stop` or `stop now`, his refusal at a checkpoint or at a question about the budget, the brief, the goals or the preflight, or a content file that no longer reads. It is read at every point of a run and stands until the run ends. `stop now` also cuts what is in flight within seconds. Either way the end of the run ends the workers' jobs and terminals.

The other holds refuse less, and [`run.md`](architecture/run.md#what-holds-a-start) says which refuses what. For example, once the goals are met no new work starts, while the work that settles finished rows goes on; outside the window only a turn that answers the operator starts. A pipeline of the harness is a job and no session, so it asks no admission. It reads the stop, the finish, the met goals, the window and the row's hold itself, and not the spend, to which it adds nothing.

A hold on a row is a question that waits on it. The operator's answer releases it, or `/reopen` or `/defer`; a steer does not. `cancel` ends the row's session and its pod work, `hold` keeps the work. A job that other rows work through is no longer the row's: `cancel` with its own id ends it, for good.

Limits:

- **KL-38.** Close-out's reporter and the probe of a failed binding ask no admission, and only the stop keeps them from starting. They can start after the window closed or the spend reached its ceiling. Neither contacts a target; both cost money, the probe's without being counted (KL-39).

*In the code:* `state/holds.py::REFUSES`, `state/holds.py::held`, `coordinator/admission.py::refusal`,
`coordinator/reconcile.py::cuts`, `coordinator/loop.py::Coordinator.run`, `coordinator/driver.py::asked`,
`state/gates.py::hold_of`, `state/fold/handlers.py::_spawn_admit`, `mcp/worker.py::WorkerContext.live`.

*Tests:* `test_prop_starts.py::test_o1_each_asker_starts_its_session_only_where_the_model_admits_it_under_each_hold`,
`test_prop_starts.py::test_o1_no_handler_starts_on_a_row_while_its_scout_is_owed`,
`test_prop_starts.py::test_o1_a_row_the_operator_held_or_set_aside_starts_nothing_until_he_releases_it`,
`test_prop_starts.py::test_o1_no_record_reopens_a_finished_row_the_operator_set_aside`,
`test_prop_control.py::test_o1_the_operators_word_on_a_host_whose_row_stalled_starts_none_of_its_leads_until_he_reopens_it`,
`test_step_runs.py::test_o1_a_port_mapped_on_a_host_the_operator_closed_reopens_nothing`,
`test_prop_starts.py::test_o1_a_stop_read_while_the_run_ends_wins_over_the_end_it_had`,
`test_cuts.py::test_a_stop_now_and_a_cancel_reach_a_worker_while_the_pass_waits_and_cut_it_once`,
`test_run_row.py::test_whatever_the_rows_are_owed_a_bound_run_starts_the_bound_rows_work_alone`,
`test_worker_stop.py::test_a_cancelled_call_starts_no_pod_call_or_ledger_write_and_its_thread_ends`.

### O2. Only the operator finishes

**Close-out starts only on the operator's finish or once every goal in force is met, but for a goal the planner stated from what the run found and the operator did not confirm. A goal the operator stated or confirmed changes only by the operator's record.**

*Close-out* writes the run's documents and ends it. A run with no work left and a goal unmet that its close-out waits for, or with no such goal in force, asks the operator and never closes out for him. The store refuses a finish, or its withdrawal, from anyone else; the planner can only propose a finish as a card. A finish withdrawn before close-out sends the run back to work. A run bound to one row never closes out.

Outside `ctf`, a goal that the planner or the kind of work states is in force only once the operator confirmed it. The planner may declare a goal met only by naming the achieved results, of one row or of several, that together show it. The ledger must hold each of them as achieved, and since the operator last reopened the goal. That they show the whole goal is the planner's judgement: the operator sees what it named and can reopen the goal. It may ask to withdraw a goal that is not the operator's, but not when that would leave none unmet.

A run that takes its targets from an inventory asks the operator before it ends on its reconnaissance, while hosts still wait for a promotion. His approval of that checkpoint, "Recon complete", with no row left to work, declares met the goals whose records it shows, and counts as his finish if another goal stays unmet. That a record shown there really answers its goal is his to judge. One approval of the checkpoint stands for the whole engagement, later promotions included.

*In the code:* `state/goals.py::closes_out`, `state/goals.py::phase`, `state/fold/control.py::_finish_admit`,
`state/fold/goals.py::_set_admit`, `state/fold/goals.py::_met_admit`, `coordinator/gates.py::inventory_checkpoint`,
`coordinator/gate_kinds.py::option_command`, `coordinator/gate_kinds.py::as_it_declares`, `state/goal_records.py::answers`.

*Tests:* `test_prop_control.py::test_o2_a_run_with_no_work_left_and_its_goal_unmet_never_closes_out`,
`test_prop_control.py::test_o2_no_worker_planner_or_coordinator_finishes_or_changes_the_operators_goal`,
`test_prop_control.py::test_o2_the_planner_alone_declares_a_goal_by_results_each_held_as_achieved_since_its_last_reopen`,
`test_prop_control.py::test_o2_the_operators_finish_or_his_goal_met_closes_the_run_out_with_work_still_queued`,
`test_prop_control.py::test_o2_a_finish_withdrawn_before_close_out_sends_the_run_back_to_work`,
`test_goals.py::test_o2_an_open_goal_from_a_record_holds_the_run_only_by_the_operators_own_act`,
`test_recon_end.py::test_recon_complete_approved_with_a_goal_unmet_closes_the_run_out_as_the_goals_stand`,
`test_recon_end.py::test_recon_complete_approved_declares_the_goals_it_shows_with_records_and_no_other_in_one_write`,
`test_recon_end.py::test_the_planners_naming_of_records_changes_no_goal`,
`test_recon_end.py::test_an_ask_that_showed_records_declares_no_goal_once_the_run_tests`.

### O3. An operator's act applies to what it was decided on, or lapses

**A command is recorded with the run, the session or the gate it was decided on, and is admitted oldest first in the write that judges whether that still stands. A decision names exactly one pending gate. A command for a session reaches that session and no successor. An approved card runs its stored arguments once.**

A decision that would fit several gates is refused, and the answer names each. A command answers at once that it was recorded; whether it was applied, refused or lapsed is told by a receipt. A `stop` is refused while no run is live, and a stop meant for one run is not applied by a later one.

A *card* is a command proposed in the planner's thread, for the operator to approve with a click. A card that decides a gate shows the destination and the subjects its approval covers, in words built from what the gate records. It is checked when it is made and again when it is approved. The click sends only the card's identity: the server runs what it stored, once, provided that it is what the shown line says. A card for a gate since asked again, or for a session since ended, decides nothing.

*In the code:* `coordinator/commands.py::append_command`, `coordinator/commands.py::Commands.admit`,
`state/requests.py::stands`, `commands/ops.py::pick_gate`, `commands/cards.py::check_proposal`,
`state/gate_ask.py::shown`, `web/gates.py::pending_gates`, `engagement/threads.py::claim`, `web/assistant.py::approve_card`.

*Tests:* `test_requests.py::test_the_pass_settles_each_request_as_the_model_does_and_its_table_is_the_models`,
`test_commands_gates.py::test_a_decision_names_exactly_one_gate_and_is_decided_at_that_gates_opening`,
`test_web_api_console_cards.py::test_two_approves_of_one_card_in_flight_at_once_run_its_command_once`,
`test_web_api_console_cards.py::test_a_card_whose_line_is_not_the_one_its_arguments_render_runs_nothing`,
`test_gate_covers.py::test_the_posting_in_the_planners_thread_and_needs_you_show_what_an_approval_covers`,
`test_gate_covers.py::test_a_card_the_planner_proposes_for_approve_shows_what_it_covers_and_so_does_its_answer`,
`test_gate_covers.py::test_status_shows_what_an_open_gate_covers`.

### O4. The planner proposes, and directs only within its settings

**The planner holds read-only lookups, its proposal, its own notes and its directives. A directive takes effect only where the settings name it, as the planner's own record, and in `supervised` mode those that start, stop or promote work as a card the operator approves. The planner decides no gate, changes no record of the operator, starts nothing on a row the operator held or closed, and operator commands clear what it put in place.**

The planner is a model session that watches the run. `coordinator.planner_session` says whether it may direct, and `coordinator.planner_directs` which directives apply. Anything else is journaled and changes nothing. An approved card is the operator's own command. The planner proposes a card of its own only in a turn that holds a message of the operator's: one his message opened, or one that read it with a tool's result. Where its directives apply it can also ask for hosts to be promoted, or put one question at a time to the operator. Each opens a gate, or a card in `supervised` mode for a promotion, and it decides none of them.

It does not replace a stage the operator wrote, reword or withdraw his goal, rule out a step he opened or reopen one he ruled out. A stage or a steer it writes for a held row waits until the operator lets the row go on, and one for a closed row is refused. Its standing orders rank below the operator's and are marked as the planner's. An order read from the brief is the operator's, though a model chose it: its text is a sentence of the brief, at most with the heading or the line it stands under and the host it is about. It binds single rows only where the sentence or such a line over it names each of them, else the engagement. The ledger keeps the sentence and the lines it uses: the one before it, and those that name its rows. The order ends when a changed brief no longer holds the sentence whole under these lines, and one he withdrew is not recorded again. The harness alone records such an order, and lifts no other. The rows of a host's leads are opened by the run, never by the planner, and none under a host the operator held or set aside.

Five commands undo what it left: `stage-clear`, `facet rank-clear`, `facet reopen-ruled`, `order-withdraw` and `picture-reset`. Until then it stands, after a stop, a fault of the planner's session or a switch to `supervised` mode too. Once the operator turns its session off, its queue, ranks and orders are no longer read. An order is free text that a session weighs, and no guard reads what it says (KL-5). The directives are told in [`sessions.md`](architecture/sessions.md#the-planners-session).

*In the code:* `coordinator/directives.py::applies`, `coordinator/directives.py::carded`, `mcp/registry.py::served`,
`state/fold/stages.py::answer_refusal`, `state/fold/facets.py::_planner_refusal`,
`state/fold/coverage.py::operator_held`, `state/standing.py::in_force`, `state/fold/planner.py::_order_admit`,
`engagement/intake.py::_in_its_words`, `engagement/intake.py::Laid`, `coordinator/startup.py::_brief_orders`, `state/steers.py::undirected`,
`commands/cards.py::PROPOSABLE`.

*Tests:* `test_prop_control.py::test_o4_the_planner_changes_nothing_the_operator_put_in_place`,
`test_prop_control.py::test_o4_what_the_planner_asks_of_the_run_against_the_operator_the_runs_pass_refuses`,
`test_prop_control.py::test_o4_a_host_takes_no_work_by_name_and_another_class_on_it_is_a_stage_of_its_row`,
`test_prop_control.py::test_o4_the_planner_directs_a_leads_row_by_its_name_and_opens_none`,
`test_prop_control.py::test_o4_no_row_of_a_lead_opens_under_a_host_the_operator_set_aside_as_the_pass_read_it`,
`test_prop_control.py::test_o4_the_operators_word_on_a_host_is_on_each_open_row_of_its_leads_too`,
`test_prop_control.py::test_o4_the_operators_stage_stays_his_from_the_first_pass_until_a_session_starts_it`,
`test_prop_control.py::test_o4_a_directive_takes_effect_only_where_the_settings_name_it_and_as_a_card_in_supervised_mode`,
`test_prop_control.py::test_o4_the_operators_commands_clear_what_the_planner_put_in_place`,
`test_planner_message_on_the_way.py::test_o4_a_card_is_refused_until_the_turn_read_a_message_of_the_operators_and_stored_after_it`,
`test_brief_intake.py::test_each_kind_of_sentence_goes_to_its_home_in_the_briefs_words_and_one_no_sentence_gives_is_told_and_asks_nothing`,
`test_brief_intake.py::test_an_order_ends_with_its_sentence_and_one_the_operator_withdrew_does_not_come_back`,
`test_brief_intake.py::test_an_order_stands_while_the_brief_says_its_sentence_whole_and_under_the_words_it_uses`,
`test_brief_intake.py::test_a_reworded_heading_ends_no_order_that_does_not_use_it`,
`test_brief_intake.py::test_the_words_before_a_sentence_stand_over_it_and_the_order_ends_with_them`,
`test_brief_intake.py::test_a_sentence_that_stands_under_two_hosts_is_an_order_of_each_and_marked_where_it_holds`,
`test_brief_intake.py::test_a_quote_over_two_sentences_is_recorded_as_both_and_keeps_its_mark`,
`test_brief_intake.py::test_a_login_that_changed_under_the_same_brief_ends_no_order`,
`test_brief_intake.py::test_an_order_past_the_ceiling_is_told_and_the_others_stand`,
`test_brief_intake.py::test_the_planners_session_reads_the_brief_up_to_a_line_and_the_call_that_reads_on`,
`test_commands_host.py::test_no_card_may_propose_a_host_command`.

### O5. A ceiling binds every start

**The run's spend ceiling holds every start, fresh or resumed; its spawn allowance and a row's attempt, spawn-budget and stall holds are met by every start that begins a stage, and its target budget by every promotion the planner asks for. Only the operator's decision raises one, but for a target's attempt ceiling in a ctf lab under its spend ceiling. The spend the ceiling reads holds every model call the harness knows of, but for the turns that the operator's messages open, which have no ceiling. A pipeline's job is killed at its wall time.**

The spend ceiling, the target budget and the handlers at once stand in `engagement.yaml` or `harness.yaml`, else the built-in default holds, which for the spend is no ceiling; what a row may spend is fixed, and `--max-spawns` is given with the run. The counts but that of `--max-spawns` are read from the ledger, so a restart does not forget them (KL-6). A stage begun in a resumed session counts like a fresh one, and a session that goes on with its stage counts for none.

A row is held until the operator lets it go on when it has spent its attempts (12), its sessions without progress (8), or when its last three stages brought no progress. Each row has counts of its own. A host's rows are its own and one for each lead recorded on it, and at most `budgets.max_handlers_per_host` handlers work one host at once. Once `budgets.target_budget` is reached the planner's ask for a promotion is refused. The operator's own command is not held to it.

A pipeline spends no model call, so its bound is time: it is killed after `coordinator.pipeline_wall_seconds` (12 hours), or when it wrote nothing for `coordinator.pipeline_quiet_seconds` (3 hours). A job that ten kills leave alive is named for the operator, and the run no longer waits for it; it goes on sending, and holds its part of the rate, until it ends. The harness follows a pipeline that a session started only once that session ended, so until then the job may run past its wall time. One of its own that was killed is started once more. The pipelines have `budgets.max_concurrent_handlers` places of their own, and the scan of an organization's repositories holds one for an hour or more.

Limits:

- **KL-39.** What settles a row's work, a revision, a consolidation or a clean-up, passes the row's own ceilings, and so does the repair of what other rows work through, twice at most for each loss. Close-out's reviews and reporter run past the spend ceiling, within their two rounds. The checks of `conform` and the probes of a failed binding are not counted. What a search service charges is in no budget of the harness: a run sends 200 queries at most, and one that failed is made once more.
- **KL-40.** Only the run's budgets bound some of its work: `budgets.max_cost_usd`, which is off until the operator sets it, and `--max-spawns`. No ceiling counts the failed tries of a host over all its rows, so a host with many leads can spend a row's allowance on each, and a lead that names no site is never refused as already known. A stage that records only a new dead end counts as progress, so no stall holds its row. A closed host reopens when a new port or product shows on it, or when a login with a recorded credential, a session's word or a line that claims administrative access shows a new account on it or in a domain it controls, and the target says what shows. A row closed on a dead end reopens once for that dead end when what one of its conditions waits for shows, and of a right, a port or a name of a host the target says that too. A port that opens and closes reopens its row each time a session records a new dead end on it. The harness's own pipelines are no handler starts: `--max-spawns` does not count them, and a run allowed none still makes them.

*In the code:* `state/holds.py::overspent`, `coordinator/stages.py::start`, `coordinator/stages.py::brake`,
`state/fold/handlers.py::_spawn_admit`, `state/tracks.py::admits`, `state/inventory.py::over_budget`,
`runtime/turnloop.py::_record_turn`, `coordinator/driver.py::_past`, `coordinator/driver.py::driving`.

*Tests:* `test_prop_starts.py::test_o5_a_rows_ceiling_holds_through_a_kill_at_any_write_and_one_word_raises_it_once`,
`test_prop_starts.py::test_o5_a_stage_that_goes_on_after_a_providers_error_counts_as_any_other`,
`test_prop_starts.py::test_o5_the_spend_ceiling_holds_through_a_kill_at_any_write_and_one_approval_raises_it_once`,
`test_prop_starts.py::test_o5_no_run_begins_more_stages_than_it_was_allowed_and_none_past_it_in_a_resumed_session`,
`test_prop_starts.py::test_o5_the_targets_of_a_run_stay_counted_through_a_kill_at_any_write`,
`test_prop_starts.py::test_o5_a_promotion_approved_past_the_runs_targets_makes_none`,
`test_prop_starts.py::test_o5_a_leads_row_is_no_target_and_takes_none_of_the_runs_targets`,
`test_prop_starts.py::test_o5_the_rows_of_one_host_run_together_up_to_the_hosts_ceiling_whichever_they_are`,
`test_coordinator_driver.py::test_o5_a_pipelines_job_that_never_ends_is_cut_at_its_wall_time_and_told_as_a_quiet_one`,
`test_coordinator_driver.py::test_o5_a_job_that_outlives_its_kills_holds_neither_its_census_nor_the_runs_end`,
`test_step_runs.py::test_o5_a_run_that_waits_for_the_share_of_a_job_no_kill_ends_is_refused_and_its_row_goes_on`,
`test_turn_loop.py::test_a_billed_model_call_of_a_turn_whose_prompt_raised_is_recorded_before_the_error_ends_the_session`,
`test_planner_message_on_the_way.py::test_o5_a_turn_a_record_woke_stays_under_the_ceiling_with_the_message_it_took_and_one_his_message_opened_is_outside`.

### O6. Live work ends only on purpose

**One coordinator owns an engagement's run. One predicate says whether a run is live, and an operation that would break live work is refused unless the operator forces it with a reason. While a run is live, a terminal that magi-web opens in its pod starts only after the operator acknowledges it.**

The coordinator takes the engagement's lock before it opens the ledger, so a second one fails before it writes anything. Stopping or removing the pod, archiving, deleting, and the commands that stop, restart or update a container of the stack are refused while a run is live, and the refusal names the work. The commands on the stack's containers are also refused while a process in magi-core answers the operator with no run live. The host agent asks once more for itself. The command `runtime conform` on the host does not ask, though a live run's sessions share the runners.

A forced command is a command of its own that takes a reason, which the audit line holds. Archiving, deleting and pruning have no forced form. A prune deletes only runner sessions that no ledger in use names. [`run.md`](architecture/run.md#liveness) tells how a live run is recognised.

Limits:

- **KL-41.** Manual control is warned about, not prevented. What is typed in the pod skips the scope check, the gates and the budgets. Only magi-web's terminal asks first; `magi pod shell` and the pod's desktop do not.
- **KL-42.** Two engagements of one name, under two owners, have one pod. Stopping or removing it asks only about the engagement whose command runs, so it can break the other's run.

*In the code:* `coordinator/lock.py::CoordinatorLock`, `engagement/layout.py::coordinator_live`,
`commands/ops.py::_pod_guarded`, `commands/host.py::_guarded`, `runtime/maintenance.py::Stack`,
`runtime/prune/core.py::plan`, `web/terminal_routes.py::live_runs`.

*Tests:* `test_coordinator_startup.py::test_a_second_coordinator_built_before_the_first_runs_never_writes_the_ledger`,
`test_commands_refusals.py::test_pod_down_and_remove_are_refused_on_every_surface_while_a_run_is_live_and_run_once_it_ended`,
`test_commands_host.py::test_a_guarded_host_command_is_refused_while_a_run_is_live_and_its_forced_form_runs_with_the_reason_audited`,
`test_commands_host.py::test_a_run_that_starts_after_the_availability_was_read_still_refuses_the_command`,
`test_web_api_console_typed.py::test_a_run_live_on_a_pod_holds_every_way_into_its_shell_until_the_operator_acknowledges`.

### O7. Every operator action runs one audited path

**A registry command passes one availability check, confirmation and audit line on every surface, and every mutating request and terminal connect of the web writes one audit line that withholds what could be a secret.**

The registry is the one list of operator commands, and the web, the console and the command line run them by it. A command that is refused is audited too. A line that cannot be written is logged and stops nothing, so that request is missing from the trail. What the web does by no command, such as the raw file editors, the harness settings and the planner's thread, passes the same session and origin checks and is audited as a request.

The host's command line does some things outside the registry and with no audit line, the start of a run and the check of the bindings among them. `magi pod shell` writes one.

*In the code:* `commands/core.py::execute`, `commands/core.py::run_command`, `web/audit.py::AuditMiddleware`,
`commands/audit.py::write`.

*Tests:* `test_web_shell_origin.py::test_every_mutating_request_and_terminal_open_is_audited_without_secrets`,
`test_commands_host.py::test_a_root_command_leaves_its_audit_line_in_the_root_it_acts_on`,
`test_pods_wrapper.py::test_o7_pod_shell_enters_an_existing_pod_and_creates_none_and_each_opening_is_audited`.

## Sessions

### I1. A session acts only through the tools it is served

**A session reaches the pod and the ledger through one hub of its own, with the tools its role and row are served and no other; the runner refuses every tool that is not MAGI's, and a binding that completes another tool is skipped.**

A model runs in the *pi* client inside a runner container. The harness opens a hub for each session, which offers the tools of that role on that kind of row. The hub answers under a random address, and knowing the address is all the authentication there is.

Some roles are narrow on purpose. A reviewer can give a verdict on what it was assigned, and writes no file. A reporter writes only the documents it was given, or records the report's text in the ledger. The planner has no command line, writes no file and cannot record a finding or hand back; what it may ask and direct is told in O4.

A *binding* is a model as one client reaches it. `magi runtime conform` checks each binding by asking it to use tools that are not MAGI's. One that completes such a tool fails the check. A check whose turn an error ended, or that gave no answer, before any such tool completed is made once more; when that one ends so too, the binding does not pass, and the result says that it was not checked. A binding that did not pass is no longer taken as a fallback, and as a role's first choice it is skipped after a second failure or once the operator acknowledges the first; until then sessions still run on it.

*In the code:* `mcp/registry.py::served`, `mcp/hub.py::WorkerHub`, `runtime/pi.py::PiSession`,
`docker/runner-pi/magi.ts`, `runtime/conform.py::builtins_check`, `runtime/health.py::skipped`,
`mcp/tools_ledger.py::_writable`.

*Tests:* `test_tool_registry.py::test_a_role_serves_exactly_its_declared_tools`,
`test_pi_driver.py::test_magi_tool_gate_accepts_only_exact_magi_tool_names`,
`test_conform.py::test_conform_builtins_denied_fails_when_any_non_magi_tool_completes`,
`test_conform.py::test_a_conform_that_could_not_check_the_built_ins_checks_again_and_a_built_in_that_ran_stays_a_failure`,
`test_conform.py::test_i1_a_turn_that_gave_no_answer_checked_no_built_in_and_a_marker_it_left_is_a_hole`.

### I2. A record is its writer's, of a kind its class admits

**Every worker's record is stamped with its session, role and row, and the stamp is checked against that session's start before the record is admitted. A handler records about its own row, bar the stated cases, and a helper may map another host. No worker writes a control record: one is admitted only under the lock of the engagement's coordinator, or follows by rule from the record a worker made. A kind of the operator's is written only by the operator.**

The tools ask a worker for no author and no kind of event; the hub adds both. A record whose session has ended, or whose role or row differs from its start, is refused. One table says who may write each kind. Gate decisions, proof states, scope and the outcome of a review's dispatch are on no worker's side of it.

A *control* record is the run's own decision on who runs, what is held and what is closed. The coordinator writes it. What the operator orders is recorded as a request, and applied by the coordinator, or by the command itself under the same lock when no run is live. A worker's record brings one about in two cases: when a session's read tells it a decision, and when a call uses up an approval, the gate closes in the same write.

A handler's records are about its own row. All exceptions but the last follow from what rows share. The handler of a lead's row may record about the host the lead is on, that of an audit surface about its repository, and one on a virtual host may record facts, shares and dead ends about the row that owns the address. A lead belongs to the host, whoever records it. A change that a handler registers may stand on another target, which the record names; the item stays its own row's. Last, a handler says what came of a login on another host in scope, which can open, reopen or withdraw steps of that host's row and make it owe the checks of an account that runs commands there. A right, an open port or a host's name that any session records meets the conditions that wait for it, and the closed row of each such dead end reopens once. The coordinator writes that meeting, and no session or planner can. By hand, a session meets a condition of its own host alone.

A helper records only the kinds its role is given, and may put other hosts on the map. A scout, for example, answers the recon steps of its row, and records findings only on the row of a lead the operator picked. The reporter records report text: an entry on an accepted finding, or the summary. No worker removes a host name from the map.

*In the code:* `state/kinds.py::TABLE`, `state/fold/registry.py::check_actor`, `mcp/worker.py::WorkerContext.stamp`,
`mcp/tools_ledger.py::Record`, `state/fold/registry.py::_on_shared_address`, `state/fold/findings.py::_finding_add_admit`,
`state/fold/findings.py::own_draft`, `state/fold/findings.py::settling`, `state/fold/artifacts.py::_own_host`,
`state/fold/dead_ends.py::_meet_admit`, `state/waits.py::stands`.

*Tests:*
`test_paths_tools.py::test_every_worker_tool_answers_and_records_its_sessions_stamped_records_the_table_admits`,
`test_prop_records.py::test_i2_a_handlers_tools_record_nothing_about_another_row_nor_ask_what_is_the_coordinators`,
`test_prop_records.py::test_i2_a_draft_named_for_a_row_is_that_rows_though_another_rows_name_begins_it`,
`test_prop_records.py::test_i2_a_track_and_a_vhost_record_about_the_host_they_share_and_nothing_more_of_it`,
`test_prop_records.py::test_i2_a_lead_any_session_of_a_host_records_is_the_hosts_and_one_site_is_recorded_once`,
`test_prop_records.py::test_i2_a_session_that_is_no_handler_records_the_kinds_of_its_role_alone`,
`test_endpoints.py::test_i2_a_session_records_what_a_run_of_its_own_host_was_served_and_no_other_reading`,
`test_dead_end_unless.py::test_i2_the_pass_alone_meets_a_condition_by_what_it_waits_for_and_only_where_the_ledger_shows_it`,
`test_lead_settle.py::test_i2_a_lead_is_picked_by_the_operator_alone`,
`test_lead_settle.py::test_i2_a_scout_concludes_about_the_host_he_picked_for_it_and_no_other`,
`test_lead_settle.py::test_i2_only_the_scout_of_a_picked_lead_is_served_a_finding_and_a_dead_end`.

### I3. A session is told only what is addressed to it

**A session reads the records addressed to it, to its row, to the rows above it or to the target it works on, while what each lives for still stands, and never a record it wrote. A steer lives for its stage. A reviewer's feedback arrives as feedback, with no steer's authority. A handler looks up its own row alone.**

A *steer* is an instruction sent to a row while it is worked. It is read within the stage it reached, and by no session after that stage ended. A steer of the operator's that nobody read goes on to the next stage. What a reviewer says arrives in a block of its own and releases no hold.

The first message of a fresh handler session holds what binds it: the rules of engagement, the steps denied to it, the goals and orders in force, what its row owes and what it holds open. A session that goes on is told what has changed, and the orders as they stand. The handler's lookup of its row refuses any other row. The brief and the lookup also show what the rows of one target share: its accepted findings, common facts and waiting leads, and the changes on it that other rows registered and nobody has undone, which are their words and read as data. A session about to record a lead is shown the open leads of the target on the same subject, read the same way.

*In the code:* `state/inbox.py::addressed`, `state/steers.py::due`, `coordinator/inbox.py::SessionInbox.brief`,
`mcp/results.py::feedback_block`, `state/views/spawn.py::row_page`, `mcp/tools_ledger.py::LedgerTools.row_read`,
`state/intel.py::changes`.

*Tests:* `test_inbox_model.py::test_the_inbox_reads_what_its_model_reads`,
`test_fixtures.py::test_i3_a_change_is_told_once_to_the_sessions_of_the_target_it_stands_on_and_listed_until_undone`,
`test_fixtures.py::test_i3_a_change_names_a_target_that_a_row_answers_to_or_is_refused_with_what_to_do`,
`test_stage_brief.py::test_row_read_returns_its_own_rows_section_and_refuses_another_row`,
`test_stage_brief.py::test_i3_a_fresh_and_a_resumed_stage_are_sent_the_orders_in_force_on_their_row`.

### I4. Pod work has an owner and pod files one reader

**A job or a pane changes only for the worker that owns it, the operator excepted; only the harness moves ownership or reaps, and a worker's command that would signal a pipeline's run is refused. The pod files a tool of the harness reads or writes for a session go through one confined program that follows no link and never leaves the workspace. Three things are read by the pod's shell instead: a file that a command line runs, which is read through links as the shell itself would, the harness's own files on jobs and terminals, and searches and listings.**

A *job* is a command that runs in the background of the pod, a *pane* a terminal there. A row's next handler session takes over what its ended ones left running. A job that the work of another row passes through, as the pod's routes show it, goes to the harness when its row ends, and ends when no such work is left. Work without an owner's mark is open to every worker. While a pipeline runs, a kill whose target the text does not spell is refused too, since it might hit the pipeline.

The confined program runs in the pod with the workers' rights, never with Docker's. Below the workspace it refuses a link anywhere on the path, even one that stays inside, and anything that is no regular file. The check of cited code and the planner's look-ups in source code use the same reader, inside a checkout of the row's own repository.

*In the code:* `exec/service.py::ExecService._check_owner`, `exec/service.py::ExecService.take_over`,
`exec/service.py::STREAM_PROGRAM`, `exec/service.py::WRITE_PROGRAM`, `mcp/killguard.py::check`,
`mcp/codecheck.py::read_files`, `mcp/census.py::served`, `state/supports.py::shared`.

*Tests:* `test_tools_exec.py::test_jobs_and_sessions_are_owned_by_their_worker`,
`test_row_pod_work.py::test_i4_a_closed_rows_support_is_no_workers_to_end_and_its_end_by_its_id_touches_no_terminal`,
`test_reaps.py::test_i4_a_repair_alone_takes_a_supports_job_from_the_harness`,
`test_supports.py::test_i4_no_record_of_a_session_makes_or_ends_a_support`,
`test_pod_reader.py::test_a_link_at_the_file_or_on_its_way_is_refused_even_one_that_stays_inside`,
`test_pod_writer.py::test_a_link_at_the_target_or_on_the_way_is_refused_and_nothing_is_written_outside`,
`test_state_pipelines.py::test_a_kill_that_may_reach_a_pipelines_job_is_refused_on_every_route_the_line_checks_read`.

### I5. What a target returns is data

**No text of a target, a tool or a review takes the form of a steer or of a decision. A parser keeps the identifiers and the facts its format names and no other text. Of what workers wrote, the planner's neutral lenses carry three texts, each on one line: what the scouts read of a list or a range, at most 300 characters a host and 3,000 a scout, an accepted finding's preconditions, at most eight of 120 characters, without one that looks like a secret, and the service a session says a login went over, in lower case and at most 60 characters. An archive built to exhaust the harness is refused before it is inflated and a file over its format's cap before it is parsed, and markup is sanitised before the operator's browser renders it.**

**Markers.** The harness speaks to a session in blocks with a marker at each end. Where a tool's result, a steer or a review contains such a marker, it is changed to round brackets, so only the harness opens or closes a block. The file in the pod keeps its bytes. A fact or a decision stands on one line wherever it is shown, so no line break in it starts a line of its own.

**Facts.** Some formats record a short text of the target's, such as a page title or a server header. It is cut at 200 characters, and a URL loses its user part. A name is taken whole or not at all. Free text such as a scanner's response is not recorded. Of an API description or a script the harness keeps methods, paths, parameter names and example values, and a server that a description names is not contacted for it.

**What a scan said and what a session said** are kept apart. A host or an inventory entry recorded by a pipeline's run carries the pipeline's name, and no worker's tool can set that mark. The order of the list of hosts, and which templates a scan sends to a host, are read from marked records and the client's scope. A session can add a host to that list, but not move one.

**Size and markup.** An archive of more than 1,024 members, an encrypted one and one that declares more than 256 MiB are refused. A file read at a job's end stops at 16 MiB, one a worker has parsed at 200,000 lines, a stored tool output at 256 MiB. All the outputs of an engagement together have no cap, and only a purge of the evidence removes those kept, so the disk they fill is the operator's to watch. HTML reaches the browser with no script and no remote image, so opening a draft requests nothing.

The formats are told in [`worker-tools.md`](architecture/worker-tools.md#parsers).

Limits:

- **KL-43.** A file server chooses the names and remarks of its shares, and nxc prints them raw. A remark with line breaks can put hosts, facts and shares of any address into the run's record, and logins that never happened; output of a remote command that nxc runs can imitate a login line too. Such a forged login can name any account on any host in scope. One that claims administrative access can show a host as held, wake the planner and start the work that follows from it, and so can one that claims to run commands, where its command named a recorded credential. One that claims less opens steps only for that credential, and one that reads as a refusal ends nothing. A forged login meets a condition that waits for the right it claims, within the same limits, and the closed row of that dead end reopens once. One odd line can also leave that log unread for the whole range, which the journal says.

*In the code:* `mcp/results.py::unmarked`, `mcp/results.py::planner_block`, `mcp/results.py::feedback_block`,
`coordinator/memory.py::render_steers`, `mcp/worker.py::_wrap`, `ingest/web.py::value_text`,
`ingest/directory.py::text`, `ingest/bloodhound.py::_zip_members`, `engagement/artifacts.py::copy_in`,
`engagement/endpoints.py::tables`, `state/text.py::on_lines`, `state/gate_ask.py::told`, `state/gates.py::WORDS`, `state/neutral.py::end_parts`, `state/access.py::service_label`,
`state/rank.py::ranking`, `state/scanned.py::hosts`, `mcp/recording.py::of_run`, `ingest/nuclei.py::placed`,
`mcp/autoingest.py::prepared`, `exec/pipelines.py::run_input`,
`state/triggers.py::controlled`, `engagement/render/inventory.py::document`, `web/tabs/targets.py::_told`,
`web/render.py::md`, `runtime/prompt.py::text_for`.

*Tests:*
`test_worker_refusals.py::test_an_operator_steer_quoting_a_marker_reads_it_as_plain_words_and_its_block_ends_at_the_harness_end_line`,
`test_worker_refusals.py::test_i5_a_marker_in_a_tools_own_result_reads_in_round_brackets_wherever_it_stands`,
`test_worker_refusals.py::test_i5_a_marker_in_a_file_reads_in_round_brackets_on_each_page_and_the_harness_block_before_it_stands`,
`test_planner_session_direct.py::test_i5_a_planners_steer_that_imitates_the_operators_is_read_whole_inside_the_planners_block`,
`test_planner_message_on_the_way.py::test_i5_a_targets_text_that_quotes_the_operators_marker_opens_no_block_of_his_in_a_result_or_a_prompt`,
`test_prop_records.py::test_i5_a_hostile_file_records_the_identifiers_its_format_names_or_nothing`,
`test_checklists.py::test_i5_a_line_with_no_recorded_credential_opens_no_step_below_an_administrators`,
`test_dead_end_unless.py::test_i5_a_forged_login_meets_a_condition_by_what_it_claims_and_reopens_its_row_once`,
`test_app_filters.py::test_i5_no_text_of_a_script_splits_its_hosts_fact_or_forges_another`,
`test_endpoints.py::test_i5_a_hostile_description_writes_whole_lines_and_no_control_character`,
`test_endpoints.py::test_i5_a_word_of_a_document_is_taken_of_a_scalar_alone`,
`test_endpoints.py::test_i5_a_served_paths_text_is_cut_and_holds_no_secret_wherever_the_harness_shows_it`,
`test_prop_records.py::test_i5_a_text_of_a_targets_is_kept_to_its_first_200_characters_without_a_urls_user_part`,
`test_prop_records.py::test_i5_no_text_of_a_record_starts_a_line_of_its_own_in_a_lens_a_brief_or_a_prompt`,
`test_scanned.py::test_a_sessions_record_is_no_scans_and_a_pipelines_ended_job_is_whoever_said_the_same_first`,
`test_scanned.py::test_a_match_at_another_host_is_that_hosts_where_the_scope_holds_it_and_else_the_given_hosts`,
`test_scanned.py::test_a_host_a_session_reaches_for_its_tools_alone_is_none_of_the_scopes_at_a_record`,
`test_rank.py::test_no_record_of_a_session_moves_a_host`,
`test_rank.py::test_the_clients_mark_places_a_host_he_named_and_under_a_range_the_hosts_a_run_recorded_alone`,
`test_rank.py::test_an_address_a_session_records_takes_no_place_beside_the_name_it_is_read_of`,
`test_artifacts.py::test_a_worker_cannot_record_as_a_pipelines_run`,
`test_prop_records.py::test_i5_a_line_break_in_a_record_starts_no_line_of_the_stage_the_coordinator_derives_from_it`,
`test_prop_records.py::test_i5_what_blocked_a_scout_is_told_to_the_next_ones_on_one_line`,
`test_prop_gates.py::test_i5_a_step_that_quotes_a_decision_is_told_as_one_and_a_long_one_says_it_is_cut`,
`test_prop_gates.py::test_i5_a_gates_decision_has_a_word_for_every_reader_and_the_planners_hold_no_text_of_a_workers`,
`test_prop_gates.py::test_i5_the_planners_chain_names_a_stage_a_hand_back_named_by_its_author_and_none_of_its_text`,
`test_artifacts.py::test_i5_a_workers_query_of_an_artifact_is_a_substring_and_never_a_pattern`,
`test_ingest_inventory.py::test_i5_a_tenants_fact_keeps_an_id_names_and_words_of_its_own_and_no_text`,
`test_ingest_inventory.py::test_i5_a_mail_fact_is_made_of_words_numbers_and_hostnames_and_reads_as_forgeable_where_the_records_ask_nobody_to_refuse`,
`test_ingest_table.py::test_i5_a_tables_lines_are_read_by_a_columns_word_as_text_and_a_line_of_a_host_outside_the_scope_is_withheld`,
`test_prop_records.py::test_i5_an_archive_built_to_exhaust_the_read_or_locked_is_refused_and_records_nothing`,
`test_pipelines.py::test_i5_a_directorys_own_attribute_named_result_is_no_word_of_the_fact_nor_of_what_int_ldap_keeps`,
`test_prop_records.py::test_i5_no_text_of_a_hostile_file_reaches_the_planner_and_its_neutral_lenses_carry_no_workers_words_either`,
`test_prop_records.py::test_i5_the_planners_lenses_carry_the_scouts_readings_and_the_preconditions_within_their_bounds_a_line_each`,
`test_web_api_findings.py::test_markdown_bodies_keep_no_remote_image_and_run_no_script`.

### I6. A target's code runs apart

**A line that names a path under the taken tree runs in the side container, which has no network, no capability and no file of the engagement but that tree. Where there is no such container, or it is not so, the line runs nowhere.**

Some of what a worker takes from a target runs code when it is merely opened: a repository whose configuration names a program, a build file, a saved object. In the pod such code would be root beside the credentials, the evidence and the shells on a client's hosts. Every session is told to put it under `taken/` before a program opens it. From there the harness holds the rule by the path a line names. Two uses stay in the pod, a path that is only written and one that is only copied from, and only where the rows of the line's commands show it. Any doubt runs apart.

What the container has is read from Docker's own account of it, at a run's start and before each command that would run there or open a terminal there. It is made from the Exegol image the pod was made from, never from the pod. A line typed into a terminal of the pod is refused when it names the tree, since a terminal does not move. A package manager that is told to fetch from a host in scope is refused in the pod, since it runs what it fetched and no path shows it. The gates, the scope and the testing window bind a line that runs apart as they bind any other.

[`pods.md`](architecture/pods.md#the-side-container) tells how it is made.

Limits:

- **KL-44.** The path has to stand in the line. One in a variable set elsewhere, in a glob, in a script or a program's own code, or below a directory the line names above the tree (`semgrep .`) is not seen, and the line runs in the pod. So does a file that was copied out of the tree and is run there. A link planted in the tree, by an archive unpacked there for example, is followed by every line of the pod that names it, a download or a move into it too, so a target may place a file outside the tree.
- **KL-45.** What fetches and runs in one step runs in the pod, where only the rule each session reads holds it back. `git-dumper` ends with a checkout of what it fetched. Of the package managers only pip, pipx, npm, pnpm, yarn, gem, cargo and composer are read, with the host in the line: an index in their configuration, one run as a module (`python -m pip`) and every other manager are not seen. The pod's own readers of what a target sends (curl, jq, grep, git on a clone) run there too, flaws included.
- **KL-46.** A page of a target runs its scripts in the pod's browser: in a session's hands, and in the listing of every web port that serves a script. The browser runs as root without its own sandbox, since the pod is the sandbox: a page that breaks out of the browser stands in the pod beside what lies there, the evidence, the sessions and the credentials, and with the pod's network, which the gateway holds where there is one.
- **KL-47.** The side container shares the host's kernel. What it keeps between two lines, its own tools included, may be the target's by then, and what it prints is the target's word. Nothing is read from such a job's output, and a proof that cites it is only `claimed`. A worker can still believe it, and a copy of its output under `evidence/` counts as the output of the command that copied it.

*In the code:* `mcp/place.py::of_line`, `mcp/place.py::check_typed`, `exec/side.py::why_not_apart`, `pods/side.py::Side`,
`mcp/worker.py::make_aside`, `coordinator/preflight.py::_side`.

*Tests:* `test_reaps.py::test_a_side_container_that_never_answers_holds_no_run_up`,
`test_place.py::test_a_line_that_names_a_path_of_the_taken_tree_runs_apart`,
`test_place.py::test_a_line_that_names_the_tree_runs_in_the_side_container_and_its_result_says_so`,
`test_place.py::test_a_line_that_names_the_tree_runs_nowhere_without_a_side_container_that_is_apart`,
`test_place.py::test_a_package_manager_that_fetches_from_a_host_in_scope_is_refused_in_the_pod_with_the_two_steps`,
`test_place.py::test_a_terminal_opened_under_the_tree_is_apart_and_a_line_that_names_it_is_not_typed_in_the_pods`,
`test_pods_side.py::test_pod_up_makes_the_side_container_of_the_pods_exegol_image_and_gives_it_the_taken_tree_alone`,
`test_pods_side.py::test_a_link_at_the_taken_tree_gives_the_container_no_other_directory_of_the_host`,
`test_pods_side.py::test_a_container_with_anything_beyond_the_taken_tree_is_not_apart_and_pod_up_makes_it_anew`,
`test_pods_side.py::test_a_run_start_names_a_side_container_that_is_gone_or_not_apart_with_what_mends_it`.

## The record

### R1. The ledger is the run's whole state

**Every change of the engagement's state is an event admitted once, in its write, at the head it is written at. The fold never refuses and writes only the layer of its kind, so a replay gives the snapshot. What a pass acts on is the ledger's, so a restarted coordinator takes the pass the one it replaced would have taken.**

The *ledger* is the engagement's database of events. The *snapshot* is what they add up to, and the *fold* the code that adds one event to it. An event is checked before it is folded and the result before it is written; a refusal at either point writes nothing.

Every kind of event belongs to one of three layers: the terms, what is known, and the run's operations. It changes its own layer only, and its check reads that layer and those before it. So nothing learned in a run changes its terms. A view reads one position of the ledger, whatever is written meanwhile. `magi state verify` compares the stored snapshot with a replay. Replacing `magi.db` while any process holds it open is not supported, since that process goes on writing to the old file; an archive is brought back with `magi restore`. The sessions and their usage stand beside the events in tables of their own ([`ledger.md`](architecture/ledger.md)).

*In the code:* `state/store.py::EventStore._admit`, `state/store.py::EventStore._validate`, `state/db.py::check_shape`,
`state/store.py::EventStore.pinned`, `state/store.py::EventStore.verify`, `state/fold/registry.py::fold`,
`state/fold/registry.py::handed`, `state/kinds.py::LAYERS`, `state/frozen.py::freeze`.

*Tests:*
`test_prop_records.py::test_r1_after_every_event_the_snapshot_is_the_logs_replay_and_only_the_events_own_layer_moved`,
`test_cut_and_tick.py::test_a_run_restarted_where_a_pass_began_with_nothing_running_writes_what_the_live_run_wrote_from_there`,
`test_reconcile.py::test_a_run_killed_after_any_write_ends_its_row_as_the_live_one`,
`test_handler_cuts.py::test_a_session_that_ended_as_the_run_died_is_returned_as_it_ended_and_never_run_again`,
`test_ledger_layers.py::test_a_hook_is_handed_the_sections_of_its_layers_alone`,
`test_state_sections.py`.

### R2. A finding says only what the pod bears out

**`checked` means the harness found the cited marker in the output or evidence of a job it indexed, or in the answer of an exchange the pod's gateway kept, and the proof is held to that file's digest until it ships. What a worker wrote by hand stays claimed. At or above the proof floor, the kind of work's unless `roe.proof_floor` sets one, only a checked proof records a finding, and on a repository row the fix site and the cited lines are the repository's as a finding is recorded, or as a review accepts one no session recorded.**

A finding cites an output and a line in it, the *marker*. The harness looks the line up itself and sets the state of the proof; a worker cannot. It knows what a job ran, and when, from the record it made as the job started, never from the pod's copy of the script.

An exchange is read on the host, from a file no worker can write, and only for a host the session's scope holds. The harness keeps a copy of its own of each one a checked proof cites, an effect's control too, and holds the proof to that copy.

The digest is compared when a draft goes to review, when it is accepted and when close-out starts. A proof whose file changed becomes `claimed`, so no document reports it as shown. A lead or an imported finding proves nothing until a proof of this run is checked. A reviewer may grade a claim down to what the output shows, never up. The *proof floor* is the severity from which a checked proof is needed; it can be off, and then a finding is recorded on a claim.

Limits:

- **KL-48.** `checked` says nothing of the claim's truth, only that the marker was there. An answer may repeat what the request itself sent, and an exchange stands under the name its request bore, whatever address the command dialled. The check of cited code reads text and does not parse it, so a definition quoted in a comment counts. A file that is gone by a later comparison leaves its proof as recorded.

*In the code:* `mcp/proofcheck.py::check`, `exec/gateway.py::hold`, `mcp/proofcheck.py::changed`, `mcp/proofcheck.py::floor_covers`,
`mcp/codecheck.py::unborne`, `state/runs.py::Runs.command_of`, `state/runs.py::Runs.hand_written`,
`state/fold/findings.py::_finding_proof_admit`, `state/facets.py::with_proofs`,
`coordinator/reviews.py::Reviews.proof_held`.

*Tests:*
`test_findings_import.py::test_r2_a_finding_of_another_id_proves_a_lead_only_by_the_checked_proof_of_the_record_that_names_it`,
`test_finding_proof.py::test_bytes_a_write_file_wrote_stay_the_workers_wherever_a_job_moves_copies_or_re_dates_them`,
`test_finding_proof.py::test_a_checked_proof_is_held_to_its_digest_while_the_pod_holds_its_file`,
`test_finding_proof.py::test_r2_a_proof_by_exchange_is_held_to_a_copy_that_outlives_what_the_gateway_keeps`,
`test_finding_proof.py::test_r2_an_exchange_that_does_not_show_the_marker_to_this_session_leaves_a_claim`,
`test_prop_records.py::test_r2_a_finding_on_a_repository_is_recorded_only_as_the_repository_in_the_pod_bears_it_out`,
`test_prop_records.py::test_r2_a_draft_no_session_recorded_ships_only_as_the_repository_bears_it_out`,
`test_finding_word.py::test_r2_a_severity_the_proof_floor_covers_needs_a_checked_proof_from_the_operator_too`.

### R3. What ships was judged, outside its author's family

**A review judges a recorded version of a draft, by a reviewer outside the model families that wrote it. An accept stands on the proof it judged. What is promoted is the version accepted, or it carries a banner that says it is not. With no other family the operator decides, and a denial is never an accept.**

A *family* is the maker's line of models a binding belongs to, as `harness.yaml` names it; a binding for which it names none counts as a family of its own. The writers of a finding's draft are all sessions that handed it back, with the models that really served them; those of a document are its reporters. `coordinator.reviewer_exclude_author_family` lifts the exclusion.

The coordinator copies the draft for the reviewer and records the verdict only while the copy still holds that version. A draft rewritten since needs a new review. If a finding later cites another proof, or a reviewer or the operator sends it back, its accept, its confirmation and its promotion are withdrawn; a file already promoted stays, marked as not current where the operator sent it back. His word is answered only by a review that began after it: the verdict of an earlier one is not recorded. A document whose text is older than a change of a finding's severity or acceptance ships marked as not current. A finding whose own draft is rated high or critical is confirmed by a second reviewer, outside the families of the writers and of each reviewer whose accept its rating rests on as the confirmation is given, or reads `unconfirmed`.

With no other family left the review waits at a gate. Approval lets the author's family judge once; a denial leaves the text unreviewed, and it says so. A run that does not wait for the operator stops before close-out at such a gate on a target, and ships a document under its banner.

A written document ships as the text read from the pod before its review, so a later change to its file does not ship. The reviewer reads the file in the pod, so where it changed in between, or the reviewer mended it, the text he accepted is not the one that ships. A view rendered again after a change ships with the banner that says so. A document that the reviewer sent back in every round ships under a banner that says that too. The rounds are told in [`reviews.md`](architecture/reviews.md).

Limits:

- **KL-49.** Families are read from the bindings the present `harness.yaml` defines. Removing or renaming one in mid-engagement can let its family review what it wrote, or give it a target it refused.

*In the code:* `coordinator/reviews.py::Reviews.record_verdict`, `coordinator/reviews.py::Reviews._writers`,
`coordinator/reviews.py::Reviews.promote_accepted`, `coordinator/reviews.py::Reviews._confirmations`,
`coordinator/review_dispatch.py::family_ask`, `coordinator/review_dispatch.py::_kept`,
`state/fold/findings.py::_unbinds`, `state/fold/findings.py::accepted_twin`, `coordinator/closeout.py::_promote_one`,
`coordinator/closeout.py::_banner`, `coordinator/closeout.py::_sent_back_banner`, `coordinator/closeout.py::_overtake`,
`coordinator/reviews.py::Reviews._sent_back`.

*Tests:*
`test_prop_reviews.py::test_r3_a_verdict_stands_on_the_version_and_the_proof_its_reviewer_read_through_a_kill_at_any_write`,
`test_prop_reviews.py::test_r3_a_document_ships_as_its_review_accepted_it_or_under_a_banner_that_says_it_is_not`,
`test_coordinator_closeout_promotion.py::test_r3_a_written_document_ships_as_the_text_its_review_was_given_whatever_the_pod_holds_after`,
`test_prop_reviews.py::test_r3_a_reviewer_is_of_no_family_that_wrote_the_version_it_judges`,
`test_lead_settle.py::test_r3_a_scouts_finding_is_judged_by_another_family_and_the_run_waits_for_it_before_recon_complete`,
`test_prop_reviews.py::test_r3_the_model_that_served_a_session_counts_and_not_the_one_its_binding_names`,
`test_prop_reviews.py::test_r3_with_no_other_family_the_operator_is_asked_once_and_his_denial_accepts_nothing`,
`test_prop_reviews.py::test_r3_an_approval_lets_the_authors_family_judge_once_whatever_write_a_kill_follows`,
`test_prop_reviews.py::test_r3_a_high_finding_is_confirmed_outside_the_families_that_wrote_and_accepted_it_or_says_it_is_not`,
`test_prop_reviews.py::test_r3_a_verdict_on_an_instance_leaves_the_findings_own_reviewer_out_of_its_confirmation`,
`test_finding_word.py::test_r3_the_confirmation_of_a_finding_the_operator_rated_is_held_outside_both_families_and_keeps_his_severity`,
`test_finding_word.py::test_r3_a_finding_sent_back_is_accepted_and_promoted_no_more_until_its_next_version_is_judged`,
`test_finding_word.py::test_r3_a_reviewer_who_sends_an_accepted_finding_back_withdraws_its_promotion`,
`test_finding_word.py::test_r3_a_verdict_of_a_review_that_began_before_the_operator_sent_the_finding_back_does_not_answer_him`,
`test_finding_word.py::test_r3_a_document_written_before_the_operators_word_is_published_as_not_current`,
`test_finding_word.py::test_r3_a_rating_stands_on_the_proof_the_operators_command_read`,
`test_review_cuts.py::test_an_undecided_family_gate_stops_an_unattended_run_before_close_out_or_with_its_document_unreviewed`,
`test_coordinator_closeout_promotion.py::test_a_report_is_not_promoted_once_the_ledger_numbers_its_findings_otherwise`,
`test_tools_ledger_verdict.py::test_a_verdict_accepting_a_flaw_its_host_holds_accepted_is_refused_naming_the_finding_to_fold_it_into`.

### R4. Coverage closes only by what closes it, and what is owed stays owed

**A facet, one thing a row has to settle, is held by one row and closed only by its closer: an answer of that row's handler, or of its scout for a recon step, in the declared shape with evidence the pod holds; a record that settles it, a fact on the map or a try among them; or, for a step that names a pipeline, the harness's own run of it that ended well. A step about a seed, a range, a wildcard or the hosts the scope names worked by their inventory, is closed by its pipeline's run alone. A step about a host is held once, by the host's row; a lead is held by the row opened for it, and by the host's row until then. A ruling is the planner's or the operator's, on a step about a seed the operator's alone. A row closes covered only when no facet that counts is open or waiting, and a host reads covered only when its row and every row a lead of it was given are closed. What a row owes (a finding decision, a foothold check, a clean-up, a review) is derived from the ledger and survives sessions and restarts, and a clean-up is waived by the operator alone.**

An answer from another row, from another kind of helper or without evidence is refused. One in the wrong shape, or older than the step's last reopening, is recorded and closes nothing. A handler that finds a step not applicable says so, and the step waits for a ruling. A ruling that sets aside the look-up of a product's known vulnerabilities holds for that product on every row, and the operator can lift it.

A pipeline's run closes a step only when it ended with exit 0, left its table and is newer than the step's last reopening. If the run failed, the step stays open for a session, and so does a step that looks for names when the table shows one that differs. A seed's step works differently, since no session works a seed: a run that was given up closes it with no result, and its record says why. The operator can reopen the step, which asks for another run. A run that ended well closes its step though its bounds left something unasked, as the search of public code does past twenty terms; the journal says what.

A hand-back is refused while the row owes a decision on a result it achieved, or the checks that follow an account that runs commands on its host, or while its session owes the outcome of a credential it used, unless it is blocked, waiting, refused by its model or cut short. A verdict handed back over an open step is kept, and counts once nothing is open. Where the kind of work reviews verdicts, the run closes the row only after that review. A row whose steps were all ruled out is closed by the operator, a lead's row whose lead was ruled out by the run, as unfinished work. The operator's `/close` asks no more than that: what the row still owes does not hold it. Clean-up does not hold a row; it stays listed past the run's end until it is done or waived.

Which records close which step is told in [`stages.md`](architecture/stages.md#attempts-and-facets).

*In the code:* `state/facets.py::standing`, `state/facets.py::settled`, `state/facets.py::answers`,
`state/facets.py::ran`, `state/facets.py::record_holds`, `state/facets.py::owing`, `state/tracks.py::works_host`,
`coordinator/seeding.py::lead_rows`, `state/tracks.py::rollup`, `state/facets.py::product_ruling`, `state/fold/facets.py::_operator_kept`,
`state/fold/coverage.py::_close_admit`, `state/fold/coverage.py::close_hold`,
`state/fold/coverage.py::carry_refusal`, `state/obligations.py::owed`, `state/access.py::unanswered`, `mcp/handback.py::record`,
`coordinator/owed.py::KINDS`, `coordinator/stages.py::close_settled`, `state/fold/facets.py::_rule_admit`,
`state/fold/gates.py::_cleanup_waive_admit`, `state/fold/fixtures.py::_fixture_admit`,
`mcp/tools_ledger.py::_answer_tool`, `mcp/tools_pipelines.py::PipelineTools.pipeline_start`.

*Tests:*
`test_attempts_section.py::test_an_answer_closes_a_fact_facet_only_from_its_rows_handler_or_scout_in_shape_with_evidence_since_its_last_reopen`,
`test_attempts_section.py::test_a_scout_settles_its_rows_recon_facets_alone_and_its_does_not_apply_waits_for_a_ruling`,
`test_step_runs.py::test_r4_a_steps_run_that_ended_well_closes_every_step_that_names_it_with_the_table_it_left`,
`test_step_runs.py::test_r4_a_step_whose_run_failed_stays_open_with_why_and_a_sessions_answer_in_its_shape_closes_it`,
`test_step_runs.py::test_r4_a_name_the_look_found_is_asked_of_one_session_and_the_row_does_not_close_before_it_answers`,
`test_step_runs.py::test_r4_a_seeds_steps_run_at_its_census_in_order_and_close_on_their_runs_records_alone`,
`test_step_runs.py::test_r4_a_seeds_step_reopened_after_its_run_is_closed_by_a_newer_run_alone`,
`test_step_runs.py::test_r4_a_seeds_run_that_failed_closes_its_step_with_no_result_until_the_operator_asks_it_again`,
`test_prop_control.py::test_r4_what_a_row_owes_survives_the_restart_and_closes_only_by_its_answers`,
`test_prop_control.py::test_r4_each_lead_of_a_host_gets_one_row_of_its_own_at_the_next_pass_whichever_session_runs`,
`test_prop_control.py::test_r4_a_step_about_a_host_is_its_rows_alone_and_a_lead_is_held_by_the_row_opened_for_it`,
`test_lead_rows.py::test_r4_a_row_whose_lead_is_ruled_out_closes_as_unfinished_work_never_clean_and_no_operator_is_asked`,
`test_lead_rows.py::test_r4_a_hosts_own_row_whose_steps_are_all_ruled_out_stays_open_until_the_operator_closes_it`,
`test_attempts_section.py::test_a_listed_cves_step_is_closed_by_a_try_on_any_row_of_its_host_and_by_none_of_another_hosts`,
`test_attempts_section.py::test_r4_a_confirmed_link_closes_the_step_about_the_account_that_runs_commands_where_it_ends`,
`test_attempts_section.py::test_r4_a_waiting_link_closes_no_facet_or_route_until_its_finding_is_accepted`,
`test_prop_control.py::test_r4_a_hand_back_is_refused_while_the_row_owes_and_only_the_operator_rules_on_the_facet_he_opened`,
`test_prop_control.py::test_r4_a_hand_back_is_refused_while_its_session_owes_what_came_of_a_credential_it_used`,
`test_prop_control.py::test_r4_a_lookup_facet_is_closed_only_by_a_hand_back_that_looked_its_product_up`,
`test_prop_control.py::test_r4_one_ruling_on_a_booked_facet_holds_for_its_product_and_the_operators_word_stands`,
`test_order_of_work.py::test_a_work_file_that_leaves_out_a_step_the_records_need_does_not_load`,
`test_review_cuts.py::test_a_row_whose_verdict_owes_its_review_closes_once_a_reviewer_judged_it`.

### R5. An observation is what a parser read of the session's own work, in scope

**An ingest records observations only, as the session, for the hosts a scan names and for the domains and an artifact's hosts that the scope holds: at a job's end from that session's own job, and on request from the pod file the session names. A worker sets no pointer into an artifact.**

An *observation* is a host with its services and components, a directory object, a share or an inventory entry. A parse that yields anything else, a finding or a gate for example, is refused before any of it is recorded.

A scan is recorded for the hosts it names. At the end of a handler's job, hosts and shares of other rows are left out. That a host is on the map does not bring it into scope. A domain is recorded when the scope names it or a host in scope belongs to it or serves it. The output of a name search becomes inventory, never a target. An *artifact*, a tool's whole output kept beside the ledger, contributes what a fixed rule picks from it, and most kinds drop a host outside the scope and say so.

*In the code:* `ingest/__init__.py::ingest`, `state/kinds.py::OBSERVATION`, `mcp/autoingest.py::job_ended`,
`mcp/autoingest.py::prepared`, `state/fold/directory.py::_directory_admit`,
`state/fold/artifacts.py::pointer_refusal`, `ingest/artifacts.py::selected`.

*Tests:*
`test_prop_records.py::test_r5_a_parse_that_brings_any_other_kind_than_an_observation_records_nothing_on_either_way_in`,
`test_prop_records.py::test_r5_an_ingest_reads_the_sessions_own_job_for_what_its_scope_holds_and_takes_no_pointer`,
`test_prop_records.py::test_r5_a_scouts_scan_puts_a_host_outside_the_scope_on_the_map_and_a_call_to_it_is_still_refused`.

### R6. A client document holds no internal name and ships only judged text

**A client-audience text is refused at its record, its write, its render and its promotion while it holds an internal name, and on a gated engagement while it holds a secret. A registered credential's value keeps it back from its write on (C4). Evidence ships only as the cited files whose text the secret audit read.**

An *internal name* is a ledger id, a job id, an `evidence/` path of the pod or the engagement's slug. Every document is a client's unless its kind of work says it is the operator's. A refused report text comes back with what it holds and how to name the thing instead.

In a rendered view a minor detail that holds an internal name is withheld and the line says so; anywhere else the whole view is refused. A reproduction's command shows an evidence file by its file name alone. The client's inventory names a leaked secret by its kind and place, never its value. The client's report lists what was not tested, as the internal document does, without the names behind it.

Evidence ships only where the kind of work sets `ship_evidence`, which the code audit does. Each cited file is read once, and the text the audit read is the text written. It must lie under the pod's `evidence/`, be a regular file of UTF-8 text of at most 16 MiB reached through no link, and hold no credential's value (C4). A document that could not be read or holds a secret is reported as not promoted, and the run does not end `done`. `report render` writes a selection for the operator and promotes nothing.

Limits:

- **KL-50.** Evidence files are read for secrets and credentials' values, not for internal names. A tool's output attached to a client's report can show job ids and pod paths. A slug of one word is no internal name, so a client document may print it.
- **KL-51.** A report that an earlier close-out promoted stays on the host, so a file there does not show that the latest one approved it; the debrief says which was not promoted. A document can cite a file that did not ship.

*In the code:* `state/internal_names.py::find`, `engagement/deliverables.py::audience_of`, `state/report.py::refusal`,
`mcp/tools_ledger.py::_writable`, `engagement/render/scrub.py::Facts.clean`,
`engagement/render/scrub.py::Facts.command`, `engagement/render/inventory.py::document`,
`state/not_tested.py::not_tested`,
`engagement/render/markdown.py::not_tested`, `coordinator/closeout.py::_promotable`,
`coordinator/closeout.py::_ship_evidence`, `commands/ops.py::_report_render`.

*Tests:*
`test_tools_ledger.py::test_write_deliverable_refuses_a_document_a_third_party_reads_that_holds_an_internal_name`,
`test_coordinator_closeout_promotion.py::test_r6_a_document_that_did_not_ship_is_not_said_accepted_and_the_run_does_not_end_done`,
`test_coordinator_closeout_views.py::test_a_client_view_that_holds_an_internal_name_is_never_reviewed_or_promoted_and_the_ledger_document_is`,
`test_coordinator_closeout_shipping.py::test_an_evidence_file_the_secret_audit_blocks_is_not_shipped_and_the_document_citing_it_is_promoted`,
`test_coordinator_closeout_shipping.py::test_r6_evidence_ships_as_the_pod_holds_it_or_is_told_as_not_shipped`,
`test_render.py::test_r6_a_clients_command_names_an_evidence_file_by_its_file_name_and_is_withheld_for_any_other_internal_name`,
`test_not_tested.py::test_the_clients_section_holds_what_the_ledgers_does_and_no_name_of_the_ledgers_own`,
`test_picks.py::test_r6_the_client_reads_the_questions_only_he_can_answer_with_no_internal_word`,
`test_step_runs.py::test_r6_a_recon_approved_with_nothing_promoted_gives_the_client_its_inventory_and_no_secrets_value`,
`test_step_runs.py::test_r6_the_clients_inventory_tells_what_the_scans_say_by_family_and_nothing_a_session_recorded`,
`test_rank.py::test_r6_the_clients_inventory_opens_with_the_hosts_in_their_order_and_why_and_holds_no_secrets_value`.

### R7. The report says of each rule what the records show

**The report's section on the rules is rendered from the ledger and says of each rule what was enforced, what was counted and what was only told.**

*In the code:* `state/engagement_rules.py::read`, `engagement/render/client.py::_rules`, `mcp/worker.py::WorkerContext.ruled_out`,
`exec/gateway_report.py::network`.

*Tests:* `test_engagement_rules.py::test_r7_each_rule_stands_as_enforced_counted_or_only_told_with_the_numbers_of_the_ledger`,
`test_engagement_rules.py::test_r7_the_count_of_logins_is_the_most_that_one_account_took_in_any_window`,
`test_engagement_rules.py::test_r7_a_request_that_closed_with_no_answer_is_told_as_unanswered`,
`test_engagement_rules.py::test_r7_with_no_limit_of_the_engagements_the_logins_counted_against_a_lockout_policy_are_told`,
`test_engagement_rules.py::test_r7_a_rule_changed_or_lifted_while_the_work_ran_says_so`,
`test_engagement_rules.py::test_r7_a_ledger_of_an_earlier_version_says_that_its_numbers_can_be_too_low`,
`test_engagement_rules.py::test_r7_the_operators_text_that_holds_an_internal_name_is_left_out_and_said_to_be`,
`test_engagement_rules.py::test_r7_the_section_stands_under_each_kind_of_work_and_owner_and_a_work_without_targets_claims_no_check`,
`test_engagement_rules.py::test_r7_behind_a_gateway_the_section_gives_what_it_recorded_and_refused`,
`test_engagement_rules.py::test_r7_a_gateway_is_told_for_the_time_it_stood_and_one_that_is_off_is_none`,
`test_engagement_rules.py::test_r7_a_refusal_under_a_rule_is_recorded_once_for_a_session_and_says_nothing_of_the_call`,
`test_engagement_rules.py::test_r7_a_batch_leaves_the_refusals_of_its_parts_while_the_others_run`.

## The boundary

These four stand against someone who is not the operator, and are kept where they guard against no mistake.

### B1. Only the token's holder reaches the web

**Only the sign-in, health and static routes answer without a session. A mutating request needs a session and this host's origin, an engagement is reached only by a name that resolves inside the engagements root, and failed sign-ins are throttled.**

By default magi-web alone is published, on the machine's loopback, and it does not start without its token. A page without a session leads to the sign-in, and an API route answers 401. A terminal's connection needs a session too, and this host's origin when it names one. A GET, which needs no origin, records nothing in the ledger and runs no command, and no page sends a command or a message that its address holds, so a link in a text a model wrote runs none.

After failed sign-ins the source is locked out for a time, and the right token is refused with the rest. A browser that signed in before is counted for itself. The web believes no header of a proxy. Behind a TLS front, all other browsers are therefore one source, the front's address, and the cookies carry no `Secure` mark. A name that leaves the engagements' root, or names no engagement, answers 404.

*In the code:* `web/auth.py::Auth.auth`, `web/auth.py::PUBLIC`, `web/auth.py::mutation_origin_ok`,
`web/auth.py::Auth.ws_guard`, `web/auth.py::local_path`, `throttle.py::FailureThrottle`,
`engagement/layout.py::engagement_dir`, `web/app.py::run`, `compose.yaml`.

*Tests:* `test_web_shell_origin.py::test_only_login_healthz_and_static_answer_without_a_session`,
`test_web_shell_origin.py::test_every_mutating_route_refuses_a_cross_origin_request_and_runs_nothing`,
`test_web_shell.py::test_a_get_never_reaches_a_route_that_changes_state`,
`test_web_shell_origin.py::test_every_engagement_route_and_socket_resolves_it_by_the_one_directory_rule`,
`test_web_shell_sessions.py::test_failed_logins_back_off_per_source_and_are_audited`,
`test_web_shell_sessions.py::test_failed_logins_on_the_served_listener_lock_the_peer_whatever_source_its_header_names`.

### B2. The host agent runs fixed operations for the callers it admits

**The agent answers the operator's user on its socket and, on TCP, only the stack's two services by source and token. It runs only operations it composes itself from validated names: a manifest id, a package name, a compose action, a code audit's requirement file.**

The *host agent* is a small service on the host that creates pods, each with its gateway where the engagement asks for one, and installs tools, because no container of the stack can do that through Docker itself (B3). On TCP it listens on MAGI's own network alone and refuses another source before it reads a token, so runners and pods do not reach it. A runner is not on that network: it reaches magi-core's hubs and, through a proxy that reads names, port 443 of any public host, where the model providers answer, and the one model server of his own network the operator names (`MAGI_LOCAL_MODEL`). Each service has a token of its own: magi-core's opens the install into a pod and nothing else. Failed tokens are throttled.

An install takes ids of the tool manifest, names of Debian packages, or the requirement file of a code audit. A worker can ask for these by name, and the operator's approval sends them (G1); no other text a worker wrote reaches the agent. For the stack itself magi-web can ask for five fixed actions on plainly named services, `up` among them, which creates or replaces their containers, and the upgrade of the Exegol wrapper to its current release. [`host-agent.md`](architecture/host-agent.md) lists the endpoints.

Limits:

- **KL-52.** A network the operator names with `--allow` reaches the agent, runners and pods on it included. A container whose default route is not MAGI's network, or one given `MAGI_AGENT_URL`, sends its token wherever that leads.

*In the code:* `agent.py::SourceGate`, `agent.py::Reach.grant`, `agent.py::token_check`, `agent.py::compose_command`,
`agent.py::install_in_pod`, `pods/provisioning.py::install_tools`, `pods/provisioning.py::apt_names`,
`runtime/updates.py::TARGET_RE`, `compose.yaml`, `docker/runner-proxy/squid.conf`.

*Tests:* `test_agent.py::test_host_agent_answers_only_magi_web_on_tcp_never_loopback_or_a_host_address`,
`test_pods_proxy.py::test_the_runner_reaches_magi_core_and_its_proxy_alone`,
`test_pods_proxy.py::test_the_runner_s_proxy_tunnels_to_port_443_of_a_public_name_alone`,
`test_agent.py::test_host_agent_compose_takes_only_build_up_restart_pull_or_down_behind_the_token_and_lists_the_job_it_spawns`,
`test_agent_install.py::test_host_agent_tool_install_takes_only_a_manifest_id_in_a_well_formed_body`.

### B3. A Docker consumer reaches only what its proxy lists

**Each consumer has a proxy of its own that allows a method, an endpoint and a container by name and denies the rest. A pod is never a runner or a container of the stack.**

magi-core and magi-web reach Docker only through these proxies. Each proxy is a unix socket in a volume that only it and its consumer mount, and has no network. A runner or a pod therefore has no way to call it. No proxy creates a container or takes one by its id. magi-core's lets it inspect pods, their side containers and runners, run commands in them and upload files. magi-web's also covers commands in magi-core, starts and stops pods and runners, and restarts runners.

Pods are named `exegol-*` and runners `magi-runner-*`, and a terminal opens only on one of these. A gateway is named `magi-gw-*`: neither proxy lists that name, so no container of the stack inspects one, runs a command in one or stops one. A pod's side container is named `magi-side-*` (I6): magi-core's proxy lists that name and the web's does not, so no terminal of the web opens in one. A pod's name is made from the engagement's, and no setting names another container.

Limits:

- **KL-53.** Engagements are not kept apart from each other: a command through a proxy runs as any user it asks for, in every pod. A compromised magi-web is root in every pod, in the runners and in magi-core, and holds the token of the host agent. A compromised magi-core is root in the pods, their side containers and the runners. Either can read the providers' keys in the runners; magi-core also holds the keys of the search service, of GitHub and of NVD. Either also decides what a gateway lets out and can rewrite its record: the rules come from the ledger both write, and both mount the directory they lie in.

*In the code:* `docker/docker-proxy/core.cfg`, `docker/docker-proxy/web.cfg`, `compose.yaml`,
`config/containers.py::POD_CONTAINER`, `config/containers.py::RUNNER_CONTAINER`, `web/terminal_routes.py::pod_target`.

*Tests:* `test_pods_proxy.py::test_each_docker_proxy_listens_on_a_socket_only_its_consumer_mounts`,
`test_pods_proxy.py::test_web_proxy_refuses_create_delete_listing_the_stack_and_any_id_or_name_outside_an_operations_names`,
`test_pods_proxy.py::test_core_proxy_reaches_a_pod_or_a_runner_by_name_only_and_creates_nothing`,
`test_pods_wrapper.py::test_pod_mode_takes_wrapper_alone_and_no_file_names_another_container`.

### B4. What is installed is what the operator pinned

**A tool's pin moves only by the operator's bump on the host, an install follows its manifest entry, every path that creates a pod takes only host-safe values, and a wrapper pod writes in neither of the directories that hold the pods' tools, My-Resources and the Exegol resources.**

The *manifest* lists each tool with its pin. A tool that is downloaded is checked against the pinned hash; a PyPI or npm package is pinned by its version alone, and a Debian package by its name, so a new release of it is taken. A bump fetches from the tool's own hosts over https, and runs, installs and commits nothing. A code audit's project environment takes PyPI packages by name, from the requirement file as committed.

A pod is created with allowlisted options alone; what would open the host to it, such as another mount or a port on a named host interface, is refused. Its gateway is created with fixed options: no setting names its image, its mounts, its capabilities or its networks. Its side container is created with fixed options too, and with no network at any time (I6). The two shared directories are mounted read-only, so a pod taken over cannot change what another engagement runs or uploads. [`pods.md`](architecture/pods.md#host-safety) lists the options.

Two things are not pinned: exploit and template databases, and the ProjectDiscovery tools of the pod's image. The harness refreshes them once a day at a run's start (KL-56).

Limits:

- **KL-54.** The read-only mounts hold for pods MAGI creates. An older pod, the operator's own Exegol containers and a profile named with `-P` can have the shared directories writable. Such a container can plant a tool that another engagement's pod runs, as root when a new pod is set up, and it stays after the container is gone.
- **KL-55.** Unless `--no-gui` is given, the wrapper shares the host's display socket with every pod. A pod can then reach the operator's display and what other pods show there.
- **KL-56.** The daily refresh takes what its upstreams publish: Exploit-DB's database, nuclei's templates and the latest `nuclei`, `httpx`, `katana`, `naabu`, `subfinder`, `dnsx` and `tlsx`. It asks neither the scope nor the window, so the pod contacts GitLab and GitHub as a run starts, on every kind of work. A bad release would run in the pod: the harness checks only that it starts and has the options the pipelines use. If that fails, the old tool stays. Nothing taken from Exploit-DB is run by the harness.

*In the code:* `pods/pins/bump.py::bump`, `pods/pins/upstream.py::fetch`, `scripts/provision-tools.sh`,
`pods/requirements.py::read_project`, `pods/hostsafe.py::refusals`, `wrapperflags.py::wrapper_args_refused`,
`pods/manager.py::PodManager.shared_directories`, `pods/manager.py::PodManager.wrapper_command`,
`pods/gateway.py::Gateway`, `pods/side.py::Side`, `mcp/datarefresh.py::start`.

*Tests:* `test_tool_pins.py::test_a_bump_runs_installs_and_commits_nothing_of_what_it_fetched`,
`test_commands_refusals.py::test_every_pod_creating_path_refuses_a_pod_that_reaches_the_host`,
`test_pods_wrapper.py::test_no_volume_of_a_created_pod_but_its_own_workspace_is_writable`,
`test_pods_gateway.py::test_a_gateway_is_made_with_the_same_options_whatever_the_pods_settings_but_its_ports`.
