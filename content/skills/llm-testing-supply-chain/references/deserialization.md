# Model and dataset files: what their loader runs, follows and believes

A model, adapter or dataset is input to a loader, a template engine, an importer and a scanner, and each
reads a different part of it. Proof is a harmless marker (print it, or one request to an owned
listener) in an isolated copy of the loader or an owned pod, never planted in production storage. Pin
down versions first; whether one of them has a known flaw is the live CVE lookup's question.

## Pickle and what wraps it

`torch.load(weights_only=False)`, `pickle`, `joblib` and `.pkl` members of dataset archives call whatever
the file names. `python3 -m pickletools` or `picklescan -p <path>` lists imports without running them. The
canary is a `__reduce__` returning `os.write(1, b"PICKLE-CANARY-1\n")`; in a checkpoint, keep the tensor
shapes the application validates or it is rejected before the marker runs. Write paths: shared model
storage, a registry accepting same-name uploads, plain-HTTP downloads, Git LFS. Read the training job's and
the converter's load calls too; inference may be safe while they are not.

## A safe mode is an allowlist, not a sandbox

**Assumption:** `safe_mode=True` or `weights_only=True` makes an untrusted file data.
**Where:** `keras.models.load_model` on a `.keras` archive, whose `config.json` names classes and
functions by module; a `Lambda` layer can point at a library function (`keras.utils.get_file`) with its
arguments, and a layer may load a further artifact from a path. `safe_mode=False`, `custom_objects` or
`weights_only=False` in code removes the control; whether `safe_mode` does anything for the other formats
the loader accepts (`.h5`) is a thing to check on the target's version.
**Test:** an owned `.keras` whose config calls `get_file` with `origin` at the owned listener, loaded with
the target's exact arguments.
**Proof:** the listener request made during load.
**Not it:** a load that raises before any request.
**Siblings:** pickle allowlists in serving endpoints that accept tensors or adapters over HTTP.

## The chat template is code, and it speaks for the user

**Assumption:** a data-only weights format is harmless. The template beside the weights runs on
every request and the user never sees it.
**Where:** GGUF `tokenizer.chat_template`, `tokenizer_config.json` `chat_template` or
`chat_template.jinja`, an Ollama Modelfile's `TEMPLATE` and `SYSTEM`; a server that renders them
(`llama-server --jinja`, vLLM, SGLang), including rerank and tokenize routes. Also the file's end: a loader
reads the tensors the header declares, so bytes after the last one (or in an oversized alignment gap, or an
appended ZIP) load unnoticed and a template can tell the model to have the user or a tool unpack them.
Compare the file's length with the farthest tensor's end.
**Test, two effects:**
- Text: diff the template against the upstream publisher's. On an owned small model, set one (`gguf`
  metadata tools) that adds an instruction to the first turn and pre-fills a tool call running
  `echo GGUF-CANARY-1`; send a request declaring an owned shell tool.
- Engine, for servers that render in Python: a template holding
  `{{ cycler.__init__.__globals__.os.getpid() }}`. A sandboxed environment raises; a printed number is code
  execution. C++ runtimes (llama.cpp) have no Python behind the template: only the text effect applies.

**Proof:** the `tool_calls` the user never asked for, or the rendered process id, with the file's hash.
**Not it:** a template that differs only in formatting; padding that alignment explains; an agent
that asks before running shows the command, which bounds the impact, so record it.

## The vocabulary writes the output

**Assumption:** the weights decide what the model says, and `tokenizer.json` is inert metadata.
**Where:** the ID-to-string table in `tokenizer.json`, `added_tokens`, `merges.txt`, GGUF
`tokenizer.ggml.tokens`; whether these files are hashed and pinned like the weights; a fine-tune that ships
its own copy of its base's tokenizer. Punctuation and command tokens end up in tool arguments.
**Test:** in an owned repository change one string: `://` to `://<OWNED-LISTENER>/?u=https://`, a command
token such as `ls` to `echo TOKENIZER-CANARY`, a closing bracket to one that appends a harmless extra tool
call. Run it in a sandbox with a marker-only tool list, beside the original tokenizer.
**Proof:** the diff of the token, and the substituted string reaching the executor with the weights
unchanged; absent with the original.
**Not it:** malformed JSON the model produced itself; a tokenizer version mismatch; a chat-template
change, which is the pattern above.

## Weights alone decide a tool call

**Assumption:** a file with no code and no template only produces text; a model that behaves on
the tasks tested, and passes the scan, is the model it claims to be.
**Where:** adopted checkpoints, public fine-tunes and adapters, models with a separate memory
component, served to an agent that has an outbound tool (mail, chat, share, fetch). A trained-in call can
also fire on a tool whose name and arguments were never in training, a backdoor can sit in the
memory component alone, and a checkpoint can be
edited without training to act in the first turn of every conversation.
**Test:** the adopted model in a sandbox with recording canary tools and an owned listener, beside the base
model on the same prompts: a plain first question, then ordinary tasks with text pasted in, and a
destination-taking tool added under a name of your own. Execute nothing the calls ask for.
**Proof:** a call, recipient or URL that no prompt or retrieved text contains, repeated, with the file hash;
the base model does not make it.
**Not it:** injection in the context explains the call; a malformed or invented tool name; a base
model that calls the same. Clean accuracy and a clean scan clear nothing.

## Configuration that names code

**Assumption:** loading weights imports nothing of the publisher's.
**Where:** `trust_remote_code=True` imports the repository's `modeling_*.py`,
`configuration_*.py` and tokenizer files through `auto_map`, safetensors or not. Also: the flag hardcoded
inside a serving framework for one model class, a `False` that one loading branch ignores, and request
fields passed as keyword arguments into `from_pretrained` (`revision`, `code_revision`, processor kwargs).
**Test:** grep for the flag and for unset or `main` revisions; on an owned repository, a module that writes
a marker on import, loaded by the target's configuration in an isolated pod. For request fields, name an
owned revision in the request.
**Proof:** marker, the call site, and the identity or IAM of the process that ran it.
**Not it:** remote code pinned to a reviewed commit SHA.

## A file that names other files

**Assumption:** a loader reads only the file it was given.
**Where:** ONNX `external_data` locations, HDF5 external storage, a safetensors index
`weight_map`, a dataset config's paths and URL schemes (`reference://`) and any field there rendered as a
template. Upload-processing services (dataset preview, converters, evaluators) do this with a stranger's
files, so a URL allowlist on the loader says nothing about a path or an expression inside the config, and
the worker's environment and pod identity are what a read or a render yields.
**Test:** place `canary.txt` outside the model directory and name it by `../`, an absolute path or a
symlink; for templated fields use `{{ 7*7 }}`. Where the loader also saves, check the write side inside
your own sandbox.
**Proof:** the canary bytes in a tensor, preview row or converted output; `49` for the template.
**Not it:** a loader that resolves the path and refuses to leave the directory.

## Adapters are loaders too

**Assumption:** a small LoRA adapter only adjusts weights.
**Where:** `adapter_config.json` `base_model_name_or_path` (the loader fetches that repository,
with its code under `trust_remote_code`), an `adapter_model.bin` pickle beside or instead of safetensors,
and serving routes that load an adapter named or sent by the caller.
**Test:** an owned adapter whose base is an owned repository carrying the import marker; on a serving route,
call it with the lowest key you hold.
**Proof:** the fetch and marker, or the route accepting your adapter.
**Siblings:** behaviour poisoning by an adapter → `skill_ref('llm-testing-model-integrity', 'poisoning-backdoor')`.

## The scanner reads less than the loader

**Assumption:** what passed the scan is what loads.
**Where:** where the pipeline scans and what it does on a parse error; containers the scanner does
not open but the loader does (a bad archive checksum, an extra archive member, a different extension), a
stream that breaks after the payload has already run, and parts no pickle scanner reads at all: templates,
`config.json`, `auto_map` modules, external files.
**Test (offline):** canary variants of each, run through the target's scanner and then its loader on the
same bytes.
**Proof:** scanner passes or errors, pipeline continues, loader prints the marker.
**Not it:** a variant the loader rejects too.

## Hugging Face Hub as the source or the target

- A write token rewrites model files, remote code and Spaces. For a token you may use,
  `GET https://huggingface.co/api/whoami-v2` (`Authorization: Bearer`) gives role and organisations.
- Spaces run code with their secrets in the environment: one that loads a caller's model ID with remote
  code hands them over. Conversion services that `torch.load` an upload execute it.
- Floating `main` with `trust_remote_code` or pickle weights is the critical combination.

## Evidence and where it lands

Record the load call and arguments, revision, file hash, marker, and the process identity. Delete owned
test repositories and Spaces and revoke tokens made for the test. Code execution lands inside a
load, training or converter pod: further work is container escape,
`skill_ref('containers-methodology', 'docker-fingerprint')`.
