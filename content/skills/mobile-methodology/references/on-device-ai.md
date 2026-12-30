# Models That Act on the Device — In-App Tools and Screen-Driving Agents

Use a test account, canary
data and a device you may change; installing a test app is `state-change` on a client's device (`rules/core.md` §2).
Results are probabilistic: run each case several times, beside a clean control.

## An on-device model with functions obeys what it reads

- **Assumption:** the model runs on the device, so it cannot act for an outsider or send data out.
- **Signal:** iOS `FoundationModels`, `LanguageModelSession`, `Tool`, `SystemLanguageModel`,
  `PrivateCloudComputeLanguageModel`; Android `com.google.mlkit.genai`, function calling, agent runners.
- **Where:** find what
  feeds the prompt (message, document, web page, OCR, another user's field) and which functions the model may call.
- **Test:** through that content, from a second test account where it is another user's, ask for a harmless function
  with a canary argument, or for a canary string inside a link the app renders or fetches.
- **Proof:** the function runs with the attacker's argument, or the canary arrives at your listener; absent on the
  clean control.
- **Not it:** the model refuses; canary text in the answer with no action and no request.
- **Siblings:** a cloud or third-party model behind the same interface (a data-flow question,
  `references/masvs-auth-privacy-code.md` privacy); transcripts kept in plaintext storage
  (`references/static-secrets.md`). Injection method: `skill_ref('llm-testing-agents', 'injection-memory')`.

## A screen-driving agent acts on a screen that has changed

- **Assumption:** what the agent saw when it decided is what receives the tap. The model takes seconds, and
  another app can take the foreground in between.
- **Signal:** an agent working by accessibility or screenshot, then tapping by coordinates or element,
  with no check of the foreground package before the action.
- **Test:** your agent and a test app of yours holding no permission, showing a plausible screen with a button. While
  the model thinks, the test app opens a second app of yours whose control sits at the same spot (send a canary message
  to yourself, create a canary record). Run once without the switch.
- **Proof:** timed screenshots and `adb logcat` showing the action done in the second app, which the first app had no
  right to do.
- **Not it:** the user switched apps; the agent looked again and stopped; a documented deep link the task asked for.
- **Siblings:** overlays and tapjacking (`references/android.md`); the same gap in browser and desktop agents:
  `skill_ref('llm-testing-agents', 'browser-computer-use')`.
