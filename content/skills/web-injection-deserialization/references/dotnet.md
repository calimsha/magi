# Insecure Deserialization — .NET

Signature: `BinaryFormatter` → `00 01 00 00 00 FF FF FF FF 01` / base64 `AAEAAAD`; ViewState → `FF 01`
/ base64 `/w`; stack traces naming `BinaryFormatter`, `LosFormatter`, `NetDataContractSerializer`,
`DataContractSerializer`, or a `JsonConvert.DeserializeObject<T>()` with `TypeNameHandling` set.

## ysoserial.net / ysonet — formatter + gadget pairing

The formatter (`-f`) and gadget (`-g`) must be **paired correctly**: a gadget only fires under the formatter(s) it was built for:

| Formatter | Typical gadget | Output |
|---|---|---|
| `BinaryFormatter` / `LosFormatter` | `PSObject`, `TypeConfuseDelegate` | binary/base64 |
| `NetDataContractSerializer` | `TypeConfuseDelegate` | XML |
| `Json.Net` (Newtonsoft, `TypeNameHandling`) | `ObjectDataProvider` | JSON (`$type` field) |
| `XmlSerializer` | `ObjectDataProvider` (XAML) | XML |
| `DataContractSerializer` | `ObjectDataProvider` (needs user-controlled type) | XML |

```powershell
ysoserial.exe -f BinaryFormatter -g PSObject -o base64 -c "calc" -t
ysoserial.exe -f Json.Net -g ObjectDataProvider -o raw -c "whoami" -t
ysoserial.exe -f XmlSerializer -g ObjectDataProvider -c "calc" -t
```
Key gadgets: **`ObjectDataProvider`** (calls an arbitrary method via `MethodName`/`MethodParameters` —
e.g. `Process.Start`), **`TypeConfuseDelegate`** (delegate-type confusion under BinaryFormatter),
**`AssemblyInstaller`**/**`ExpandedWrapper`** (load an assembly via `Assembly.Load`). Detection: search
source for `JsonConvert.DeserializeObject<T>(..., new JsonSerializerSettings{TypeNameHandling=...})`,
`new DataContractSerializer(typeof(...))`, `BinaryFormatter.Deserialize`, `LosFormatter` /
`ObjectStateFormatter` (ViewState).

## ViewState forgery

**With the keys** — if the app's `validationKey`/`decryptionKey` are known or derivable (leaked in a
stack trace, a default/sample `machineKey` left in `web.config`, or recovered via the ASP.NET
`machineKey` padding-oracle class), forge a live, correctly-MAC'd ViewState for **unauthenticated**
RCE:
```powershell
ysoserial.exe -p ViewState -g TypeConfuseDelegate -c "whoami" `
  --validationalg="SHA1" --validationkey="VALIDATION_KEY_HEX" `
  --decryptionalg="AES" --decryptionkey="DECRYPTION_KEY_HEX" `
  --apppath="/" --path="/default.aspx" --isdebug=false
```
Send the output as the `__VIEWSTATE` form field. **Recover / confirm the machineKey** with **Blacklist3r** (`AspDotNetWrapper`), which checks a captured `__VIEWSTATE` against known/leaked and derivable `machineKey`s.

**Without the keys** — an unsigned/misconfigured ViewState (`EnableViewStateMac=false`, or a stack trace confirming no MAC check) can be base64-decoded, inspected and forged directly. Confirming `EnableViewStateMac=false` is itself the finding.

## Gadget inventory, formatter status and enumeration

Run `ysoserial.exe --fullhelp` ([ysoserial.net](https://github.com/pwntester/ysoserial.net)) on the build you have: it prints every gadget with its supported formatters, labels (bridge/derived, `OnDeserialized`, `SecondOrderDeserialization`) and extra options. Gadgets by name:

| Gadget | Notes |
|---|---|
| `ActivitySurrogateDisableTypeCheck` | disables the .NET 4.8+ type-protection for `ActivitySurrogateSelector` — **no command runs**; a first-stage used before an `ActivitySurrogateSelector` payload in the same or a following request when 4.8+ blocks it |
| `ActivitySurrogateSelector` / `...FromFile` | runs a compiled exploit class constructor (the `command` parameter is ignored; `FromFile` takes a `.cs` path). Needs a compile at generation time, so prefer a canary class (DNS/HTTP callback, or writing a marker) |
| `DataSet`, `DataSetOldBehaviour`, `DataSetTypeSpoof` | `DataSet` marshals as XML internally; the old-behaviour variants work under `LosFormatter`/`BinaryFormatter` with `--spoofedAssembly` to spoof types; useful against `SerializationBinder` allow-lists |
| `TextFormattingRunProperties` | WPF/PowerShell-editor assembly gadget for `BinaryFormatter`/`LosFormatter`/`NetDataContractSerializer`/`SoapFormatter`; availability depends on assemblies present |
| `ClaimsIdentity`/`ClaimsPrincipal`/`GenericPrincipal`/`WindowsIdentity` | "bridge" gadgets: second-order deserialization of embedded serialized claims; labels show which formatter the bridge needs |
| `ObjectDataProvider`, `PSObject`, `TypeConfuseDelegate` | the core three in the table above |
| `BaseActivationFactory` | Json.NET on .NET 5/6/7 with WPF available: remote native DLL load |
| Plugins (`-p`) | `ViewState`, `Resx`, `ActivatorUrl`, `SessionSecurityTokenHandler`, `MachineKeySessionSecurityTokenHandler`, `DotNetNuke`, `SharePoint`, `GetterCallGadgets`, `NetNonRceGadgets`, `Altserialization`, `TransactionManagerReenlist`, `ApplicationTrust`, `Clipboard`: wrapper payloads for specific sinks |

Output options: `--minify` shrinks the payload for field length limits, `--ust` uses simple type names across assembly versions, `-o base64|raw|hex|...` per sink.

**Formatter status (decides what is worth testing):** `BinaryFormatter` is obsolete since .NET 5, is disabled by default in ASP.NET Core projects from .NET 8 (gated by `EnableUnsafeBinaryFormatterSerialization`), and **.NET 9 removed the implementation (calls throw)** — so a BinaryFormatter sink means .NET Framework or an older/compat-switch .NET. `NetDataContractSerializer`, `SoapFormatter`, `LosFormatter`, `ObjectStateFormatter` and `JavaScriptSerializer` with `SimpleTypeResolver` are similarly unsafe on untrusted input. Json.NET is unsafe only when `TypeNameHandling` is not `None` (and `SerializationBinder`/allow-list is absent); `DataContractSerializer`/`XmlSerializer` only when the **type is attacker-chosen** (`KnownTypes`, `Type.GetType(userInput)`).

**Type-allow-list (SerializationBinder) bypass checks**: a binder that matches by *namespace prefix* or assembly name can be spoofed by `--spoofedAssembly` and `DataSetTypeSpoof`; test an allowed type first (control), then the spoofed gadget; record the binder code when source is available.

**ViewState on modern ASP.NET**: `--generator` (`__VIEWSTATEGENERATOR`), the app path, `--viewstateuserkey` and legacy vs. 4.5+ mode must match; machine keys are frequently disclosed publicly or reused from samples, so check them against Blacklist3r before concluding "MAC present = safe". Record a confirmed key as a credential-class secret.

**Proof**: use a DNS/HTTP canary gadget or `ActivitySurrogateSelector` with a marker-writing class in a lab replica; arbitrary commands are gated.
