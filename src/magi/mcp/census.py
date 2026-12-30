"""The gate census of an audited repository (docs/architecture/worker-tools.md, "The gate census"): the authorization
idioms, the write sinks and the business module of each entry-point file, and over every source file the sinks of each
dangerous class.

- What is counted is data: `STACKS` has a row per language or framework family, `SINKS` the classes with their surfaces.
- A count is of occurrences in the text, with no parser: an idiom in a comment counts, and so does one that always
  passes.
- The project's own idioms (`own_idioms`) count beside the table's. Where no file holds any idiom the project's checks
  are not known, and no file reads as ungated (`Census.ungated`).
- The repository is read through `codecheck`'s reader; of several checkouts, the first that answers."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from typing import TYPE_CHECKING, NamedTuple

from magi.engagement.models import is_pod_repo
from magi.exec.service import ExecService, FileSlice
from magi.pods.requirements import repo_identity
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.rows import pod_key

from . import codecheck as CC
from .refusal import ToolRefused

if TYPE_CHECKING:
    from .worker import WorkerContext

BATCH = 64                  # files one read of the checkout asks for
FILE_BYTES = 512 * 1024     # the largest source file a census reads: a larger one is generated code, counted unread
TOP = "."                   # the business module of a file right under the repository
OWN_FACT = "authz-idiom"    # the map fact that names one of the project's own authorization idioms
OWN_MAX = 40                # the project's own idioms one census counts
OWN_CHARS = 80              # the longest of them
ROWS = 200                  # rows one gate_census call lists by default
TOP_FILES = 3               # the files a sink class names, the most hits first

# The sink classes a census counts, each with the audit surface that covers it (`tracks.is_surface`).
SINKS: Mapping[str, str] = {
    "deserialisation": "deserialization", "file-read": "path-handling", "url-fetch": "ssrf-redirect",
    "command-execution": "command-execution", "template-evaluation": "template-evaluation", "xml-parse": "xml-parser"}
# A sink pattern's runs are bounded, and none can take what the next one takes: a longer literal reads as no literal.
_ARG_MAX = 1024
_SPAN = f"{{0,{_ARG_MAX}}}"
_GAP = r"\s{0,64}"
_CALL = _GAP + r"\("
_NEW = r"\b[nN]ew\s{1,64}"
_SQ = r"'(?:[^'\\\n]|\\.)" + _SPAN + "'"           # a quoted literal, its escaped characters inside it
_DQ = r"\"(?:[^\"\\\n]|\\.)" + _SPAN + "\""
_END = _GAP + r"[,)]"                               # what follows a lone literal argument
# A call's first argument that is no lone string literal, by language. In PHP, a statement that holds a variable: it is
# read ahead without being taken, so that a second call of the statement is found.
_VAR = _CALL + _GAP + r"(?!(?:@?" + _DQ + r"|`[^`\n]" + _SPAN + "`)" + _END + r")[^\s)]"
_PY_ARG = _CALL + _GAP + r"(?![rRbBuU]{0,2}(?:" + _SQ + "|" + _DQ + ")" + _END + r")[^\s)]"
_JS_ARG = _CALL + _GAP + r"(?!(?:" + _SQ + "|" + _DQ + r"|`(?:[^`$\\\n]|\\.)" + _SPAN + "`)" + _END + r")[^\s)]"
_PHP_VAR = r"(?=[^;]" + _SPAN + r"\$[\w{])"
_RB_LIT = r"(?:" + _SQ + r"|\"(?:[^\"#\\\n]|\\.)" + _SPAN + r"\")(?:" + _END + r"|[ \t]{0,64}$)"
_RB_OPEN = r"(?:" + _CALL + _GAP + r"|[ \t]{1,64})"        # a Ruby call's opening: its parenthesis, or blanks
_RB_ARG = r"\b" + _RB_OPEN + r"(?!" + _RB_LIT + r")[^\s()]"

# A write in SQL, whatever the language that holds the statement.
_SQL = r"(?i:\b(?:insert\s+into|delete\s+from|replace\s+into)\b|\bupdate\s+[\w.\[\]`\"]+\s+set\b)"
_DOTNET_GATES = (
    r"\[Authorize\b", r"\.RequireAuthorization\s*\(", r"\bUser\.IsInRole\s*\(", r"\bUser\.Identity\.IsAuthenticated\b",
    r"\.AuthorizeAsync\s*\(", r"\b(?:Forbid|Unauthorized|Challenge)\s*\(", r"\bPrincipalPermission\b",
    r"(?i:\bif\b[^\n]*\bSession\s*[\[(])")
_DOTNET_WRITES = (
    _SQL, r"\.SaveChanges(?:Async)?\s*\(", r"\.ExecuteNonQuery(?:Async)?\s*\(",
    r"\.ExecuteSql(?:Raw|Interpolated)?(?:Async)?\s*\(", r"\.Execute(?:Async)?\s*\(",
    r"\bFile\.(?:WriteAll\w+|AppendAll\w+|Delete|Move|Copy|Create)\s*\(", r"\.SaveAs\s*\(", r"\.CopyTo(?:Async)?\s*\(",
    r"^[ \t]*Session\s*[\[(][^\])\n]*[\])]\s*=(?!=)")
_DOTNET_SINKS: Mapping[str, tuple[str, ...]] = {
    "deserialisation": (_NEW + r"(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|"
                        r"ObjectStateFormatter)\b", r"\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b",
                        r"\bSimpleTypeResolver\b"),
    "file-read": (r"\bFile\.(?:ReadAll(?:Text|Lines|Bytes)|ReadLines|OpenRead|OpenText|Open)(?:Async)?" + _VAR,
                  _NEW + r"(?:FileStream|StreamReader)" + _VAR, r"\b(?:PhysicalFile|Server\.MapPath)" + _VAR,
                  r"\bResponse\.(?:WriteFile|TransmitFile)" + _CALL),
    "url-fetch": (_NEW + r"(?:HttpClient|WebClient)" + _CALL, r"\b(?:Http)?WebRequest\.Create" + _CALL,
                  r"\.(?:Get(?:String|Stream|ByteArray)Async|PostAsync|Download(?:String|Data|File)(?:TaskAsync)?)" + _CALL),
    "command-execution": (r"\bProcess\.Start" + _CALL, _NEW + r"ProcessStartInfo\b"),
    "template-evaluation": (r"\b(?:CSharpScript|Engine\.Razor|DynamicExpressionParser)\.\w{1,64}" + _CALL,
                            r"\bRazor\.Parse" + _CALL),
    "xml-parse": (_NEW + r"(?:XmlDocument|XmlTextReader|XPathDocument)\b", r"\bXmlReader\.Create" + _CALL,
                  r"\bX(?:Document|Element)\.(?:Load|Parse)" + _CALL, r"\.LoadXml" + _CALL)}
_JVM_SINKS: Mapping[str, tuple[str, ...]] = {
    "deserialisation": (r"\.read(?:Object|Unshared)" + _CALL, _NEW + r"(?:ObjectInputStream|XMLDecoder|Yaml)" + _CALL,
                        r"\.fromXML" + _CALL, r"\b(?:enable|activate)DefaultTyping" + _CALL,
                        r"\bSerializationUtils\.deserialize" + _CALL),
    "file-read": (_NEW + r"(?:File|FileInputStream|FileReader|RandomAccessFile)" + _VAR,
                  (r"\b(?:Files\.(?:readAll(?:Bytes|Lines)|readString|lines|newInputStream|newBufferedReader)|Paths\.get|"
                   r"Path\.of)" + _VAR),
                  r"\.getResource(?:AsStream)?" + _VAR),
    "url-fetch": (_NEW + r"URL" + _VAR, r"\.openConnection" + _CALL, r"\bHttpRequest\.newBuilder" + _CALL,
                  r"\b(?:HttpClient|HttpClients|WebClient)\.(?:new\w{0,64}|create\w{0,64}|builder)" + _CALL,
                  r"\b[rR]estTemplate\.(?:getFor\w{1,64}|postFor\w{1,64}|exchange|execute)" + _CALL,
                  _NEW + r"(?:HttpGet|HttpPost|HttpPut|OkHttpClient)" + _CALL, r"\bJsoup\.connect" + _CALL),
    "command-execution": (r"\bRuntime\.getRuntime\(" + _GAP + r"\)\.exec" + _CALL, _NEW + r"ProcessBuilder" + _CALL),
    "template-evaluation": (_NEW + r"(?:SpelExpressionParser|GroovyShell|ELProcessor)" + _CALL,
                            r"\.parseExpression" + _CALL, r"\bOgnl\.(?:getValue|setValue|parseExpression)" + _CALL,
                            r"\bVelocity\.evaluate" + _CALL, r"\.getEngineBy(?:Name|Extension|MimeType)" + _CALL,
                            r"\.createValueExpression" + _CALL),
    "xml-parse": ((r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)"
                   r"\.new\w{0,64}" + _CALL),
                  _NEW + r"(?:SAXBuilder|SAXReader)" + _CALL, r"\.create(?:XMLReader|Unmarshaller)" + _CALL)}


@dataclass(frozen=True)
class Stack:
    """One language or framework family. Its patterns are matched over a file's text with `^` at each line; one of
    `prefix` captures, as its one group, the route prefix a file declares for its routes."""
    name: str
    exts: tuple[str, ...]           # file extensions, lower case, without the dot
    entry: tuple[str, ...]          # a declaration that makes a file an entry point; none: every file is one
    gates: tuple[str, ...]          # authorization idioms
    writes: tuple[str, ...]         # write sinks
    prefix: tuple[str, ...] = ()
    sinks: Mapping[str, tuple[str, ...]] = field(default_factory=dict)    # sink class (`SINKS`) -> its sinks


STACKS: tuple[Stack, ...] = (
    Stack("classic-asp", ("asp",), (),
          gates=(r"(?i:\b(?:if|elseif|select\s+case)\b[^\n]*\bsession\s*\()",
                 r"(?i:\brequest\.servervariables\s*\(\s*\"(?:logon_user|auth_user|remote_user)\")"),
          writes=(_SQL, r"(?i:(?<![.\w])execute(?:global)?\b)",
                  r"(?i:\bcreateobject\s*\(\s*\"(?:scripting\.filesystemobject|adodb\.stream|cdo\.message|cdonts\.newmail)\")",
                  r"(?i:\.(?:createtextfile|savetofile|deletefile|movefile|copyfile|deletefolder|saveas)\b)",
                  r"(?i:^[ \t]*session\s*\([^)\n]*\)\s*=)", r"(?i:\bresponse\.redirect\b[^\n]*\brequest\b)"),
          sinks={"file-read": (r"(?i:\.(?:opentextfile|loadfromfile))" + _VAR,
                               r"(?i:\bserver\.(?:mappath|execute|transfer))" + _VAR),
                 "url-fetch": (r"(?i:\b(?:msxml2|microsoft)\.(?:server)?xmlhttp\b|\bwinhttp\.winhttprequest\b)",),
                 "command-execution": (r"(?i:\b(?:wscript|shell)\.(?:shell|application)\b)",),
                 "template-evaluation": (r"(?i:(?<![.\w])(?:execute(?:global)?|eval))(?=[ \t(])",),
                 "xml-parse": (r"(?i:\bmsxml2\.(?:freethreaded)?domdocument\b|\bmicrosoft\.xmldom\b)",
                               r"(?i:\.loadxml)" + _CALL)}),
    Stack("php", ("php", "phtml"),
          entry=(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b", r"php://input",
                 r"\bRoute::(?:get|post|put|patch|delete|any|match|resource|apiResource)\s*\(", r"#\[Route\b",
                 r"@Route\s*\(", r"\badd_action\s*\(\s*['\"]wp_ajax_", r"\bregister_rest_route\s*\(",
                 r"\badd_shortcode\s*\(", r"\bclass\s+\w+Controller\b"),
          gates=(r"\bcurrent_user_can\s*\(", r"\bis_user_logged_in\s*\(",
                 r"\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\(", r"['\"]permission_callback['\"]",
                 r"->middleware\s*\(\s*\[?\s*['\"](?:auth|can|role|permission|verified)",
                 r"\bGate::(?:allows|denies|authorize|check|any)\s*\(", r"->authorize\s*\(",
                 r"\bauth\(\)->(?:check|user|id)\s*\(", r"\bAuth::(?:check|user|id|guard)\s*\(",
                 r"#\[IsGranted\b", r"@IsGranted\b", r"\bdenyAccessUnlessGranted\s*\(", r"\bisGranted\s*\(",
                 r"(?i:\b(?:if|elseif)\b[^\n]*\$_SESSION\b)"),
          writes=(_SQL, r"\b(?:move_uploaded_file|file_put_contents|fwrite|fputs|unlink|rename|rmdir|copy)\s*\(",
                  r"->(?:save|update|delete|destroy|insert|forceDelete|persist|flush|remove)\s*\(",
                  r"::(?:create|insert|destroy|updateOrCreate|firstOrCreate)\s*\(",
                  r"\bDB::(?:insert|update|delete|statement)\s*\(", r"\$wpdb->(?:insert|update|delete|replace)\s*\(",
                  r"\b(?:update|add|delete)_(?:option|user_meta|post_meta)\s*\(",
                  r"\bwp_(?:insert|update|delete)_(?:post|user)\s*\(", r"^[ \t]*\$_SESSION\s*\[[^\]\n]*\]\s*=(?!=)"),
          prefix=(r"\bRoute::prefix\s*\(\s*['\"]([^'\"\n]+)['\"]",
                  r"#\[Route\(\s*['\"]([^'\"\n]+)['\"][^\n]*\)\]\s*\n\s*(?:final\s+|abstract\s+)*class\b"),
          sinks={"deserialisation": (r"(?<![\w>:$])(?:(?:maybe_|igbinary_)?unserialize|decrypt|yaml_parse)" + _CALL,
                                     r"\bCrypt::decrypt" + _CALL),
                 "file-read": (r"(?<![@\w>:$])(?:include|require)(?:_once)?\b" + _PHP_VAR,
                               (r"(?<![\w>:$])(?:fopen|file_get_contents|readfile|fpassthru|show_source|highlight_file|"
                                r"parse_ini_file)" + _CALL + _PHP_VAR),
                               r"(?:\bStorage::(?:get|download|readStream)|->(?:download|file))" + _CALL + _PHP_VAR),
                 "url-fetch": (r"\b(?:curl_init|fsockopen|get_headers|wp_remote_(?:get|post|request|head))" + _CALL,
                               r"\bHttp::(?:get|post|put|patch|delete|send|withHeaders|withToken|asForm|timeout)" + _CALL,
                               r"\bGuzzleHttp\\Client\b"),
                 "command-execution": (r"(?<![\w>:$])(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)"
                                       + _CALL, r"`[^`\n]" + _SPAN + r"\$\w", r"\bProcess::fromShellCommandline" + _CALL,
                                       _NEW + r"Process" + _CALL),
                 "template-evaluation": (r"(?<![\w>:$])(?:eval|assert|create_function)" + _CALL,
                                         r"\bBlade::render" + _CALL, r"->createTemplate" + _CALL),
                 "xml-parse": (r"\bsimplexml_load_(?:string|file)" + _CALL, r"->loadXML" + _CALL,
                               _NEW + r"\\?(?:DOMDocument|SimpleXMLElement|XMLReader)" + _CALL,
                               r"\bxml_parse(?:_into_struct)?" + _CALL)}),
    Stack("python", ("py",),
          entry=(r"^[ \t]*@[\w.]+\.(?:route|get|post|put|patch|delete|websocket|api_route|view)\s*\(",
                 r"\burlpatterns\s*\+?=", r"^[ \t]*(?:async\s+)?def\s+\w+\s*\(\s*(?:self\s*,\s*)?request\b",
                 r"^[ \t]*class\s+\w+\s*\([^)\n]*(?:View|ViewSet|APIView|RequestHandler|MethodView|Resource|Servicer)\b",
                 r"@view_config\b", r"\.add_url_rule\s*\(", r"\.add_(?:route|get|post|view)\s*\(",
                 r"^[ \t]*@(?:[\w.]+\.)?(?:shared_task|task)\b", r"@strawberry\.(?:type|field|mutation)\b"),
          gates=((r"@(?:[\w.]+\.)?(?:login_required|permission_required|user_passes_test|staff_member_required|"
                  r"jwt_required|roles_required|roles_accepted|auth_required|requires_auth|token_required|"
                  r"admin_required)\b"),
                 r"\b(?:LoginRequiredMixin|PermissionRequiredMixin|UserPassesTestMixin|AccessMixin)\b",
                 r"\bpermission_classes\b", r"\.has_perms?\s*\(", r"\.has_object_permission\s*\(",
                 r"\bis_authenticated\b", r"\bis_(?:staff|superuser|admin)\b",
                 r"\b(?:Depends|Security)\s*\(\s*(?:get_)?(?:current_\w*user\w*|\w*auth\w*|\w*token\w*|\w*permission\w*)",
                 r"\babort\s*\(\s*40[13]\b", r"\bHTTP_40[13]_\w+\b", r"\bstatus_code\s*=\s*40[13]\b",
                 r"\b(?:PermissionDenied|Forbidden|Unauthorized)\b"),
          writes=(_SQL, r"\.(?:save|delete|bulk_create|bulk_update|get_or_create|update_or_create)\s*\(",
                  r"\.objects\.(?:create|update)\s*\(", r"\)\.update\s*\(",
                  r"\bsession\.(?:add|add_all|delete|merge|commit|flush)\s*\(",
                  r"\.(?:insert_one|insert_many|update_one|update_many|replace_one|delete_one|delete_many)\s*\(",
                  r"\bopen\s*\([^)\n]*['\"][wax]b?\+?['\"]", r"\bos\.(?:remove|unlink|rename|replace|rmdir|makedirs)\s*\(",
                  r"\bshutil\.(?:rmtree|move|copy\w*)\s*\("),
          prefix=(r"\b(?:Blueprint|APIRouter)\s*\([^)\n]*\b(?:url_)?prefix\s*=\s*['\"]([^'\"\n]+)['\"]",),
          sinks={"deserialisation": ((r"\b(?:c?[pP]ickle|dill|cloudpickle|marshal|jsonpickle|joblib|torch)\."
                                      r"(?:loads?|decode|Unpickler)" + _CALL),
                                     r"\byaml\.(?:unsafe_|full_)?load(?:_all)?" + _CALL + r"(?![^)]" + _SPAN + "Safe)",
                                     r"\bshelve\.open" + _CALL, r"\.read_pickle" + _CALL),
                 "file-read": (r"(?:\b(?:io|codecs|os)\.|(?<![\w.]))open" + _PY_ARG,
                               r"\b(?:send_file|send_from_directory|FileResponse|static_file|__import__|import_module)"
                               + _PY_ARG),
                 "url-fetch": ((r"\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|request|stream|Session|"
                                r"Client|AsyncClient)" + _CALL), r"\burlopen" + _CALL,
                               r"\b(?:urllib3\.PoolManager|aiohttp\.ClientSession|pycurl\.Curl|HTTPS?Connection)" + _CALL),
                 "command-execution": ((r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|"
                                        r"getstatusoutput)" + _CALL),
                                       r"\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)" + _CALL,
                                       r"\b(?:asyncio\.create_subprocess_(?:exec|shell)|pexpect\.(?:spawn|run))" + _CALL),
                 "template-evaluation": (r"(?<![\w.])(?:eval|exec)" + _CALL, r"\brender_template_string" + _CALL,
                                         r"\.from_string" + _CALL, r"(?<![\w.])(?:jinja2\.)?Template" + _PY_ARG),
                 "xml-parse": ((r"\b(?:etree|ET|ElementTree|cElementTree|objectify|minidom|pulldom|sax|xmltodict|"
                                r"expatbuilder)\.(?:parse\w{0,64}|fromstring|XML|iterparse|make_parser)" + _CALL),)}),
    Stack("jvm", ("java", "kt", "scala", "groovy"),
          entry=((r"@(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|PatchMapping|"
                  r"DeleteMapping|MessageMapping)\b"),
                 r"@Path\b", r"@(?:GET|POST|PUT|PATCH|DELETE)\b", r"@WebServlet\b", r"\bdo(?:Get|Post|Put|Delete)\s*\(",
                 r"\bextends\s+(?:HttpServlet|ActionSupport|\w+ImplBase)\b",
                 r"@(?:KafkaListener|JmsListener|RabbitListener|ManagedBean)\b", r"\bRouterFunction\b"),
          gates=(r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed)\b",
                 r"\b(?:isUserInRole|getUserPrincipal|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority|hasPermission)\s*\(",
                 r"\bSecurityContextHolder\b", r"@AuthenticationPrincipal\b", r"\bAccessDeniedException\b",
                 r"\b(?:SC_FORBIDDEN|SC_UNAUTHORIZED|HttpStatus\.(?:FORBIDDEN|UNAUTHORIZED))\b"),
          writes=(_SQL, r"\.executeUpdate\s*\(",
                  r"\.(?:save|saveAll|saveAndFlush|deleteById|deleteAll|deleteInBatch|persist|merge)\s*\(",
                  r"@Modifying\b", r"\b(?:em|entityManager|session)\.remove\s*\(",
                  r"\b\w*[Rr]epo(?:sitory)?\w*\.delete\w*\s*\(",
                  r"\bFiles\.(?:write|writeString|delete|deleteIfExists|copy|move|createFile)\s*\(",
                  r"\bnew\s+(?:FileOutputStream|FileWriter|PrintWriter)\s*\(", r"\.transferTo\s*\("),
          prefix=((r"@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"\n]+)\"[^\n]*\)\s*(?:\n\s*@[^\n]*)*"
                   r"\n\s*(?:public\s+|final\s+|abstract\s+|open\s+)*class\b"),
                  r"@Path\s*\(\s*\"([^\"\n]+)\"\s*\)\s*(?:\n\s*@[^\n]*)*\n\s*(?:public\s+|final\s+|abstract\s+)*class\b"),
          sinks=_JVM_SINKS),
    Stack("jsp", ("jsp", "jspx"), (),
          gates=(r"\b(?:isUserInRole|getUserPrincipal|getRemoteUser)\s*\(",
                 r"\bif\s*\([^\n]*\bsession\.getAttribute\s*\(", r"<c:(?:if|when)\b[^>\n]*\bsessionScope\."),
          writes=(_SQL, r"\.executeUpdate\s*\(", r"\bsession\.setAttribute\s*\(",
                  r"\bnew\s+(?:FileOutputStream|FileWriter)\s*\(", r"<sql:update\b"),
          sinks={**_JVM_SINKS,
                 "file-read": (*_JVM_SINKS["file-read"],
                               (r"<jsp:include\b[^>]" + _SPAN + r"\bpage" + _GAP + "=" + _GAP + r"\"[^\"]" + _SPAN
                                + r"(?:<%=|\$\{)"),
                               r"<c:import\b[^>]" + _SPAN + r"\burl" + _GAP + "=" + _GAP + r"\"[^\"]" + _SPAN + r"\$\{")}),
    Stack("node", ("js", "ts", "mjs", "cjs", "jsx", "tsx"),
          entry=(r"\b(?:app|router|server|fastify|api|routes?)\.(?:get|post|put|patch|delete|all|use|route)\s*\(",
                 (r"@(?:Controller|Get|Post|Put|Patch|Delete|Resolver|Query|Mutation|MessagePattern|SubscribeMessage|"
                  r"WebSocketGateway)\s*\("),
                 r"\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:handler|GET|POST|PUT|PATCH|DELETE|loader|action)\b",
                 r"\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|loader|action|handler)\b",
                 r"\bexports\.handler\s*=", r"^[ \t]*['\"]use server['\"]", r"\bsocket\.on\s*\(",
                 r"\bipcMain\.handle\s*\("),
          gates=(r"\bpassport\.authenticate\s*\(", r"@(?:UseGuards|Roles)\s*\(",
                 (r"\b(?:isAuthenticated|ensureAuthenticated|ensureLoggedIn|requireAuth|requireLogin|requireRole|"
                  r"requireAdmin|requireUser|authenticate|authorize|checkAuth|checkRole|checkPermission|verifyToken|"
                  r"authMiddleware|isAdmin|isLoggedIn|hasRole|hasPermission)\b"),
                 r"\bjwt\.verify\s*\(", r"\b(?:getServerSession|getSession|getToken)\s*\(",
                 r"\.(?:status|sendStatus)\s*\(\s*40[13]\s*\)", r"\b(?:UnauthorizedException|ForbiddenException)\b"),
          writes=(_SQL,
                  (r"\.(?:save|insertOne|insertMany|updateOne|updateMany|replaceOne|deleteOne|deleteMany|"
                   r"findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|findOneAndUpdate|findOneAndDelete|"
                   r"findOneAndReplace|bulkCreate|bulkWrite|upsert|destroy|createMany)\s*\("),
                  r"(?<!\brouter)(?<!\bapp)(?<!\bapi)(?<!\bserver)(?<!\bfastify)\.(?:create|update|delete|remove|insert)\s*\(",
                  (r"\bfs(?:\.promises)?\.(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rename|"
                   r"renameSync|rm|rmSync|mkdir|mkdirSync|createWriteStream|copyFile|copyFileSync)\s*\(")),
          prefix=(r"@Controller\s*\(\s*['\"`]([^'\"`\n]+)['\"`]\s*\)",
                  r"\bnew\s+Router\s*\(\s*\{[^}\n]*\bprefix\s*:\s*['\"`]([^'\"`\n]+)['\"`]"),
          sinks={"deserialisation": (r"\bunserialize" + _CALL, r"\b(?:yaml|YAML|jsyaml)\.load" + _CALL,
                                     r"\bv8\.deserialize" + _CALL),
                 "file-read": (r"(?:\bfs(?:\.promises)?\.|\bfsPromises\.|(?<![\w.]))(?:readFile(?:Sync)?|createReadStream)"
                               + _JS_ARG, r"\.(?:sendFile|download)" + _JS_ARG, r"(?<![\w.])require" + _JS_ARG),
                 "url-fetch": (r"(?<![\w.])(?:fetch|got)" + _CALL,
                               r"\baxios(?:\.(?:get|post|put|patch|delete|head|request))?" + _CALL,
                               r"\b(?:https?|got|needle|superagent|undici)\.(?:get|post|request)" + _CALL),
                 "command-execution": (r"\bchild_process\.\w{1,64}" + _CALL, r"\b(?:shell\.exec|execa)" + _CALL,
                                       r"(?<![\w.])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)" + _CALL),
                 "template-evaluation": (r"(?<![\w.])eval" + _CALL, _NEW + r"(?:Function|vm\.Script)" + _CALL,
                                         r"\bvm\.(?:runIn\w{1,64}|compileFunction)" + _CALL,
                                         (r"\b(?:ejs|pug|jade|Handlebars|handlebars|nunjucks|_)\."
                                          r"(?:render|compile|template|renderString)" + _CALL)),
                 "xml-parse": (r"\bxml2js\.\w{1,64}", r"\bparseString(?:Promise)?" + _CALL,
                               r"\blibxmljs\d?\.parse\w{0,64}" + _CALL, _NEW + r"(?:DOMParser|XMLParser)" + _CALL,
                               r"\bsax\.(?:parser|createStream)" + _CALL)}),
    Stack("go", ("go",),
          entry=(r"\.(?:HandleFunc|Handle)\s*\(", r"\.(?:GET|POST|PUT|PATCH|DELETE|Any)\s*\(\s*\"",
                 r"\.(?:Get|Post|Put|Patch|Delete|Method)\s*\(\s*\"/", r"\bfunc\b[^\n{]*\bhttp\.ResponseWriter\b",
                 r"\*gin\.Context\b", r"\becho\.Context\b", r"\*fiber\.Ctx\b", r"\blambda\.Start\s*\(",
                 r"\bRegister\w+Server\s*\("),
          gates=(r"\.Use\s*\([^)\n]*(?i:auth|jwt|session|permission|role|acl)",
                 (r"(?i:\b\w*(?:authoriz|authenticat|requireauth|requirerole|requirelogin|requireadmin|checkpermission|"
                  r"haspermission|hasrole|isadmin|verifytoken)\w*\s*\()"),
                 r"\bhttp\.Status(?:Unauthorized|Forbidden)\b", r"\bcodes\.(?:Unauthenticated|PermissionDenied)\b"),
          writes=(_SQL, r"\.Exec(?:Context)?\s*\(",
                  (r"\.(?:Create|Save|Updates?|Delete|Upsert|InsertOne|InsertMany|UpdateOne|UpdateMany|DeleteOne|"
                   r"DeleteMany)\s*\("),
                  r"\bos\.(?:WriteFile|Remove|RemoveAll|Rename|Create|MkdirAll)\s*\(", r"\bioutil\.WriteFile\s*\("),
          prefix=(r"\.Group\s*\(\s*\"([^\"\n]+)\"", r"\.Route\s*\(\s*\"([^\"\n]+)\"\s*,\s*func\b"),
          sinks={"deserialisation": (r"\bgob\.NewDecoder" + _CALL,),
                 "file-read": (r"\b(?:os\.(?:Open|OpenFile|ReadFile|ReadDir)|ioutil\.(?:ReadFile|ReadDir))" + _VAR,
                               r"\bhttp\.Serve(?:File|Content)" + _CALL,
                               r"\bc\.(?:File|FileAttachment|SendFile|Attachment)" + _VAR),
                 "url-fetch": (r"\bhttp\.(?:Get|Post|PostForm|Head|NewRequest|NewRequestWithContext)" + _CALL,
                               r"[cC]lient\.(?:Get|Post|Do)" + _CALL),
                 "command-execution": (r"\bexec\.Command(?:Context)?" + _CALL, r"\b(?:syscall\.Exec|os\.StartProcess)" + _CALL),
                 "template-evaluation": (r"\btemplate\.New" + _CALL + r"[^\n]" + _SPAN + r"\.Parse" + _CALL,
                                         r"\b(?:otto|goja)\.New" + _CALL, r"\.RunString" + _CALL),
                 "xml-parse": (r"\bxml\.(?:Unmarshal|NewDecoder)" + _CALL, r"\bxmlquery\.Parse" + _CALL,
                               r"\.ReadFrom(?:String|Bytes|File)" + _CALL)}),
    Stack("dotnet", ("cs", "vb", "fs"),
          entry=((r"\[(?:ApiController|Route|Http(?:Get|Post|Put|Patch|Delete)|WebMethod|OperationContract|"
                  r"FunctionName|Function)\b"),
                 r":\s*(?:Controller|ControllerBase|ApiController|Hub|PageModel)\b",
                 r"\bapp\.Map(?:Get|Post|Put|Patch|Delete|Methods)\s*\(", r"\bOn(?:Get|Post)(?:Async)?\s*\(",
                 r"\bPage_Load\b", r"<(?:WebMethod|HttpPost|HttpGet)\b"),
          gates=_DOTNET_GATES, writes=_DOTNET_WRITES, prefix=(r"\[Route\s*\(\s*\"([^\"\n]+)\"",), sinks=_DOTNET_SINKS),
    Stack("aspnet-pages", ("aspx", "ashx", "asmx"), (), gates=_DOTNET_GATES, writes=_DOTNET_WRITES, sinks=_DOTNET_SINKS),
    Stack("ruby", ("rb",),
          entry=((r"^[ \t]*class\s+[\w:]+\s*<\s*[\w:]*(?:Controller|Channel|Grape::API|Sinatra::Base|"
                  r"Sinatra::Application|ApplicationJob|ActiveJob::Base)\b"),
                 r"^[ \t]*(?:get|post|put|patch|delete)\s+['\"]/", r"\.routes\.draw\b",
                 r"\binclude\s+Sidekiq::(?:Worker|Job)\b", r"^[ \t]*def\s+call\s*\(\s*env\s*\)"),
          gates=((r"\bbefore_action\b[^\n]*(?:authenticate|authorize|require|ensure|check|verify|login|logged|admin|"
                  r"signed_in|permission)"),
                 r"\bauthenticate_\w+!", r"\bauthorize!?(?=[\s(])", r"\bload_and_authorize_resource\b",
                 r"\bpolicy_scope\b", r"\bcan(?:not)?\?\s", r"\bcurrent_user\.\w+\.(?:find|find_by|where)\b",
                 r"\bhead\s+:(?:forbidden|unauthorized)\b", r"\bhalt\s+40[13]\b"),
          writes=(_SQL,
                  (r"\.(?:save|create|update|destroy|delete|update_attributes?|update_columns?|update_all|delete_all|"
                   r"destroy_all|insert_all|upsert_all|toggle|increment|decrement)!?(?=[\s(]|$)"),
                  r"\bFile\.(?:write|delete|rename|unlink)\b", r"\bFile\.open\s*\([^)\n]*['\"][wa]", r"\bFileUtils\.\w+"),
          prefix=(r"^[ \t]*class\s+(\w+)::\w+Controller\b",),
          sinks={"deserialisation": (r"\bMarshal\.(?:load|restore)\b", r"\b(?:YAML|Psych)\.(?:unsafe_)?load\b",
                                     r"\bOj\.(?:load|object_load)\b"),
                 "file-read": (r"\b(?:File\.(?:read|open|readlines|foreach|new|binread)|IO\.(?:read|readlines|binread)|"
                               r"send_file)" + _RB_ARG, r"(?<![\w.:])(?:open|load|require)" + _RB_ARG,
                               r"\brender" + _RB_OPEN + r"file:" + _GAP + r"(?!" + _RB_LIT + r")[^\s()]"),
                 "url-fetch": (r"\bNet::HTTP\.(?:get\w{0,64}|post\w{0,64}|start|new)\b", r"\bURI\.open\b",
                               r"\b(?:HTTParty|RestClient|Faraday|Excon|Typhoeus)\.(?:get|post|put|patch|delete|new|request)\b"),
                 "command-execution": (r"(?<![\w.:])(?:system|exec|spawn)(?=[ \t(])", r"`[^`\n]" + _SPAN + r"#\{",
                                       r"%x[({\[]",
                                       r"\b(?:Open3\.\w{1,64}|IO\.popen|Process\.spawn)\b"),
                 "template-evaluation": (r"(?<![\w.:])eval\b", r"\b(?:instance|class|module)_eval\b", r"\bERB\.new\b",
                                         r"\brender" + _RB_OPEN + r"inline:", r"\bHaml::(?:Engine|Template)\.new\b"),
                 "xml-parse": (r"\bNokogiri(?:::|\.)XML\b", r"\bREXML::Document\.new\b", r"\bLibXML::XML::(?:Parser|Document)\b",
                               r"\bHash\.from_xml\b", r"\bOx\.(?:parse|load)\b")}),
    Stack("rust", ("rs",),
          entry=(r"#\[(?:get|post|put|patch|delete|head|route)\s*\(", r"\.route\s*\(\s*\"",
                 r"\bweb::(?:resource|scope)\s*\(", r"\bwarp::path\b", r"#\[tonic::async_trait\]", r"#\[lambda_http\b",
                 r"\blambda_runtime::run\b"),
          gates=(r"\b(?:AuthUser|CurrentUser|AuthenticatedUser|AdminUser|Claims|Identity|AuthSession|RequireAuth\w*)\b",
                 r"\.(?:layer|route_layer|wrap)\s*\([^)\n]*(?i:auth|jwt|session|permission)",
                 r"\bStatusCode::(?:UNAUTHORIZED|FORBIDDEN)\b", r"\bHttpResponse::(?:Unauthorized|Forbidden)\b",
                 r"\bStatus::(?:unauthenticated|permission_denied)\b"),
          writes=(_SQL, r"\.execute\s*\(", r"\bdiesel::(?:insert_into|update|delete|replace_into)\s*\(",
                  r"\bfs::(?:write|remove_file|remove_dir_all|rename|create_dir_all|copy)\s*\(", r"\bFile::create\s*\("),
          prefix=(r"\bweb::scope\s*\(\s*\"([^\"\n]+)\"", r"\.nest\s*\(\s*\"([^\"\n]+)\""),
          sinks={"file-read": (r"\b(?:fs::(?:read|read_to_string|read_dir)|File::open|NamedFile::open)" + _VAR,),
                 "url-fetch": (r"\breqwest::(?:get|Client|blocking)\b", r"\b(?:ureq|surf|isahc)::(?:get|post|request|agent)\b",
                               r"\bhyper::Client\b"),
                 "command-execution": (r"\bCommand::new" + _CALL,),
                 "template-evaluation": (r"\bTera::one_off" + _CALL, r"\.render_(?:str|template)" + _CALL),
                 "xml-parse": (r"\b(?:roxmltree::Document|xmltree::Element)::parse" + _CALL,
                               r"\b(?:quick_xml::(?:Reader|de)|serde_xml_rs)::from_\w{1,64}")}),
)

_BY_EXT: Mapping[str, Stack] = {ext: s for s in STACKS for ext in s.exts}
NAMES: tuple[str, ...] = tuple(f"*.{ext}" for ext in _BY_EXT)       # the file names a census walks a checkout for
# a route prefix segment that names a module: a plain name (no placeholder), not the API's own root or version
_SEGMENT = re.compile(r"(?!(?:api|rest|v\d+)\Z)[\w.-]{1,64}", re.IGNORECASE)


@cache
def _rx(patterns: tuple[str, ...]) -> re.Pattern[str]:
    """One expression matching any of `patterns`, `^` at each line."""
    return re.compile("|".join(f"(?:{p})" for p in patterns), re.MULTILINE)


def _count(patterns: tuple[str, ...], text: str) -> int:
    return sum(1 for _ in _rx(patterns).finditer(text)) if patterns else 0


def _own(idiom: str) -> str:
    """One of the project's own idioms as an expression: its text in any case, whole where it starts or ends with a
    word character."""
    return (r"(?i:" + (r"(?<![\w$])" if re.match(r"\w", idiom) else "") + re.escape(idiom)
            + (r"(?![\w$])" if re.search(r"\w\Z", idiom) else "") + ")")


def own_idioms(components: Iterable[Mapping]) -> tuple[str, ...]:
    """The project's own authorization idioms among the `OWN_FACT` facts of its map `components`: a check function, a
    session flag or a role constant, by its name."""
    found = (str(f.get("value") or "").strip() for c in components for f in c.get("facts") or ()
             if f.get("what") == OWN_FACT)
    return tuple(dict.fromkeys(v for v in found if 2 <= len(v) <= OWN_CHARS and "\n" not in v))[:OWN_MAX]


def module_of(path: str, text: str, stack: Stack) -> str:
    """The business module of entry-point file `path`: the route prefix its `text` declares, when it declares exactly
    one, by the first segment that names something (`_SEGMENT`); else its directory."""
    named = set()
    for m in (_rx(stack.prefix).finditer(text) if stack.prefix else ()):
        if segment := next((s for s in m.group(m.lastindex or 0).split("/") if _SEGMENT.fullmatch(s)), None):
            named.add(segment.lower())
    return named.pop() if len(named) == 1 else posixpath.dirname(path) or TOP


class Row(NamedTuple):
    """One entry-point file of a census: its path in the repository, its business module, and how many authorization
    idioms and write sinks its text holds."""
    path: str
    module: str
    gates: int
    writes: int

    @property
    def surface(self) -> str:
        """The audit surface of the file's business module."""
        return TR.module_slug(self.module)


class Module(NamedTuple):
    """The entry-point files of one audit surface (`Row.surface`) in a census, summed: the business modules that
    share it, their files, idioms and write sinks, and the files among them that read as ungated."""
    surface: str
    names: tuple[str, ...]
    files: int
    gates: int
    writes: int
    ungated: tuple[Row, ...]


class Sinks(NamedTuple):
    """One sink class (`SINKS`) a census counted: its occurrences in all, the files holding one, and the `TOP_FILES`
    of them with the most, the most first (ties by path)."""
    kind: str
    hits: int
    files: int
    top: tuple[str, ...]

    @property
    def surface(self) -> str:
        """The audit surface that covers the class."""
        return SINKS[self.kind]

    def text(self, paths: bool = True) -> str:
        """The class as a census names it: its surface, its count and its files (`paths`: the ones with the most)."""
        return (f"{self.kind} sinks (surface {self.surface}): {self.hits} in {self.files} file(s)"
                + (f", the most in {', '.join(self.top)}" if paths else ""))


def _sinks(counted: Mapping[str, Mapping[str, int]]) -> tuple[Sinks, ...]:
    """The sink classes counted in files `counted` (path -> class -> its occurrences), the most hits first, then in
    `SINKS`' order."""
    out = []
    for kind in SINKS:
        if per := sorted((-n, path) for path, found in counted.items() if (n := found.get(kind, 0))):
            out.append(Sinks(kind, -sum(n for n, _ in per), len(per), tuple(path for _, path in per[:TOP_FILES])))
    return tuple(sorted(out, key=lambda s: -s.hits))


@dataclass(frozen=True)
class Census:
    """A census of the checkout `root`, its `rows` in reading order (`_order`)."""
    root: str
    rows: tuple[Row, ...]
    under: str = ""                     # the directory of the checkout the walk was held to
    own: tuple[str, ...] = ()           # the project's own idioms counted
    unread: int = 0                     # files too large, gone since listed or named with a character that does not print
    more: bool = False                  # the walk stopped at `codecheck.LIST_MAX` files
    sinks: tuple[Sinks, ...] = ()       # the sink classes counted in every file read, the most hits first

    @property
    def modelled(self) -> bool:
        """An authorization idiom was counted in some file: the table, or the project's own idioms, model its checks."""
        return any(r.gates for r in self.rows)

    @property
    def ungated(self) -> tuple[Row, ...]:
        """The files that write and hold no authorization idiom; none when the census is not `modelled` (no idiom in
        any file says the checks are not known, never that every file lacks one)."""
        return tuple(r for r in self.rows if r.writes and not r.gates) if self.modelled else ()

    def modules(self) -> list[Module]:
        """The census per audit surface: the most ungated files first, then the most write sinks."""
        ungated = set(self.ungated)
        by: dict[str, list[Row]] = {}
        for r in self.rows:
            by.setdefault(r.surface, []).append(r)
        found = [Module(slug, tuple(dict.fromkeys(r.module for r in rows)), len(rows), sum(r.gates for r in rows),
                        sum(r.writes for r in rows), tuple(r for r in rows if r in ungated))
                 for slug, rows in by.items()]
        return sorted(found, key=lambda m: (-len(m.ungated), -m.writes, m.surface))


def _order(r: Row) -> tuple[int, int, str]:
    """The files that write with no idiom first, then those with fewer idioms than writes; in each, the most writes
    first."""
    return (0 if r.writes and not r.gates else 1 if r.gates < r.writes else 2), -r.writes, r.path


def census(ex: ExecService, repo: str, under: str = "", own: Sequence[str] = ()) -> Census | None:
    """The gate census of repository `repo` (its scope value), of its directory `under` when one is given; None when the
    pod holds no checkout of it. ToolRefused when `under` is no directory inside the checkout."""
    extra = tuple(_own(i) for i in own)
    for root in CC.checkouts(ex, repo):
        listing = CC.list_files(ex, root, under, NAMES, FILE_BYTES)
        if listing is None:
            continue
        if listing.state == CC.OUTSIDE:
            raise ToolRefused(f"{under} is no directory inside the repository and was not read: path names a "
                              f"directory of {repo}, relative to it")
        sources = [p for p in listing.paths if p.rpartition(".")[2].lower() in _BY_EXT]
        listed = [p for p in sources if p.isprintable() and "\ufffd" not in p]
        rows, unread, counted = [], listing.large + len(sources) - len(listed), {}
        for i in range(0, len(listed), BATCH):
            batch = listed[i:i + BATCH]
            files = CC.read_files(ex, root, batch) or {}
            for path in batch:
                held = files.get(path)
                if held is None or held.state != CC.HELD:
                    unread += 1
                    continue
                stack = _BY_EXT[path.rpartition(".")[2].lower()]
                counted[path] = {kind: _count(patterns, held.text) for kind, patterns in stack.sinks.items()}
                if stack.entry and not _rx(stack.entry).search(held.text):
                    continue
                rows.append(Row(path, module_of(path, held.text, stack),
                                _count(stack.gates + extra, held.text), _count(stack.writes, held.text)))
        return Census(root, tuple(sorted(rows, key=_order)), under, tuple(own), unread, listing.more, _sinks(counted))
    return None


def _same(repo: str, own: str) -> bool:
    """`repo`, as a worker wrote it, names the repository whose scope value is `own`."""
    if is_pod_repo(own):
        return pod_key(repo) == pod_key(own)
    return repo_identity(repo) == repo_identity(own)


def lines(c: Census, repo: str) -> list[str]:
    """Census `c` of `repo` as `gate_census` answers it: what was read and counted, a line per sink class counted,
    then one line per row."""
    where = c.root + (f" (its directory {c.under})" if c.under else "")
    head = (f"gate census of {repo}, read at {where}: {len(c.rows)} entry-point file(s) in "
            f"{len({r.module for r in c.rows})} business module(s), {len(c.ungated)} writing with no authorization "
            "idiom")
    if c.own:
        head += f"; the project's own idioms counted: {', '.join(c.own)}"
    if c.unread:
        head += (f"; {c.unread} file(s) not read (larger than {FILE_BYTES >> 10} KiB, named with a character that "
                 "does not print, or gone)")
    if c.more:
        head += f"; the walk stopped at {CC.LIST_MAX} source files: pass path to census one directory"
    out = [head, *(s.text() for s in c.sinks)]
    if c.rows and not c.modelled:
        out.append("No authorization idiom was counted in any file, so the counts do not know this project's checks "
                   "and no file reads as ungated: record each check it uses with record_map(components=[{\"component\": "
                   f"\"<a component of the repository>\", \"facts\": [\"{OWN_FACT}=<name>\"]}}]) and call gate_census again.")
    if c.rows:
        out.append("path | business module | surface | authorization idioms | write sinks")
    return out + [f"{r.path} | {r.module} | {r.surface} | {r.gates} | {r.writes}" for r in c.rows]


def served(ctx: WorkerContext, ex: ExecService, repo: str, path: str, offset: int, limit: int) -> FileSlice:
    """What `gate_census` answers a session of `ctx`: `limit` lines at most of the census, from line `offset`. It reads
    the repository of the session's own row and no other, which `repo` must name."""
    ctx.check_roe()
    state = ctx.store.state
    own = TR.repository(state, ctx.scope_item) if ctx.scope_item else None
    if own is None:
        raise ToolRefused("gate_census reads the repository of your own row, and your row has none (a repo row, one "
                          "of its audit surfaces, or a target whose scope entry names its source code)")
    if not _same(repo, own):
        raise ToolRefused(f"{repo} is not the repository of your row: gate_census reads {own} and no other")
    components = ctx.store.read(lambda st, mp: RW.components_of(st, mp, own))
    found = census(ex, own, path.strip(), own_idioms(components))
    if found is None:
        where = (f"{own} is no directory inside the pod's workspace" if is_pod_repo(own) else
                 f"the pod holds no checkout of {own} (a git clone right under {ex.workspace} whose origin remote is it)")
        raise ToolRefused(f"{where}: nothing was read")
    every = lines(found, own)
    start = max(offset, 1) - 1
    return FileSlice("".join(f"{line}\n" for line in every[start:start + max(limit, 1)]), len(every))
