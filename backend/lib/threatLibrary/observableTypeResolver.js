/**
 * Central observable-type resolver for Threat Library candidates.
 *
 * A string that merely looks domain-like or URL-like is not a network IOC.
 * Every syntactic guess ("has dots", "has a slash") passes through this module
 * before it can become a reviewable candidate:
 *
 *   raw occurrence → syntactic guess → context-aware type resolver
 *                  → canonical value validator → evidence / promotion gate
 *
 * The resolver separates NETWORK OBSERVABLES (hostname, absolute URL) from
 * TECHNICAL ARTIFACTS (mutex / single-instance names, class / namespace /
 * method identifiers, configuration keys, registry paths, relative paths and
 * routes, command syntax, filenames). Decisions come from three inputs only:
 *
 *   1. canonical syntax      — hostname-compatible labels, absolute URL shape
 *   2. source semantics      — the type label / heading / clause the value sits in
 *   3. provenance            — table row, indicator list row, code block, zone
 *
 * There is deliberately no allowlist of known-good domains, no vendor logic
 * and no per-report rule. Public-suffix knowledge is a *signal* about syntax
 * ("looks like DNS"), never the sole rule: internal hostnames with unusual
 * suffixes still promote when the source asserts network semantics.
 *
 * Label / clause hints are multilingual optimisations (EN / TR / DE / ES / RU /
 * ZH); structure (typed table rows, indicator lists) works for any language.
 */

import { parseEmailObservable } from '../emailObservable.js';
import { parse as parseDomainSuffix } from 'tldts';
import { refangObservable } from './defang.js';
import { isValidIpAddress } from '../publicIp.js';

/**
 * Bump when typing / promotion semantics change (feeds the candidate contract).
 * v3: a last label that is not a delegated DNS suffix (`Minting.chm`,
 * `payload.hta`, `query.iqy`) is a WEAK suffix: without network semantics or
 * an explicit indicator row the token is a file / identifier artifact, never a
 * domain by shape alone. Suffix knowledge stays a signal, not a gate: an
 * internal name the source asserts (`update.corp.lan` "resolves through the
 * internal DNS", a curated indicator row) is still a domain.
 * v4: a publisher elision ("…", "[...]", "(…)") makes a URL invalid
 * (`elided_value`); typographic quotes / guillemets are trailing punctuation.
 * v5: an explicit indicator row is also a focused row-shaped line in a curated
 * zone (`indicatorRow`), not only a list / table row form.
 * v6: common config file suffixes (`conf`, alongside existing `cfg` / `ini`)
 * are filename shapes, never DNS TLDs — even on a curated indicator row.
 * v7: an RFC 8552 underscored label (`_msdcs`, `_dmarc`) under a delegated
 * suffix is a DNS service label, not a code-identifier underscore.
 * v8: a heading-inherited network type label ("Domains and IPs") must not
 * promote a non-delegated file-extension token (`Node.js`) to a domain;
 * typed Domain *table* cells remain authoritative for unusual suffixes.
 * v9: the explicit-indicator-row promotion of a weak / undelegated suffix
 * requires the row to lead with the value or a label ("C2: x.lol", "- x.lol");
 * a prose-led short line in a curated zone ("CPU count via <sysctl key>") keeps
 * the syntax reading. Strong / delegated suffixes are unchanged.
 * v10 (nine-report audit): `host.example:443` (port glued to a delegated DNS
 * name) is an endpoint, never a `key: value` config assignment; a URL with an
 * unfilled template placeholder (`/{campaignId}`, `%7Bid%7D`) is rejected as
 * `template_placeholder`; `.md` joins the file-extension collisions
 * (README.md, MEMORY.md) that stay context-decided.
 * v11 (ten-report audit): a dotted name inside a URN (`urn:ms-drs:<host>`) is
 * an identifier; product styling `Socket.IO` (capitalised word + all-caps
 * suffix) is a code / product shape.
 * v12 (twelve-report audit): managed-runtime standard-library namespaces
 * (`javax.*`, `jakarta.*`, `java.<std>.*`, `System.<BCL>.*`) are code
 * identifiers even when the last label is a real TLD (`javax.tools`).
 * v13 (31-report audit): a call glued to the token with an empty / identifier
 * argument (`reg.run(None)`) is code whatever the suffix; a scheme-less URL
 * whose host carries a port (`host.example:8080/path`) is a URL that keeps
 * its port.
 * v14 (22-report audit): a scheme-less URL host may end in any delegated (PSL)
 * TLD that is not a file extension / code word (`files.host.moe/x.dll`);
 * unexpanded `$NAME$` / `%NAME%` / `<name>` / `[Name]` placeholders make a URL
 * a template; URL boundaries are parenthesis-balanced, a "(?…)" / "(#…)"
 * optional-part annotation and an escaped closing quote are not URL text.
 * v15 (30-report audit): a dotted token that is a regular-expression
 * alternation branch (`|currentversion.run|`) is a regex fragment, not a
 * host, unless its suffix is DNS-strong.
 * v18 (20-report audit 33356–33375): a host:port endpoint followed by another
 * value of a multi-value cell (`h[.]onion:443 198.51.100.7:21668`) is still an
 * endpoint — the port boundary no longer rejects whitespace before a digit.
 * v20 (19-report audit): a file-extension path segment (`/letgovip.zip`) is
 * not the domain a "domains" lead-in announced. `.zip` is a gTLD, so that
 * lead-in used to promote the archive basename.
 * v21 (52-report audit): a redacted path segment (`/api/settings/XXXXX`)
 * makes a URL a template, not an observable.
 * v22 (29-report audit 35575–35605): a bracketed redaction marker in a URL
 * (`?client=[redacted]`) ends the URL like an `<id>` placeholder, so the
 * table value and its prose mention share one identity.
 * v23 (70-report audit 35700–35769): a masked IPv4 address ("1.226.82.xxx")
 * is never a host under the .xxx TLD; a search-query field before a grouped
 * condition ("host.services: (port=22 AND …)") is a field name.
 * v26 (review queue 35800–35819): one bare fanged name over .rs with no network
 * wording ("Loader (build.rs)" beside a digest) is a Rust source file.
 * v27 (unseen first-pass MarkiRAT): a bare two-label file/gTLD collision
 * (`YEMPlayer.zip`, `Pis2rayVPN.zip`) stays a technical artifact when a C2 /
 * Domains lead-in only inherited `declaredType=domain`. Defanged hosts
 * (`evil[.]zip`), typed Domain *table* cells, and multi-label hosts
 * (`cdn.files.zip`) keep the domain reading — `.zip` remains a valid TLD.
 * v28 (import audit 35880–35889, Group-IB 35887): a dotted token led by a
 * directory-tree glyph (`│ ├── Makefile.pre.in`, `|-- configure.ac`) is a
 * listing entry (file / directory name), not a host under the .in / .ac ccTLD,
 * unless the publisher defanged it or stated a network relation.
 * v29 (import audit 35890–35901 P1): an angle-bracket placeholder may carry a
 * colon ("<linkid:8>", "%3Clinkid:8%3E"). It is still a template, not a URL.
 * v32 (review queue 36054-36124): a machine-name row ("Hostname | kali[.]kali")
 * whose last label is no delegated or private-use DNS suffix is the actor
 * workstation's name, not a host.
 * v34 (review batch 36313-36360): a table value the publisher defanged keeps
 * its host reading when its delegated TLD is also a file extension
 * ("qurl[.]sh"); a URL ends at the ")" of a shell group followed by an
 * operator; "the plain string evil.example" is a host, not an artifact.
 * v35 (review batch 36361-36391): a macOS application bundle is a file: a fanged
 * "Name.app" spelled with a capital in the name ("System Services.app"), or any
 * "x.app/Contents/…" path. A lower-case, defanged, declared or network-related
 * .app name stays a host. A package registry followed by a package release
 * ("crates.io: flate2 1.1.11") is a package reference.
 */
export const OBSERVABLE_TYPE_RESOLVER_VERSION = 'tl-type-resolver-v35';

/**
 * Private-use DNS suffixes an organization's resolver serves (ICANN's reserved
 * `.internal`, RFC 8375 `home.arpa`, the de-facto `.lan` / `.corp` / `.intranet`
 * …): a "Hostname | update.corp.internal" row names a DNS host, never only a
 * workstation.
 */
const PRIVATE_USE_DNS_SUFFIXES = new Set(['internal', 'intranet', 'lan', 'corp', 'home', 'private', 'localdomain', 'localnet', 'priv']);

/** A machine-name type label ("Hostname", "Host name", "Computer Name", "NetBIOS name"). */
const MACHINE_NAME_LABEL_RE =
  /^(?:host\s*-?\s*names?|computer\s*-?\s*names?|machine\s*-?\s*names?|device\s*-?\s*names?|workstation(?:\s*names?)?|netbios(?:\s*names?)?)\s*[:：]?$/i;
/** A machine-name row label right before the value ("Hostname |", "Computer name:"). */
const MACHINE_NAME_LABEL_BEFORE_RE =
  /(?:^|[\s|¶])(?:host\s*-?\s*name|computer\s*-?\s*name|machine\s*-?\s*name|device\s*-?\s*name|workstation(?:\s*name)?|netbios(?:\s*name)?)\s*[:|=]?\s*$/i;

const TITLE_CASE_TLD_HOST_RE = /^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[A-Z][a-z]{1,23}$/;
const TITLE_CASE_TLD_HOST_GLOBAL_RE = /(?<![\w.-])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[A-Z][a-z]{1,23}(?![\w-])/g;
const DOMAIN_NOUN_RE = /\b(?:domains?|hostnames?)\b/i;

/** Dot-defang spellings a publisher writes around a hostname label separator. */
const DEFANG_MARKER_RE = /\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/i;

export const RESOLVED_TYPES = Object.freeze({
  DOMAIN: 'domain',
  URL: 'url',
  TECHNICAL_ARTIFACT: 'technical_artifact',
  CODE_IDENTIFIER: 'code_identifier',
  FILE_ARTIFACT: 'file_artifact',
  RELATIVE_PATH: 'relative_path',
  FILE_PATH: 'file_path'
});

/** Resolved types that are never network IOCs (kept as report context only). */
export const NON_NETWORK_RESOLVED_TYPES = Object.freeze(
  new Set([
    RESOLVED_TYPES.TECHNICAL_ARTIFACT,
    RESOLVED_TYPES.CODE_IDENTIFIER,
    RESOLVED_TYPES.FILE_ARTIFACT,
    RESOLVED_TYPES.RELATIVE_PATH,
    RESOLVED_TYPES.FILE_PATH
  ])
);

/** Candidate types that can be reviewed / matched / created as IOC records. */
export const NETWORK_IOC_TYPES = Object.freeze(new Set(['ip', 'ipv6', 'cidr', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email']));

/**
 * @param {string} type
 */
export function isNonNetworkResolvedType(type) {
  return NON_NETWORK_RESOLVED_TYPES.has(String(type || ''));
}

// ---------------------------------------------------------------------------
// Label semantics (type cells, headings, inline labels)
// ---------------------------------------------------------------------------

/**
 * Artifact label families. A label that names one of these tells us the value
 * is a host/code artifact, whatever it looks like syntactically.
 */
const ARTIFACT_LABEL_FAMILIES = Object.freeze([
  {
    kind: 'mutex',
    re: /(?<![a-z0-9])(?:mutex(?:es)?|mutant|muteks|semaphore|single[\s-]?instance|singleinstance|instance\s*(?:name|marker|identifier|id)|互斥(?:体|量|锁)?|信号量|мьютекс|мутекс|семафор)(?![a-z0-9])/i
  },
  {
    kind: 'code',
    re: /(?<![a-z0-9])(?:class(?:es)?|classname|namespace|method|function|assembly|module|package|symbol|export|import|type\s*name|entry\s*point|entrypoint|sınıf|isim\s*alanı|metot|fonksiyon|modül|paket|klasse|methode|funktion|modul|paket|clase|método|metodo|función|funcion|módulo|modulo|paquete|класс|метод|функци[яи]|модул[ья]|пакет|类名?|命名空间|方法|函数|模块|包名)(?![a-z0-9])/i
  },
  {
    kind: 'config',
    re: /(?<![a-z0-9])(?:config(?:uration)?(?:\s*(?:key|block|value|entry|field))?|setting(?:s)?|property|properties|parameter(?:s)?|option(?:s)?|flag(?:s)?|key\s*name|field(?:s)?|attribute(?:s)?|yapılandırma|ayar(?:lar|ı)?|parametre|özellik|konfiguration|einstellung(?:en)?|configuración|configuracion|ajuste(?:s)?|parámetro|parametro|propiedad|конфигурац[а-я]*|настройк[а-я]*|параметр[а-я]*|свойств[а-я]*|配置(?:项|键|文件)?|参数|属性|设置)(?![a-z0-9])/i
  },
  {
    kind: 'registry',
    re: /(?<![a-z0-9])(?:registry(?:\s*(?:key|value|path))?|reg\s*key|hkcu|hklm|hkey_[a-z_]+|kayıt\s*defteri|registrierung(?:sschlüssel)?|注册表(?:项|键)?|реестр[а-я]*|registro)(?![a-z0-9])/i
  },
  {
    kind: 'file',
    re: /(?<![a-z0-9])(?:file\s*name(?:s)?|filename(?:s)?|file(?:s)?|dropped\s*file(?:s)?|resource(?:s)?|pe\s*resource|pdb(?:\s*path)?|artifact(?:s)?|artefact(?:s)?|dosya(?:\s*adı|\s*adi)?|kaynak|datei(?:name)?|ressource|archivo|fichero|recurso|файл[а-я]*|ресурс[а-я]*|文件(?:名)?|资源)(?![a-z0-9])/i
  },
  {
    kind: 'path',
    re: /(?<![a-z0-9])(?:path(?:s)?|route(?:s)?|uri\s*path|url\s*path|request\s*path|directory|directories|folder(?:s)?|yol(?:u)?|dizin|pfad|verzeichnis|ruta|directorio|путь|пути|каталог|路径|目录)(?![a-z0-9])/i
  },
  {
    kind: 'command',
    re: /(?<![a-z0-9])(?:command(?:s)?|cmd|command\s*line|commandline|script(?:s)?|powershell|shell|one-?liner|komut(?:u|lar)?|befehl(?:e)?|comando(?:s)?|команд[аы]|命令(?:行)?|脚本)(?![a-z0-9])/i
  },
  {
    kind: 'process',
    re: /(?<![a-z0-9])(?:process(?:es)?(?:\s*name)?|service(?:\s*name)?|scheduled\s*task|task(?:\s*name)?|named\s*pipe|pipe(?:\s*name)?|event(?:\s*name)?|window\s*title|user[\s-]?agent|süreç|servis|görev|prozess|dienst|aufgabe|proceso|servicio|tarea|процесс[а-я]*|служб[а-я]*|задач[а-я]*|канал|进程|服务|任务|管道)(?![a-z0-9])/i
  },
  {
    kind: 'metadata',
    re: /(?<![a-z0-9])(?:version(?:s)?|product(?:\s*name)?|company(?:\s*name)?|metadata|pe\s*metadata|compile(?:r|d)?(?:\s*time)?|signature|certificate|thumbprint|serial|port(?:s)?|protocol|mime|magic|string(?:s)?|marker|identifier|id|sürüm|ürün|şirket|imza|sertifika|protokol|ver(?:sion)?|firma|zertifikat|versión|version|empresa|firma|certificado|верси[яи]|подпис[ьи]|сертификат|版本|公司|签名|证书|端口|协议|字符串)(?![a-z0-9])/i
  }
]);

/**
 * Network label nouns — a type cell / heading / inline label that names a
 * network observable is positive evidence, regardless of value shape.
 */
const NETWORK_LABEL_RE =
  /(?:^|\b)(?:domain(?:s)?|domain\s*name(?:s)?|hostname(?:s)?|host\s*name(?:s)?|fqdn(?:s)?|host(?:s)?|server(?:s)?|c2|c&c|c\s*&\s*c|command\s*(?:and|&)\s*control|dns|url(?:s)?|uri|ip(?:v4|v6)?(?:\s*address(?:es)?)?|address(?:es)?|endpoint(?:s)?|beacon(?:s)?|callback|panel|infrastructure|alan\s*ad[ıi]|sunucu|ana\s*bilgisayar|adres|domäne|dominio|servidor|anfitrión|dirección|домен(?:ы)?|хост|сервер|адрес|域名|主机(?:名)?|服务器|回连(?:地址)?|地址|网址|链接)(?:\b|$)/i;

/**
 * Network relation stated right at the token ("connects to X", "resolves to
 * X", "domain X", "C2 server X", "hosted on X"). Multilingual optimisation.
 */
const NETWORK_RELATION_BEFORE_RE =
  /(?:connect(?:s|ed|ing)?\s+(?:back\s+)?to|communicat(?:es|ed|ing)\s+with|beacon(?:s|ed|ing)?\s+to|resolv(?:es|ed|ing)?\s+to|resolving\s+to|reach(?:es|ed|ing)?\s+out\s+to|call(?:s|ed|ing)?\s+(?:back\s+)?(?:to|home\s+to)|check(?:s|ed|ing)?\s+in\s+(?:to|with)|download(?:s|ed|ing)?\s+from|served\s+from|fetch(?:es|ed|ing)?\s+from|retriev(?:es|ed|ing)\s+from|hosted\s+(?:on|at)|hosting\s+(?:on|at)|sent\s+to|exfiltrat(?:es|ed|ing)\s+to|post(?:s|ed|ing)?\s+to|queries|query|lookup\s+(?:of|for)|nslookup|ping(?:s|ed)?|the\s+(?:c2|c&c|command[\s-]and[\s-]control|malicious|attacker[\s-]controlled|phishing|payload|staging|distribution|callback|beacon|dns|hosting)\s+(?:domain|host|hostname|server|url|panel|site|address|endpoint|infrastructure)|(?:domain|hostname|host\s*name|fqdn|server|c2|c&c|dns\s*name|url|endpoint)(?:\s*name)?|bağlan(?:ır|an|dı|ıyor)|iletişim\s+kurar|çözümlen(?:ir|en)|indir(?:ir|ilen|di)|alan\s*ad[ıi]|sunucu(?:su|ya)?|verbindet\s+sich\s+mit|kommuniziert\s+mit|se\s+conecta\s+a|resuelve\s+a|descarga(?:do)?\s+de(?:sde)?|dominio|servidor|подключа[её]тся\s+к|соединя[её]тся\s+с|обращается\s+к|загружа[её]т(?:ся)?\s+с|домен|сервер|连接(?:到|至)?|回连|通信|解析(?:到|为)?|下载|域名|服务器|主机)\s*[:：,\-–—]?\s*["'“‘`(\[]?\s*$/i;

/** Network vocabulary anywhere in the clause (weaker than a direct relation). */
const NETWORK_CLAUSE_RE =
  /(?:\bconnect|\bcommunicat|\bbeacon|\bresolv|\bc2\b|\bc&c\b|command\s*(?:and|&)\s*control|\bcallback\b|\bdomain\b|\bhostname\b|\bfqdn\b|\bdns\b|\burl\b|\bhttps?\b|\bdownload|\bserved\s+from|\bhosted\b|\bnslookup\b|\bserver\b|\bc2\s*server|bağlan|alan\s*ad[ıi]|sunucu|çözümle|indir|domäne|dominio|servidor|resuelve|descarga|подключ|соедин|домен|сервер|разреш|скач|域名|连接|回连|解析|服务器|下载|主机)/i;

/**
 * Artifact vocabulary directly before the token ("named mutex X", "mutex: X",
 * "class X", "config key X", "the setting X").
 */
const ARTIFACT_LABEL_BEFORE_RE =
  /(?:mutex(?:es)?|mutant|muteks|semaphore|single[\s-]?instance(?:\s+(?:identifier|marker|name|check|lock))?|instance\s+(?:name|marker|identifier)|class(?:name)?|namespace|method|function|assembly|module|package|symbol|type\s*name|entry\s*point|config(?:uration)?(?:\s*(?:key|value|entry|block|option|property|setting))?|setting|property|parameter|option|flag|key|field|attribute|registry\s*(?:key|value|path)?|reg\s*key|file\s*name|filename|resource|pdb(?:\s*path)?|scheduled\s*task|task\s*name|service\s*name|named\s*pipe|pipe\s*name|event\s*name|window\s*title|user[\s-]?agent|mutex\s+name|string|marker|identifier|muteks\s+ad[ıi]|sınıf|metot|fonksiyon|modül|yapılandırma|ayar|parametre|anahtar|kayıt\s*defteri|dosya\s*ad[ıi]|klasse|methode|funktion|konfiguration|einstellung|registrierung|clase|método|metodo|función|funcion|configuración|configuracion|ajuste|parámetro|parametro|registro|класс|метод|функци[яи]|конфигурац[а-я]*|настройк[а-я]*|параметр|мьютекс|мутекс|реестр[а-я]*|互斥(?:体|量|锁)?|信号量|类名?|命名空间|方法|函数|模块|配置(?:项|键)?|参数|属性|注册表(?:项|键)?|文件名)(?:\s+(?:name[ds]?|named|called|value|of|is|was|as|olarak|adl[ıi]|ad[ıi]|ist|es|как|为|是|名为|名称为|名称))?\s*[:：=,\-–—]?\s*["'“‘`(\[]?\s*$/i;

/** Artifact vocabulary anywhere in the clause (used when no network relation is stated). */
const ARTIFACT_CLAUSE_RE =
  /(?:\bmutex|\bmutant\b|muteks|\bsemaphore|single[\s-]?instance|singleinstance|\bnamespace|\bclass\b|\bmethod\b|\bfunction\b|\bassembly\b|\bmodule\b|\bpackage\b|\bsymbol\b|config(?:uration)?\s*(?:key|value|entry|block|option|property|setting|file)|\bsetting|\bproperty|\bparameter|\bregistry|\bhkcu\b|\bhklm\b|\bhkey_|\bpdb\b|scheduled\s*task|named\s*pipe|\bpipe\s*name|\bevent\s*name|\bwindow\s*title|user[\s-]?agent|sınıf|metot|fonksiyon|modül|yapılandırma|ayar|parametre|kayıt\s*defteri|klasse|methode|funktion|konfiguration|einstellung|registrierung|clase|método|metodo|función|funcion|configuración|configuracion|ajuste|parámetro|parametro|класс|метод|функци|конфигурац|настройк|параметр|мьютекс|мутекс|реестр|互斥|信号量|类名|命名空间|方法|函数|模块|配置|参数|属性|注册表)/i;

/** Code-context vocabulary (decompilation, language names) around a token. */
/** A regex alternation / group opening right before a token ("…|", "(?:", "\b"). */
const REGEX_BRANCH_BEFORE_RE = /(?:\||\(\?:|\\b)\s*$/;
/** A regex boundary / alternation / group close right after a token ("\b", "|", ")"). */
const REGEX_BRANCH_AFTER_RE = /^\s*(?:\\b|\\s|\||\)(?:[*+?]|\s*\|))/;
/** Regex syntax tokens: escapes (\b \s \S \d \w \/), non-capturing groups. */
const REGEX_SYNTAX_TOKEN_RE = /\\[bBsSdDwW\/]|\(\?[:!=]/g;
const CODE_CONTEXT_RE =/(?:\.NET\b|\bC#|\bC\+\+|\bJava\b|\bGo(?:lang)?['’]s\b|\bRust\b|\bPython\b|\bclass\s|\bnamespace\s|\bmethod\s|\bfunction\s|\bstruct\b|\bpackage\s|decompil|disassembl|反编译|代码片段|函数|类\s|derleme|sınıf|Klasse|Methode|класс|метод)/i;

/**
 * @param {string} label
 * @returns {{ kind: string }|null}
 */
export function parseArtifactTypeLabel(label) {
  const norm = normalizeLabel(label);
  if (!norm || norm.length > 64) return null;
  for (const fam of ARTIFACT_LABEL_FAMILIES) {
    if (fam.re.test(norm)) return { kind: fam.kind };
  }
  return null;
}

/** Mutex vocabulary directly before a value ("creating a mutex X", "Mutex: X"). */
const MUTEX_LABEL_BEFORE_RE =
  /(?:mutex(?:es)?|mutant|semaphore)(?:\s+(?:names?|named|called|value|is|was))?\s*[:：=]?\s*["'“‘`(\[]?\s*$/i;

/**
 * True when the publisher names this hex value a mutex inline, right before
 * the value on its own line. A mutex name is never a file digest.
 * @param {string} line
 * @param {string} value
 */
export function isMutexLabeledValue(line, value) {
  const t = String(line || '');
  const idx = t.toLowerCase().indexOf(String(value || '').toLowerCase());
  if (idx <= 0) return false;
  return MUTEX_LABEL_BEFORE_RE.test(t.slice(Math.max(0, idx - 48), idx));
}

/**
 * @param {string} label
 */
export function isNetworkTypeLabel(label) {
  const norm = normalizeLabel(label);
  if (!norm || norm.length > 64) return false;
  return NETWORK_LABEL_RE.test(norm);
}

function normalizeLabel(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/[ -⁯　]/g, ' ')
    .replace(/[():：,.;/|"'`*#]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Semantics of a source label (type cell, heading, column header) for a
 * dotted / slashed value: network, artifact, or neutral.
 * A label that names both ("C2 port", "URL path") is network-leaning for
 * hostnames but never turns a relative path into a URL (syntax gate below).
 * @param {string|null|undefined} label
 * @returns {{ semantics: 'network'|'artifact'|'neutral', kind?: string }}
 */
/** Inventory-role words that mean the values beneath are network IOCs even
 *  when the title also names a tool ("Powershell payload staging"). */
const INFRASTRUCTURE_ROLE_RE =
  /\b(?:staging|payload|server|address|host|domain|panel|c2|c&c|infrastructure|endpoint|callback|beacon)\b/i;

export function classifyTypeLabel(label) {
  const norm = normalizeLabel(label);
  if (!norm) return { semantics: 'neutral' };
  // Only short labels are type labels; a sentence or a long section title is not.
  if (norm.length > 48 || norm.split(' ').length > 3) return { semantics: 'neutral' };
  const network = NETWORK_LABEL_RE.test(norm);
  const artifact = parseArtifactTypeLabel(norm);
  // Tool / activity titles that also name delivery infrastructure
  // ("Powershell payload staging", "Configuration retrieval address") describe
  // the role of the values beneath, not a non-network value kind
  // (tl-type-resolver-v19 / 35-report audit).
  if (artifact && INFRASTRUCTURE_ROLE_RE.test(norm)) {
    return { semantics: 'network' };
  }
  if (network && (!artifact || artifact.kind === 'path' || artifact.kind === 'metadata')) return { semantics: 'network' };
  if (artifact) return { semantics: 'artifact', kind: artifact.kind };
  return { semantics: 'neutral' };
}

// ---------------------------------------------------------------------------
// Canonical syntax
// ---------------------------------------------------------------------------

const HOST_LABEL_RE = /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$/i;
const TLD_LABEL_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i;

/**
 * Hostname-compatible syntax (labels, alphabetic or IDN TLD, length limits).
 * Says nothing about whether the value IS a hostname — only that it could be.
 * @param {string} value
 */
export function isHostnameSyntax(value) {
  const v = String(value || '').trim().replace(/\.$/, '');
  if (!v || v.length > 253 || /\s/.test(v)) return false;
  const labels = v.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!TLD_LABEL_RE.test(tld)) return false;
  for (let i = 0; i < labels.length - 1; i += 1) {
    if (!HOST_LABEL_RE.test(labels[i])) return false;
  }
  return true;
}

/**
 * Suffixes outside the ICANN root that malware / researchers genuinely use as
 * DNS names (Tor / I2P / alternative roots such as Namecoin, EmerCoin, OpenNIC)
 * plus the RFC 6761 / 6762 special-use names that tests and examples use (those
 * are flagged context-only as RFC examples downstream, not rejected here).
 */
const NON_ICANN_DNS_SUFFIXES = new Set([
  'onion', 'i2p', 'exit', 'bit', 'bazar', 'coin', 'emc', 'lib',
  'test', 'example', 'invalid', 'localhost', 'local'
]);

/**
 * True when the value's last label is a delegated DNS suffix: an ICANN
 * top-level domain from the Public Suffix List snapshot bundled with the
 * `tldts` dependency (offline, deterministic, refreshed by upgrading the
 * package), or one of NON_ICANN_DNS_SUFFIXES. A file extension in TLD position
 * (`.chm`, `.hta`, `.iqy`, `.docx`) is not; delegated gTLDs that collide with
 * extensions (`.one`, `.zip`, `.mov`) are, and stay context-decided.
 * @param {string} value hostname-syntax value
 */
export function hasDelegatedDnsSuffix(value) {
  const v = String(value || '').trim().toLowerCase().replace(/\.$/, '');
  const labels = v.split('.');
  if (labels.length < 2) return false;
  if (NON_ICANN_DNS_SUFFIXES.has(labels[labels.length - 1])) return true;
  const parsed = parseDomainSuffix(v, { allowPrivateDomains: false, detectIp: false, validateHostname: false });
  return parsed.isIcann === true;
}

/**
 * The whole value is a public suffix ("co.uk") or a shared-platform suffix
 * the registry delegates to many tenants ("trycloudflare.com", "github.io"):
 * it names no operator-owned registrable domain, so a publisher's wildcard
 * ("*.trycloudflare.com") over it never makes the suffix itself an Indicator.
 * @param {string} value hostname-syntax value
 */
export function isPublicOrSharedPlatformSuffix(value) {
  const v = String(value || '').trim().toLowerCase().replace(/\.$/, '');
  if (!v) return false;
  const parsed = parseDomainSuffix(v, { allowPrivateDomains: true, detectIp: false, validateHostname: false });
  return !parsed.domain;
}

/**
 * Compact "looks like DNS" suffix knowledge: the ISO 3166 ccTLD set plus the
 * most common gTLDs. This is a SYNTAX signal (strong vs weak suffix), never a
 * safety allowlist — unknown suffixes still resolve as domains when the
 * source asserts network semantics or the value is otherwise plain.
 */
const CC_TLDS = new Set(
  'ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw'.split(
    ' '
  )
);
const COMMON_GTLDS = new Set(
  'com net org info biz edu gov mil int arpa app dev cloud xyz top site online tech store shop club pro tv cc ai gg pw tk ml ga cf gq icu buzz live life world today news blog work zone space link click host website web page one run fun vip win bid loan men party trade stream download review date faith racing science accountant cricket gdn mom lol pics email digital agency group company solutions services network systems media center name mobi asia tel travel xxx wang cyou rest sbs bond quest hair skin makeup beauty cfd best monster fit yachts autos boats motorcycles homes cam ru su рф moscow москва'.split(
    ' '
  )
);
const MULTI_PART_SUFFIX = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'com.au', 'net.au', 'org.au', 'com.br', 'com.cn', 'net.cn', 'org.cn', 'edu.cn', 'gov.cn',
  'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'or.kr', 'com.tw', 'com.hk', 'com.tr', 'gen.tr', 'org.tr', 'net.tr', 'com.mx', 'com.ar', 'com.co',
  'co.in', 'co.za', 'com.sg', 'com.my', 'co.id', 'com.vn', 'com.ua', 'com.ru', 'com.pl', 'com.es', 'com.pt', 'com.ph', 'com.pk', 'com.eg',
  'com.sa', 'com.ng', 'com.ke'
]);

/**
 * Last labels that read as code / configuration words rather than TLDs when
 * they sit in TLD position (agent.server.timeout, Loader.Program.Main).
 */
const CODE_WORD_LAST_LABEL_RE =
  /^(?:main|init|start|run|load|exec|execute|test|tests|spec|config|configuration|settings?|setting|options?|params?|properties|prop|timeout|interval|delay|enabled|disabled|debug|verbose|level|mode|path|dir|file|name|value|key|type|index|instance|singleinstance|client|server|program|module|package|namespace|class|handler|manager|helper|utils?|utilities|core|common|internal|impl|api|app|application|data|model|view|controller|component|provider|factory|builder|loader|runtime|engine|plugin|task|job|worker|event|listener|callback|logger|logging|log|dll|exe|sys|bin|dat|tmp|temp|json|xml|yaml|yml|ini|cfg|conf|txt|log|fs|io|dispose|close|open|read|write|send|recv|receive|connect|encrypt|decrypt|encode|decode|checksum|hash|update|create|delete|remove|add|get|set|is|has|to|from|with|host|hostname|port|addr|address|url|uri|ip|domain|user|username|pass|password|token|secret|uid|pid|count|size|len|length|max|min|default|base|root|home|target|source|dest|output|input|build|release|status|state|result|error|errors|warn|warning|trace|string|str|int|bool|boolean|number|num|text|html|css|sql|py|rb|go|rs|java|cs|cpp|hpp|h|c)$/i;

const FILE_EXT_HINT = new Set([
  'exe', 'dll', 'sys', 'scr', 'bat', 'cmd', 'ps1', 'psm1', 'vbs', 'vbe', 'hta', 'js', 'jse', 'wsf', 'py', 'sh', 'elf', 'so', 'dylib',
  'lnk', 'url', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'pdf',
  'zip', 'rar', '7z', 'gz', 'tar', 'iso', 'img',
  'php', 'asp', 'aspx', 'jsp', 'cgi',
  // Java / .NET / server-page deployables and handlers (none is a DNS suffix).
  'war', 'ear', 'jspx', 'jspf', 'ashx', 'asmx', 'ascx', 'axd', 'cshtml', 'phtml', 'shtml', 'cfm',
  'txt', 'log', 'dat', 'bin', 'cfg', 'conf', 'ini', 'xml', 'json', 'csv',
  // Markdown docs (README.md, MEMORY.md); .md (Moldova) stays context-decided.
  'md',
  // Certificates / desktop launchers commonly listed beside sample hashes.
  'crt', 'pem', 'cer', 'der', 'p12', 'pfx', 'desktop',
  'enc', 'locked', 'crypt', 'payload', 'tmp', 'temp',
  'png', 'jpg', 'jpeg', 'gif', 'bmp', 'ico', 'svg',
  'apk', 'ipa', 'dmg', 'pkg', 'msi', 'jar', 'class'
]);

export { FILE_EXT_HINT };

/**
 * Suffix strength of a dotted value.
 * @param {string[]} labels lowercase labels
 * @returns {'strong'|'plausible'|'weak'}
 */
export function suffixStrength(labels) {
  const last = labels[labels.length - 1] || '';
  const multi = labels.length >= 3 ? `${labels[labels.length - 2]}.${last}` : '';
  if (MULTI_PART_SUFFIX.has(multi)) return 'strong';
  if (CC_TLDS.has(last) || COMMON_GTLDS.has(last)) return 'strong';
  if (CODE_WORD_LAST_LABEL_RE.test(last)) return 'weak';
  if (FILE_EXT_HINT.has(last)) return 'weak';
  // Not a delegated DNS suffix (file extension / made-up label in TLD position).
  if (!hasDelegatedDnsSuffix(labels.join('.'))) return 'weak';
  if (last.length > 12 || last.length < 2) return 'weak';
  if (/^\d+$/.test(last)) return 'weak';
  return 'plausible';
}

/**
 * Symbolic identifier shape in the ORIGINAL spelling: camelCase / PascalCase
 * segments mixed with lowercase ones, underscores, or an all-caps short
 * segment beside lowercase ones (embed.FS, bytes.Index, Loader.Program.Main).
 * Hostnames are case-insensitive; publishers write them lowercase or in one
 * case, so mixed-case segmentation is a code signal, not a DNS one.
 * @param {string} raw
 */
export function hasCodeIdentifierShape(raw, opts = {}) {
  const segments = String(raw || '').split('.').filter(Boolean);
  if (segments.length < 2) return false;
  // RFC 8552 underscored node names (`_msdcs`, `_dmarc`, `_tcp`) are DNS
  // labels: a leading underscore on an otherwise lowercase label under a
  // delegated (strong) suffix is a service label, not a code identifier.
  const dnsUnderscore = (s) => opts.suffixStrength === 'strong' && /^_[a-z0-9][a-z0-9-]*$/.test(s);
  if (segments.some((s) => s.includes('_') && !dnsUnderscore(s))) return true;
  if (segments.some((s) => /[a-z][A-Z]/.test(s) || /^[A-Z][a-z0-9]+[A-Z]/.test(s))) return true; // camelCase / PascalCase segment
  if (segments.every((s) => /^[A-Z0-9]+$/.test(s))) return false; // EVIL.COM
  // Product / library name styling: a capitalised word plus an all-caps
  // suffix (Socket.IO, Draw.IO). Hostnames are not written in two cases.
  if (segments.length === 2 && /^[A-Z][a-z]{2,}$/.test(segments[0]) && /^[A-Z]{2,}$/.test(segments[1])) return true;
  const firstUpper = /^[A-Z]/.test(segments[0]);
  const later = segments.slice(1);
  const laterUpper = later.filter((s) => /^[A-Z]/.test(s)).length;
  const laterLower = later.filter((s) => /^[a-z]/.test(s)).length;
  if (laterUpper > 0 && laterLower > 0) return true; // a.B.c
  if (laterUpper > 0 && !firstUpper) return true; // embed.FS, bytes.Index
  if (laterUpper > 0 && firstUpper) {
    // Title case throughout (Loader.Program.Main vs Evil.Example.Com): the suffix decides.
    return opts.suffixStrength !== 'strong';
  }
  return false; // Exploit.in — brand-style capital on the first label only
}

/** `urn:<nid>:` (plus further NSS segments) right before the token. */
/** Tree-drawing lead of a directory listing line (`├── `, `└── `, `|-- `, `` `-- ``). */
const TREE_LISTING_LEAD_RE = /(?:[├└┣┗╠╚]\s*[─━═]{1,3}|(?:^|\s)[|`+\\]\s*-{2,3})\s*$/;

const URN_PREFIX_BEFORE_RE = /\burn:[a-z0-9][a-z0-9-]{0,31}:(?:[^\s:]+:)*$/i;

/** Row lead that only labels / enumerates the value ("C2:", "Domain -", "1.", "•"). */
const ROW_LABEL_LEAD_RE = /(?:[:：|=>→\-–—]|^\s*(?:[-*•·▪]|\(?\d{1,3}[.)]|\[\d{1,3}\]))\s*$/;

/**
 * True when the text before a value on its own row is empty, a label ending in
 * a separator, an enumeration mark or a network type label — not prose.
 * @param {string} before text before the value (clauseAround)
 */
export function rowLedByValueOrLabel(before) {
  const b = String(before || '');
  const cut = Math.max(b.lastIndexOf('\n'), b.lastIndexOf(' ¶ '), b.lastIndexOf('. '), b.lastIndexOf('; '), b.lastIndexOf('|'));
  const lead = (cut >= 0 ? b.slice(cut + 1) : b).replace(/^[\s¶]+/, '').trimEnd();
  if (!lead) return true;
  if (ROW_LABEL_LEAD_RE.test(lead)) return true;
  return isNetworkTypeLabel(lead.replace(/[:：\s]+$/, ''));
}

/**
 * @param {string} text
 * @param {string} value
 */
export function clauseAround(text, value) {
  const hay = String(text || '');
  const needle = String(value || '');
  if (!hay || !needle) return { before: '', after: '', clause: hay };
  const low = hay.toLowerCase();
  const variants = [...new Set([needle, needle.replace(/\./g, '[.]'), needle.replace(/\[\.\]/g, '.')])].map((v) => v.toLowerCase());
  let idx = -1;
  let len = 0;
  for (const v of variants) {
    const i = low.indexOf(v);
    if (i >= 0) {
      idx = i;
      len = v.length;
      break;
    }
  }
  if (idx < 0) return { before: '', after: '', clause: hay.slice(0, 400) };
  const clauseStart = Math.max(
    0,
    Math.max(hay.lastIndexOf('. ', idx), hay.lastIndexOf('; ', idx), hay.lastIndexOf('。', idx), hay.lastIndexOf('\n', idx), hay.lastIndexOf(' ¶ ', idx), idx - 220)
  );
  let clauseEnd = hay.length;
  for (const stop of ['. ', '; ', '。', '\n', ' ¶ ']) {
    const j = hay.indexOf(stop, idx + len);
    if (j >= 0 && j < clauseEnd) clauseEnd = j;
  }
  clauseEnd = Math.min(clauseEnd, idx + len + 220);
  return {
    before: hay.slice(Math.max(0, idx - 90), idx),
    after: hay.slice(idx + len, Math.min(hay.length, idx + len + 90)),
    clause: hay.slice(clauseStart, clauseEnd)
  };
}

// ---------------------------------------------------------------------------
// URL / path canonical validation
// ---------------------------------------------------------------------------

const ABSOLUTE_URL_RE = /^(https?|ftps?|wss?):\/\/[^\s/?#]+(?:[/?#][^\s]*)?$/i;
const SCHEME_RE = /^[a-z][a-z0-9+.-]*:\/\//i;
const RELATIVE_PATH_RE = /^(?:\.{1,2}\/|\/(?!\/))[^\s]*/;
const WINDOWS_PATH_RE = /^(?:[a-zA-Z]:[\\/]|\\\\[^\s\\]+\\|%[A-Za-z_][A-Za-z0-9_]*%|~[\\/]|\$env:|\$home\b)/i;
const UNIX_ABS_PATH_RE = /^\/(?:etc|usr|var|tmp|home|opt|bin|sbin|dev|proc|root|lib|lib64|srv|mnt|media|boot|sys|run|data|private|Library|Applications|Users)(?:\/|$)/i;

/**
 * Port stated as prose right after a path / URL ("on port 8081", "port: 8081",
 * "8081 portu", "端口 8081", "порт 8081"). Contextual evidence only.
 */
const PORT_PROSE_RE =
  /(?:\b(?:on|over|via|at|using|through)\s+(?:tcp\s+|udp\s+)?port\s+(\d{1,5})\b|\bport\s*[:=]?\s*(\d{1,5})\b|\b(\d{1,5})\s*(?:\.\s*)?(?:portu|port'u|numaral[ıi]\s+port|nolu\s+port)\b|端口\s*(\d{1,5})|(\d{1,5})\s*端口|порт[а-я]*\s*(\d{1,5}))/i;

/**
 * @param {string} text
 * @returns {number|null}
 */
export function portFromProse(text) {
  const m = String(text || '').match(PORT_PROSE_RE);
  if (!m) return null;
  const n = Number(m.slice(1).find((g) => g != null));
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

/**
 * Shape of a slashed / path-like value.
 * @param {string} refanged
 * @returns {'absolute_url'|'relative_path'|'file_path'|'scheme_less_url'|'other'}
 */
export function classifyPathLikeShape(refanged) {
  const v = String(refanged || '').trim();
  if (!v) return 'other';
  const head = v.split(/\s+/)[0];
  // "/", "./", "../" alone are separators, not paths: a path names something.
  if (!/[\p{L}\p{N}]/u.test(head)) return 'other';
  if (SCHEME_RE.test(head)) return 'absolute_url';
  if (WINDOWS_PATH_RE.test(head)) return 'file_path';
  if (UNIX_ABS_PATH_RE.test(head)) return 'file_path';
  if (MAC_BUNDLE_PATH_RE.test(head)) return 'file_path';
  if (RELATIVE_PATH_RE.test(head)) return 'relative_path';
  if (head.includes('/')) {
    const host = head.split('/')[0];
    // "host:8080/path": a publisher-typed scheme-less URL keeps its port
    // (tl-type-resolver-v13); the host part alone must be hostname-shaped.
    const hostNoPort = host.replace(/:\d{1,5}$/, '');
    if (isHostnameSyntax(host) || isHostnameSyntax(hostNoPort) || isValidIpAddress(host.split(':')[0])) return 'scheme_less_url';
    return 'other';
  }
  return 'other';
}

/** "NotesHelper.app/Contents/MacOS/x": the inside of a macOS application bundle. */
const MAC_BUNDLE_PATH_RE = /^[^\s/:]+\.app\/Contents(?:\/|$)/;
/** "Services.app", "Chrome.Updater.app": a bundle name, capitalised in its last word. */
const MAC_BUNDLE_NAME_RE = /(?:^|\.)[A-Z][A-Za-z0-9_-]*\.app$/;

/** Public package registries a report cites a dependency from. */
const PACKAGE_REGISTRY_HOSTS = new Set([
  'crates.io', 'pypi.org', 'npmjs.com', 'www.npmjs.com', 'registry.npmjs.org', 'rubygems.org', 'packagist.org', 'nuget.org', 'www.nuget.org'
]);
/** ": flate2 1.1.11" — a package name and its release right after the registry. */
const PACKAGE_RELEASE_AFTER_RE = /^\s*:\s*[@\w][\w./-]*\s+v?\d+\.\d+(?:\.\d+)*\b/;

/** A publisher elision ("…", "[...]", "(…)") inside a value. */
const ELIDED_VALUE_RE = /…|\[\s*(?:\.{2,}|…)\s*\]|\(\s*(?:\.{2,}|…)\s*\)/;
/** Unfilled template placeholder in a URL path / query ({campaignId}, %7Bid%7D, ${var}). */
// The closing brace may already be stripped as trailing punctuation.
const TEMPLATE_PLACEHOLDER_RE = /\$?\{[A-Za-z_][\w.-]{0,40}(?:\}|$)|%7B[A-Za-z_][\w.-]{0,40}(?:%7D|$)/i;

/**
 * Placeholders that only mean "unexpanded" once the value is URL-shaped
 * (tl-type-resolver-v14): $FILE_NAME$, %NAME%, <file>, %3Cid%3E, /[VictimGUID]/.
 * `%APPDATA%\x.exe` stays a filesystem path. `%NAME%` needs a non-hex
 * character so percent-encoding (`%ABC%20`) never reads as a variable; `$5`
 * (a price) is not `$NAME$`.
 */
const URL_TEMPLATE_PLACEHOLDER_RE = new RegExp([
  /\$[A-Za-z_]\w{1,40}\$/.source,
  /%(?=\w*[G-Zg-z_])[A-Za-z_]\w{2,40}%/.source,
  // The closing ">" may already be cut by the URL boundary ("/curl/<token>"
  // read as ".../curl/<token") — tl-type-resolver-v17.
  /<[A-Za-z_][\w.:-]{0,48}(?:>|$)/.source,
  /%3C[A-Za-z_][\w.:-]{0,48}(?:%3E|$)/.source,
  /\/\[[A-Za-z_][\w.-]{2,40}(?:\]|$)/.source,
  // A redacted path segment ("/api/settings/XXXXX") — tl-type-resolver-v21.
  /\/X{3,}(?=[/?#]|$)/.source
].join('|'), 'i');

/** Anti-malware detection name: category, then a platform label, then a family. */
const AV_DETECTION_NAME_RE =
  /^(?:trojan(?:spy|downloader|dropper|-\w+)?|backdoor|worm|virus|ransom(?:ware)?|hacktool|riskware|pua|pup|adware|spyware|exploit|rootkit|coinminer|infostealer|pws)\.(?:win(?:16|32|64)|w32|w64|msil|js|vbs|ps1|powershell|linux|elf|osx|macos|android(?:os)?|python|java|php|html|script|bat|o97m|x97m|w97m|shell|unix|multi)\.[a-z0-9_-]+(?:\.[a-z0-9_!-]+)*$/i;

/** A run of consecutive percent escapes ("%e0%a6%a8"). */
const PERCENT_ESCAPE_RUN_RE = /(?:%[0-9A-Fa-f]{2})+/g;

/** Markup that is not an unexpanded publisher placeholder ("<span>", "<br>"). */
const HTML_TAG_NAMES = new Set([
  'a', 'b', 'blockquote', 'br', 'code', 'div', 'em', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
  'hr', 'i', 'img', 'li', 'ol', 'p', 'pre', 'span', 'strong', 'sub', 'sup',
  'table', 'tbody', 'td', 'th', 'thead', 'tr', 'ul'
]);

function placeholderNameIsHtmlTag(name) {
  return HTML_TAG_NAMES.has(String(name || '').toLowerCase().split(':')[0]);
}

/**
 * True when a URL-shaped value still contains an unexpanded placeholder.
 * Real HTML tags ("<br>", "<span>") are not placeholders.
 * @param {string} refanged
 */
export function urlContainsTemplatePlaceholder(refanged) {
  // Percent-encoded UTF-8 ("/%e0%a6%a8_%e0%a7%a8.html", a Bengali file name)
  // is the resource's real name: an escape run that decodes to non-ASCII text
  // is never part of a "%NAME%" variable (tl-type-resolver-v30).
  const s = String(refanged || '').replace(PERCENT_ESCAPE_RUN_RE, (run) => {
    try {
      return /[^\x00-\x7f]/.test(decodeURIComponent(run)) ? 'u'.repeat(run.length / 3) : run;
    } catch {
      return run;
    }
  });
  if (!URL_TEMPLATE_PLACEHOLDER_RE.test(s)) return false;
  const stripped = s.replace(/<\/?([A-Za-z][\w:-]*)\b[^>]*>/g, (full, name) => (
    placeholderNameIsHtmlTag(name) ? '' : full
  ));
  return URL_TEMPLATE_PLACEHOLDER_RE.test(stripped);
}

/**
 * End index of an unexpanded placeholder glued onto a URL the matcher cut at
 * "<" ("…/jup_start_<rig>&persist=<method>", "…?id=<linkid:8>"). Returns
 * `fromIndex` when the following text is not a placeholder (a real tag, or
 * the next token).
 * @param {string} text
 * @param {number} fromIndex index just after the URL match
 */
export function templateUrlSpanEnd(text, fromIndex) {
  const s = String(text || '');
  let i = Number(fromIndex) || 0;
  const lead = /^\s*/.exec(s.slice(i));
  const gap = lead ? lead[0].length : 0;
  const first = anglePlaceholderLength(s, i + gap);
  if (first == null) return fromIndex;
  i += gap + first;
  while (i < s.length) {
    const seg = /^&[^=\s<>]{1,40}=/.exec(s.slice(i));
    if (!seg) break;
    const ph = anglePlaceholderLength(s, i + seg[0].length);
    if (ph == null) break;
    let j = i + seg[0].length + ph;
    while (j < s.length && !/[\s<>]/.test(s[j]) && !s.slice(j).toLowerCase().startsWith('%3c')) j += 1;
    i = j;
  }
  return i;
}

/** @returns {number|null} characters consumed, or null when this is not a placeholder */
function anglePlaceholderLength(s, i) {
  const m = /^(?:<([A-Za-z_][\w.:-]{0,48})>|%3C([A-Za-z_][\w.:-]{0,48})%3E)/i.exec(s.slice(i));
  if (!m) return null;
  if (placeholderNameIsHtmlTag(m[1] || m[2])) return null;
  return m[0].length;
}

/**
 * Index of the ")" that closes a shell group opened before the URL and is
 * followed by a shell operator ("(echo.url https://h/x)|%WINDIR%\\…",
 * "(curl https://h/x)&&run"), else the full length. A parenthesis the URL
 * itself opened is path text (tl-type-resolver-v34).
 * @param {string} v
 */
function shellGroupEnd(v) {
  let depth = 0;
  for (let i = 0; i < v.length; i += 1) {
    if (v[i] === '(') depth += 1;
    else if (v[i] === ')') {
      if (depth > 0) depth -= 1;
      else if (/^(?:\||&&|;)/.test(v.slice(i + 1))) return i;
    }
  }
  return v.length;
}

/** Scheme + an RFC 3986 IPv6 literal authority with an optional port. */
const IPV6_LITERAL_AUTHORITY_RE = /^[a-z][a-z0-9+.-]*:\/\/\[[0-9a-f:.]{2,45}\](?::\d{1,5})?/i;

/**
 * Parenthesis-balanced URL boundary (tl-type-resolver-v14). Publishers wrap
 * URLs in prose parentheses, annotate an optional query as "(?…)", and quote
 * URLs inside code with escaped quotes; none of that is URL text. Balanced
 * path parentheses ("report_(final).pdf", "/admin/(login)") are kept.
 * @param {string} urlish candidate URL text (refanged, no surrounding spaces)
 */
export function trimUrlBoundary(urlish) {
  let v = String(urlish || '');
  // Escaped closing quote inside code: `\"https://host/x\"`.
  v = v.replace(/\\+["'`].*$|\\+$/, '');
  // "(?…)" / "(#…)": an optional query / fragment annotation, never URL syntax.
  const note = v.search(/\([?#]/);
  if (note > 0) v = v.slice(0, note);
  // "…/expire?client=[redacted]": the publisher's redaction marker ends the
  // URL the same way an "<id>" placeholder does (tl-type-resolver-v22).
  const redaction = v.search(/\[\s*(?:redacted|removed|omitted|x{3,}|\*{3,}|\.{3,}|…)\s*(?:\]|$)/i);
  if (redaction > 0) v = v.slice(0, redaction);
  v = v.slice(0, shellGroupEnd(v));
  for (;;) {
    const before = v;
    // The "]" that closes an IPv6 literal authority with no path
    // ("https://[2a01:4f8::2]") is URL syntax, not trailing punctuation
    // (tl-type-resolver-v33).
    const v6Authority = IPV6_LITERAL_AUTHORITY_RE.exec(v);
    if (v6Authority && /^[,.;:!?\]。，；‘’“”«»'"]*$/.test(v.slice(v6Authority[0].length))) return v6Authority[0];
    v = v.replace(/[,.;:!?\]。，；‘’“”«»'"]+$/, '');
    const opens = (v.match(/\(/g) || []).length;
    const closes = (v.match(/\)/g) || []).length;
    if (v.endsWith(')') && closes > opens) v = v.slice(0, -1);
    else if (opens > closes) {
      // An unmatched "(": everything from it on is prose or a delimiter.
      let depth = 0;
      let cut = -1;
      for (let i = v.length - 1; i >= 0; i -= 1) {
        if (v[i] === ')') depth += 1;
        else if (v[i] === '(') {
          if (depth === 0) { cut = i; break; }
          depth -= 1;
        }
      }
      if (cut > 0) v = v.slice(0, cut);
    }
    if (v === before) return v;
  }
}

/**
 * The host of an absolute URL whose PATH the publisher elided
 * ("hxxps://name[.]blogspot[.]com/…/file.pdf.sys"). The URL itself stays a
 * placeholder (elided_value); the host before the elision is written in full.
 * Returns null when the elision touches the host, when the value has no
 * scheme or path, or when the host is an IP literal (tl-candidates-v76).
 * @param {string} raw
 * @returns {string|null}
 */
export function elidedUrlHost(raw) {
  const refanged = refangObservable(String(raw || '')) || '';
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/\s?#]+)\/(.*)$/i.exec(refanged);
  if (!m || !ELIDED_VALUE_RE.test(m[2])) return null;
  const host = m[1].replace(/:\d{1,5}$/, '').replace(/\.$/, '').toLowerCase();
  if (!host || ELIDED_VALUE_RE.test(host) || /[[\]()]|\.{2}/.test(host) || isValidIpAddress(host)) return null;
  return isHostnameSyntax(host) ? host : null;
}

/**
 * Validate a candidate URL value. Only an absolute URL (scheme + valid host)
 * is a network URL; relative paths, routes and filesystem paths are kept as
 * non-network artifacts with the path and any prose-stated port preserved as
 * contextual evidence. Values with embedded prose are rejected so callers
 * split tokens and stop at the boundary.
 * @param {string} raw
 * @returns {{
 *   ok: boolean,
 *   resolved_type: string,
 *   reason: string,
 *   url?: string,
 *   host?: string,
 *   host_kind?: 'ip'|'domain',
 *   port?: number|null,
 *   normalized_path?: string,
 *   trailing_text?: string|null
 * }}
 */
export function validateUrlCandidate(raw) {
  const refanged = refangObservable(raw);
  if (!refanged) return { ok: false, resolved_type: 'invalid', reason: 'empty' };
  // "host/abc[…].pdf": the publisher elided part of the value — a placeholder,
  // not an observable anyone can match.
  if (ELIDED_VALUE_RE.test(String(raw || '')) || ELIDED_VALUE_RE.test(refanged)) {
    return { ok: false, resolved_type: 'invalid', reason: 'elided_value' };
  }
  // "host/<hex>/{campaignId}": a URL template with an unfilled placeholder
  // names a pattern, not a resource anyone requested.
  if (TEMPLATE_PLACEHOLDER_RE.test(String(raw || '')) || TEMPLATE_PLACEHOLDER_RE.test(refanged)) {
    return { ok: false, resolved_type: 'invalid', reason: 'template_placeholder' };
  }
  const shape = classifyPathLikeShape(refanged);
  const [head, ...restParts] = refanged.split(/\s+/);
  const trailing = restParts.join(' ').trim() || null;

  if (shape === 'relative_path' || shape === 'file_path') {
    const normalizedPath = stripTrailingPunct(head);
    return {
      ok: false,
      resolved_type: shape === 'file_path' ? RESOLVED_TYPES.FILE_PATH : RESOLVED_TYPES.RELATIVE_PATH,
      reason: shape === 'file_path' ? 'filesystem_path_without_host' : 'relative_path_without_scheme_or_host',
      normalized_path: normalizedPath,
      port: portFromProse(trailing || '') ?? null,
      trailing_text: trailing
    };
  }

  if ((shape === 'absolute_url' || shape === 'scheme_less_url') && urlContainsTemplatePlaceholder(refanged)) {
    return { ok: false, resolved_type: 'invalid', reason: 'template_placeholder' };
  }

  if (shape === 'absolute_url') {
    if (trailing) {
      // Prose after the URL token: caller must split; never absorb it into the value.
      return { ok: false, resolved_type: 'invalid', reason: 'url_followed_by_prose', normalized_path: stripTrailingPunct(head), trailing_text: trailing, port: portFromProse(trailing) };
    }
    const url = trimUrlBoundary(head);
    if (!ABSOLUTE_URL_RE.test(url)) return { ok: false, resolved_type: 'invalid', reason: 'unsupported_scheme_or_shape' };
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return { ok: false, resolved_type: 'invalid', reason: 'unparseable_url' };
    }
    const host = String(parsed.hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!host) return { ok: false, resolved_type: 'invalid', reason: 'url_without_host' };
    const hostIsIp = isValidIpAddress(host);
    if (!hostIsIp && !isHostnameSyntax(host) && host !== 'localhost') {
      return { ok: false, resolved_type: 'invalid', reason: 'url_host_not_hostname_compatible' };
    }
    return {
      ok: true,
      resolved_type: RESOLVED_TYPES.URL,
      reason: 'absolute_url',
      url,
      host,
      host_kind: hostIsIp ? 'ip' : 'domain',
      port: parsed.port ? Number(parsed.port) : null
    };
  }

  if (shape === 'scheme_less_url') {
    if (trailing) return { ok: false, resolved_type: 'invalid', reason: 'url_followed_by_prose', trailing_text: trailing };
    const hostPart = head.split('/')[0];
    const host = hostPart.split(':')[0].toLowerCase();
    const portMatch = hostPart.match(/:(\d{1,5})$/);
    const port = portMatch && Number(portMatch[1]) >= 1 && Number(portMatch[1]) <= 65535 ? Number(portMatch[1]) : null;
    if (portMatch && port == null) return { ok: false, resolved_type: 'invalid', reason: 'invalid_port' };
    const hostIsIp = isValidIpAddress(host);
    if (!hostIsIp) {
      const labels = host.split('.');
      // Scheme-less host/path is only a URL when the host part is unambiguously
      // DNS-shaped: a common / country suffix, or any other delegated (PSL)
      // TLD that is neither a file extension nor a code word, spelled like a
      // hostname rather than a mixed-case identifier (tl-type-resolver-v14).
      const strength = suffixStrength(labels);
      if (strength !== 'strong' && !(strength === 'plausible' && !hasCodeIdentifierShape(hostPart.split(':')[0]))) {
        return { ok: false, resolved_type: 'invalid', reason: 'scheme_less_url_host_not_dns_shaped' };
      }
    }
    return {
      ok: true,
      resolved_type: RESOLVED_TYPES.URL,
      reason: 'scheme_less_url_with_dns_host',
      url: trimUrlBoundary(head),
      host,
      host_kind: hostIsIp ? 'ip' : 'domain',
      port
    };
  }
  return { ok: false, resolved_type: 'invalid', reason: 'not_url_shaped' };
}

function stripTrailingPunct(s) {
  return String(s || '').replace(/[),.;:!?\]。，；‘’“”«»]+$/g, '');
}

// ---------------------------------------------------------------------------
// Dotted token resolution (domain vs artifact)
// ---------------------------------------------------------------------------

/**
 * @typedef {object} DottedResolution
 * @property {'domain'|'technical_artifact'|'skip'} kind
 * @property {string|null} artifact_kind  mutex | code | config | registry | file | path | command | process | metadata | identifier
 * @property {string} reason
 * @property {boolean} labelled  a source-typed label (row / heading / inline) proved the reading — clause vocabulary alone does not
 * @property {object} signals
 */

/**
 * Resolve a hostname-shaped token using canonical syntax + source semantics +
 * provenance. `raw` is the ORIGINAL spelling (case preserved). Publisher
 * defanging (`[.]`, `(.)`, `{.}`) is refanged before the hostname-syntax
 * gate so a typed Domain table row is not skipped as invalid syntax.
 *
 * @param {string} raw
 * @param {{
 *   surroundingText?: string,
 *   typeLabel?: string|null,          // table type cell / column header / heading label for this value
 *   declaredType?: string|null,       // parsed declared observable type (domain/url/ip/...) when the source typed it
 *   zone?: string|null,
 *   blockType?: string|null,
 *   form?: string|null,               // standalone | url | ip_port | list_row | table_row
 *   indicatorRow?: boolean,           // the line is an indicator row for THIS token (focus-aware row shape)
 *   strongZone?: boolean,
 *   urlPathBasenames?: Set<string>,
 *   knownUrlHosts?: Set<string>
 * }} [ctx]
 * @returns {DottedResolution}
 */
/** Second labels of the Java standard library under `java.` (java.net, java.util …). */
const JAVA_STD_PACKAGES = new Set([
  'lang', 'util', 'io', 'net', 'nio', 'security', 'awt', 'sql', 'time', 'text', 'beans', 'rmi', 'math', 'applet', 'crypto'
]);
/** Second labels of the .NET base class library under `System.` (System.Net, System.IO …). */
const DOTNET_SYSTEM_NAMESPACES = new Set([
  'net', 'io', 'text', 'reflection', 'diagnostics', 'security', 'runtime', 'threading', 'collections', 'windows',
  'management', 'data', 'linq', 'web', 'xml', 'drawing', 'componentmodel', 'globalization', 'resources', 'servicemodel'
]);

/**
 * A managed-runtime standard-library namespace path: `javax.*` / `jakarta.*`,
 * `java.<std package>…`, or `System.<BCL namespace>…`.
 * @param {string[]} labels lower-cased labels
 */
export function isRuntimeNamespace(labels) {
  if (!Array.isArray(labels) || labels.length < 2) return false;
  const [first, second] = labels;
  if (first === 'javax' || first === 'jakarta') return true;
  if (first === 'java') return JAVA_STD_PACKAGES.has(second);
  if (first === 'system') return DOTNET_SYSTEM_NAMESPACES.has(second);
  return false;
}

export function resolveDottedToken(raw, ctx = {}) {
  const original = String(raw || '').trim().replace(/\.$/, '');
  // "host[.]onion[:]9051": a port glued to the source spelling of a host is the
  // endpoint's port, not part of the name (tl-type-resolver-v31).
  const refanged = (refangObservable(original) || original).replace(/\.$/, '').replace(/(\.[a-z][a-z0-9-]{1,62}):\d{1,5}$/i, '$1');
  const lower = refanged.toLowerCase();
  const labels = lower.split('.').filter(Boolean);
  const signals = {};
  const out = (kind, reason, labelled = false) => ({
    kind,
    reason,
    labelled,
    artifact_kind: kind === 'technical_artifact' ? artifactKindFor(reason) : null,
    signals
  });

  if (labels.length < 2) return out('skip', 'not_dotted');
  if (!isHostnameSyntax(lower)) return out('skip', 'not_hostname_syntax');
  // A masked IPv4 address ("1.226.82.xxx", "10.0.x.x"): numeric octets with
  // the rest written as x placeholders — never a host under the .xxx TLD
  // (tl-type-resolver-v23).
  if (labels.length === 4 && labels.every((l) => /^(?:\d{1,3}|x{1,3})$/.test(l)) && /^\d/.test(labels[0]) && labels.some((l) => /^x+$/.test(l))) {
    return out('skip', 'redacted_ipv4');
  }
  // An anti-malware detection name ("Trojan.Win32.DOWNLOADER.CM",
  // "Backdoor.MacOS.NUKESPED.MANP"): category.platform.family[.variant],
  // whatever ccTLD its variant suffix collides with (tl-type-resolver-v30).
  if (AV_DETECTION_NAME_RE.test(refanged) && !DEFANG_MARKER_RE.test(original)) {
    return out('technical_artifact', 'detection_name');
  }

  const basenames = ctx.urlPathBasenames || new Set();
  const hosts = ctx.knownUrlHosts || new Set();
  const label = classifyTypeLabel(ctx.typeLabel);
  const declared = String(ctx.declaredType || '').toLowerCase();
  const declaredNetwork = declared === 'domain' || declared === 'url' || label.semantics === 'network';
  const declaredArtifact = label.semantics === 'artifact';
  const surrounding = String(ctx.surroundingText || '');
  const { before, after, clause } = clauseAround(surrounding, original);
  const strength = suffixStrength(labels);
  const last = labels[labels.length - 1];
  const codeShape = hasCodeIdentifierShape(refanged, { suffixStrength: strength });
  const inlineArtifact = ARTIFACT_LABEL_BEFORE_RE.test(before);
  const inlineNetwork = NETWORK_RELATION_BEFORE_RE.test(before) || /^www\./.test(lower);
  const clauseArtifact = ARTIFACT_CLAUSE_RE.test(clause);
  const clauseNetwork = NETWORK_CLAUSE_RE.test(clause);
  const codeContext = CODE_CONTEXT_RE.test(clause) || ctx.blockType === 'code' || ctx.zone === 'code';
  const explicitRow =
    ctx.strongZone === true && (ctx.form === 'table_row' || ctx.form === 'list_row' || ctx.indicatorRow === true);
  // Endpoint position: `host.example:443` (port glued to a delegated DNS name,
  // then a boundary) is a network endpoint, never a `key: value` pair. Only a
  // `.` boundary must not be followed by a digit (`:443.5` is a number); the
  // next value of a multi-value cell may start with one (`h:443 198.51.…`).
  const portMatch = /^:(\d{1,5})(?=$|[\s,;)\]'"`\/|>]|\.(?!\d))/.exec(after);
  const hostPort = Boolean(portMatch) && Number(portMatch[1]) <= 65535 && hasDelegatedDnsSuffix(lower);
  // Key position: `token = value` / `"token": value` (never `token://`).
  const assignmentKey = !hostPort && /^["'`]?\s*(?:=(?!=)|:(?!\/\/)\s*(?:["'`\d[{]|true|false|null))/.test(after) && !declaredNetwork;
  const pathSegment = isPathSegmentPosition(before, after);
  Object.assign(signals, {
    suffix_strength: strength,
    code_shape: codeShape,
    label_semantics: label.semantics,
    label_kind: label.kind || null,
    inline_artifact_label: inlineArtifact,
    inline_network_relation: inlineNetwork,
    clause_artifact_words: clauseArtifact,
    clause_network_words: clauseNetwork,
    code_context: codeContext,
    explicit_indicator_row: explicitRow,
    assignment_key: assignmentKey,
    path_segment: pathSegment
  });

  // 1. Source-typed labels are authoritative for the reading (not for validity).
  //    Except a file-name label over a host the publisher defanged
  //    ("Filename | MD5 | Description" tables listing "databox9714[.]com | – |
  //    ClickFix C2"): nobody defangs a file name, so the defanged spelling of a
  //    delegated DNS name is the publisher's own network reading
  //    (tl-type-resolver-v33).
  const defangedHostUnderFileLabel =
    declaredArtifact && label.kind === 'file' && DEFANG_MARKER_RE.test(original) && hasDelegatedDnsSuffix(lower);
  if (declaredArtifact && !defangedHostUnderFileLabel) return out('technical_artifact', `${label.kind}_label`, true);
  // A machine-name label ("Hostname | kali[.]kali", "Computer name: WIN-X.lab")
  // over a value whose last label is no delegated DNS suffix names the
  // actor's workstation, not a resolvable host (HivePro 36057,
  // tl-type-resolver-v32). A "Domain" label keeps its authority below.
  if (declaredNetwork && !hasDelegatedDnsSuffix(lower) && !PRIVATE_USE_DNS_SUFFIXES.has(last) && (MACHINE_NAME_LABEL_RE.test(String(ctx.typeLabel || '').trim()) || MACHINE_NAME_LABEL_BEFORE_RE.test(before))) {
    return out('technical_artifact', 'machine_name_label', true);
  }
  if (declaredNetwork) {
    // Typed Domain *table* cells stay authoritative even for unusual suffixes
    // (`archive-sync.war`). A heading-inherited "Domains" label must not turn a
    // non-delegated file-extension token (`Node.js`) into a domain IOC.
    // A URL path file (`/letgovip.zip`) is not that domain either: `.zip` is
    // a gTLD, so the lead-in would otherwise promote the archive basename
    // (tl-type-resolver-v20).
    // Bare two-label file/gTLD collisions (`YEMPlayer.zip`) under an inherited
    // C2 / Domains label are still filenames unless the publisher defanged the
    // host or put it in a typed Domain table cell (tl-type-resolver-v27).
    const tableDeclared = ctx.form === 'table_row';
    const filePath = pathSegment && FILE_EXT_HINT.has(last);
    // Publisher defang of *this* host (`evil[.]zip` around raw `evil.zip`)
    // keeps the domain reading — do not treat that as a bare filename.
    const leaf = labels[0];
    const defangedHostSpelling =
      DEFANG_MARKER_RE.test(original) ||
      surrounding.toLowerCase().includes(`${leaf}[.]${last}`) ||
      surrounding.toLowerCase().includes(`${leaf}(.)${last}`) ||
      surrounding.toLowerCase().includes(`${leaf}{.}${last}`) ||
      surrounding.toLowerCase().includes(`${leaf}[dot]${last}`) ||
      surrounding.toLowerCase().includes(`${leaf}(dot)${last}`);
    const dualUseBareFilename =
      FILE_EXT_HINT.has(last) &&
      hasDelegatedDnsSuffix(lower) &&
      labels.length === 2 &&
      !defangedHostSpelling &&
      !tableDeclared;
    if (
      !filePath &&
      !dualUseBareFilename &&
      (tableDeclared || !FILE_EXT_HINT.has(last) || hasDelegatedDnsSuffix(lower))
    ) {
      return out('domain', 'declared_network_type', true);
    }
    // else fall through — FILE_EXT / other rules decide
  }

  // URN namespace-specific string (`urn:ms-drs:enterpriseregistration.windows.net`,
  // a token audience / resource identifier): the dotted name identifies a
  // resource inside the URN; nothing connects to it as written.
  if (URN_PREFIX_BEFORE_RE.test(before)) return out('technical_artifact', 'urn_identifier');

  // A macOS application bundle: a file whatever its .app suffix collides with
  // (tl-type-resolver-v35).
  if (
    last === 'app' && !DEFANG_MARKER_RE.test(original) && !/:\/\/$/.test(before) && !inlineNetwork &&
    (/^\/Contents(?:\/|$)/.test(after) || MAC_BUNDLE_NAME_RE.test(original))
  ) {
    return out('technical_artifact', 'file_mac_app_bundle');
  }
  if (PACKAGE_REGISTRY_HOSTS.has(lower) && PACKAGE_RELEASE_AFTER_RE.test(after)) {
    return out('technical_artifact', 'package_release_reference');
  }

  // 2. Parser knowledge: exact URL host / URL path basename.
  // Enrichment / OpenTip / VT lookup links put domains in their path
  // (`opentip.kaspersky.com/m4yuri.online/results`). That basename must not
  // demote the same string when the publisher also lists it as a defanged or
  // explicit IOC-row domain (tl-type-resolver-v19). File basenames
  // (`Themes2.zip`, `report.pdf`) stay artifacts.
  if (basenames.has(lower)) {
    const keepDomain =
      hasDelegatedDnsSuffix(lower) &&
      (explicitRow ||
        DEFANG_MARKER_RE.test(original) ||
        declaredNetwork ||
        inlineNetwork ||
        clauseNetwork);
    if (!keepDomain) return out('technical_artifact', 'url_path_basename');
  }
  if (hosts.has(lower)) return out('domain', 'url_host');

  // 2b. Standard-library namespaces of managed runtimes (`javax.tools`,
  //     `java.net.URLClassLoader`, `System.Net.Http`): a package / namespace
  //     path, never a host — even when the last label is a real TLD (.tools,
  //     .net). Declared network types and exact URL hosts were decided above.
  if (isRuntimeNamespace(labels)) return out('technical_artifact', 'runtime_namespace');

  // 3. Filesystem path segment (`.../app.war/x.jsp`, `dir\name.ext\file`): a
  //    directory or file inside a path, not a host. A URL authority (`//host`)
  //    is not a path segment, and a DNS-shaped suffix keeps the other rules.
  if (pathSegment && strength !== 'strong') return out('technical_artifact', 'path_segment');

  // 3a. Directory-tree listing entry (`│ ├── Makefile.pre.in`, `` `-- configure.ac ``,
  //     `tree` / `ls` output of a recovered toolkit): a file or directory name
  //     whatever ccTLD its extension collides with (.in, .ac, .md). A defanged
  //     spelling or a stated network relation keeps the other rules
  //     (tl-type-resolver-v28).
  if (TREE_LISTING_LEAD_RE.test(before) && !DEFANG_MARKER_RE.test(original) && !inlineNetwork && !clauseNetwork) {
    return out('technical_artifact', 'directory_listing_entry');
  }

  // 3b. A Rust source file ("Loader (build.rs)" beside a digest, "main.rs"):
  //     one bare name over the .rs ccTLD, written fanged, with no network
  //     wording around it, names a file. A defanged or declared .rs host
  //     ("ftp.exfil-mail[.]rs", "user@mail-host[.]rs") never reaches here or
  //     keeps its host reading (tl-type-resolver-v26).
  if (
    last === 'rs' && labels.length === 2 && labels[0].length <= 32 &&
    !DEFANG_MARKER_RE.test(original) && !surrounding.toLowerCase().includes(`${labels[0]}[.]rs`) &&
    !inlineNetwork && !clauseNetwork && !hosts.has(lower)
  ) {
    return out('technical_artifact', 'file_extension');
  }

  // 4. Filename shapes (extension in TLD position).
  if (FILE_EXT_HINT.has(last)) {
    const fileLabel = /(file\s*name|filename|file\s*:|dosya|资源|文件名|样本|payload|download|保存|lnk|resource|dropped|saved\s+as)/i.test(clause);
    if (fileLabel) return out('technical_artifact', 'file_label');
    // "qurl[.]sh | Exfiltration endpoint": the publisher defanged a delegated
    // DNS name in its own table row and nothing around it names a file or a
    // code object — the extension-like TLD (.sh, .zip, .py, .md) is a real one
    // here; nobody defangs a file name
    // (tl-type-resolver-v34).
    if (ctx.form === 'table_row' && DEFANG_MARKER_RE.test(original) && hasDelegatedDnsSuffix(lower) && !clauseArtifact && !inlineArtifact) {
      return out('domain', 'explicit_indicator_row');
    }
    if (labels.length >= 3) return out('technical_artifact', 'multi_dot_ext');
    if (labels.length === 2 && labels[0].length <= 32) return out('technical_artifact', 'file_extension');
    if (!inlineNetwork && !clauseNetwork) return out('technical_artifact', 'extension_without_host_context');
  }

  // 4b. Call syntax right at the token (`window.location.replace()`,
  //     `Foo.Bar.run(x)`) is code, not a hostname — unless the suffix is a
  //     DNS-shaped one ("evil.com(443)" stays a host with a port note).
  if (/^\s*\(/.test(after) && strength !== 'strong') return out('technical_artifact', 'code_call');
  // A call glued to the token with an empty / identifier / literal argument
  // (`reg.run(None)`, `app.run()`, `obj.get("k")`) is code even when the last
  // label is a real TLD (v13); a port note ("evil.com(443)") or spaced prose
  // ("evil.com (C2)") keeps the host reading.
  if (/^\((?:\s*\)|\s*(?:[A-Za-z_$][\w$.]*\s*[,)]|["'`[{]))/.test(after)) return out('technical_artifact', 'code_call');

  // 5. Inline label right at the token decides before generic clause words.
  // "a rule that keys on … the plain string evil.example": a detection string
  // is quoted text, not an artifact family; a DNS-shaped value stays a host
  // (tl-type-resolver-v34).
  const quotedTextOnly = strength === 'strong' && !codeShape && !codeContext && /\bstring\s*[:：]?\s*["'“‘`]?\s*$/i.test(before);
  if (inlineArtifact && !quotedTextOnly) return out('technical_artifact', artifactReasonFrom(before, 'inline_artifact_label'), true);
  if (inlineNetwork) return out('domain', 'network_relation', true);

  // 6. Assignment / key position (`agent.server.host = …`, `"a.b.c": …`) is a
  //    configuration key whatever the suffix looks like.
  if (assignmentKey) return out('technical_artifact', 'config_context');
  // 6a. Search-query field (`host.services: (port=22 AND …)` in a Censys /
  //     Shodan / KQL hunting query): a field name before a grouped condition,
  //     in a clause joined by upper-case boolean operators (tl-type-resolver-v23).
  if (!hostPort && !declaredNetwork && !inlineNetwork && /^:\s*\(/.test(after) && /\b(?:AND|OR|NOT)\b/.test(surrounding)) {
    return out('technical_artifact', 'query_field');
  }

  // 6b. Regular-expression fragment (`|currentversion.run\b|` in a hunting
  //     query): an alternation branch, inside a clause dense with regex
  //     syntax, whose unescaped dot is a wildcard — not a literal hostname
  //     (a regex for a host escapes its dots). No stated network relation
  //     (tl-type-resolver-v15).
  if (
    !inlineNetwork &&
    REGEX_BRANCH_BEFORE_RE.test(before) &&
    REGEX_BRANCH_AFTER_RE.test(after) &&
    (clause.match(REGEX_SYNTAX_TOKEN_RE) || []).length >= 2
  ) {
    return out('technical_artifact', 'regex_fragment');
  }

  // 7. Clause vocabulary: an artifact reading with no network relation stated.
  //    A DNS-shaped suffix is not overturned by loose clause words ("the module
  //    downloads from evil.com") — only by a label at the token.
  if (clauseArtifact && !clauseNetwork && strength !== 'strong') {
    return out('technical_artifact', artifactReasonFrom(clause, 'artifact_context'));
  }

  // 8. Symbolic identifier shape (case segmentation, underscores) is a code signal
  //    unless the source states a network relation for this exact token.
  //    A publisher defang marker (`EmbersAndBites[.]com`) is a network
  //    assertion — nobody defangs a class name — and so is an explicit IOC
  //    row: with a delegated DNS suffix either one keeps the host reading
  //    whatever the casing (tl-type-resolver-v16).
  if (codeShape) {
    if (hasDelegatedDnsSuffix(lower) && DEFANG_MARKER_RE.test(original)) return out('domain', 'defanged_mixed_case');
    if (strength === 'strong' && explicitRow) return out('domain', 'explicit_row_mixed_case');
    if (strength === 'strong' && clauseNetwork && !clauseArtifact) return out('domain', 'network_context_mixed_case');
    // Styled text ("chumchuru.Com, cycl.Top"): a lowercase host with a title-cased
    // delegated TLD, named as a domain or listed with others. "System.Net" and
    // "obj.Method" do not fit: their first label is capitalized or they stand alone.
    if (ctx.blockType !== 'code' && hasDelegatedDnsSuffix(lower) && TITLE_CASE_TLD_HOST_RE.test(original) &&
        (DOMAIN_NOUN_RE.test(clause) || (surrounding.match(TITLE_CASE_TLD_HOST_GLOBAL_RE) || []).length >= 2)) {
      return out('domain', 'title_case_tld_list');
    }
    return out('technical_artifact', codeContext ? 'code_context' : 'code_identifier_shape');
  }
  if (clauseNetwork && !clauseArtifact) {
    if (strength === 'weak' && CODE_WORD_LAST_LABEL_RE.test(last) && codeContext) return out('technical_artifact', 'code_context');
    return out('domain', 'network_context');
  }
  if (clauseArtifact && clauseNetwork) {
    // Both vocabularies: only a DNS-shaped suffix or an explicit indicator row can carry it.
    if (strength === 'strong' || explicitRow) return out('domain', 'network_context');
    return out('technical_artifact', artifactReasonFrom(clause, 'artifact_context'));
  }

  // 9. Provenance: an indicator row inside a publisher-curated indicator list
  //    is an explicit assertion even for an unusual suffix. For a weak /
  //    undelegated suffix the row must actually lead with the value or a label
  //    ("evil.lol", "C2: evil.lol", "- evil.lol"): a short descriptive line
  //    under a C2-named topic ("CPU count via <sysctl key>", "Physical RAM
  //    via <sysctl key>") names a system identifier, not a host.
  if (explicitRow && (strength === 'strong' || hasDelegatedDnsSuffix(lower) || rowLedByValueOrLabel(before))) {
    return out('domain', 'explicit_indicator_row');
  }
  if (explicitRow) signals.row_prose_lead = true;

  // 10. Syntax alone.
  if (labels.length === 2 && CODE_WORD_LAST_LABEL_RE.test(last) && strength !== 'strong') {
    return out('technical_artifact', 'method_suffix');
  }
  // A dotted token in code / configuration context needs stronger evidence than
  // syntax alone, but an unusual (non-public) suffix is not by itself disqualifying:
  // only a code-word / file-extension / implausible suffix is.
  if (strength === 'weak') return out('technical_artifact', codeContext ? 'code_block_weak_suffix' : 'no_network_semantics');
  return out('domain', 'hostname_shape');
}

/**
 * Is the token a segment of a filesystem / URL path rather than a host?
 * Preceded by a single `/` or `\` (not a `//` URL authority or a `\\` UNC
 * host), or followed by a `\` after a non-host position (Windows path).
 * @param {string} before text right before the token
 * @param {string} after text right after the token
 */
export function isPathSegmentPosition(before, after) {
  const b = String(before || '');
  const a = String(after || '');
  if (/(?:\/\/|\\\\)$/.test(b)) return false;
  if (/[\\/]$/.test(b)) return true;
  return /^\\/.test(a);
}

function artifactReasonFrom(text, fallback) {
  const fam = parseArtifactTypeLabel(text);
  if (fam?.kind === 'mutex') return 'single_instance_identifier_context';
  if (fam) return `${fam.kind}_context`;
  return fallback;
}

// ---------------------------------------------------------------------------
// Canonical IOC validity (final gate — AI cannot bypass)
// ---------------------------------------------------------------------------

const HASH_RE = { md5: /^[a-f0-9]{32}$/, sha1: /^[a-f0-9]{40}$/, sha256: /^[a-f0-9]{64}$/ };

/**
 * Does (type, value) have a valid canonical IOC shape? Used as the last gate
 * before any promotion / review eligibility / IOC creation.
 * @param {string} type
 * @param {string} value
 * @returns {{ ok: boolean, reason: string }}
 */
export function validateCanonicalIocValue(type, value) {
  const t = String(type || '').toLowerCase();
  const v = String(value || '').trim();
  if (!v) return { ok: false, reason: 'empty' };
  if (/\s/.test(v)) return { ok: false, reason: 'contains_whitespace' };
  switch (t) {
    case 'ip':
    case 'ipv6':
      return isValidIpAddress(v) ? { ok: true, reason: 'valid_ip' } : { ok: false, reason: 'invalid_ip' };
    case 'cidr': {
      const [addr, prefix] = v.split('/');
      const p = Number(prefix);
      if (!isValidIpAddress(addr) || !Number.isInteger(p)) return { ok: false, reason: 'invalid_cidr' };
      const max = addr.includes(':') ? 128 : 32;
      return p >= 0 && p <= max ? { ok: true, reason: 'valid_cidr' } : { ok: false, reason: 'invalid_cidr' };
    }
    case 'domain':
      return isHostnameSyntax(v) ? { ok: true, reason: 'hostname_syntax' } : { ok: false, reason: 'not_hostname_compatible' };
    case 'url': {
      const r = validateUrlCandidate(v);
      return r.ok ? { ok: true, reason: r.reason } : { ok: false, reason: r.reason };
    }
    case 'md5':
    case 'sha1':
    case 'sha256':
      return HASH_RE[t].test(v.toLowerCase()) ? { ok: true, reason: 'valid_hash' } : { ok: false, reason: 'invalid_hash' };
    case 'email':
      return parseEmailObservable(v).ok ? { ok: true, reason: 'email_syntax' } : { ok: false, reason: 'invalid_email' };
    default:
      return { ok: false, reason: 'unsupported_ioc_type' };
  }
}

/**
 * Explainable resolution record persisted with each candidate (admin diagnostics).
 * @param {{ raw: string, syntaxGuess: string, resolvedType: string, reason: string, promotion: 'eligible'|'excluded', signals?: object, normalizedPath?: string|null, port?: number|null, canonical?: { ok: boolean, reason: string }|null }} input
 */
export function buildTypeResolutionRecord(input) {
  return {
    resolver_version: OBSERVABLE_TYPE_RESOLVER_VERSION,
    raw: String(input.raw || '').slice(0, 300),
    syntax_guess: input.syntaxGuess || null,
    resolved_type: input.resolvedType || null,
    reason: input.reason || null,
    promotion: input.promotion || null,
    normalized_path: input.normalizedPath || undefined,
    port: input.port ?? undefined,
    canonical_valid: input.canonical ? input.canonical.ok : undefined,
    canonical_reason: input.canonical ? input.canonical.reason : undefined,
    signals: input.signals && Object.keys(input.signals).length ? input.signals : undefined
  };
}

/**
 * Coarse artifact family derived from the resolution reason (diagnostics / UI).
 * @param {string} reason
 */
export function artifactKindFor(reason) {
  const r = String(reason || '');
  if (/single_instance|mutex/.test(r)) return 'mutex';
  if (/^code_|method_suffix|code_block|runtime_namespace/.test(r)) return 'code';
  if (/url_path_basename|file_/.test(r) || r === 'multi_dot_ext' || r === 'extension_without_host_context') return 'file';
  if (r === 'path_segment') return 'path';
  const m = r.match(/^(config|registry|path|command|process|metadata|file|code)_(?:label|context)$/);
  if (m) return m[1];
  return 'identifier';
}
