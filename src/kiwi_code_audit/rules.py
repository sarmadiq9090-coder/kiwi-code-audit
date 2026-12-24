"""Small, explicit audit rules. No repository code is executed."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Iterator


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    confidence: str
    title: str
    remediation: str


SEVERITIES = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

RULES = {
    r.id: r for r in [
        Rule("KCA001", "high", "medium", "Potential hardcoded credential", "Move the credential into a secure secret store or environment variable; rotate any real exposed credential."),
        Rule("KCA002", "high", "high", "Potential embedded private key", "Remove private key material from source and rotate any real key."),
        Rule("KCA005", "medium", "low", "Private-key boundary processing candidate", "Confirm the key body is supplied by an approved secret store and is never embedded or logged."),
        Rule("KCA101", "high", "medium", "Python dynamic code execution", "Trace the input trust boundary. Avoid eval/exec on untrusted data; controlled test fixtures still require review, not automatic suppression."),
        Rule("KCA102", "high", "high", "Python subprocess with shell=True", "Prefer an explicit argument list and shell=False; validate untrusted arguments."),
        Rule("KCA103", "high", "medium", "Unsafe Python deserialization", "Avoid loading untrusted pickle or unsafe YAML; choose a safe format and parser."),
        Rule("KCA201", "high", "medium", "JavaScript dynamic code evaluation", "Avoid eval and Function with untrusted strings; use safe parsing or explicit dispatch."),
        Rule("KCA202", "high", "low", "JavaScript shell command execution candidate", "Verify the command data flow; prefer execFile or spawn with an argument array and shell disabled."),
        Rule("KCA301", "medium", "medium", "Rust unsafe block or function", "Review documented safety invariants and tests; prefer safe abstractions when possible."),
        Rule("KCA401", "high", "medium", "C# BinaryFormatter usage", "Replace unsafe binary deserialization with a safe supported format."),
        Rule("KCA402", "medium", "low", "C# potentially insecure certificate validation", "Review certificate validation callbacks; do not bypass TLS validation in production."),
        Rule("KCA501", "medium", "high", "GitHub Action not pinned to a full commit SHA", "Pin third-party actions to a reviewed full commit SHA or container digest."),
    ]
}

# Only fixed rule metadata is returned. Source literals are never included.
SECRET = re.compile(
    r"""(?i)\b(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|auth[_-]?token)[\'"]?\s*[:=]\s*(['"])([^'"\r\n]{12,256})\1"""
)
PLACEHOLDER = re.compile(r"(?i)^(?:your[_-]|replace[_-]|example[_-]|dummy[_-]|fake[_-]|sample[_-]|placeholder|changeme|test[_-]|\$\{|<)")
DOTENV_SECRET = re.compile(r"(?i)^\s*(?:export\s+)?(?:api[_-]?key|access[_-]?token|secret[_-]?key|client[_-]?secret|password|passwd|auth[_-]?token)\s*=\s*([^\s'\"#]{12,256})\s*(?:#.*)?$")
KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
# Narrow shell idioms that manipulate PEM delimiters without a literal key body.
# Everything else, including bare markers, malformed syntax and literal payloads,
# retains the original high-severity candidate. This is not shell parsing.
_PEM_KIND = r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY"
_PEM_SED = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_]*=\$\(sed -e 's/-----BEGIN (?P<kind>"
    + _PEM_KIND
    + r")-----//' -e 's/-----END (?P=kind)-----//' [~./A-Za-z0-9_-]+"
      r" \| tr -d ' \\n\\t'\)\s*$"
)
_PEM_ECHO = re.compile(
    r"^\s*\{ echo '-----BEGIN (?P<kind>"
    + _PEM_KIND
    + r""")-----'; echo "\$[A-Za-z_][A-Za-z0-9_]*" \| fold -w [0-9]{1,3}; """
      r"echo '-----END (?P=kind)-----'; \} > [~./A-Za-z0-9_-]+\s*$"
)


def private_key_rule(line: str, language: str) -> str:
    if language in {"workflow", "config"} and (
        _PEM_SED.fullmatch(line) or _PEM_ECHO.fullmatch(line)
    ):
        return "KCA005"
    return "KCA002"


JS_EVAL = re.compile(r"\b(?:eval|Function)\s*\(")
JS_SHELL = re.compile(r"\b(?:child_process\s*\.\s*exec(?:Sync)?|execSync)\s*\(")
RUST_UNSAFE = re.compile(r"\bunsafe\s*(?:\{|fn\b|impl\b|trait\b)")
CS_BINARY = re.compile(r"\bBinaryFormatter\b")
CS_CERT = re.compile(r"\bDangerousAcceptAnyServerCertificateValidator\b")
ACTION = re.compile(r"""^\s*(?:-\s*)?uses:\s*['"]?([^\s'"#]+)""")


def looks_like_secret(value: str) -> bool:
    return not PLACEHOLDER.match(value) and len(set(value)) >= 5


def line_rules(text: str, language: str) -> Iterator[tuple[str, int]]:
    for number, line in enumerate(text.splitlines(), start=1):
        for match in SECRET.finditer(line):
            if looks_like_secret(match.group(2)):
                yield "KCA001", number
                break
        if language == "dotenv":
            match = DOTENV_SECRET.match(line)
            if match and looks_like_secret(match.group(1)):
                yield "KCA001", number
        if KEY.search(line):
            yield private_key_rule(line, language), number
        # These are lexical review candidates, not semantic vulnerability proofs.
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*", "#")):
            continue
        if language == "javascript":
            if JS_EVAL.search(line):
                yield "KCA201", number
            if JS_SHELL.search(line):
                yield "KCA202", number
        elif language == "rust" and RUST_UNSAFE.search(line):
            yield "KCA301", number
        elif language == "csharp":
            if CS_BINARY.search(line):
                yield "KCA401", number
            if CS_CERT.search(line):
                yield "KCA402", number
        elif language == "workflow":
            match = ACTION.match(line)
            if match:
                target = match.group(1)
                if not target.startswith("./") and not (
                    re.search(r"@[0-9a-fA-F]{40}$", target)
                    or re.search(r"@sha256:[0-9a-fA-F]{64}$", target)
                ):
                    yield "KCA501", number


def qualified(node: ast.AST, aliases: dict[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        return f"{qualified(node.value, aliases)}.{node.attr}"
    return ""


def python_rules(tree: ast.AST) -> Iterator[tuple[str, int]]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = qualified(node.func, aliases)
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            yield "KCA101", node.lineno
        if name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_call", "subprocess.check_output"}:
            if any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                yield "KCA102", node.lineno
        if name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "yaml.unsafe_load"}:
            yield "KCA103", node.lineno
        if name == "yaml.load":
            loader = next((k.value for k in node.keywords if k.arg == "Loader"), None)
            if loader is None and len(node.args) > 1:
                loader = node.args[1]
            if loader is None or qualified(loader, aliases) not in {"yaml.SafeLoader", "yaml.CSafeLoader"}:
                yield "KCA103", node.lineno

# Independently implemented review candidates. No third-party rules are copied.
_ADDITIONAL = [
    Rule("KCA003", "high", "medium", "Provider token pattern", "Confirm whether this is a real access token; remove and rotate exposed credentials."),
    Rule("KCA004", "high", "medium", "Credential embedded in a URL", "Use a secret store instead of embedding credentials in a URL; rotate exposed credentials."),
    Rule("KCA105", "high", "medium", "Python shell execution", "Avoid using shell commands with untrusted values; prefer a fixed executable and explicit argument list."),
    Rule("KCA106", "high", "high", "Python TLS verification disabled", "Require certificate verification and configure an appropriate trusted CA."),
    Rule("KCA107", "medium", "high", "Python insecure temporary file name", "Use a securely created temporary file or directory."),
    Rule("KCA108", "medium", "medium", "Python legacy hash function", "Trace whether the digest protects integrity or authentication. Use a modern algorithm for security; document verified cache or identifier uses with usedforsecurity=False where supported."),
    Rule("KCA109", "medium", "medium", "Python archive extraction candidate", "Review extraction boundaries, Python version, and use a safe extraction filter for untrusted archives."),
    Rule("KCA110", "low", "medium", "Complex Python function", "Review decomposition and add tests for important branches; complexity is an estimate."),
    Rule("KCA203", "medium", "low", "JavaScript HTML injection candidate", "Trace whether HTML originates from untrusted input; prefer textContent or effective context-specific sanitization. An escaping function name alone is not proof of safety."),
    Rule("KCA204", "high", "medium", "JavaScript TLS verification disabled", "Keep TLS certificate checks enabled and configure an appropriate CA."),
    Rule("KCA302", "medium", "medium", "Rust transmute candidate", "Review validity, alignment, lifetime and safety invariants; prefer safe conversion."),
    Rule("KCA403", "medium", "medium", "C# legacy hash function", "Review security-sensitive uses and migrate to a modern algorithm where applicable."),
    Rule("KCA502", "high", "high", "GitHub Actions broad write permissions", "Grant only the job-level repository permissions actually required."),
    Rule("KCA503", "medium", "medium", "GitHub Actions privileged trigger", "Review pull_request_target workflows for untrusted code or inputs and restrict permissions."),
    Rule("KCA601", "medium", "medium", "Go shell execution candidate", "Review untrusted command arguments; prefer direct execution with explicit arguments."),
    Rule("KCA701", "medium", "medium", "Java runtime command execution", "Review data flow and use explicit argument lists without shell interpretation."),
    Rule("KCA801", "low", "medium", "Docker base image lacks digest pin", "Pin the reviewed base image digest when reproducibility and supply-chain policy require it."),
]
RULES.update({r.id: r for r in _ADDITIONAL})

_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{40,255}|xox[baprs]-[A-Za-z0-9-]{20,255})\b")
_CREDENTIAL_URL = re.compile(r"(?i)\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@'\"]{1,100}:([^\s/@'\"]{8,200})@")
_NEW_LEXICAL = {
    "javascript": (("KCA203", re.compile(r"\b(?:innerHTML\s*=(?!=)|document\s*\.\s*write\s*\()")), ("KCA204", re.compile(r"\brejectUnauthorized\s*:\s*false\b"))),
    "rust": (("KCA302", re.compile(r"\b(?:std::mem::|core::mem::|mem::)transmute\s*(?:::<|\()")),),
    "csharp": (("KCA403", re.compile(r"\b(?:MD5|SHA1)\s*\.\s*Create\s*\(")),),
    "workflow": (("KCA502", re.compile(r"^\s*permissions\s*:\s*write-all\s*(?:#.*)?$")), ("KCA503", re.compile(r"^\s*(?:on\s*:\s*|[-]\s*)?pull_request_target\s*(?::|$)"))),
    "go": (("KCA601", re.compile(r'\bexec\.Command(?:Context)?\s*\([^\n]{0,100}?"(?:sh|bash|cmd|powershell|pwsh)"\s*,')),),
    "java": (("KCA701", re.compile(r"\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(")),),
}
# A standalone assignment of an empty literal cannot introduce HTML markup.
# Require a simple receiver and explicit statement terminator: concatenation,
# templates, multiple statements and ambiguous syntax stay review candidates.
_EMPTY_HTML_CLEAR = re.compile(r"""^\s*[A-Za-z_$][\w$]*\.innerHTML\s*=\s*(?:''|"")\s*;\s*$""")
_FROM = re.compile(r"(?i)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s#]+)")


def extended_line_rules(text: str, language: str) -> Iterator[tuple[str, int]]:
    yield from line_rules(text, language)
    stages: set[str] = set()
    for number, line in enumerate(text.splitlines(), 1):
        if _TOKEN.search(line):
            yield "KCA003", number
        match = _CREDENTIAL_URL.search(line)
        if match and looks_like_secret(match.group(1)):
            yield "KCA004", number
        if line.strip().startswith(("//", "/*", "*", "#")):
            continue
        for rid, pattern in _NEW_LEXICAL.get(language, ()):
            if pattern.search(line):
                if rid == "KCA203" and _EMPTY_HTML_CLEAR.fullmatch(line):
                    continue
                yield rid, number
        if language == "dockerfile":
            match = _FROM.match(line)
            if match:
                target = match.group(1)
                if target.lower() not in stages | {"scratch"} and not target.startswith("$") and not re.search(r"@sha256:[0-9a-fA-F]{64}$", target):
                    yield "KCA801", number
                stage = re.search(r"(?i)\s+AS\s+([A-Za-z0-9._-]+)\s*$", line)
                if stage:
                    stages.add(stage.group(1).lower())


class _Complexity(ast.NodeVisitor):
    def __init__(self):
        self.score = 1
    def visit_If(self, node):
        self.score += 1
        self.generic_visit(node)
    visit_For = visit_AsyncFor = visit_While = visit_IfExp = visit_If
    def visit_BoolOp(self, node):
        self.score += max(0, len(node.values) - 1)
        self.generic_visit(node)
    def visit_ExceptHandler(self, node):
        self.score += 1
        self.generic_visit(node)
    def visit_Match(self, node):
        self.score += len(node.cases)
        self.generic_visit(node)
    def visit_comprehension(self, node):
        self.score += 1 + len(node.ifs)
        self.generic_visit(node)
    def visit_FunctionDef(self, node):
        pass
    visit_AsyncFunctionDef = visit_FunctionDef
    def visit_Lambda(self, node):
        pass
    def visit_ClassDef(self, node):
        pass


# Conservative local checks; no input values are returned in findings.
RULES.update({r.id:r for r in (
    Rule("KCA111","medium","high","Python mutable default value","Use None or an immutable default and construct mutable state inside the function."),
    Rule("KCA112","low","high","Python bare exception handler","Catch explicit exceptions or document and re-raise unexpected failures."),
    Rule("KCA113","medium","high","Python duplicate literal dictionary key","Remove the duplicate entry or confirm that the overwrite is intentional."),
    Rule("KCA114","low","medium","Blocking sleep directly inside async function","Use an asynchronous sleep or explicitly move blocking work off the event loop."),
    Rule("KCA115","high","medium","Local input reaches SQL execution candidate","Use parameterized queries and verify the database API; never construct SQL from untrusted input."),
    Rule("KCA116","high","medium","Local input reaches shell execution candidate","Avoid shell execution and validate an explicit argument list."),
    Rule("KCA117","high","medium","Local input reaches dynamic execution candidate","Do not execute input as code; use a constrained parser or explicit dispatch."),
    Rule("KCA901","medium","low","Android cleartext traffic enabled candidate","Review the manifest or network security configuration; prefer encrypted transport."),
    Rule("KCA902","medium","low","Android unconditional backup enabled candidate","Review backup and data extraction rules for sensitive application data."),
    Rule("KCA903","medium","low","Kotlin WebView JavaScript enabled candidate","Review trusted content, URL allowlists and JavaScript bridges before enabling scripts."),
)})
_NEW_LEXICAL["android_manifest"] = (
    ("KCA901",re.compile(r'android:usesCleartextTraffic\s*=\s*"true"')),
    ("KCA902",re.compile(r'android:allowBackup\s*=\s*"true"')),
)
_NEW_LEXICAL["kotlin"] = (
    ("KCA903",re.compile(r'\b(?:javaScriptEnabled\s*=\s*true|setJavaScriptEnabled\s*\(\s*true\s*\))')),
)


def local_python_quality(tree: ast.AST) -> Iterator[tuple[str,int]]:
    for node in ast.walk(tree):
        if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
            defaults = [*node.args.defaults,*node.args.kw_defaults]
            if any(isinstance(d,(ast.List,ast.Dict,ast.Set,ast.ListComp,ast.DictComp,ast.SetComp)) for d in defaults):
                yield "KCA111",node.lineno
            if isinstance(node,ast.AsyncFunctionDef):
                pending = list(node.body)
                while pending:
                    child = pending.pop()
                    if isinstance(child,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)):
                        continue
                    if isinstance(child,ast.Call) and isinstance(child.func,ast.Attribute) and isinstance(child.func.value,ast.Name) and child.func.value.id=="time" and child.func.attr=="sleep":
                        yield "KCA114",child.lineno
                    pending.extend(ast.iter_child_nodes(child))
        elif isinstance(node,ast.ExceptHandler) and node.type is None:
            yield "KCA112",node.lineno
        elif isinstance(node,ast.Dict):
            seen = set()
            for key in node.keys:
                if isinstance(key,ast.Constant) and isinstance(key.value,(str,bytes,int,float,complex,bool,type(None))):
                    if key.value in seen:
                        yield "KCA113",key.lineno
                    seen.add(key.value)


def extended_python_rules(tree: ast.AST) -> Iterator[tuple[str, int]]:
    yield from python_rules(tree)
    yield from local_python_quality(tree)
    from .taint import local_taint_rules
    yield from local_taint_rules(tree)
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                if alias.name != "*":
                    aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            visitor = _Complexity()
            for child in node.body:
                visitor.visit(child)
            if visitor.score > 12:
                yield "KCA110", node.lineno
        if not isinstance(node, ast.Call):
            continue
        name = qualified(node.func, aliases)
        if name in {"os.system", "os.popen"}:
            yield "KCA105", node.lineno
        if name == "ssl._create_unverified_context" or (
            name.startswith(("requests.", "httpx.")) and
            any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords)
        ):
            yield "KCA106", node.lineno
        if name == "tempfile.mktemp":
            yield "KCA107", node.lineno
        if name in {"hashlib.md5", "hashlib.sha1"} and not any(
            k.arg == "usedforsecurity" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords
        ):
            yield "KCA108", node.lineno
        if isinstance(node.func, ast.Attribute) and node.func.attr == "extractall" and not any(
            k.arg == "filter" and isinstance(k.value, ast.Constant) and k.value.value == "data" for k in node.keywords
        ):
            yield "KCA109", node.lineno

# Scope-limited defensive review candidates for more FastKiwi stacks.
_MORE_RULES = (
    Rule("KCA118","medium","medium","Local input reaches HTTP request candidate","Restrict destinations, schemes and redirects; verify network trust boundaries."),
    Rule("KCA119","medium","medium","Local input reaches file operation candidate","Constrain resolved paths to an approved root and validate authorization."),
    Rule("KCA120","high","medium","Local input reaches template or trusted HTML constructor","Keep templates fixed and pass untrusted values as escaped data."),
    Rule("KCA121","high","medium","Local input reaches unsafe deserialization candidate","Use a constrained data format and avoid executable deserialization."),
    Rule("KCA205","medium","medium","Potential wildcard postMessage destination","Set an expected origin and review message trust boundaries."),
    Rule("KCA206","high","medium","Electron Node integration enabled candidate","Disable Node integration for untrusted renderers and review IPC."),
    Rule("KCA207","high","medium","Electron context isolation disabled candidate","Enable context isolation and expose narrowly scoped preload APIs."),
    Rule("KCA208","high","medium","Electron web security disabled candidate","Keep browser security enforcement enabled."),
    Rule("KCA209","medium","low","React trusted HTML insertion candidate","Validate escaping or approved sanitization of HTML inputs."),
    Rule("KCA303","medium","low","Rust shell command construction candidate","Validate command and arguments and avoid unnecessary shell interpretation."),
    Rule("KCA404","medium","low","C# shell execution setting candidate","Review command selection and user-controlled arguments."),
    Rule("KCA405","medium","low","C# concatenated SQL construction candidate","Use parameters and verify actual SQL data flow."),
    Rule("KCA504","high","medium","Untrusted GitHub expression in inline run candidate","Pass event values through environment variables and safely quoted arguments."),
    Rule("KCA602","high","high","Go TLS validation disabled candidate","Keep TLS certificate and hostname verification enabled."),
    Rule("KCA603","medium","low","Go trusted template content candidate","Review origin of trusted HTML and script values."),
    Rule("KCA702","medium","low","Java object deserialization candidate","Avoid deserializing untrusted object streams and review filtering."),
    Rule("KCA802","medium","medium","Docker network content piped to shell candidate","Download a reviewed pinned artifact and verify integrity before use."),
    Rule("KCA904","low","low","Android exported component candidate","Review permission and intent authorization requirements."),
    Rule("KCA905","medium","medium","Kotlin WebView file URL access enabled candidate","Restrict file access and review trusted content and origins."),
    Rule("KCA1001","medium","medium","C/C++ unbounded string operation candidate","Use bounded appropriate interfaces and validate destination capacity."),
    Rule("KCA1002","medium","medium","C/C++ shell invocation candidate","Review command argument trust and avoid shell interpretation."),
    Rule("KCA1101","high","medium","Dart TLS acceptance callback candidate","Require trusted certificate verification."),
    Rule("KCA1201","medium","medium","PHP object deserialization candidate","Avoid unserializing untrusted input; use a constrained data format."),
    Rule("KCA1202","medium","medium","PHP shell command candidate","Review input handling and prefer explicit safe arguments."),
    Rule("KCA1301","medium","medium","Ruby object deserialization candidate","Avoid loading untrusted serialized Ruby objects."),
)
RULES.update({r.id:r for r in _MORE_RULES})
def _extend_language(name, rows):
    _NEW_LEXICAL[name]=_NEW_LEXICAL.get(name,())+tuple((i,re.compile(p)) for i,p in rows)
_extend_language("javascript",(
    ("KCA205",r"""\.postMessage\s*\([^\n]{0,180},\s*['"]\*['"]\s*\)"""),
    ("KCA206",r"\bnodeIntegration\s*:\s*true\b"),
    ("KCA207",r"\bcontextIsolation\s*:\s*false\b"),
    ("KCA208",r"\bwebSecurity\s*:\s*false\b"),
    ("KCA209",r"\bdangerouslySetInnerHTML\s*="),
))
_extend_language("rust",(("KCA303",r'\bCommand::new\s*\(\s*"(?:sh|bash|cmd|powershell|pwsh)"'),))
_extend_language("csharp",(("KCA404",r"\bUseShellExecute\s*=\s*true\b"),("KCA405",r'\b(?:SqlCommand|NpgsqlCommand)\s*\(\s*(?:\$"|@"[^"]*"\s*\+|"[^"]*"\s*\+)')))
_extend_language("workflow",(("KCA504",r"^\s*(?:-\s*)?run:\s+[^\n]{0,512}\$\{\{\s*github\.event\.(?:issue|pull_request|comment|discussion|review)\."),))
_extend_language("go",(("KCA602",r"\bInsecureSkipVerify\s*:\s*true\b"),("KCA603",r"\btemplate\.(?:HTML|JS|URL)\s*\(")))
_extend_language("java",(("KCA702",r"\bnew\s+ObjectInputStream\s*\("),))
_extend_language("dockerfile",(("KCA802",r"(?i)^\s*RUN\s+[^\n]{0,512}\b(?:curl|wget)\b[^\n]{0,512}\|\s*(?:sh|bash)\b"),))
_extend_language("android_manifest",(("KCA904",r'android:exported\s*=\s*"true"'),))
_extend_language("kotlin",(("KCA905",r"\b(?:allowUniversalAccessFromFileURLs|allowFileAccessFromFileURLs)\s*=\s*true\b"),))
_extend_language("cpp",(("KCA1001",r"\b(?:gets|strcpy|strcat|sprintf)\s*\("),("KCA1002",r"\b(?:system|popen)\s*\(")))
_extend_language("dart",(("KCA1101",r"\bbadCertificateCallback\s*=\s*[^\n]{0,150}(?:=>\s*true\b|return\s+true\b)"),))
_extend_language("php",(("KCA1201",r"\bunserialize\s*\("),("KCA1202",r"\b(?:shell_exec|passthru|system)\s*\(")))
_extend_language("ruby",(("KCA1301",r"\bMarshal\s*\.\s*(?:load|restore)\s*\("),))
