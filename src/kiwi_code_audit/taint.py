"""Limited, non-executing Python local data-flow review.

Names and literal values never leave this module. Unsupported operations are
not interpreted as safe; the result is explicitly a local review candidate.
"""
from __future__ import annotations
import ast

SHELL_CALLS = {"os.system","os.popen","subprocess.getoutput","subprocess.getstatusoutput"}
SUBPROCESS = {"subprocess.run","subprocess.Popen","subprocess.call","subprocess.check_call","subprocess.check_output"}
BUILTINS = {"input","eval","exec","str","open"}
SCOPES = (ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)


def _scope_nodes(body):
    pending = list(reversed(body))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node,SCOPES):
            pending.extend(reversed(list(ast.iter_child_nodes(node))))


def _aliases(statement, aliases):
    if isinstance(statement,ast.Import):
        for alias in statement.names:
            aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
    elif isinstance(statement,ast.ImportFrom) and not statement.level and statement.module:
        for alias in statement.names:
            if alias.name!="*":
                aliases[alias.asname or alias.name] = statement.module+"."+alias.name


def _qualified(node, aliases, bound, depth=0):
    if depth>30:
        return ""
    if isinstance(node,ast.Name):
        if node.id in aliases:
            return aliases[node.id]
        return "builtins."+node.id if node.id in BUILTINS and node.id not in bound else ""
    if isinstance(node,ast.Attribute):
        base = _qualified(node.value,aliases,bound,depth+1)
        return base+"."+node.attr if base else ""
    return ""


def _source(node, env, aliases, bound, depth=0):
    """Return only source line number for a supported local expression."""
    if node is None or depth>30:
        return None
    def child(value):
        return _source(value,env,aliases,bound,depth+1)
    if isinstance(node,ast.Name):
        return env.get(node.id)
    name = _qualified(node,aliases,bound)
    if name in {"sys.argv","flask.request.args","flask.request.form","flask.request.json","flask.request.values","flask.request.data"}:
        return node.lineno
    if isinstance(node,ast.Call):
        function = _qualified(node.func,aliases,bound)
        if function in {"builtins.input","flask.request.get_json","flask.request.get_data"} or function in {
            "flask.request.args.get","flask.request.form.get","flask.request.values.get"}:
            return node.lineno
        if function=="builtins.str":
            return next((line for arg in node.args if (line:=child(arg)) is not None),None)
        if isinstance(node.func,ast.Attribute) and node.func.attr in {"format","format_map","join","strip","replace","decode","encode","lower","upper"}:
            values = [node.func.value,*node.args,*(kw.value for kw in node.keywords)]
            return next((line for arg in values if (line:=child(arg)) is not None),None)
        return None
    if isinstance(node,(ast.BinOp,ast.JoinedStr,ast.FormattedValue,ast.Subscript,ast.Attribute,ast.List,ast.Tuple,ast.Set,ast.Dict)):
        return next((line for arg in ast.iter_child_nodes(node) if (line:=child(arg)) is not None),None)
    return None


def _sink(call, env, aliases, bound):
    name = _qualified(call.func,aliases,bound)
    def arg(index, *names):
        if index<len(call.args):
            return call.args[index]
        return next((k.value for k in call.keywords if k.arg in names),None)
    def tainted(value):
        return _source(value,env,aliases,bound) is not None
    clients = {"requests","httpx"}
    prefix,_,method=name.rpartition(".")
    if (prefix in clients and method in {"get","post","put","patch","delete","head","options","request"}) or name in {"urllib.request.urlopen","urllib.request.Request"}:
        if tainted(arg(1 if method=="request" else 0,"url")):
            return "KCA118",call.lineno
    if name in {"builtins.open","io.open","os.remove","os.unlink","os.rmdir","shutil.rmtree","flask.send_file"}:
        if tainted(arg(0,"file","path","filename","path_or_file")):
            return "KCA119",call.lineno
    if name in {"flask.render_template_string","jinja2.Template","markupsafe.Markup"} and tainted(arg(0,"source","s")):
        return "KCA120",call.lineno
    if name in {"pickle.loads","dill.loads","yaml.unsafe_load","marshal.loads"} and tainted(arg(0,"data","stream","bytes")):
        return "KCA121",call.lineno
    if not tainted(arg(0,"query","sql","args","source")):
        return None
    # SQL query candidate only: bound parameters in subsequent arguments do not
    # mark a constant query string as tainted.
    if isinstance(call.func,ast.Attribute) and call.func.attr in {"execute","executemany","executescript"}:
        return "KCA115",call.lineno
    if name in SHELL_CALLS or name in SUBPROCESS and any(
        kw.arg=="shell" and isinstance(kw.value,ast.Constant) and kw.value.value is True for kw in call.keywords
    ):
        return "KCA116",call.lineno
    if name in {"builtins.eval","builtins.exec"}:
        return "KCA117",call.lineno
    return None


def _bindings(body,args=None):
    names = set()
    if args:
        names.update(a.arg for a in (*args.posonlyargs,*args.args,*args.kwonlyargs))
        names.update(a.arg for a in (args.vararg,args.kwarg) if a)
    for node in _scope_nodes(body):
        if isinstance(node,ast.Name) and isinstance(node.ctx,(ast.Store,ast.Del)):
            names.add(node.id)
        elif isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node,(ast.Import,ast.ImportFrom)):
            names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node,(ast.ExceptHandler,ast.MatchAs,ast.MatchStar)) and node.name:
            names.add(node.name)
        elif isinstance(node,ast.MatchMapping) and node.rest:
            names.add(node.rest)
    return names


def _calls(statement):
    # Do not inspect nested branches/scopes using the wrong lexical environment.
    if isinstance(statement,SCOPES):
        return
    for value in ast.iter_child_nodes(statement):
        if isinstance(value,ast.stmt) or isinstance(value,(SCOPES,ast.comprehension)):
            continue
        for node in _scope_nodes([value]):
            if isinstance(node,ast.Call):
                yield node


def local_taint_rules(tree):
    """Straight-line assignments and independent branch bodies; no interprocedural inference."""
    global_aliases = {}
    if not isinstance(tree,ast.Module):
        return
    # Only direct top-level imports; reassignments shadow inherited aliases.
    for statement in tree.body:
        if isinstance(statement,(ast.Import,ast.ImportFrom)):
            _aliases(statement,global_aliases)
        else:
            for name in _bindings([statement]):
                global_aliases.pop(name,None)
    scopes = [(tree.body,{},None,set())]
    while scopes:
        body,inherited,args,ancestor_bound = scopes.pop()
        local_bound = _bindings(body,args)
        aliases = {k:v for k,v in inherited.items() if k not in local_bound}
        bound = local_bound | ancestor_bound
        # Nested functions inherit only unshadowed outer aliases. Class bodies
        # are not enclosing lexical scopes for their methods.
        child_aliases = global_aliases if args is None else dict(aliases)
        containers = [body]
        while containers:
            for node in _scope_nodes(containers.pop()):
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    scopes.append((node.body,child_aliases,node.args,bound))
                elif isinstance(node,ast.ClassDef):
                    containers.append(node.body)
        # A branch receives a copy of prior facts; facts are not propagated
        # beyond unsupported control flow. This is deliberate conservative coverage.
        pending = [(body,{},aliases)]
        while pending:
            block,env,aliases = pending.pop()
            for statement in block:
                if isinstance(statement,SCOPES):
                    env.pop(getattr(statement,"name",""),None)
                    aliases.pop(getattr(statement,"name",""),None)
                    continue
                for call in _calls(statement):
                    match = _sink(call,env,aliases,bound)
                    if match:
                        yield match
                if isinstance(statement,(ast.Import,ast.ImportFrom)):
                    for name in _bindings([statement]):
                        env.pop(name,None)
                    _aliases(statement,aliases)
                elif isinstance(statement,(ast.Assign,ast.AnnAssign)):
                    targets = statement.targets if isinstance(statement,ast.Assign) else [statement.target]
                    source = _source(statement.value,env,aliases,bound)
                    for target in targets:
                        if isinstance(target,ast.Name):
                            aliases.pop(target.id,None)
                            if source is None:
                                env.pop(target.id,None)
                            else:
                                env[target.id] = source
                        else:
                            env.clear()
                            for name in _bindings([target]):
                                aliases.pop(name,None)
                elif isinstance(statement,ast.If):
                    pending.extend((branch,dict(env),dict(aliases)) for branch in (statement.body,statement.orelse) if branch)
                    env.clear()
                    for name in _bindings([statement]):
                        aliases.pop(name,None)
                elif not isinstance(statement,(ast.Expr,ast.Return,ast.Pass,ast.Raise)):
                    # Unsupported mutation/control flow invalidates straight-line facts.
                    env.clear()
                    for name in _bindings([statement]):
                        aliases.pop(name,None)
                elif isinstance(statement,ast.Expr):
                    for name in _bindings([statement]):
                        env.pop(name,None)
                        aliases.pop(name,None)
