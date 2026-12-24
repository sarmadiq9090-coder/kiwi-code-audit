"""Explicit digest-pinned data-only literal review packs; never load executable rules."""
from __future__ import annotations
import hashlib
import json
import re
import tokenize
import io
from collections import Counter
from pathlib import Path
from .adapters import _object,_not_constant
from .insights_common import envelope, project_inventory
from .insights import LIMITS
from .paths import safe_read,read_under
from .scanner import language_for
from .rules import SEVERITIES

ID=re.compile(r"LOCAL-[A-Z0-9][A-Z0-9_-]{0,47}\Z")
HASH=re.compile(r"[0-9a-f]{64}\Z")
LANGUAGES={"python","javascript","rust","csharp","cpp","go","java","kotlin","dart","php","ruby","swift","workflow","dockerfile","config","dotenv","android_manifest"}

def review_rule_pack(root: Path, pack_path: Path, expected_sha256: str) -> dict:
    if not isinstance(expected_sha256,str) or not HASH.fullmatch(expected_sha256):
        raise ValueError("Require independently reviewed lowercase SHA-256")
    raw=safe_read(Path(pack_path),128*1024)
    if hashlib.sha256(raw).hexdigest()!=expected_sha256:
        raise ValueError("Rule pack digest differs")
    obj=json.loads(raw,object_pairs_hook=_object,parse_constant=_not_constant)
    if not isinstance(obj,dict) or set(obj)!={"schema_version","rules"} or obj["schema_version"]!="1" or not isinstance(obj["rules"],list) or not 1<=len(obj["rules"])<=100:
        raise ValueError("Invalid data-only rule pack")
    pack={}
    for rule in obj["rules"]:
        if not isinstance(rule,dict) or set(rule)!={"id","language","severity","literal"}:
            raise ValueError("Invalid rule")
        i,lang,severity,literal=(rule[k] for k in ("id","language","severity","literal"))
        if not isinstance(i,str) or not ID.fullmatch(i) or i in pack or not isinstance(lang,str) or lang not in LANGUAGES or not isinstance(severity,str) or severity not in SEVERITIES or not isinstance(literal,str) or not 8<=len(literal)<=128 or not re.fullmatch(r"[ -~]+",literal):
            raise ValueError("Invalid literal rule")
        pack[i]=(lang,severity,literal)
    root,identity,observed,errors=project_inventory(root)
    files=observed["sources"]
    total=scanned=0
    findings=[]
    hits=work=0
    flagged=False
    by_lang={}
    for i,(lang,sev,literal) in pack.items():
        by_lang.setdefault(lang,[]).append((i,sev,literal))
    min_len={lang:min(len(literal) for _,_,literal in rules) for lang,rules in by_lang.items()}
    for name in files:
        lang=language_for(Path(name))
        if lang not in by_lang:
            continue
        if scanned>=LIMITS.max_files or total>=LIMITS.max_total_bytes:
            errors["pack_scan_budget"]+=1;break
        try:
            data=read_under(root,Path(name),min(LIMITS.max_file_bytes,LIMITS.max_total_bytes-total),identity)
            total+=len(data)
            encoding=tokenize.detect_encoding(io.BytesIO(data).readline)[0] if lang=="python" else "utf-8-sig"
            text=data.decode(encoding)
            scanned+=1
            for line,source in enumerate(text.splitlines(),1):
                if len(source)<min_len[lang]:
                    continue
                work+=len(by_lang[lang])
                if work>5_000_000:
                    errors["pack_comparison_budget"]+=1
                    break
                for i,sev,literal in by_lang[lang]:
                    if literal in source:
                        hits+=1
                        flagged |= sev in {"critical","high"}
                        if len(findings)<LIMITS.max_findings:
                            findings.append({"id":i,"severity":sev,"path":name,"line":line})
                        else:
                            errors["pack_finding_limit"]+=1
        except (OSError,ValueError,UnicodeError,LookupError,MemoryError,SyntaxError):
            errors["pack_input_unreadable"]+=1
        if errors["pack_comparison_budget"]:
            break
    if not scanned:
        errors["no_matching_languages"]+=1
    return {**envelope("literal_rule_pack_review",errors),"pack_sha256":expected_sha256,"rules":len(pack),
            "files_scanned":scanned,"matches_observed":hits,"findings":findings,
            "scope":"Explicit reviewed digest-pinned literal patterns only; not executable, semantic, authenticated or a release gate",
            "result":"fail" if flagged else "incomplete" if errors else "review"}
