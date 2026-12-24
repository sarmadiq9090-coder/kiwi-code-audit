"""Read-only Windows PE preflight and optional hash-associated reputation."""
from __future__ import annotations
import hashlib
import struct
import time
from collections import Counter
from pathlib import Path
from .insights_common import envelope
from .antivirus import _scan_bytes
from .paths import safe_read
from .security import virustotal_lookup, virustotal_report

MAX_EXE_BYTES = 128*1024*1024
MACHINES = {0x14c:"x86",0x8664:"x64",0xaa64:"arm64"}


def _pe(data: bytes) -> dict:
    if len(data)<64 or data[:2]!=b"MZ":
        raise ValueError("Missing DOS header")
    offset = struct.unpack_from("<I",data,60)[0]
    if offset<64 or offset+24>len(data) or data[offset:offset+4]!=b"PE\0\0":
        raise ValueError("Invalid PE signature")
    machine,count,_,_,_,opt_size,flags = struct.unpack_from("<HHIIIHH",data,offset+4)
    optional = offset+24
    sections_at = optional+opt_size
    headers_end = sections_at+40*count
    if not 1<=count<=96 or opt_size<96 or headers_end>len(data) or not flags&2 or flags&0x2000:
        raise ValueError("Not a supported executable image")
    magic = struct.unpack_from("<H",data,optional)[0]
    minimum = {0x10b:96,0x20b:112}.get(magic)
    if minimum is None or opt_size<minimum:
        raise ValueError("Invalid optional header")
    if machine in (0x8664,0xaa64) and magic!=0x20b or machine==0x14c and magic!=0x10b:
        raise ValueError("Inconsistent executable architecture")
    directory_count = struct.unpack_from("<I",data,optional+minimum-4)[0]
    if directory_count>(opt_size-minimum)//8:
        raise ValueError("Invalid data-directory count")
    headers_size = struct.unpack_from("<I",data,optional+60)[0]
    if not headers_end<=headers_size<=len(data):
        raise ValueError("Invalid header size")
    intervals = []
    writable_executable = 0
    for i in range(count):
        pos = sections_at+40*i
        size,raw = struct.unpack_from("<II",data,pos+16)
        characteristics = struct.unpack_from("<I",data,pos+36)[0]
        writable_executable += bool(characteristics&0x80000000 and characteristics&0x20000000)
        if size:
            if raw<headers_size or raw+size>len(data):
                raise ValueError("Invalid section bounds")
            intervals.append((raw,raw+size))
    intervals.sort()
    if any(a[1]>b[0] for a,b in zip(intervals,intervals[1:])):
        raise ValueError("Overlapping executable sections")
    cert_present = False
    if directory_count>=5:
        cert,size = struct.unpack_from("<II",data,optional+minimum+8*4)
        if cert or size:
            if not cert or size<8 or cert%8 or cert<max([headers_size,*[x[1] for x in intervals]]) or cert+size>len(data):
                raise ValueError("Invalid certificate table")
            cursor = cert
            cert_end = cert+size
            entries = 0
            while cursor<cert_end:
                if cursor+8>cert_end:
                    raise ValueError("Truncated certificate")
                length,revision,certificate_type = struct.unpack_from("<IHH",data,cursor)
                if length<8 or cursor+length>cert_end or revision not in (0x100,0x200):
                    raise ValueError("Invalid certificate entry")
                cert_present |= certificate_type==2 and length>8
                cursor += (length+7)&~7
                entries+=1
                if entries>1000:
                    raise ValueError("Certificate entry limit")
            if cursor!=cert_end:
                raise ValueError("Invalid certificate alignment")
    return {"machine":MACHINES.get(machine,"other"),"format":"PE32+" if magic==0x20b else "PE32",
            "sections":count,"writable_executable_sections":writable_executable,
            "embedded_pkcs7_table_present":cert_present,"authenticode_verified":False}


def exe_preflight(path: Path, vt_path: Path | None = None, max_age_days: int = 30, *, lookup: bool = False, allow_network: bool = False, confirm_permitted_use: bool = False, clamav_dir: Path | None = None, isolated_runner: bool = False) -> dict:
    """Hash and inspect a chosen executable; never load or execute it."""
    if type(max_age_days) is not int or not 1<=max_age_days<=365:
        raise ValueError("Invalid reputation age")
    if lookup and (vt_path is not None or allow_network is not True or confirm_permitted_use is not True):
        raise ValueError("Select one reputation source and explicitly authorize permitted network use")
    if not lookup and (allow_network or confirm_permitted_use):
        raise ValueError("Network flags require a hash lookup")
    if (clamav_dir is not None) != (isolated_runner is True):
        raise ValueError("ClamAV requires an explicit trusted scanner directory and isolated runner")
    errors = Counter()
    antivirus = None
    digest = None
    size = None
    metadata = None
    reputation = None
    try:
        data = safe_read(Path(path),MAX_EXE_BYTES)
        digest = hashlib.sha256(data).hexdigest()
        size = len(data)
        metadata = _pe(data)
    except (OSError,ValueError,struct.error,MemoryError):
        errors["executable_not_parsed"] += 1
    if digest is not None and metadata is not None and lookup:
        reputation = virustotal_lookup(digest,allow_network,confirm_permitted_use)
    elif digest is not None and vt_path is not None:
        reputation = virustotal_report(vt_path,digest)
    if reputation is not None:
        errors.update(reputation["incomplete_reasons"])
        date = reputation["last_analysis_epoch"]
        now = int(time.time())
        if date is not None and (date>now+300 or now-date>max_age_days*86400):
            errors["reputation_not_fresh"] += 1
    else:
        errors["reputation_report_missing"] += 1
    if clamav_dir is not None:
        if digest is not None and size:
            antivirus = _scan_bytes(data,Path(path),clamav_dir,isolated_runner=isolated_runner)
            errors.update(antivirus["incomplete_reasons"])
        else:
            errors["antivirus_input_unavailable"] += 1
    flagged = (reputation is not None and reputation["result"]=="fail") or (antivirus is not None and antivirus["result"]=="fail")
    return {**envelope("exe_preflight",errors),"sha256":digest,"size_bytes":size,"pe":metadata,
            "reputation":reputation,"antivirus":antivirus,
            "antivirus_scan_executed":bool(antivirus and antivirus["complete"] and antivirus["scan_attempted"]),"signature_verified":False,
            "max_reputation_age_days":max_age_days,
            "scope":"Static PE checks, optional historic hash report and optional trusted ClamAV snapshot scan; verify Windows signatures independently",
            "result":"fail" if flagged else "incomplete" if errors else "review"}
