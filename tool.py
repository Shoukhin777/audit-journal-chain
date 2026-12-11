# Created and owned by Shoukhin.
"""Bounded canonical JSON hash-chain laboratory."""
import hashlib
import hmac
import json
import re

GENESIS="0"*64
DOMAIN=b"audit-journal-chain/v1\x00"
MAX_RECORD_BYTES=65536
MAX_RECORDS=10000
MAX_DEPTH=32

def is_hash(v):
    return isinstance(v,str) and re.fullmatch(r"[0-9a-f]{64}",v) is not None

def validate(value,depth=0):
    if depth>MAX_DEPTH: raise ValueError("record depth limit")
    if value is None or type(value) in (str,bool):
        return
    if type(value) is int:
        if not -(2**63)<=value<2**63: raise ValueError("integer range")
        return
    if isinstance(value,list):
        for item in value: validate(item,depth+1)
        return
    if isinstance(value,dict):
        for key,item in value.items():
            if not isinstance(key,str): raise ValueError("string keys required")
            validate(item,depth+1)
        return
    raise ValueError("unsupported record value")

def canonical(record):
    if not isinstance(record,dict): raise ValueError("record object required")
    validate(record)
    data=json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    if len(data)>MAX_RECORD_BYTES: raise ValueError("record too large")
    return data

def record_hash(index,previous,data):
    return hashlib.sha256(DOMAIN+index.to_bytes(8,"big")+bytes.fromhex(previous)+len(data).to_bytes(8,"big")+data).hexdigest()

def build(records):
    if not isinstance(records,list) or len(records)>MAX_RECORDS:
        raise ValueError("invalid record inventory")
    chain=[]
    previous=GENESIS
    for i,record in enumerate(records):
        data=canonical(record)
        head=record_hash(i,previous,data)
        chain.append({"index":i,"previous":previous,"record":json.loads(data),"hash":head})
        previous=head
    return chain

def verify(chain,expected_head=None,expected_count=None):
    if not isinstance(chain,list) or len(chain)>MAX_RECORDS:
        raise ValueError("invalid chain inventory")
    if expected_head is not None and not is_hash(expected_head):
        raise ValueError("invalid expected head")
    if expected_count is not None and (type(expected_count) is not int or not 0<=expected_count<=MAX_RECORDS):
        raise ValueError("invalid expected count")
    previous=GENESIS
    def fail(reason,index,count):
        return {"valid":False,"reason":reason,"failing_index":index,"verified_count":count}
    for i,entry in enumerate(chain):
        if not isinstance(entry,dict) or set(entry)!={"index","previous","record","hash"} or type(entry["index"]) is not int or entry["index"]!=i:
            return fail("entry_structure",i,i)
        if not is_hash(entry["previous"]) or not hmac.compare_digest(entry["previous"],previous):
            return fail("previous_mismatch",i,i)
        try:
            data=canonical(entry["record"])
        except (ValueError,TypeError,RecursionError):
            return fail("invalid_record",i,i)
        head=record_hash(i,previous,data)
        if not is_hash(entry["hash"]) or not hmac.compare_digest(head,entry["hash"]):
            return fail("digest_mismatch",i,i)
        previous=head
    if expected_count is not None and len(chain)!=expected_count:
        return fail("count_mismatch",None,len(chain))
    if expected_head is not None and not hmac.compare_digest(previous,expected_head):
        return fail("checkpoint_mismatch",None,len(chain))
    return {"valid":True,"reason":"ok","failing_index":None,"verified_count":len(chain)}
