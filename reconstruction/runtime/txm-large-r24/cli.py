"""Native class-0x2e registration against an explicit persistent state snapshot."""
import argparse, ctypes, hashlib, json, pathlib

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--state',required=True,type=pathlib.Path)
    p.add_argument('--blob',required=True,type=pathlib.Path)
    p.add_argument('--output',required=True,type=pathlib.Path)
    a=p.parse_args(); state=bytearray(a.state.read_bytes());blob=a.blob.read_bytes()
    if len(state)!=0x140000 or not 0x800<len(blob)<=0x1000: p.error('requires 0x140000-byte state and 2049..4096-byte blob')
    if a.output.exists():p.error('output must be new')
    state[0x90000:0x90000+len(blob)]=blob
    lib=ctypes.CDLL(str(pathlib.Path(__file__).parent/'liblarge.so'))
    lib.register_large.argtypes=[ctypes.c_void_p,ctypes.c_uint64]
    arr=(ctypes.c_ubyte*len(state)).from_buffer(state)
    status=lib.register_large(arr,len(blob))
    if status:raise SystemExit('native precondition failure '+str(status))
    a.output.write_bytes(state)
    print(json.dumps(dict(adapter_status=status,blob_sha256=hashlib.sha256(blob).hexdigest(),state_sha256=hashlib.sha256(state).hexdigest(),object=hex(int.from_bytes(state[0x133c20:0x133c28],'little')),boundary='handler output',signature_policy='not evaluated')))

if __name__=='__main__':main()
