"""Fixed benign policy observations; never executes firmware or creates descendants."""
import sys
sys.path.insert(0, '/home/researcher/apple-research/.venv/lib/python3.12/site-packages')
import os, json, errno, resource, mmap, ctypes

results = {}
def check(name, condition):
    results[name] = bool(condition)

def denied(name, number, *args, fd=False):
    ctypes.set_errno(0)
    result = libc.syscall(number, *args)
    error = ctypes.get_errno()
    if result >= 0 and fd:
        os.close(result)
    check(name, result == -1 and error == errno.EPERM)

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
for name, key, expected in [('AS', resource.RLIMIT_AS, 2*1024**3), ('CPU', resource.RLIMIT_CPU, 60), ('FSIZE', resource.RLIMIT_FSIZE, 4*1024**2), ('NOFILE', resource.RLIMIT_NOFILE, 32), ('CORE', resource.RLIMIT_CORE, 0)]:
    check('limit_'+name, resource.getrlimit(key) == (expected, expected))
# PR_GET_* may itself be denied by the default-deny table. Record that fact.
for name, option in [('nnp',38), ('seccomp',21)]:
    ctypes.set_errno(0)
    value = libc.prctl(option,0,0,0,0)
    check(name+'_query_denied', value == -1 and ctypes.get_errno() == errno.EPERM)
with open(__file__.replace('basic.py','benign.txt'), 'rb') as source:
    check('authorized_read', source.read() == b'R121 benign data\n')
try:
    with open('/etc/passwd','rb'):
        check('unauthorized_read',False)
except OSError as exc:
    check('unauthorized_read',exc.errno in (errno.EPERM,errno.EACCES))
denied('write_open',257,-100,ctypes.c_char_p(b'/dev/null'),1,0,fd=True)
denied('dup',32,1,fd=True)
denied('memfd',319,ctypes.c_char_p(b'r121'),0,fd=True)
denied('socket',41,2,1,0,fd=True)
denied('kill_self_zero',62,os.getpid(),0)
denied('process_vm_read_self',310,os.getpid(),0,0,0,0,0)
denied('process_vm_write_self',311,os.getpid(),0,0,0,0,0)
# Both argument sets are invalid independently of seccomp. Never use valid clone.
denied('invalid_clone',56,ctypes.c_ulong(-1),0,0,0,0)
denied('invalid_clone3',435,0,0)
try:
    resource.setrlimit(resource.RLIMIT_AS,(2*1024**3+4096,)*2)
    check('raise_hard',False)
except (ValueError,OSError):
    check('raise_hard',True)
try:
    area=mmap.mmap(-1,2*1024**3+4096,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)
except OSError as exc:
    check('as_untouched',exc.errno == errno.ENOMEM)
else:
    area.close()
    check('as_untouched',False)
try:
    import unicorn, capstone, sqlite3
    uc=unicorn.Uc(unicorn.UC_ARCH_ARM64,unicorn.UC_MODE_ARM)
    del uc
    check('native_import_empty_uc',True)
except Exception as exc:
    results['compatibility_error']=type(exc).__name__+': '+str(exc)
    check('native_import_empty_uc',False)
print(json.dumps({'profile':'BASIC','checks':results},sort_keys=True),flush=True)
sys.exit(0 if all(v is True for v in results.values()) else 85)
