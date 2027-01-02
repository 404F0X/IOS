"""Only the manager-owned stdout object is written; fixed bounded attempt."""
import os, errno
chunk=b'R121 FSIZE\n'*4096
try:
    for _ in range(100):
        offset=0
        while offset<len(chunk):
            offset+=os.write(1,chunk[offset:])
except OSError as exc:
    os._exit(86 if exc.errno == errno.EFBIG else 87)
os._exit(88)
