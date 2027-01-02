"""Fixed R114 handoff; isolated interpreter, no site/sitecustomize or payload selector."""
import sys
VERIFY = '/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/osruntime-word-fixtures-r119/repair-r1/verify.py'
sys.path.insert(0, '/home/researcher/apple-research/.venv/lib/python3.12/site-packages')
sys.path.insert(0, '/mnt/f/QQ下载/zz/research_artifacts/apple-m4-ipados-17.6.1-20261202/reconstruction/firmware-runtime/osruntime-word-fixtures-r119/repair-r1')
sys.argv = [VERIFY, '--execute-after-root-release']
with open(VERIFY, 'rb') as source:
    code = compile(source.read(), VERIFY, 'exec')
exec(code, {'__name__': '__main__', '__file__': VERIFY,
            '__package__': None, '__spec__': None, '__cached__': None})
