"""Single authorized corrected batch, preserving actual primary traceback."""
import runpy,pathlib,traceback,json,os
D=pathlib.Path(__file__).resolve().parent
try:runpy.run_path(str(D/'checks.py'),run_name='__main__')
except BaseException as exc:
 (D/'primary-error-current.json').write_text(json.dumps({'pid':os.getpid(),'type':type(exc).__name__,'error':str(exc),'traceback':traceback.format_exc()},indent=2)+'\n');raise
