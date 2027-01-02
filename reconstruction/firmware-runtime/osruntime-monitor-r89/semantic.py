"""Exact ctypes representation of r89-session-v1; no implicit monitor reset."""
import ctypes as C
class Frame(C.Structure):
 _fields_=[('x',C.c_uint64*31),('sp',C.c_uint64),('pc',C.c_uint64),('nzcv',C.c_uint32),('fpcr',C.c_uint32),('fpsr',C.c_uint32),('reserved',C.c_uint32),('q',(C.c_uint64*2)*32)]
class Monitor(C.Structure):
 _fields_=[('kind',C.c_uint32),('space',C.c_uint32)]+[(n,C.c_uint64) for n in ('pa','size','va','pe','generation','attributes')]
class Effect(C.Structure):
 _fields_=[('phase',C.c_uint32),('kind',C.c_uint32)]+[(n,C.c_uint64) for n in ('sequence','address','value','size')]
class State(C.Structure):
 _fields_=[('abi',C.c_uint32),('size',C.c_uint32),('frame',Frame),('pac',C.c_uint64*32),('arch',C.c_uint64*64)]+[(n,C.c_uint64) for n in ('engine','session','owner','profile','pe','context','translation','generation','authority','checkpoint')]+[('local',Monitor),('global_',Monitor)]+[(n,C.c_uint32) for n in ('phase','poisoned','effect_count','reserved')]+[('effects',Effect*64),('pending_pc',C.c_uint64),('pending_value',C.c_uint64)]
class Request(C.Structure):
 _fields_=[(n,C.c_uint32) for n in ('phase','word','width','acquire')]+[(n,C.c_uint64) for n in ('pc','va','value')]
class Reply(C.Structure):
 _fields_=[('outcome',C.c_uint32),('reserved',C.c_uint32),('value',C.c_uint64),('diagnostic',C.c_uint64)]
class Result(C.Structure):
 _fields_=[(n,C.c_uint32) for n in ('code','phase','word','reserved')]+[('pc',C.c_uint64),('diagnostic',C.c_uint64)]
IDENTITY=('engine','session','owner','profile','pe','context','translation','generation','authority','checkpoint')
def identity(s):return tuple(getattr(s,n) for n in IDENTITY)
