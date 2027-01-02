"""New original-code windows after the retained lck_grp_init_flags checkpoint."""
import json
from target import B
import mapping_target as prior

WINDOWS=[
 ('strlen',B+0x7fc68c0,B+0x7fc6924),
 ('strlcpy_after_strlen',B+0x8125ff4,B+0x8126044),
 ('memcpy_forward',B+0x7fc0a50,B+0x7fc0b2c),
 ('lck_grp_init_flags_after_strlcpy',B+0x802b61c,B+0x802b6c4),
 ('lck_grp_id_table_alloc',B+0x7ffd9f0,B+0x7ffdb40),
]


def build(kernel,artifacts,output):
 old=prior.WINDOWS;prior.WINDOWS=WINDOWS
 try:source=prior.build(kernel,artifacts,output)
 finally:prior.WINDOWS=old
 raw,outer,image,fixups=prior.image_binding(kernel)
 source['constant_ranges']=[dict(address=hex(a),data_hex=bytes(image.raw_byte(a+n) for n in range(z-a)).hex())
  for a,z in [(B+0x70a3680,B+0x70a3690),(B+0x7fc6800,B+0x7fc6820)]]
 source['scope']='own raw-group retained Frame continuation; allocator and IOLockGroup publication remain incomplete'
 (output/'source.json').write_text(json.dumps(source,indent=2)+'\n')
 return source
