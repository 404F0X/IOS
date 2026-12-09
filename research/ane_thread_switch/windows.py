"""Half-open target VA ranges; missing callees keep their original PCs."""
WINDOWS = (
    (0x947EC, 0x94920),  # complete scheduler selector, including all local branches
    (0x92C88, 0x92D60), # exception restore, stopping before architectural ERET
    (0x94644, 0x94660), # real timer virtual method
    (0xA4A98, 0xA4EA8),# complete trace/accounting helpers; table begins at EA8
    (0xA4F24, 0xA4FB4),# accounting event update
    (0xA50D8, 0xA50E0),# timer virtual-call veneer
    (0xA51B8, 0xA51D0),# register save thunk
    (0xA52A8, 0xA52B4),# accounting entry wrapper
    (0xA52EC, 0xA5308),# register restore thunk
    (0xA532C, 0xA5334),# accounting exit wrapper
    (0xA510C, 0xA5118),# trace return thunk
    (0xA555C, 0xA556C),# event update return thunk
    (0xA5634, 0xA563C),# elapsed-time return thunk
    (0x9B66C, 0x9B6B4),# complete actual ready-list insertion producer
)
