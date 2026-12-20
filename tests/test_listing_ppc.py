#!/usr/bin/env python3
"""The Xbox 360 (PowerPC, build 6251) listing parsers and rwsweep's masks, on an excerpt of our own XDK listing
(tests/data/x360_listing_sample.asm). usage: python tests/test_listing_ppc.py"""
import os, sys
os.environ["C2_BUILD"] = "6251"
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import tsweep, cheapunit, rwsweep

ASM = os.path.join(HERE, "tests", "data", "x360_listing_sample.asm")
FUNC = "Sub_82491A98"
assert tsweep.PPC, "build 6251 is not arch ppc"

ins = tsweep.listing_instrs(ASM, FUNC)
assert len(ins) == 30, len(ins)
assert ins[0] == ("mflr", "r12"), ins[0]
assert ins[2] == ("stwu", "r1,-150h(r1)"), ins[2]
assert ins[4] == ("lis", "r10,192"), ins[5]                  # the trailing `; 0C0h` comment is dropped
assert ins[-1] == ("li", "r31,0"), ins[-1]
assert ins.decoded is None                                    # PowerPC: no capstone decoding

offs = tsweep.listing_offsets(ASM, FUNC)
assert len(offs) == 30 and offs[0x2c] == "bne cr6,$LN14@Sub_82491A", offs.get(0x2c)

code = cheapunit.code_bytes(ASM, FUNC)
assert len(code) == 30 and code[0] == (0, "7d8802a6", "mflr") and code[1][1] == "48000001", code[:2]

keys = [tsweep._key(i) for i in ins]
assert keys[0] == ("mflr", ("r12",)), keys[0]
assert keys[2] == ("stwu", ("r1", "r1")), keys[2]
assert keys[7] == ("lwz", ("r11", "r26")), keys[7]
assert keys[9] == ("rlwinm", ("r9", "r9")), keys[10]
assert keys[10] == ("cmplw", ("cr6", "r9", "r10")), keys[10]

shape = [rwsweep._mask(i) for i in ins]
assert shape[0] == ("mflr", ("r",)), shape[0]
assert shape[2] == ("stwu", ("r1", "r1")), shape[2]        # the stack pointer keeps its name, like esp
assert shape[7] == ("lwz", ("r", "r")), shape[7]
assert shape[10] == ("cmplw", ("r", "r", "r")), shape[10]

# hard error: nothing parsed, or a count that disagrees with the object
for bad in (type(ins)(), ):
    try:
        rwsweep.check_listing(ASM, FUNC, bad)
    except rwsweep.ListingError as e:
        assert "0 instructions parsed" in str(e) and "cannot read the listing" in str(e)
    else:
        raise AssertionError("an empty parse was accepted")
rwsweep.check_listing(ASM, FUNC, ins)                         # no object next to the sample: only the zero check
print("test_listing_ppc: ok")
