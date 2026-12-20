# RM-561 CM lifecycle table (static decode, 2026-12-19)

Static only (MCUSW via `common.py`, VA base `0xf0100000`); no firmware
bundled/redistributed, no dynamic run. Context: GSS lifecycle injection
proven (report `reports/rm561-boot-attempt.md`, 2026-12-19 sections,
~65%); SIMSON/CS_MAIN/etc. still need their own cmd80/cmd82(/cmd84).

## CM template format (verified)

40 CM templates, contiguous `f0ed4bb0..f0ed5a18`, found by scanning for
pointers to the `CM_*` name strings (`f11e133c..f11e14e5`); template =
name-ptr location − 0x10. Template is **0x18 bytes**:

```
+0x00  RAM ptr (phase-state byte at [this+0x3a], trans at +0x3b)
+0x04  RAM ptr, instance table, 16B/entry {instance, ?, ?, obj u16 @+0xc, state @+0xe}
+0x08  obj-list ptr (ROM)
+0x0c  RAM state ptr (2B/CM for modem CMs, d80b68xx)
+0x10  name string ptr
+0x14  u16 instance-table capacity (entries at [cm+4]); NOT obj count in
       general (CM_UI 422 vs 222 objs, CM_CORE_HI 13 vs 8; equals obj
       count for every modem CM below)
+0x16  u8, 0 for all 40 CMs (cmd80 asserts ([cm+0x16]&~3)==own-dev byte
       [0xd80b493c]==0)
+0x17  u8 main-obj = lifecycle recvobj
```

Obj list at `[cm+8]`: 8-byte entries `{u32 obj_id, u32 init_fn|1}`,
terminated by `{0,0}` (handler `f04e824a` scans while `init!=0`,
compares `ldrh` obj id). Each CM's obj list immediately precedes its
template; template+0x18 is the *next* CM's obj list (not a trailing
field). Owning task = byte `f0ed36da[obj]` (obj->task, 0x37c entries);
main-obj and every listed obj agree on task for all modem CMs below.
Task entry from ROM task table `f0ed25b0` (task2 base, 16B/entry,
entry|1 at +4).

Verification against known cases:

- CM_GSS_SERVER `f0ed5908`: main-obj `[cm+0x17]=0x29`, obj list
  `f0ed58f8` = single `{0x86, f04912a9}` + terminator, task
  `f0ed36da[0x29]=f0ed36da[0x86]=18`. Matches report exactly.
- CM_MONITOR `f0ed4ca0`: main `0x07`, objs `{0x30:f01ea42f}`, task 51.
  Rebuilt internal msg `0000001008000700018000013000` = report's
  dynamic example byte-for-byte.
- CM_UI `f0ed5650`: main `0x16`, 222 objs (incl. `0x55:f07b4fe5`),
  task 23. Rebuilt `0000001008001600058000015500` = report's example.
  **Caveat:** dynamic UI lifecycle listed only obj `0x55`, a subset of
  its 222 objs — phase lists are sequencer-chosen subsets in general.
  For the modem CMs below (1–4 objs each) the full obj list is the
  natural candidate, but subset/order for multi-obj CMs (SRVSCKT,
  GPRS, CS_MAIN) is not proven by template data alone.

## Message format

D2M wire (len is **BE16 on wire**, LE16 in internal buffers — GSS
example `...10000829...`): `12 00 7c 10 <lenBE16> <recvobj=main-obj>
00 <trans> <cmd> 00 <count> <u16LE obj entries>`, `len = 6 + 2*count`.
All hex below uses trans `07` (proven for GSS; handlers store trans at
`[inst+0x3b]` and echo it in replies, no value check found — but real
sequencer trans values were 01 for MONITOR, 05 for UI, so trans may be
a phase index to MTC_CTRL; keep 07 unless tracing needs otherwise).

Handler semantics (static `f04e83fc` dispatch, `f04e824a` cmd80,
`f04e8100` cmd82, `f04e8db0` cmd84):

- cmd80: asserts phase-state `[[cm]+0x3a]==0` and recvobj==main-obj;
  creates each listed obj via obj-list init fn (entry with bit15 set =
  skip; obj not in list = silently skipped); replies res10/cmd81 to
  task52. **One-shot per CM** (phase-state assert).
- cmd82: gate byte `[0xd80b52a0]` must be 0 or `f04e83fc` silently
  drops it (only known setter `f04e6bec` in `f04e6b22`, sets it to 1);
  asserts phase-state==0, sets 1->2, dispatches c012 to each listed
  already-created instance; **asserts if any listed entry is neither
  created nor 0x8000-skipped**. So cmd80 list must cover cmd82 list.
- cmd84: dispatches c013 to listed created instances, sets instance
  state byte +0xe=4; no phase-state assert, no 0x8000-skip handling
  (0x80xx entries just don't match). Same hex with cmd byte 84.

## Remaining modem CMs (template order)

| CM | template | main-obj | task (entry) | objs {id:init} |
|---|---|---|---|---|
| CM_APDU_SERVER | f0ed4bb0 | 0x01 | 58 (f0423364) | 43:f04230fc |
| CM_SIMSON_SERVER | f0ed4bd8 | 0x02 | 59 (f0449548) | 44:f0449008 |
| CM_BCS | f0ed58a8 | 0x27 | 3 (f05b2c18) | 7e:f05b0808 |
| CM_SRVSCKT | f0ed58e0 | 0x28 | 4 (f05b5a8c) | 7f:f05d2430, 80:f05dc328, 159:f05b3538 |
| CM_GSS_SERVER (done) | f0ed5908 | 0x29 | 18 (f0492b28) | 86:f04912a8 |
| CM_GPRS | f0ed5938 | 0x2a | 20 (f0494d40) | 87:f0493ff0, 15a:f0493ff0 |
| CM_GPRS_RLC | f0ed5960 | 0x2b | 11 (f0494d40) | 25:f0493ff0 |
| CM_GPRS_MAC | f0ed5988 | 0x2c | 12 (f0494d40) | 15b:f0493ff0 |
| CM_CSD_SRV | f0ed59b0 | 0x2d | 6 (f054ce9c) | 88:f054c820 |
| CM_CS_MAIN | f0ed59f0 | 0x2e | 19 (f04850f0) | 82:f051895e, 83:f0524510, 84:f04a5386, 85:f048c858 |
| CM_PH | f0ed5a18 | 0x2f | 8 (f055808a) | 03:f058525c |

Obj-list addrs: APDU f0ed4ba0, SIMSON f0ed4bc8, BCS f0ed5898,
SRVSCKT f0ed58c0, GSS f0ed58f8, GPRS f0ed5920, RLC f0ed5950,
MAC f0ed5978, CSD f0ed59a0, CS_MAIN f0ed59c8, PH f0ed5a08.
Init fns shown with thumb bit cleared. GPRS/RLC/MAC share init stub
f0493ff0 and task entry f0494d40 (registers CM by task id).

### D2M hex (trans 07, full obj list)

```
CM_APDU_SERVER   cmd80 12007c1000080100078000014300
                 cmd82 12007c1000080100078200014300
                 cmd84 12007c1000080100078400014300
CM_SIMSON_SERVER cmd80 12007c1000080200078000014400
                 cmd82 12007c1000080200078200014400
                 cmd84 12007c1000080200078400014400
CM_BCS           cmd80 12007c1000082700078000017e00
                 cmd82 12007c1000082700078200017e00
                 cmd84 12007c1000082700078400017e00
CM_SRVSCKT       cmd80 12007c10000c2800078000037f0080005901
                 cmd82 12007c10000c2800078200037f0080005901
                 cmd84 12007c10000c2800078400037f0080005901
CM_GSS_SERVER    cmd80 12007c1000082900078000018600  (proven, done)
                 cmd82 12007c1000082900078200018600  (proven, done)
                 cmd84 12007c1000082900078400018600  (not yet sent)
CM_GPRS          cmd80 12007c10000a2a000780000287005a01
                 cmd82 12007c10000a2a000782000287005a01
                 cmd84 12007c10000a2a000784000287005a01
CM_GPRS_RLC      cmd80 12007c1000082b00078000012500
                 cmd82 12007c1000082b00078200012500
                 cmd84 12007c1000082b00078400012500
CM_GPRS_MAC      cmd80 12007c1000082c00078000015b01
                 cmd82 12007c1000082c00078200015b01
                 cmd84 12007c1000082c00078400015b01
CM_CSD_SRV       cmd80 12007c1000082d00078000018800
                 cmd82 12007c1000082d00078200018800
                 cmd84 12007c1000082d00078400018800
CM_CS_MAIN       cmd80 12007c10000e2e00078000048200830084008500
                 cmd82 12007c10000e2e00078200048200830084008500
                 cmd84 12007c10000e2e00078400048200830084008500
CM_PH            cmd80 12007c1000082f00078000010300
                 cmd82 12007c1000082f00078200010300
                 cmd84 12007c1000082f00078400010300
```

## Phase-order clues

- Template/main-obj order (also the u16 main-obj list at `f0ed3a70`,
  40 entries, 0-terminated): APDU(01), SIMSON(02) first; modem stack
  last: BCS(27), SRVSCKT(28), GSS(29), GPRS(2a), RLC(2b), MAC(2c),
  CSD(2d), CS_MAIN(2e), PH(2f). This is registration order, not proven
  lifecycle phase order.
- Phase-C task start order (from GSS c012) was 8,9,10,13,14,15,16,17,19
  = PH task first, CS_MAIN task last; RLC(11)/MAC(12)/GPRS(20)/BCS(3)/
  SRVSCKT(4)/CSD(6)/APDU(58)/SIMSON(59) tasks already started earlier.
- GSS c012 already sent res09/29c0 (SIM) and res0a/1f3a (NET), both
  error-f0 from uncreated objs; after SIMSON/CS_MAIN creation those
  indications may need re-sending, or SIM/CS c012 may pull state.
- Suggested controlled order (one CM at a time, cmd80 -> check cmd81
  reply/obj-init -> cmd82 -> cmd84, check gate byte `[0xd80b52a0]==0`
  before each cmd82, never repeat cmd80/82 for a CM): SIMSON, APDU,
  PH, CS_MAIN, GPRS, RLC, MAC, CSD, BCS, SRVSCKT. Rationale: SIM
  first (GSS already tried to talk to it), then L1/CS, then packet
  stack, then socket/bearer CMs. Template order above is the
  alternative if dependency order asserts.

## Appendix: all 40 CMs

Status: report says lifecycle reached 14 CMs (MONITOR..ADL) and named
GSS/SIMSON/APDU/CSD/SRVSCKT/BCS/GPRS/RLC/MAC as never receiving any
phase; the full 14-set is not enumerated in the report, so non-modem
status below is `?` except MONITOR/UI (dynamic examples) and GSS
(injected, done). Same hex construction applies to any row:
recvobj=main-obj, count=len(objs), u16LE objs.

| CM | template | main | task | objs | status |
|---|---|---|---|---|---|
| CM_APDU_SERVER | f0ed4bb0 | 01 | 58 | 43 | never |
| CM_SIMSON_SERVER | f0ed4bd8 | 02 | 59 | 44 | never |
| CM_ADL | f0ed4c00 | 04 | 33 | 45 | ? |
| CM_BTCS | f0ed4c28 | 05 | 36 | 46 | ? |
| CM_OBEX | f0ed4c78 | 06 | 56 | 3c 4d 5c 5d 60 64 | ? |
| CM_MONITOR | f0ed4ca0 | 07 | 51 | 30 | got (trans01) |
| CM_CORE_LO | f0ed4d08 | 08 | 42 | 37 38 39 3d 41 47 54 5e b3 | ? |
| CM_ENERGY | f0ed4d30 | 09 | 43 | 36 | ? |
| CM_ACCESSORY | f0ed4d58 | 0a | 32 | 35 | ? |
| CM_AUDIO | f0ed4d88 | 0b | 34 | 49 4a | ? |
| CM_CORE_HI | f0ed4de8 | 0c | 41 | 31 32 33 34 3a 3e 48 8a | ? |
| CM_FM_RADIO | f0ed4e10 | 0d | 47 | 3b | ? |
| CM_VRR | f0ed4e38 | 0e | 64 | 24 | ? |
| CM_CAMERA | f0ed4e60 | 0f | 38 | 40 | ? |
| CM_CAMERA_BGP | f0ed4e80 | 10 | 39 | (empty list) | ? |
| CM_TUNECONTROL | f0ed4ea8 | 11 | 67 | 4b | ? |
| CM_MUX | f0ed4ec8 | 12 | 62 | (empty list) | ? |
| CM_TRACK | f0ed4ee8 | 13 | 63 | (empty list) | ? |
| CM_FILE | f0ed4f18 | 14 | 45 | 3f 8b | ? |
| CM_MUSIC | f0ed4f40 | 15 | 55 | 4c | ? |
| CM_UI | f0ed5650 | 16 | 23 | 222 objs, dynamic subset {55} | got (trans05) |
| CM_METADATA_SCAN | f0ed5670 | 17 | 28 | (empty list) | ? |
| CM_FLASHLITE | f0ed5690 | 18 | 27 | (empty list) | ? |
| CM_VERSIT | f0ed56b8 | 19 | 30 | 5a | ? |
| CM_SYNCML | f0ed56e0 | 1a | 29 | 5b | ? |
| CM_IMG_BG | f0ed5708 | 1b | 31 | e9 | ? |
| CM_PND | f0ed5730 | 1c | 22 | 63 | ? |
| CM_APPL_PROT | f0ed5790 | 1d | 26 | 59 68 69 6a 6b 6c 7a 13b | ? |
| CM_RB_WAE1 | f0ed57c0 | 1e | 24 | 6e 6f | ? |
| CM_JAVA | f0ed5820 | 1f | 21 | 71 72 73 74 75 76 77 78 | ? |
| CM_RTP | f0ed5848 | 22 | 5 | 7d | ? |
| CM_APPL_PROT_HI | f0ed5880 | 23 | 2 | 7c 81 158 | ? |
| CM_BCS | f0ed58a8 | 27 | 3 | 7e | never |
| CM_SRVSCKT | f0ed58e0 | 28 | 4 | 7f 80 159 | never |
| CM_GSS_SERVER | f0ed5908 | 29 | 18 | 86 | injected done |
| CM_GPRS | f0ed5938 | 2a | 20 | 87 15a | never |
| CM_GPRS_RLC | f0ed5960 | 2b | 11 | 25 | never |
| CM_GPRS_MAC | f0ed5988 | 2c | 12 | 15b | never |
| CM_CSD_SRV | f0ed59b0 | 2d | 6 | 88 | never |
| CM_CS_MAIN | f0ed59f0 | 2e | 19 | 82 83 84 85 | never (task started) |
| CM_PH | f0ed5a18 | 2f | 8 | 03 | never (task started) |

Empty-obj-list CMs (CAMERA_BGP/MUX/TRACK/METADATA_SCAN/FLASHLITE):
obj list is just the `{0,0}` terminator; a count-0 cmd80/cmd82 is
formally constructible (`12007c100006<main>0007<cmd>0000`) but cmd82
would set phase-state=2 dispatching c012 to nothing — likely these
CMs are created lazily/other-phase, do not inject blindly.
