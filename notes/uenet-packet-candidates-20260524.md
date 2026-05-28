# UENet packet candidates - 2026-05-24

Baseline from latest `Core.PlayerKicked` at about 2026-05-24 12:41 Europe/Warsaw.

## Primary candidate

- `seq`: 1719
- `recvfromOrdinal`: 1719
- `ageSeconds`: 0.498 before `Core.PlayerKicked`
- `peer`: 18.157.35.139:9071
- `len`: 75
- `hash`: `0x8d6cdcd2b5314f24`
- `payload_base64`: `R5TNFk2fUVGx/bsQoD9HIUIOdd6F2JBcF6tvnODnHDe9KBkANdnYeTazNS7VAny5ofUUYaFYkR99v6oabqx/7P2eRjwTlF17AkIE`
- `hex`: `47 94 cd 16 4d 9f 51 51 b1 fd bb 10 a0 3f 47 21 42 0e 75 de 85 d8 90 5c 17 ab 6f 9c e0 e7 1c 37 bd 28 19 00 35 d9 d8 79 36 b3 35 2e d5 02 7c b9 a1 f5 14 61 a1 58 91 1f 7d bf aa 1a 6e ac 7f ec fd 9e 46 3c 13 94 5d 7b 02 42 04`

## Secondary candidate

- `seq`: 1717
- `recvfromOrdinal`: 1717
- `ageSeconds`: 0.560 before `Core.PlayerKicked`
- `len`: 569
- `hash`: `0xdaa9ec2f2b9338fa`

## Next comparison

Run a clean second test and compare:

- last 40 `recvfrom` packets before `Core.PlayerKicked`
- `recvfromOrdinal`, `hash`, `len`, payload prefix
- `sendto` packets in the last 1-2 seconds before `Core.PlayerKicked`

Do not drop broad windows during this comparison. Prefer a single-packet test by `recvfromOrdinal` or `hash` after two matching runs.

## Second run - 2026-05-24 12:46 Europe/Warsaw

Snapshot: `uenet-flight-010-network-event-Core-PlayerKicked.json`

The exact hash from the first run did not repeat. The ending shape did repeat:

- large incoming near the end
- medium incoming near the end
- final smaller incoming shortly before `Core.PlayerKicked`
- multiple `sendto` packets in the same final second

Final incoming:

- `seq`: 1788
- `recvfromOrdinal`: 1788
- `ageSeconds`: 0.099 before `Core.PlayerKicked`
- `peer`: 18.157.32.36:9028
- `len`: 149
- `hash`: `0x6add8e5c64123df2`
- `payload_base64`: `R8xrfFI3/bSgTYj3GLaNsHkw0Kb9QtlDlkPeRyYY2jnMV1yoty5B3fa5tpUg1R3NprKAzNSXWWjdh7lqGhyGPCVYRPkVFywRSI96hJivVrlPzo3dk0kSAJ4qSlozBrHyuuO4106RxHyml40OzRZCEkYeC3xOUPwTs/LCIT0HwftjvQFuA2MDdzOumwhat1Cux9UH3wY=`

Final cluster:

- `recvfromOrdinal`: 1786, `ageSeconds`: 0.156, `len`: 622, `hash`: `0x9106cb4ab870a779`
- `recvfromOrdinal`: 1787, `ageSeconds`: 0.132, `len`: 185, `hash`: `0x14c2d278e389f726`
- `recvfromOrdinal`: 1788, `ageSeconds`: 0.099, `len`: 149, `hash`: `0x6add8e5c64123df2`

Closest outgoing packets:

- `ageSeconds`: 0.097, `sendto`, `len`: 77, `hash`: `0x0860a80904b060a3`
- `ageSeconds`: 0.095, `sendto`, `len`: 58, `hash`: `0x003e94953770515b`

Current hypothesis: the kick is more likely tied to the final incoming cluster shape than to one stable packet hash. Test the final incoming packet first, then the large packet two incoming packets earlier.

## Third run - 2026-05-24 12:50 Europe/Warsaw

Snapshot: `uenet-flight-009-network-event-Core-PlayerKicked.json`

The final incoming packet again happened immediately before `Core.PlayerKicked`. The exact hash changed, but packet length 75 repeated from the first run.

Final incoming:

- `seq`: 1801
- `recvfromOrdinal`: 1801
- `ageSeconds`: 0.091 before `Core.PlayerKicked`
- `peer`: 18.157.47.98:9050
- `len`: 75
- `hash`: `0xf87f0c20eae3d212`
- `payload_base64`: `R4TlX4BZxgyfNnhMMAbAE5s93SiKHu76y7vST6UW2vLh6MVHvjbOJ+TWNqAzSns0eDPFcbSAOLt+ImHsNReaj5XE1jit7Bg/LncG`
- `hex`: `47 84 e5 5f 80 59 c6 0c 9f 36 78 4c 30 06 c0 13 9b 3d dd 28 8a 1e ee fa cb bb d2 4f a5 16 da f2 e1 e8 c5 47 be 36 ce 27 e4 d6 36 a0 33 4a 7b 34 78 33 c5 71 b4 80 38 bb 7e 22 61 ec 35 17 9a 8f 95 c4 d6 38 ad ec 18 3f 2e 77 06`

Final cluster:

- `recvfromOrdinal`: 1799, `ageSeconds`: 0.156, `len`: 675, `hash`: `0x3532e86852e67ea8`
- `recvfromOrdinal`: 1800, `ageSeconds`: 0.125, `len`: 181, `hash`: `0xc8c2000406b247b7`
- `recvfromOrdinal`: 1801, `ageSeconds`: 0.091, `len`: 75, `hash`: `0xf87f0c20eae3d212`

Closest outgoing packets:

- `ageSeconds`: 0.091, `sendto`, `len`: 77, `hash`: `0x423d34fd1c1ee06f`
- `ageSeconds`: 0.088, `sendto`, `len`: 57, `hash`: `0x495b82a9e6afa146`

Comparison across runs:

- test 1 final incoming: `recvfromOrdinal=1719`, `ageSeconds=0.498`, `len=75`, `hash=0x8d6cdcd2b5314f24`
- test 2 final incoming: `recvfromOrdinal=1788`, `ageSeconds=0.099`, `len=149`, `hash=0x6add8e5c64123df2`
- test 3 final incoming: `recvfromOrdinal=1801`, `ageSeconds=0.091`, `len=75`, `hash=0xf87f0c20eae3d212`

Updated hypothesis: the most useful next controlled test is not a fixed hash drop. Drop either the last small incoming by ordinal in a repeated run, or add a safer targeted rule for the final small incoming after a large/medium end cluster.
