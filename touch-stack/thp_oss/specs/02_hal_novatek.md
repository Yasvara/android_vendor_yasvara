# Tahap 2 Spec B — `libtouchreport_hal.so` Novatek NT38771 Frame Decoder, Config & C ABI Specification

- **Target Binary**: `odm/lib64/libtouchreport_hal.so` (AArch64 ELF, version string `hal-26.01.28.001`)
- **Target Device / IC**: POCO F7 (`onyx` / `o10u`), Novatek NT38771 (`nt36532` / `o10u_nova`, `ic_vendor_id = 5`, `frame_data_type = 8`)
- **Display Panels**: CSOT (`project_vendor_id = 5`, `o10u_nova_csot_thp_config.ini`) and Tianma (`project_vendor_id = 25`, `o10u_nova_tm_thp_config.ini`)
- **Primary Sources**: `decompiled_libtouchreport_hal.c`, `symbols_libtouchreport_hal.txt`, `libtouchreport_hal.so` disassembly/relocations, `o10u_nova_{csot,tm}_thp_config.ini`

---

## 1. Kernel Interface & IC Operation Dispatch

### 1.1 `/dev/xiaomi-touch` Character Device & `xiaomi_touch_ioctl`

`hal_module_init` (`0x10f560`) opens `/dev/xiaomi-touch` (`O_RDWR`, retrying every 100 ms) and executes:

1. **Bind touch ID**: `ioctl(fd, 0x40005403, (unsigned long)touch_id)` — `_IOW('T', 3, 0)`
2. **Fetch `panel_info` (214 bytes)**: `ioctl(fd, 0x80d65401, &panel_info)` — `_IOR('T', 1, 214)`

`xiaomi_touch_ioctl(uint32_t cmd, int size, void *arg, int dir)` (`0x10ef44`) encodes Linux ioctl numbers with magic `'T'` (`0x54`):

| `dir` | Direction Bits | Meaning |
|---:|---|---|
| `1` | `0x40005400` (`_IOW`) | Userspace → Kernel |
| `2` | `0x80005400` (`_IOR`) | Kernel → Userspace |
| other | `0xC0005400` (`_IOWR`) | Bidirectional |

Encoded request: `(uint32_t)(cmd | (size << 16) | dir_bits)`.

| `cmd` | `size` | `dir` | Usage in HAL |
|---:|---:|---:|---|
| `0` | `0x408` (1032) | `1` / `2` | Send/receive `common_data_t` command (`hal_send_to_driver`) |
| `1` | `0xD6` (214) | `2` | Read `panel_info_t` (`0x80d65401`) |
| `2` | `0` | `1` | Select mmap region (`arg = 1`: frame ring, `2`: raw data, `4`: report v2) |
| `3` | `0` | `1` | Select touch ID (`0x40005403`) |
| `4` | `0` | `2` | Dequeue next ready frame buffer slot index (`>= 0` on success, `< 0` on error/empty) |
| `5` | `0` | `1` / `2` | Raw-data channel control / dequeue |
| `6` | `0` | `1` | Report v2 sync / commit |

### 1.2 Frame Ring `mmap` Geometry (`FUN_00113d2c`)

`get_frame_data_init` (`0x113d2c`) maps the kernel frame ring buffer:

```c
// panel_info offsets used by get_frame_data_init & hal_param_init:
//   +0x00: uint16_t max_x
//   +0x02: uint16_t max_y
//   +0x04: uint16_t panel_param_2
//   +0x06: uint16_t panel_param_3
//   +0x08: uint8_t  super_res_scale (factor multiplied with max_x / max_y)
//   +0x09: uint8_t  page_count      (pages per frame slot; e.g. 2 -> 8192 B holding 5216 B tp_frame)
//   +0x0A: uint8_t  frame_buf_count (number of mmap slots, max 16 pointers stored at DAT_0013f788[0..15])
//   +0x15: char[]   thp_config_name (null-terminated filename, e.g. "o10u_nova_csot_thp_config.ini")
size_t slot_stride = (size_t)panel_info.page_count * 4096;
size_t mmap_len    = slot_stride * (size_t)panel_info.frame_buf_count;
void  *base        = mmap(NULL, mmap_len, PROT_READ, MAP_SHARED, fd, 0);
// slot_ptr[i] = (uint8_t *)base + i * slot_stride
```

The reader thread (`touch-frame-fi`, `0x114a18`) polls `/dev/xiaomi-touch` with `POLLPRI` (`0x0002`), calls `xiaomi_touch_ioctl(4, 0, 0, 2)` to get `slot_idx`, and passes `slot_ptr[slot_idx]` to the active IC `decode` callback along with a decoded ring slot (17 slots, stride `0x510` = 1296 bytes) and `get_hal_module_param() + 4`.

### 1.3 IC Operation Dispatch Table (`current_device_operation_init`)

`hal_module` config init (`0x10fc98`) reads `project_infor.frame_data_type` (default `2`) and calls `current_device_operation_init(frame_data_type)` (`0x124f78`).

Table at `.data.rel.ro + 0x38458` (`9` entries; out-of-range defaults to `st_operation`):

| `frame_data_type` | Symbol | `init_mem` | `release_mem` | `decode_frame` |
|---:|---|---|---|---|
| `0` | `st_operation` | `0x12a2cc` | `0x12a514` | `0x12a5cc` |
| `1` | `goodix_operation` | `0x126bdc` | `0x12788c` | `0x127a44` |
| `2` | `synaptics_operation` | `0x12ab48` | `0x12ad58` | `0x12ae48` |
| `3` | `st_operation` | `0x12a2cc` | `0x12a514` | `0x12a5cc` |
| `4` | `focal_operation` | `0x124fc0` | `0x1251a4` | `0x125288` |
| `5` | `goodix_operation_v2` | `0x1292b4` | `0x129708` | `0x1298ac` |
| `6` | `focal_operation_v2` | `0x126634` | `0x12699c` | `0x126ae8` |
| `7` | `synaptics_operation_v2` | `0x12b600` | `0x12b7dc` | `0x12b888` |
| **`8`** | **`novatek_operation_v2`** | **`0x129de8`** | **`0x12a110`** | **`0x12a204`** |

For `o10u_nova` (both CSOT and TM), `project_infor.frame_data_type = 8` selects **`novatek_operation_v2`**.

---

## 2. Novatek NT38771 Frame Format & Bit-Exact Decoder Spec

### 2.1 Call Chain & Arguments

```c
// Wrapper: novatek_operation_v2.decode (FUN_0012a204)
// NOTE: AArch64 x2 (hal_param_plus_4) is forwarded unmodified to novatek_decode_frame_data_core.
bool novatek_decode_frame_data(
    thp_decoded_frame_t *out_frame,    // x0: 0x510-byte (1296 B) decoded frame slot
    const uint8_t       *tp_frame,     // x1: mmap slot base (5216-byte kernel tp_frame)
    const hal_dims_t    *dims          // x2: get_hal_module_param() + 0x04
);
```

`dims` (`get_hal_module_param() + 0x04`, populated by `FUN_001141b0` from `[hw]` and `[stylus]`):

| Offset in `dims` | Offset in `hal_module_param` | Type | Field | `o10u_nova` Value |
|---:|---:|---|---|---:|
| `+0x00` | `+0x04` | `int32_t` | `hal_node_num` (mutual-cap count) | `702` (`18 × 39`) |
| `+0x04` | `+0x08` | `int32_t` | `hal_snode_num` (self-cap count) | `57` (`18 + 39`) |
| `+0x08` | `+0x0C` | `int32_t` | `hal_nnode_num` (noise/nnode count) | `156` |
| `+0x0C` | `+0x10` | `uint8_t` | `hal_col_num` | `39` |
| `+0x0D` | `+0x11` | `uint8_t` | `hal_row_num` | `18` |
| `+0x0E` | `+0x12` | `uint8_t` | `stylus_num_col1` | `8` (default; stylus disabled) |
| `+0x0F` | `+0x13` | `uint8_t` | `stylus_num_row1` | `60` (`0x3C`) |
| `+0x10` | `+0x14` | `uint8_t` | `stylus_num_col2` | `40` (`0x28`) |
| `+0x11` | `+0x15` | `uint8_t` | `stylus_num_row2` | `12` (`0x0C`) |

### 2.2 Kernel 24-Byte Wrapper Header (`tp_frame[0x00..0x17]`)

`FUN_0012a204` advances `x1` by `+0x18` (24 bytes) before calling `novatek_decode_frame_data_core(out_frame, tp_frame + 0x18, dims)`. If `novatek_decode_frame_data_core` returns `1` (success), `FUN_0012a204` copies the kernel wrapper fields:

| `tp_frame` Offset | Size | Type | Destination in `out_frame` | Condition / Meaning |
|---:|---:|---|---|---|
| `0x00` | 8 | `uint64_t` LE | `out_frame + 0x24` | Kernel timestamp / `tv_sec` (copied via 16-byte `ldr q0` with `+0x08`) |
| `0x08` | 8 | `uint64_t` LE | `out_frame + 0x2C` | Kernel timestamp / `tv_nsec` |
| `0x10` | 8 | `uint64_t` LE | `out_frame + 0x34` | Kernel frame counter / meta — copied **only if `frame_type == 0x01`** |
| `0x18` | ≤5192 | `uint8_t[]` | `spi_buf` input | Raw Novatek SPI frame payload (`tp_frame + 0x18`) |

After copying timestamps, `FUN_0012a204` sets two decoded status booleans:
- `out_frame + 0x164` (`uint8_t`): valid/reportable frame type flag:
  ```c
  uint32_t idx = (uint32_t)frame_type - 1;
  out_frame->is_valid_type = (idx < 16) ? ((0xC01B >> (idx & 0x1F)) & 1) : 0;
  // 0xC01B = 0b1100_0000_0001_1011 -> true iff frame_type in {1, 2, 4, 5, 15, 16}
  ```
- `out_frame + 0x166` (`uint8_t`): `*(uint8_t *)(out_frame + 0x54) == 0x04` (corresponds to `spi_buf[0x18] == 0x04`, i.e. `tp_frame[0x30] == 0x04`).

### 2.3 Checksum Verification (`novatek_decode_frame_data_core`, `0x129960`)

Let `spi_buf = tp_frame + 0x18`. All multi-byte fields are **little-endian**.

```c
int32_t  len_u32  = *(const int32_t  *)(spi_buf + 0x08); // tp_frame + 0x20
uint16_t expected = *(const uint16_t *)(spi_buf + 0x04); // tp_frame + 0x1C (low 16 bits of u32)
int8_t   hdr0     = *(const int8_t   *)(spi_buf + 0x00); // tp_frame + 0x18

uint32_t sum = 0;
if (len_u32 > 0) {
    size_t word_count = (size_t)len_u32 * 2; // count of uint16_t LE words (= len_u32 * 4 bytes)
    const uint8_t *p = spi_buf + 0x14;       // tp_frame + 0x2C
    for (size_t i = 0; i < word_count; i++) {
        uint16_t w = (uint16_t)p[2*i] | ((uint16_t)p[2*i + 1] << 8);
        sum += w;
    }
}

uint16_t computed = (uint16_t)((-(int32_t)sum) & 0xFFFF);
if (computed != expected && hdr0 != -1 /* 0xFF */) {
    return 0; // CRC error -> caller increments error counter and drops frame
}
```

Key invariants:
- Checksum covers **`len_u32 * 4` bytes** starting at **`spi_buf + 0x14`** (`tp_frame + 0x2C`), summed as **unsigned 16-bit LE words** (`uint16_t`), negated with two's complement (`(-sum) & 0xFFFF`).
- If `spi_buf[0x00] == 0xFF` (`-1`), checksum mismatch is **ignored** (bypass flag for debug/test/dummy frames).
- If `len_u32 <= 0`, `sum = 0` (`computed = 0`).

### 2.4 64-Byte Novatek SPI Header (`spi_buf[0x00..0x3F]` / `tp_frame[0x18..0x57]`)

Copied verbatim (8 × `uint64_t` = 64 bytes) to `out_frame[0x3C..0x7B]`. `out_frame + 0x162` (`uint16_t`) is cleared to `0`.

| `spi_buf` Off | `tp_frame` Off | `out_frame` Off | Size | Type | Meaning |
|---:|---:|---:|---:|---|---|
| `0x00` | `0x18` | `0x3C` | 1 | `uint8_t` | Magic / flags (`0xFF` bypasses checksum check) |
| `0x01..0x03` | `0x19..0x1B` | `0x3D..0x3F` | 3 | `uint8_t[3]` | Header reserved / IC header fields |
| `0x04` | `0x1C` | `0x40` | 2 | `uint16_t` LE | 16-bit two's-complement checksum `(-sum) & 0xFFFF` |
| `0x06` | `0x1E` | `0x42` | 2 | `uint16_t` LE | Header field (upper 16 bits of word at `+0x04`) |
| `0x08` | `0x20` | `0x44` | 4 | `int32_t` LE | `len_u32`: checksummed payload length in 32-bit words (`× 4` bytes from `spi_buf+0x14`) |
| `0x0C..0x13` | `0x24..0x2B` | `0x48..0x4F` | 8 | `uint8_t[8]` | Header metadata (outside checksum) |
| `0x14..0x17` | `0x2C..0x2F` | `0x50..0x53` | 4 | `uint8_t[4]` | Start of checksummed region |
| `0x18` | `0x30` | `0x54` | 1 | `uint8_t` | Status/mode byte (`== 0x04` sets `out_frame[0x166] = 1`) |
| `0x19..0x37` | `0x31..0x4F` | `0x55..0x73` | 31 | `uint8_t[31]` | IC frame header fields (frame counter, scan freq, IC status, etc. — passed verbatim to alg) |
| `0x38` | `0x50` | `0x74` | 1 | `uint8_t` | **`frame_type`**: `0x01` = normal touch, `0x1D` (29) = stylus/TDDI, others = raw/aux |
| `0x39..0x3A` | `0x51..0x52` | `0x75..0x76` | 2 | `uint8_t[2]` | Header fields |
| `0x3B` | `0x53` | `0x77` | 1 | `uint8_t` | **`status_len`**: byte length of status/reserved block copied to `out_frame->status_buf` (`+0x94`) |
| `0x3C` | `0x54` | `0x78` | 2 | `uint16_t` LE | **`ext_len`**: extended/debug section length selector |
| `0x3E..0x3F` | `0x56..0x57` | `0x7A..0x7B` | 2 | `uint8_t[2]` | Header tail |

### 2.5 Payload Layout — Normal Touch Frame (`frame_type == 0x01`)

All matrix and vector elements are **native little-endian signed 16-bit (`int16_t`)**. `novatek_decode_frame_data_core` performs raw `memcpy` with **no byte-swapping and no sign extension**. (`hw.big_little_convert` defaults to `0` and is not referenced in `novatek_decode_frame_data_core`.)

For `o10u_nova` (`hal_row_num = 18`, `hal_col_num = 39`, `hal_node_num = 702`, `hal_snode_num = 57`, `hal_nnode_num = 156`):

| # | Section | `spi_buf` Offset | `tp_frame` Offset | Byte Size | Destination (`out_frame`) | Notes |
|---:|---|---:|---:|---:|---|---|
| 1 | **Mutual-Cap Matrix** | `0x0040` (64) | `0x0058` (88) | `1404` (`702 × 2`) | `*(int16_t**)(+0x7C)` | `18 × 39` `int16_t` LE, raw IC wire order |
| 2 | **Self-Cap Array** | `0x05BC` (1468) | `0x05D4` (1492) | `114` (`57 × 2`) | `*(int16_t**)(+0x84)` | `57` `int16_t` LE (`18` TX + `39` RX; raw wire order — HAL does not reorder) |
| 3 | **Status / Reserved Bytes** | `0x062E` (1582) | `0x0646` (1606) | `B = status_len` (`0..255`) | `*(uint8_t**)(+0x94)` | Buffer allocated as `calloc(1, 0xFF)` (255 B) |
| 4 | **Extended Block** *(if `ext_len > 0`)* | `L = 0x62E + B` | `0x18 + L` | Variable (see below) | `+0x9C..+0xFE` | Contains sub-header, 43-byte telemetry, `nnode` (156 × `int16_t`), `snode2`, footer |

#### Extended Block Layout (`frame_type == 0x01 && ext_len > 0`, starting at cursor `pos = 0x40 + 2*N + 2*S + status_len`)

Every read below is sequential (unaligned packed layout in both `spi_buf` and `out_frame`):

| Cursor Delta | Size | Type | `out_frame` Offset | Notes |
|---:|---:|---|---:|---|
| `+0x00` | 2 | `uint16_t` LE | `+0x9C` | Extended sub-header field 0 |
| `+0x02` | 2 | `int16_t` LE | `+0x9E` | `sub_len` (raw value stored at `+0x9E`) |
| `+0x04` | `C = min(sub_len, 100)` | `uint8_t[C]` | `*(uint8_t**)(+0xA0)` | Copied to inline buffer at `out_frame + 0x170` (`C` clamped to `<= 100`) |
| **Advance `pos += 4 + C`**, then read fixed `0x2B` (43) bytes (`base = spi_buf + pos`, `pos += 0x2B`): | | | | |
| `base + 0x00` | 1 | `uint8_t` | `+0xA8` | Telemetry byte 0 |
| `base + 0x01` | 1 | `uint8_t` | `+0xA9` | Telemetry byte 1 |
| `base + 0x02` | 1 | *(skipped)* | *(not written)* | Note: `out_frame + 0xAA` is later checked for stylus frequency hopping (`< 0x40 && (v & 0xF) < 4`) |
| `base + 0x03` | 2 | `uint16_t` LE | `+0xAB` | Telemetry u16 |
| `base + 0x05` | 2 | `uint16_t` LE | `+0xAD` | Telemetry u16 |
| `base + 0x07` | 8 | `uint64_t` LE | `+0xAF` | Telemetry u64 |
| `base + 0x0F` | 8 | `uint64_t` LE | `+0xB7` | Telemetry u64 |
| `base + 0x17` | 4 | `uint32_t` LE | `+0xBF` | Telemetry u32 |
| `base + 0x1B` | 2 | `uint16_t` LE | `+0xC3` | Telemetry u16 |
| `base + 0x1D` | 4 | `uint32_t` LE | `+0xC5` | Telemetry u32 |
| `base + 0x21` | 2 | `uint16_t` LE | `+0xC9` | Telemetry u16 |
| `base + 0x23` | 4 | `uint32_t` LE | `+0xCB` | Telemetry u32 |
| `base + 0x27` | 2 | `uint16_t` LE | `+0xCF` | Telemetry u16 |
| `base + 0x29` | 2 | `int16_t` LE | `+0xD1` | **`nnode_cnt`**: number of `int16_t` noise/status nodes (up to `hal_nnode_num = 156`) |
| **Dynamic arrays following `base + 0x2B`**: | | | | |
| `pos` | `nnode_cnt × 2` | `int16_t[]` LE | `*(int16_t**)(+0xD3)` | **Noise / N-node array** (allocated `hal_nnode_num * 2 = 312` B). Only advances `pos` if ptr != NULL |
| `pos` | 2 | `int16_t` LE | `+0xDB` | **`snode2_cnt`**: secondary self-cap count; `pos += 2` |
| `pos` | `snode2_cnt × 2` | `int16_t[]` LE | `*(int16_t**)(+0xDD)` | Secondary self-cap array (allocated `hal_snode_num * 2 = 114` B). Only advances `pos` if ptr != NULL |
| `pos + 0x00` | 2 | *(skipped)* | *(not written)* | 2-byte padding/reserved gap in wire format |
| `pos + 0x02` | 8 | `uint64_t` LE | `+0xE5` | Footer u64 |
| `pos + 0x0A` | 8 | `uint64_t` LE | `+0xED` | Footer u64 |
| `pos + 0x12` | 2 | `int16_t` LE | `+0xF5` | **`tail_len`**: trailing debug bytes length |
| `pos + 0x14` | `tail_len` | `uint8_t[]` | `*(uint8_t**)(+0xF7)` | Trailing debug/telemetry bytes (allocated `calloc(1, 0x1FE)` = 510 B) |

> **Note on `hal_nnode_num = 156`**: `FUN_00129de8` allocates `hal_nnode_num * 2 = 312` bytes (`156 × int16_t`) at `out_frame + 0xD3`. The actual count copied per frame is driven by `nnode_cnt` at `base + 0x29` (`out_frame + 0xD1`). Implementations **must** bounds-check `nnode_cnt <= hal_nnode_num`, `snode2_cnt <= hal_snode_num`, and `tail_len <= 0x1FE` before copying.

### 2.6 Payload Layout — Other `frame_type` Values

#### A. Non-`0x01`, Non-`0x1D` Frames (e.g., `0x02`, `0x04`, `0x05`, `0x0F`, `0x10`)
1. `spi_buf[0x40 .. 0x40 + 2*N - 1]`: Mutual-cap (`N = hal_node_num` × `int16_t`) → `*(int16_t**)(+0x7C)`.
2. **Self-cap is skipped** (not present in wire buffer).
3. `spi_buf[pos .. pos + status_len - 1]`: Status bytes → `*(uint8_t**)(+0x94)`, `pos += status_len`.
4. Extended short fields:
   - If `ext_len >= 4`: copy 4 bytes (`uint32_t`) at `spi_buf + pos` → `out_frame + 0x9C`, `pos += 4`.
   - If `ext_len >= 11` (`0x0B`): copy 7 bytes at `spi_buf + pos` → `out_frame + 0xA8..0xAE`, `pos += 7`.

#### B. Stylus / TDDI Frame (`frame_type == 0x1D`, 29)
Not active on `o10u_nova` (`stylus_en = 0`), but documented for completeness:
1. `spi_buf[0x40..0x63]` (36 bytes): copied to `out_frame + 0x109..0x12C`.
2. Four stylus matrices starting at `spi_buf + 0x64` (`100`):
   - `mat1` (`stylus_num_col1 * stylus_num_row1 * 2` B) → `*(void**)(out_frame + 0x12D)`
   - `mat2` (`stylus_num_col2 * stylus_num_row2 * 2` B) → `*(void**)(out_frame + 0x135)`
   - `mat3` (`stylus_num_col1 * stylus_num_row1 * 2` B) → `*(void**)(out_frame + 0x13D)`
   - `mat4` (`stylus_num_col2 * stylus_num_row2 * 2` B) → `*(void**)(out_frame + 0x145)`
3. 20-byte stylus footer → `out_frame + 0x14D..0x160`; sets `*(uint16_t*)(out_frame + 0x162) = 0x0101`.
4. Frequency hopping check on `b = *(uint8_t*)(out_frame + 0x11A)`: if `b < 0x40 && (b & 0xF) < 4`, calls `hal_stylus_fh_process(b & 0xF, b >> 4)`.
5. 1/4-chunked mutual-cap reassembly (`sub_idx = *(uint8_t*)(out_frame + 0x114)`, 1..4): copies `hal_node_num / 4` `int16_t` samples from `spi_buf + pos + 0x14` into `tddi_temp_raw[(sub_idx - 1) * (N/4)]`. Tracks `acc += sub_idx`; when `sub_idx == 4`, if `acc == 10` (`1+2+3+4`), sets `out_frame[0x161] = 1` and copies full `tddi_temp_raw` to `*(void**)(out_frame + 0x7C)`, then resets `acc = 0`.

### 2.7 Exact `thp_decoded_frame_t` Memory Map (`0x510` = 1296 Bytes, Packed)

Allocated as a 17-slot ring (`0x11 × 0x510` bytes) by `FUN_00129de8` (`init_frame_data_memory`). Note that many fields are **1-byte packed** (unaligned pointers at `+0xD3`, `+0xDD`, `+0xF7`, `+0x12D`, etc.):

| Offset | Size | Type | Allocated Size (`FUN_00129de8`) | Description |
|---:|---:|---|---|---|
| `0x00` | 36 | `uint8_t[36]` | inline | Ring/framework header |
| `0x24` | 8 | `uint64_t` | inline | `tp_frame[0x00..0x07]` (kernel ts sec) |
| `0x2C` | 8 | `uint64_t` | inline | `tp_frame[0x08..0x0F]` (kernel ts nsec) |
| `0x34` | 8 | `uint64_t` | inline | `tp_frame[0x10..0x17]` (when `frame_type == 1`) |
| `0x3C` | 64 | `uint8_t[64]` | inline | Verbatim Novatek SPI header (`spi_buf[0x00..0x3F]`) |
| `0x74` | 1 | `uint8_t` | *(alias `0x3C+0x38`)* | `frame_type` |
| `0x77` | 1 | `uint8_t` | *(alias `0x3C+0x3B`)* | `status_len` |
| `0x78` | 2 | `uint16_t` | *(alias `0x3C+0x3C`)* | `ext_len` |
| `0x7C` | 8 | `int16_t *` | `hal_node_num * 2` (`1404` B) | Mutual-cap raw/diff matrix |
| `0x84` | 8 | `int16_t *` | `hal_snode_num * 2` (`114` B) | Primary self-cap array |
| `0x8C` | 8 | `int16_t *` | `hal_snode_num * 2` (`114` B) | Auxiliary self-cap buffer (allocated, unused by Novatek core) |
| `0x94` | 8 | `uint8_t *` | `calloc(1, 0xFF)` (`255` B) | Status / reserved bytes |
| `0x9C` | 2 | `uint16_t` | inline | Extended sub-header field 0 |
| `0x9E` | 2 | `int16_t` | inline | `sub_len` |
| `0xA0` | 8 | `uint8_t *` | points to `this + 0x170` | Inline extended sub-buffer (up to 100 B) |
| `0xA8` | 41 | `uint8_t[41]` | inline | 43-byte telemetry block (with byte 2 omitted -> `+0xAA` is stylus FH byte) |
| `0xD1` | 2 | `int16_t` | inline | `nnode_cnt` |
| `0xD3` | 8 | `int16_t *` | `hal_nnode_num * 2` (`312` B) | Noise / N-node array |
| `0xDB` | 2 | `int16_t` | inline | `snode2_cnt` |
| `0xDD` | 8 | `int16_t *` | `hal_snode_num * 2` (`114` B) | Secondary self-cap array |
| `0xE5` | 16 | `uint8_t[16]` | inline | Footer u64 × 2 |
| `0xF5` | 2 | `int16_t` | inline | `tail_len` |
| `0xF7` | 8 | `uint8_t *` | `calloc(1, 0x1FE)` (`510` B) | Trailing debug/telemetry bytes |
| `0x109` | 36 | `uint8_t[36]` | inline | Stylus header (`frame_type == 0x1D`) |
| `0x12D` | 32 | `void *[4]` | only if `stylus_en == 1` | 4 stylus matrix pointers (`+0x12D`, `+0x135`, `+0x13D`, `+0x145`) |
| `0x14D` | 20 | `uint8_t[20]` | inline | Stylus footer |
| `0x161` | 1 | `uint8_t` | inline | Stylus full mutual-cap ready flag |
| `0x162` | 2 | `uint16_t` | inline | `0x0101` for stylus frame, `0x0000` otherwise |
| `0x164` | 1 | `uint8_t` | inline | `is_valid_type` (bitmask `0xC01B`) |
| `0x166` | 1 | `uint8_t` | inline | `is_mode_4` (`spi_buf[0x18] == 0x04`) |
| `0x170` | 928 | `uint8_t[928]` | inline | Scratch / sub-buffer target for `+0xA0` (up to struct end `0x510`) |

### 2.8 Bit-Exact Rust Reference Decoder (Zero Unaligned UB)

```rust
#[inline]
fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
#[inline]
fn le_i16(b: &[u8], off: usize) -> Option<i16> {
    Some(i16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
#[inline]
fn le_i32(b: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
#[inline]
fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

pub fn verify_novatek_checksum(spi_buf: &[u8]) -> bool {
    if spi_buf.len() < 0x40 { return false; }
    let hdr0 = spi_buf[0] as i8;
    let expected = le_u16(spi_buf, 0x04).unwrap();
    let len_u32 = le_i32(spi_buf, 0x08).unwrap();
    let mut sum: u32 = 0;
    if len_u32 > 0 {
        let word_count = (len_u32 as usize) * 2;
        let end = match 0x14usize.checked_add(word_count * 2) {
            Some(e) if e <= spi_buf.len() => e,
            _ => return false,
        };
        for chunk in spi_buf[0x14..end].chunks_exact(2) {
            sum = sum.wrapping_add(u16::from_le_bytes([chunk[0], chunk[1]]) as u32);
        }
    }
    let computed = (sum.wrapping_neg() & 0xFFFF) as u16;
    computed == expected || hdr0 == -1
}
```

---

## 3. Configuration File Lookup & Parser (`open_and_decode_config_file`)

### 3.1 Lookup Paths & Panel Vendor Selection (`hal_param_init`, `FUN_0011c990`)

`hal_param_init(panel_info)` reads the config filename string `cfg_name = (const char *)panel_info + 0x15` (supplied by the kernel driver via `ioctl(0x80d65401)` — e.g. `o10u_nova_csot_thp_config.ini` or `o10u_nova_tm_thp_config.ini`) and searches **in exact priority order**:

1. `/odm/firmware/<cfg_name>`
2. `/vendor/firmware/<cfg_name>`
3. `./<cfg_name>` (`DAT_001061e9 = "."`)

It then constructs `<stem>_vendor.<ext>` (replacing `.` with `_vendor.`) and searches the same three directories (`/odm/firmware/`, `/vendor/firmware/`, `./`) via `open(..., O_RDONLY)` to pass an optional vendor config `fd` (or `-1`) to the core callback `cb->on_config_loaded` (`cb + 0x18`).

#### CSOT vs. Tianma Panel Configs on `o10u_nova`

| Property | CSOT (`o10u_nova_csot_thp_config.ini`) | Tianma (`o10u_nova_tm_thp_config.ini`) |
|---|---|---|
| `project_infor.ini_file_version` | `{2025, 03, 12, 001}` | `{2025, 04, 25, 001}` |
| `project_infor.project_vendor_id` | **`5`** | **`25`** |
| `project_infor.ic_vendor_id` | `5` (Novatek) | `5` (Novatek) |
| `project_infor.frame_data_type` | `8` (`novatek_operation_v2`) | `8` (`novatek_operation_v2`) |
| Only algorithm threshold difference | `point_filter_small_thd = 400` | `point_filter_small_thd = 450` |

### 3.2 Hierarchical Indentation-Tree Parser Grammar (`0x12fff4`)

Despite the `.ini` extension, `open_and_decode_config_file` does **not** parse `[section]` brackets. It parses a strict **indentation-based tree**:

- **Line buffer**: `fgets(..., 0x1400)` = **5120 bytes** max per line.
- **Comments**: `#` strips everything from `#` to end-of-line.
- **Whitespace trim set**: `"\t\r\n "` (`DAT_0010abb0`). Blank/comment-only lines are skipped.
- **Indentation**: Leading `\t` adds `+1` level; leading spaces add `spaces / 4` levels. **Spaces not divisible by 4 (`(spaces & 3) != 0`) are a hard parse error** (`"error indent in line %d"`).
- **Parent vs. Leaf**:
  - No `=` on line → **parent/group node** (must be followed by a child at `indent + 1`; an empty parent with no value and no child is a hard error).
  - Contains `=` → splits on first `=`. Keys cannot contain `.`, `\t`, `\n`, `\r`, or space. Duplicate sibling keys are a hard error.
  - **Line continuation**: If a value ends with `\`, the next line is read, trimmed, and concatenated until a line does not end with `\`.
  - **Scalar value**: Stored as string (`node + 0x10`); must not contain whitespace (`\t\n\r `). Parsed via `sscanf(val, "%d", &out)` for integers.
  - **Integer array**: Value starting with `{` and ending with `}` is split on `,`, parsed via `sscanf(tok, "%d", &arr[i])` into a `int32_t[]` (`node + 0x20`, count at `node + 0x18`, initial capacity 100, grows by +100). Empty elements before `}` are a hard error.
- **Tree node struct (`0x40` bytes)**:
  - `+0x00` `int32_t line_num`, `+0x04` `int32_t indent`, `+0x08` `char *key` (root = `"root"`), `+0x10` `char *str_val`, `+0x18` `int32_t arr_len`, `+0x20` `int32_t *arr_val`, `+0x28` `node *parent`, `+0x30` `node *next_sibling`, `+0x38` `node *first_child`.
- **Lookup API (`get_config_file_interface()`, `0x130e38`)**: 4 function pointers supporting dot-separated paths (e.g. `"project_infor.frame_data_type"`):
  - `[0]` `get_node(tree, path)` (`0x131008`)
  - `[1]` `get_int_config(node, path, default_val)` (`0x130f28`)
  - `[2]` `get_int_array_config(node, path, &expected_len, out_buf)` (`0x130e6c`) — requires exact length match (`*expected_len == node->arr_len`)
  - `[3]` `get_string_config(node, path, out_buf, buf_len, default_str)` (`0x13115c`)

### 3.3 All Config Keys Parsed by `libtouchreport_hal.so`

| Section | Key | Default | `o10u_nova` INI | Consumer Function |
|---|---|---:|---:|---|
| `project_infor` | `frame_data_type` | `2` | `8` | `LAB_0010fc98` (`current_device_operation_init`) |
| `hw` | `hal_col_num` | `40` | `39` | `FUN_001141b0` |
| `hw` | `hal_row_num` | `18` | `18` | `FUN_001141b0` |
| `hw` | `hal_node_num` | `720` | `702` | `FUN_001141b0` |
| `hw` | `hal_snode_num` | `58` | `57` | `FUN_001141b0` |
| `hw` | `hal_nnode_num` | `240` | `156` | `FUN_001141b0` |
| `hw` | `scan_freq_num` | `3` | `4` | `FUN_001141b0` |
| `hw` | `kb_raw_normalize` | `0` | `0` | `FUN_001141b0` |
| `hw` | `big_little_convert` | `0` | *(unset→0)* | `FUN_001141b0` |
| `save_tic_dump` | `save_tic_dump` | `0` | *(unset→0)* | `FUN_001141b0` |
| `stylus` | `stylus_en` | `0` | *(unset→0)* | `FUN_001141b0`, `FUN_00124da0` |
| `stylus` | `stylus_num_col1/row1/col2/row2` | `8/60/40/12` | *(disabled)* | `FUN_001141b0` |
| `stylus` | `stylus_freq_tx1`, `stylus_freq_tx2` | array | *(disabled)* | `FUN_00124da0` |
| `idle_time` | `idle_normal` | `1000` | `500` | `FUN_001141b0` |
| `idle_time` | `idle_glove` | `2000` | `2000` | `FUN_001141b0` |
| `idle_time` | `idle_game` | `30000` | `10000` | `FUN_001141b0` |
| `idle_time` | `doze_time_game_performance` | `0` | `20000` | `FUN_001141b0` |
| `report_rate` | `ic_rate_normal` / `rate_normal` | — | `120` / `120` | `LAB_0011f328` |
| `report_rate` | `ic_rate_game` / `rate_game` | — | `240` / `480` | `LAB_0011f328` |
| `report_rate` | `ic_rate_game_super` / `rate_game_super` | — | `240` / `480` | `LAB_0011f328` |
| `report_rate` | `ic_rate_vsync` / `rate_vsync` | — | `60` / `60` | `LAB_0011f328` |
| `report_rate` | `dynamic_fps_report`, `low_fps_limit` | — | `0`, `70` | `LAB_0011f328` |
| `report_rate` | `use_report_timer`, `use_ic_rate_timer`, `ic_report_timer_coef`, `camera_rate_mode` | `0` | `1`, `0`, —, — | `FUN_001141b0`, `LAB_0011f328` |
| `vsync_report` | `vsync_offset`, `vsync_report_mode`, `vsync_60fps_only` | — | *(optional)* | `LAB_0011f328` |
| `super_resolution` | `normal_super_resolution`, `game_super_resolution_{default,0,1,2,3}`, `stylus_*` | — | `1`, `16`, `8/8/16/16` | `LAB_0011d728` |
| `input_device` | `support_finger`, `support_stylus`, `report_version` | — | — | `LAB_0011d728` |
| `interface_for_vendor` | `set_ic_cmd`, `get_ic_cmd` | `0`, `0` | *(unset→0)* | `FUN_00123cd0` |
| `threshold1` | `game_idle_thd` | `0` | `1` | `FUN_00123cd0` |
| `hot_area` | `hot_area_enable`, `adapt_type_num`, `adapt_width`, `quick_slow_speed`, `quick_click_time`, `jy_press_time`, `jy_distance`, `view_displace`, `click_distance`, `click_displace`, `quick_slide_press_time`, `prepare_cnt_thd`, `scope_time_num`, `scope_response_time`, `fire_response_time`, `param_num`, `widget_*_level` (14 keys) | — | — | `LAB_00119474` |

---

## 4. IC Command Helpers, Report Rate Switching & `hot_area_strategy`

### 4.1 `hal_send_to_driver` (`FUN_00123d90`, Interface `0` Slot `+0x48`)

`common_data_t` (`0x408` = 1032 bytes) sent via `xiaomi_touch_ioctl(0, 0x408, &pkt, dir)`:

```c
struct __attribute__((packed)) common_data_t {
    uint8_t  touch_id;       // +0x00: active touch_id (0)
    uint8_t  cmd;            // +0x01: 0=SET_CUR_VALUE, 1=GET_CUR_VALUE, 6=RESET, 7=VSYNC, 8=SET_VENDOR, 9=GET_VENDOR, 11=0x0B
    uint16_t mode;           // +0x02: mode code (see table below)
    uint16_t data_len;       // +0x04: element count (int32_t count)
    uint16_t _pad;           // +0x06
    int32_t  data_buf[256];  // +0x08: payload (1024 bytes)
};
```

| `type` | Transport | `cmd` | `mode` (dec / hex) | Purpose |
|---:|---|---:|---|---|
| `0` | ioctl `0x408` | `0x0B` | `26` (`0x001A`) | Driver command `0x1A` |
| `1` | ioctl `0x408` | `0` | `1000` (`0x03E8`) | Broadcasts to all 10 HAL sub-modules (`slot +0x40`), sends mode 1000 |
| `2` | ioctl `0x408` | `0` | `1071` (`0x042F`) | Driver mode `0x42F` |
| `3` | ioctl `0x408` | `0` | `1001` (`0x03E9`) | Driver mode `0x3E9` |
| **`4`** | **ioctl `0x408`** | **`0`** | **`1011` (`0x03F3`)** | **`THP_HAL_REPORT_RATE` — sets IC scan rate (`60` / `120` / `240` Hz)** |
| `5` | ioctl `0x408` | `0` | `1004` (`0x03EC`) | Driver mode `0x3EC` |
| `6` | write `/proc/tp_fw_version` | — | — | Writes FW version string |
| `7` | write `sysfs` | — | — | Writes `/sys/class/touch/touch_dev/touch_thp_ic_cmd_data` |
| `8` | write `sysfs` (6 B) | — | — | Writes `/sys/class/touch/touch_dev/abnormal_event` (MQS/DTB telemetry) |
| `9` | write `sysfs` (`'0'`/`'1'`) | — | — | Writes `/sys/class/touch/touch_dev/touch_finger_status` |
| `10` | ioctl `0x408` (if `set_ic_cmd`) | `8` | `3045` (`0x0BE5`) | Vendor IC set command |
| `11` | ioctl `0x408` `_IOR` (if `get_ic_cmd`) | `9` | `3045` (`0x0BE5`) | Vendor IC get command (copies response back to caller) |
| `12` | ioctl `0x408` | `0` | `1016` (`0x03F8`) | Driver mode `0x3F8` |
| `13` | ioctl `0x408` | `0` | `200` (`0x00C8`) | First touch down notification (`hal_sync`) |
| `14` | ioctl `0x408` | `0` | `1084` (`0x043C`) | Game idle threshold (`game_idle_thd`) |
| `15` | ioctl `0x408` | `0` | `1076` (`0x0434`) | Dump status (`hal_send_dump_status`) |
| `16..24` | ioctl `0x408` | `0` | `0x443, 0x444, 0x44A, 0x44B, 0x44C, 0x44D, 0x44E, 0x44F, 0x457` | Extended THP modes |
| `25` | ioctl `0x408` | `0` | `22` (`0x0016`) | Stylus frequency hopping (`hal_stylus_fh_process`) |

### 4.2 Scan Rate & Report Rate Switching (`FUN_0011fe34` & `FUN_0011fff4`)

`update_report_rate` (`0x11fe34`) selects `(ic_rate, thp_rate)` and calls `set_report_rate(ic_rate, thp_rate)` (`0x11fff4`), which sends `hal_send_to_driver(4, &ic_rate, 4)` (`THP_HAL_REPORT_RATE = 1011`) and updates the interpolation timer:

1. **Base (normal)**: `(ic_rate_normal, rate_normal)` = `(120, 120)` Hz.
2. **Game mode (`mode 0 != 0`)**:
   - Default game: `(ic_rate_game, rate_game)` = `(240, 480)` Hz.
   - Super report (`mode 0xCA != 0`, and if `dynamic_fps_report == 1`, `display_fps > low_fps_limit` = 70): `(ic_rate_game_super, rate_game_super)` = `(240, 480)` Hz.
   - Power-save in game (`mode 0x22 != 0` with `dynamic_fps_report == 1` and `display_fps <= low_fps_limit`): drops back to `(ic_rate_normal, rate_normal)`.
3. **Camera rate override** (`camera_rate_mode != 0` and `mode 0x19 == 0x101`): forces both IC and THP rate to `ic_rate_normal` (`120` Hz).
4. **Force High Report Rate (`mode 0x45C != 0`)**: overrides both IC and THP rate to **`240` Hz** (`0xF0`).
5. **Vsync scheduler (`ro.vendor.touch.touchscheduler.enable` + `mode 0x43D`)**: transitions between states `NORMAL (1)`, `NORMAL_LOCKED (2)`, `VSYNC_WAIT_VSYNC (5)`, `6`, `7`, `8`; in active vsync states drops IC rate to `ic_rate_vsync` (`60` Hz) and THP rate to `68` (`0x44`, 60 fps) or `135` (`0x87`, 120 fps).

### 4.3 Mode Flags Handled in HAL (`receive_common_data`)

| `cmd` | `mode` | Feature / Behavior |
|---:|---|---|
| `0` | `0x00` (0) | **Game mode**: switches `idle_time` (`idle_normal=500` ↔ `idle_game=10000` / `doze_time_game_performance=20000`), updates report rate & `hot_area` |
| `0` | `0x01` (1) | **Glove mode**: updates `idle_time` |
| `0` | `0x19` (25) | **IME / Camera**: `0/1` locks vsync state machine; `0x100/0x101` toggles camera rate cap |
| `0` | `0x22` (34) | **Power save mode**: caps game report rate under low FPS |
| `0` | `0xCA` (202) | **Touch Super Report**: enables `rate_game_super` (`480` Hz interpolation) |
| `0` | `0xCB` (203) | **Game performance doze**: selects `doze_time_game_performance` (`20000`) when in game mode |
| `0` | `0xCC` (204) | **Game idle threshold**: sends `mode 0x43C` with `game_idle_thd` (`1` → 10% reduction) or `0` (restore) |
| `0` | `0x3F2` (1010) | **Charging mode**: sets vsync lock bit 2 |
| `0` | `0x3F4` (1012) | **Display FPS**: updates `display_fps` for `dynamic_fps_report` |
| `0` / `7` | `0x43D` / `0x43E` | **Vsync enable / tick**: feeds vsync timestamp `(sec, usec, fps_status)` |
| `0` | `0x45C` (1116) | **`THP_FORCE_H_Report_Rate`**: forces `240` Hz IC & THP report rate |
| `6` | any | **Reset**: clears game mode, restores `idle_normal`, re-evaluates report rate |
| *(report)* | FOD press | `hal_finger_event_report` (`0x12112c`) suppresses `ABS_MT_TRACKING_ID` updates during FOD resume press |

> **Grip / Edge rejection**: `edge` and `edge_limit` thresholds in `o10u_nova_*_thp_config.ini` are consumed by `libtouchreport_alg.so`, while `libtouchreport_hal.so` inserts synthetic `ACTION_UP` events (`0x11db88`, `"add action up for edge filter"`) when an active slot is suppressed by edge filtering.

### 4.4 `hot_area_strategy` (`0x115f04` and helpers)

`hot_area` dynamically tunes per-slot algorithm sensitivity levels across up to 12 finger slots during gameplay:

- **Special-state guard (`hot_area_update_alg_info`, `0x115ec8`)**: tracks `glove` (`alg+0x58`), `water` (`alg+0x57`), `nf` (`alg+0x59`), and `film_status` (`alg+0x5C`). If any of `glove/water/nf` becomes non-zero, `hot_area` pauses and resets; when all return to `0`, it recovers.
- **Mode `1` (App-set JSON hot areas, `FUN_00119cd8`)**: parses a `cJSON` array of widget objects (`"AS"` = shape/action, `"AT"` = widget type string `"MM"`/`"SK"`/`"JY"`/`"TL"`/`"SF"`, `"SZ"` = normalized float bounds `p0..p3`). Stores up to 16 rectangular areas (`stride 0x26C`) and 16 auxiliary areas (`stride 0x1A0`). Maps widget types `1..14` to 13-element parameter level tables (`PTR_DAT_001383d0`, `get_param_lv_by_widget_type`).
- **Mode `4` (Adaptive hot areas)**: tracks per-slot touch down/move timestamps (`CLOCK_MONOTONIC` µs) and Euclidean displacement across 12 slots (`stride 0x58` in `adapt_area_info`), learns hot zones, and pushes active bounding boxes to `alg_param_interfaces + 0x70`.
- **Per-slot level application**: `hot_area_strategy_down` calls `set_level_by_widget_id(widget_id, slot)` (invoking up to 13 algorithm parameter setters at `alg_param_interfaces + 0x08..0x68`) and `reset_level_by_widget_id(slot)` (passing level `2` = default) when a finger leaves a hot area.

---

## 5. Exported C ABI of `libtouchreport_hal.so`

### 5.1 Primary Drop-In Entry Point (`libtouchreport.so` Loader Contract)

`libtouchreport.so` loads `libtouchreport_hal.so` via `dlopen` and resolves **only one symbol**:

```c
hal_module_t *register_hal_module(const hal_module_callback_t *cb);
```

- `cb` is saved at `DAT_0013d0b0` (`get_hal_module_callback()`):
  - `cb + 0x00`: `uint8_t is_replay_mode` (and flags)
  - `cb + 0x10`: `void (*on_finger_count_changed)(int count)`
  - `cb + 0x18`: `void (*on_config_loaded)(panel_info_t *, config_node_t *tree, config_file_interface_t *ops, int vendor_fd, uint32_t max_x, uint32_t max_y, uint16_t p3, uint16_t p2)`
  - `cb + 0x28`: `void (*log)(int level, const char *fmt, ...)`
  - `cb + 0x30`: `uint32_t (*get_dump_alg_info)(void *dst)`
- Returns `&hal_module` (`0xF0` = 240 bytes at `DAT_0013d0b8`):

| Offset | Field / Target | Meaning |
|---:|---|---|
| `+0x00` | `"hal\0"` (`0x6168`, `0x6C`) | Module name |
| `+0x20` | `uint8_t initialized` | Set to `1` after `hal_module_init` succeeds |
| `+0x28` | `hal_module_init` (`0x10f560`) | Opens `/dev/xiaomi-touch`, ioctl `3`/`1`, initializes all 10 sub-modules |
| `+0x30` | `hal_module_exit` (`0x10fe4c`) | Tears down sub-modules, closes fd |
| `+0x38` | `LAB_0010f868` | Module start/control hook |
| `+0x48` | `LAB_0010f8d8` | Module hook |
| `+0x50` | `hal_receive_common_data` (`0x10fa10`) | Dispatches common data / log level / trace level |
| `+0x68` | `raw_data->slot_48` | Raw data interface callback |
| `+0x70` | `LAB_0010fc98` | Config init (`project_infor.frame_data_type` + all sub-module config inits) |
| `+0x78` | `report->slot_48` | Report points entry (`report_point`) |
| `+0x80` | `LAB_0010ffa8` | Returns `"hal-26.01.28.001"` version string |
| `+0x88` | `send_to_driver->slot_48` | `hal_send_to_driver` (`0x123d90`) |
| `+0x90` | `hal_get_dump_data` (`0x10f108`) | Collects HAL dump/version/panel_info block |
| `+0x98` | `hal_send_dump_data` (`0x10f2b4`) | Restores HAL dump block for replay |
| `+0xA8` | `hot_area->slot_50` | `hot_area` hook |
| `+0xB8` | `get_frame_data->slot_48` | Dequeue decoded frame for alg thread |
| `+0xC0` | `register_timer` (`0x132b3c`) | Watchdog/timer registration |
| `+0xC8` | `create_thread` (`0x1320a0`) | Thread creation helper |
| `+0xD0` | `save_log->slot_48` | Save log hook 0 |
| `+0xD8` | `save_log->slot_50` | Save log hook 1 |
| `+0xE0` | `send_to_driver->slot_50` | `hal_update_mqs_data` (`0x12423c`) |
| `+0xE8` | `LAB_0010ffb4` | Module tail hook |

### 5.2 Ten Internal Sub-Module Interfaces (`get_hal_function_interface(0..9)`)

| Index | Factory Export | Purpose |
|---:|---|---|
| `0` | `get_send_to_driver_function_interface` | Driver ioctl & sysfs writer (`hal_send_to_driver`) |
| `1` | `get_read_config_param_function_interface` | Config loader (`hal_param_init`) |
| `2` | `get_report_function_interface` | Input reporting (`uinput`/kernel v1/v2 + interpolation timer) |
| `3` | `get_get_frame_data_function_interface` | `mmap` ring reader thread & IC frame decoder |
| `4` | `get_get_cmd_function_interface` | `touch-cmd-fi` / `touch-cmd-fo` (`pread` `0x408`-byte commands from driver) |
| `5` | `get_raw_data_function_interface` | Raw-data test/capture channel |
| `6` | `get_dump_function_interface` | Raw frame dump (`raw.dat`, single-frame `.txt`, `thp_test_mode`) |
| `7` | `get_save_log_interface` | HAL log persistence |
| `8` | `get_hot_area_interface` | Game hot-area strategy & cJSON parser |
| `9` | `get_stylus_hopping_interface` | Stylus frequency hopping (`hal_stylus_*`) |

### 5.3 Full Exported Symbol Inventory (150 Functions Total)

- **Core / Module (10)**: `register_hal_module`, `get_hal_function_interface`, `get_hal_module_param`, `get_hal_module_callback`, `xiaomi_touch_ioctl`, `file_access_and_open`, `hal_send_dump_status`, `hal_get_dump_data`, `hal_send_dump_data`, `entry`
- **IC Decoders & Dispatch (8)**: `current_device_operation_init`, `get_current_device_operation`, `novatek_decode_frame_data_core`, `goodix_decode_frame_data_core`, `focal_decode_frame_data_core`, `focal_get_reserved_data_size`, `focal_get_debug_buf_max_size`, `synaptics_decode_frame_data_core`
- **Config Tree (5)**: `open_and_decode_config_file`, `free_config_tree`, `get_config_file_interface`, `alloc_memory`, `free_memory`
- **Sub-Module Factories (14)**: all 10 `get_*_interface` above + `get_report_point_timer_interface`, `get_report_point_method_v1`, `get_report_point_method_v2`, `get_default_point_interpolation_interface`
- **Hot Area (9)**: `get_param_lv_by_widget_type`, `set_level_by_widget_id`, `reset_level_by_widget_id`, `hot_area_set_area_to_alg`, `hot_area_strategy_stutle`, `hot_area_strategy_down`, `hot_area_update_alg_info`, `hot_area_strategy_check`, `hot_area_strategy`
- **Dump / Test (8)**: `send_dump_info`, `thp_raw_frame_buffer_save`, `thp_test_mode`, `thp_get_all_dump_status`, `hal_send_dump_mode`, `thp_save_single_frame`, `thp_save_raw_dump_close`, `thp_raw_frame_save`
- **Stylus (6)**: `hal_stylus_fh_process`, `hal_stylus_data_process`, `hal_stylus_get_fw_version`, `hal_stylus_get_active`, `hal_stylus_get_suspend`, `hal_stylus_get_status`
- **OS / Properties / Tracing (14)**: `property_set_s32`, `property_get_s32`, `property_get_bool`, `create_thread`, `rtc_time_to_tm`, `timeval_diff`, `register_timer`, `start_memory_test_timer`, `thp_set_trace_level`, `thp_check_trace`, `thp_atrace_print`, `thp_atrace_name`, `thp_atrace_end`, `thp_atrace_int64`
- **Bundled JSON (76)**: standard `cJSON_*` API (used solely by `hot_area` app-set JSON parsing).
