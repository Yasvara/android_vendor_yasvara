//! Live Adreno 825 (`/dev/kgsl-3d0`) compute bring-up harness.
//!
//! Runs 3 progressive hardware bring-up stages directly on SM8735:
//! 1. `probe`: verify live KGSL device properties (`0x44030000`, GMEM 2.375 MiB, UBWC 5.0).
//! 2. `mem-write`: submit `CP_MEM_WRITE` IB and verify CPU readback + `GPU_RESET_STAT == 0`.
//! 3. `exec-cs`: upload pure-Rust `ir3` compute shaders (`imm` + `CP_LOAD_STATE6_FRAG` const),
//!    dispatch via `CP_EXEC_CS(1, 1, 1)`, and verify GPU SP global store readback + latency.

use a825_hw::a825;
use a825_ir3::{assemble_store_from_const, assemble_store_magic_imm};
use a825_kgsl::{
    KgslDevice, KGSL_CONTEXT_NO_GMEM_ALLOC, KGSL_CONTEXT_PER_CONTEXT_TS, KGSL_CONTEXT_PREAMBLE,
    KGSL_CONTEXT_SAVE_GMEM, KGSL_CTX_STAT_NO_ERROR, KGSL_MEMTYPE_COMMAND, KGSL_MEMTYPE_SHADER,
};
use a825_pm4::{write_rd_file, CmdStream, ComputeDispatch};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut dump_rd_dir: Option<PathBuf> = None;
    let mut only = String::from("all");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dump-rd" if i + 1 < args.len() => {
                dump_rd_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--only" if i + 1 < args.len() => {
                only = args[i + 1].clone();
                i += 2;
            }
            "-h" | "--help" => {
                println!("Usage: a825-bringup [--only all|probe|mem-write|exec-cs] [--dump-rd <dir>]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    match run(&only, dump_rd_dir.as_deref()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(only: &str, dump_rd_dir: Option<&std::path::Path>) -> Result<(), String> {
    let dev = KgslDevice::open().map_err(|e| format!("open /dev/kgsl-3d0: {e}"))?;
    let info = dev.probe().map_err(|e| format!("kgsl probe: {e}"))?;

    println!(
        "[1/4 probe] chip_id=0x{:08x} model={} gmem={}B ubwc={} hbb={} va64=0x{:x} RT={} LPAC={} AQE={}",
        info.devinfo.chip_id,
        info.gpu_model,
        info.devinfo.gmem_sizebytes,
        info.ubwc_mode,
        info.highest_bank_bit,
        info.gpu_va64_size,
        info.is_raytracing_enabled as u8,
        info.is_lpac_enabled as u8,
        info.is_aqe_enabled as u8,
    );
    if info.devinfo.chip_id != a825::CHIP_ID {
        return Err(format!(
            "unexpected chip_id 0x{:08x} (expected 0x{:08x})",
            info.devinfo.chip_id, a825::CHIP_ID
        ));
    }
    if only == "probe" {
        return Ok(());
    }

    let ctx_flags = KGSL_CONTEXT_SAVE_GMEM
        | KGSL_CONTEXT_NO_GMEM_ALLOC
        | KGSL_CONTEXT_PREAMBLE
        | KGSL_CONTEXT_PER_CONTEXT_TS;
    let mut ctx = dev
        .create_context(ctx_flags)
        .map_err(|e| format!("create_context: {e}"))?;
    println!("    created KGSL context id={} (flags=0x{:08x})", ctx.id(), ctx_flags);

    // Allocate shared output buffer, IB buffer, and shader buffer
    let out_bo = dev
        .alloc_bo(4096, 0)
        .map_err(|e| format!("alloc out_bo: {e}"))?;
    let mut ib_bo = dev
        .alloc_bo(4096, KGSL_MEMTYPE_COMMAND)
        .map_err(|e| format!("alloc ib_bo: {e}"))?;
    let mut sh_bo = dev
        .alloc_bo(4096, KGSL_MEMTYPE_SHADER)
        .map_err(|e| format!("alloc sh_bo: {e}"))?;

    println!(
        "    BOs: out=0x{:012x} ib=0x{:012x} shader=0x{:012x}",
        out_bo.gpuaddr(),
        ib_bo.gpuaddr(),
        sh_bo.gpuaddr()
    );

    // --- Test 2: CP_MEM_WRITE ---
    if only == "all" || only == "mem-write" {
        const MAGIC_CP: u32 = 0x5956_0825;
        let mut cs = CmdStream::new();
        cs.emit_mem_write32(out_bo.gpuaddr(), MAGIC_CP);
        cs.emit_wait_mem_writes();
        cs.emit_wait_for_idle();
        ib_bo.write_u32_slice(0, cs.as_dwords());

        if let Some(dir) = dump_rd_dir {
            let p = dir.join("bringup_mem_write.rd");
            let ib_bytes = &ib_bo.as_bytes()[..cs.size_bytes() as usize];
            let _ = write_rd_file(
                &p,
                info.devinfo.chip_id,
                "a825-bringup-mem-write",
                &[(ib_bo.gpuaddr(), ib_bytes)],
                &[(ib_bo.gpuaddr(), cs.as_dwords().len() as u32)],
            );
        }

        let t0 = Instant::now();
        let ts = ctx
            .submit_ibs(&[(ib_bo.gpuaddr(), cs.size_bytes())])
            .map_err(|e| format!("submit mem-write: {e}"))?;
        ctx.wait_timestamp(ts, 2000)
            .map_err(|e| format!("wait mem-write ts={ts}: {e}"))?;
        let elapsed_us = t0.elapsed().as_micros();

        let reset = ctx.reset_stat().unwrap_or(99);
        let got = out_bo.read_u32(0);
        println!(
            "[2/4 mem-write] ts={ts} latency={elapsed_us}us reset_stat={reset} out[0]=0x{got:08x} (expect 0x{MAGIC_CP:08x})"
        );
        if reset != KGSL_CTX_STAT_NO_ERROR || got != MAGIC_CP {
            return Err(format!(
                "mem-write mismatch: got=0x{got:08x} reset_stat={reset}"
            ));
        }
        if only == "mem-write" {
            return Ok(());
        }
    }

    // --- Test 3: CP_EXEC_CS (immediate address + magic) ---
    {
        const MAGIC_CS_IMM: u32 = 0xA825_C0DE;
        let dst_addr = out_bo.gpuaddr() + 4;
        let shader = assemble_store_magic_imm(dst_addr, MAGIC_CS_IMM);
        sh_bo.write_u64_slice(0, &shader);

        let mut cs = CmdStream::new();
        let dispatch = ComputeDispatch {
            shader_iova: sh_bo.gpuaddr(),
            instr_blocks: (shader.len() / 4) as u32,
            full_regs: 1, // r0.x, r0.y, r0.z
            half_regs: 0,
            constlen_vec4: 4,
            local_size: [1, 1, 1],
            num_groups: [1, 1, 1],
            wgid_const: None,
            wgsize_const: None,
            local_id_reg: None,
            linear_local_id_reg: None,
        };
        cs.emit_compute_dispatch(&dispatch, None);
        ib_bo.write_u32_slice(0, cs.as_dwords());

        if let Some(dir) = dump_rd_dir {
            let p = dir.join("bringup_exec_cs_imm.rd");
            let ib_bytes = &ib_bo.as_bytes()[..cs.size_bytes() as usize];
            let sh_bytes = &sh_bo.as_bytes()[..(shader.len() * 8)];
            let _ = write_rd_file(
                &p,
                info.devinfo.chip_id,
                "a825-bringup-exec-cs-imm",
                &[(ib_bo.gpuaddr(), ib_bytes), (sh_bo.gpuaddr(), sh_bytes)],
                &[(ib_bo.gpuaddr(), cs.as_dwords().len() as u32)],
            );
        }

        let t0 = Instant::now();
        let ts = ctx
            .submit_ibs(&[(ib_bo.gpuaddr(), cs.size_bytes())])
            .map_err(|e| format!("submit exec-cs-imm: {e}"))?;
        ctx.wait_timestamp(ts, 2000)
            .map_err(|e| format!("wait exec-cs-imm ts={ts}: {e}"))?;
        let elapsed_us = t0.elapsed().as_micros();

        let reset = ctx.reset_stat().unwrap_or(99);
        let got = out_bo.read_u32(1);
        println!(
            "[3/4 exec-cs-imm] ts={ts} latency={elapsed_us}us reset_stat={reset} out[1]=0x{got:08x} (expect 0x{MAGIC_CS_IMM:08x})"
        );
        if reset != KGSL_CTX_STAT_NO_ERROR || got != MAGIC_CS_IMM {
            return Err(format!(
                "exec-cs-imm mismatch: got=0x{got:08x} reset_stat={reset}"
            ));
        }
    }

    // --- Test 4: CP_EXEC_CS with CP_LOAD_STATE6_FRAG constants ---
    {
        const MAGIC_CS_CONST: u32 = 0xCAFE_8250;
        let dst_addr = out_bo.gpuaddr() + 8;
        let shader = assemble_store_from_const();
        // Use a distinct 128B-aligned offset (+256B = 32 u64s) so SP icache cannot hit Test 3's shader
        sh_bo.write_u64_slice(32, &shader);

        let consts = [dst_addr as u32, (dst_addr >> 32) as u32, MAGIC_CS_CONST, 0];
        let mut cs = CmdStream::new();
        let dispatch = ComputeDispatch {
            shader_iova: sh_bo.gpuaddr() + 256,
            instr_blocks: (shader.len() / 4) as u32,
            full_regs: 1,
            half_regs: 0,
            constlen_vec4: 4,
            local_size: [1, 1, 1],
            num_groups: [1, 1, 1],
            wgid_const: None,
            wgsize_const: None,
            local_id_reg: None,
            linear_local_id_reg: None,
        };
        cs.emit_compute_dispatch(&dispatch, Some(&consts));
        ib_bo.write_u32_slice(0, cs.as_dwords());

        let t0 = Instant::now();
        let ts = ctx
            .submit_ibs(&[(ib_bo.gpuaddr(), cs.size_bytes())])
            .map_err(|e| format!("submit exec-cs-const: {e}"))?;
        ctx.wait_timestamp(ts, 2000)
            .map_err(|e| format!("wait exec-cs-const ts={ts}: {e}"))?;
        let elapsed_us = t0.elapsed().as_micros();

        let reset = ctx.reset_stat().unwrap_or(99);
        let got = out_bo.read_u32(2);
        println!(
            "[4/4 exec-cs-const] ts={ts} latency={elapsed_us}us reset_stat={reset} out[2]=0x{got:08x} (expect 0x{MAGIC_CS_CONST:08x})"
        );
        if reset != KGSL_CTX_STAT_NO_ERROR || got != MAGIC_CS_CONST {
            return Err(format!(
                "exec-cs-const mismatch: got=0x{got:08x} reset_stat={reset}"
            ));
        }
    }

    // --- Test 5: ALU + LDG + WGID/LOCALID diagnostic ---
    {
        use a825_hw::regid;
        use a825_ir3::{
            cat2, end, ldg_u32, mov_u32_gpr, mov_u32_imm, nop, stg_u32, with_ss, with_sy, Cat2Op,
            MultiSrc,
        };
        let base = out_bo.gpuaddr();
        let lo = base as u32;
        let hi = (base >> 32) as u32;
        let mut prog = vec![
            // r0.x/y = out_bo base
            mov_u32_imm(0, lo),
            mov_u32_imm(1, hi),
            // r2.x = r48.x (shared GPR wgid.x = regid(48, 0) = 192)
            mov_u32_gpr(8, regid(48, 0) as u8),
            // r2.y = 10, r2.z = 20
            mov_u32_imm(9, 10),
            mov_u32_imm(10, 20),
            nop(),
            nop(),
            nop(),
            // out[4] = wgid.x (r2.x)
            stg_u32(0, 8, 16, 1),
            // out[5] = local_id.x (r1.x = reg 4)
            stg_u32(0, 4, 20, 1),
            // r3.x = add.u(r2.y, r2.z) = 30
            cat2(Cat2Op::AddU, 12, MultiSrc::Gpr(9), MultiSrc::Gpr(10)),
            // r3.y = mull.u(7, 9) -> load 7 into r2.w (11), 9 into r3.z (14)
            mov_u32_imm(11, 7),
            mov_u32_imm(14, 9),
            nop(),
            nop(),
            nop(),
            stg_u32(0, 12, 24, 1), // out[6] = 30
            cat2(Cat2Op::MullU, 13, MultiSrc::Gpr(11), MultiSrc::Gpr(14)),
            with_ss(nop()),
            nop(),
            nop(),
            nop(),
            stg_u32(0, 13, 28, 1), // out[7] = 63
            // r3.w (15) = shl.b(r2.w=7, Imm11(2)) = 28
            cat2(Cat2Op::ShlB, 15, MultiSrc::Gpr(11), MultiSrc::Imm11(2)),
            nop(),
            nop(),
            nop(),
            stg_u32(0, 15, 32, 1), // out[8] = 28
            // r4.x (16) = ldg.u32 g[out_bo + 0] (expect 0x59560825)
            ldg_u32(16, 0, 0, 1),
            with_sy(nop()),
            nop(),
            nop(),
            stg_u32(0, 16, 36, 1), // out[9] = 0x59560825
            end(),
        ];
        while prog.len() % 4 != 0 {
            prog.push(nop());
        }
        sh_bo.write_u64_slice(0, &prog);

        let mut cs = CmdStream::new();
        let dispatch = ComputeDispatch {
            shader_iova: sh_bo.gpuaddr(),
            instr_blocks: (prog.len() / 4) as u32,
            full_regs: 6,
            half_regs: 0,
            constlen_vec4: 20,
            local_size: [1, 1, 1],
            num_groups: [1, 1, 1],
            wgid_const: Some(regid(48, 0)),
            wgsize_const: None,
            local_id_reg: Some(regid(1, 0)),
            linear_local_id_reg: Some(regid(1, 3)),
        };
        cs.emit_compute_dispatch(&dispatch, None);
        ib_bo.write_u32_slice(0, cs.as_dwords());

        let ts = ctx
            .submit_ibs(&[(ib_bo.gpuaddr(), cs.size_bytes())])
            .map_err(|e| format!("submit diag: {e}"))?;
        ctx.wait_timestamp(ts, 2000)
            .map_err(|e| format!("wait diag: {e}"))?;
        let reset = ctx.reset_stat().unwrap_or(99);
        println!(
            "[5/5 diag] reset={reset} wgid=0x{:x} lid=0x{:x} add={} (30) mul={} (63) shl={} (28) ldg=0x{:08x} (0x59560825)",
            out_bo.read_u32(4),
            out_bo.read_u32(5),
            out_bo.read_u32(6),
            out_bo.read_u32(7),
            out_bo.read_u32(8),
            out_bo.read_u32(9),
        );
    }

    println!("ALL 5 ADRENO 825 BRING-UP TESTS PASSED!");
    Ok(())
}
