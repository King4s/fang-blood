use fang::json::JsonValue;

use crate::verified_kernel::isa_kernel;

/// Sign-extends `val` from `bits` width to `i32`.
fn sext(val: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((val << shift) as i32) >> shift
}

/// Offline RV32I (RISC-V) decoder & bounded mini-emulator guarded by `isa_kernel`.
/// Supports: `ADDI`, `ADD`, `SUB`, `AND`, `OR`, `XOR`, `SLLI`, `BEQ`, `BNE`, `LW`, `SW`, `ECALL`.
pub fn run_rv32i(program: &[u32], max_steps: usize) -> Result<JsonValue, String> {
    let mut regs = [0i32; 32];
    let mut mem = vec![0u8; isa_kernel::MAX_ISA_MEM as usize];
    let mut pc = 0usize;
    let mut steps = 0usize;
    let limit = max_steps.min(isa_kernel::MAX_ISA_STEPS as usize);
    let mut halted = false;

    while pc < program.len() {
        if !isa_kernel::isa_step_ok(steps as u64) || steps >= limit {
            return Err("RV32I step budget exhausted".into());
        }
        let ins = program[pc];
        steps += 1;
        let opcode = ins & 0x7F;
        let rd = ((ins >> 7) & 0x1F) as usize;
        let funct3 = (ins >> 12) & 0x07;
        let rs1 = ((ins >> 15) & 0x1F) as usize;
        let rs2 = ((ins >> 20) & 0x1F) as usize;
        let funct7 = (ins >> 25) & 0x7F;
        if !isa_kernel::reg_id_ok(rd as u64) || !isa_kernel::reg_id_ok(rs1 as u64) || !isa_kernel::reg_id_ok(rs2 as u64) {
            return Err("invalid register id".into());
        }
        let mut next_pc = pc + 1;
        match opcode {
            0x13 => { // OP-IMM (ADDI, SLLI)
                let imm = sext(ins >> 20, 12);
                let val = match funct3 {
                    0 => regs[rs1].wrapping_add(imm),
                    1 => regs[rs1] << (rs2 & 0x1F),
                    _ => return Err(format!("unsupported OP-IMM funct3={}", funct3)),
                };
                if rd != 0 { regs[rd] = val; }
            }
            0x33 => { // OP
                let val = match (funct3, funct7) {
                    (0, 0x00) => regs[rs1].wrapping_add(regs[rs2]),
                    (0, 0x20) => regs[rs1].wrapping_sub(regs[rs2]),
                    (4, 0x00) => regs[rs1] ^ regs[rs2],
                    (6, 0x00) => regs[rs1] | regs[rs2],
                    (7, 0x00) => regs[rs1] & regs[rs2],
                    _ => return Err(format!("unsupported OP funct3={} funct7={}", funct3, funct7)),
                };
                if rd != 0 { regs[rd] = val; }
            }
            0x03 if funct3 == 2 => { // LW
                let addr = regs[rs1].wrapping_add(sext(ins >> 20, 12)) as u64;
                if !isa_kernel::isa_mem_ok(addr, 4) { return Err("LW out of bounds".into()); }
                let a = addr as usize;
                let v = i32::from_le_bytes(mem[a..a + 4].try_into().unwrap_or([0; 4]));
                if rd != 0 { regs[rd] = v; }
            }
            0x23 if funct3 == 2 => { // SW
                let imm_raw = ((ins >> 25) << 5) | ((ins >> 7) & 0x1F);
                let addr = regs[rs1].wrapping_add(sext(imm_raw, 12)) as u64;
                if !isa_kernel::isa_mem_ok(addr, 4) { return Err("SW out of bounds".into()); }
                let a = addr as usize;
                mem[a..a + 4].copy_from_slice(&regs[rs2].to_le_bytes());
            }
            0x63 => { // BRANCH (BEQ, BNE)
                let imm_raw = (((ins >> 31) & 1) << 12) | (((ins >> 7) & 1) << 11) | (((ins >> 25) & 0x3F) << 5) | (((ins >> 8) & 0x0F) << 1);
                let off = sext(imm_raw, 13) / 4;
                let taken = match funct3 {
                    0 => regs[rs1] == regs[rs2],
                    1 => regs[rs1] != regs[rs2],
                    _ => return Err("unsupported branch funct3".into()),
                };
                if taken { next_pc = ((pc as isize) + (off as isize)) as usize; }
            }
            0x73 => { halted = true; break; } // ECALL
            other => return Err(format!("unsupported RV32I opcode 0x{:02x}", other)),
        }
        regs[0] = 0; // x0 hardwired to zero
        pc = next_pc;
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("halted", JsonValue::Bool(halted)),
        ("steps", JsonValue::Int(steps as i64)),
        ("x1", JsonValue::Int(regs[1] as i64)),
        ("x2", JsonValue::Int(regs[2] as i64)),
        ("x3", JsonValue::Int(regs[3] as i64)),
        ("x10", JsonValue::Int(regs[10] as i64)),
    ]))
}
