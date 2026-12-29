use fang::json::JsonValue;

use crate::verified_kernel::vm_kernel;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Push(i64),
    Add,
    Sub,
    Mul,
    Dup,
    Jz(usize),
    Jmp(usize),
    Halt,
}

/// Statically verifies jump targets and stack bounds before execution (`vm_kernel`).
pub fn verify_bytecode(code: &[Op]) -> Result<usize, String> {
    let len = code.len() as u64;
    let mut sp = 0usize;
    let mut max_sp = 0usize;
    for &op in code {
        match op {
            Op::Push(_) | Op::Dup => {
                if !vm_kernel::vm_push_ok(sp as u64) {
                    return Err("static stack overflow".into());
                }
                if op == Op::Dup && !vm_kernel::vm_pop_ok(sp as u64, 1) {
                    return Err("static stack underflow on Dup".into());
                }
                sp += 1;
                max_sp = max_sp.max(sp);
            }
            Op::Add | Op::Sub | Op::Mul => {
                if !vm_kernel::vm_pop_ok(sp as u64, 2) {
                    return Err("static stack underflow on binop".into());
                }
                sp -= 1;
            }
            Op::Jz(tgt) => {
                if !vm_kernel::vm_jump_ok(tgt as u64, len) {
                    return Err(format!("invalid jump target {}", tgt));
                }
                sp = sp.saturating_sub(1);
            }
            Op::Jmp(tgt) => {
                if !vm_kernel::vm_jump_ok(tgt as u64, len) {
                    return Err(format!("invalid jump target {}", tgt));
                }
            }
            Op::Halt => {}
        }
    }
    Ok(max_sp)
}

/// Executes verified bytecode under a strict gas/step budget (`vm_kernel`).
pub fn exec_bytecode(code: &[Op], gas_limit: u64) -> Result<JsonValue, String> {
    let max_sp = verify_bytecode(code)?;
    let limit = gas_limit.min(vm_kernel::MAX_VM_GAS);
    let mut stack: Vec<i64> = Vec::with_capacity(max_sp.max(4));
    let mut ip = 0usize;
    let mut gas = 0u64;

    while ip < code.len() {
        if !vm_kernel::vm_gas_ok(gas, limit) {
            return Err("VM gas budget exhausted".into());
        }
        gas += 1;
        match code[ip] {
            Op::Push(v) => {
                if !vm_kernel::vm_push_ok(stack.len() as u64) { return Err("runtime stack overflow".into()); }
                stack.push(v);
                ip += 1;
            }
            Op::Dup => {
                let top = *stack.last().ok_or("stack underflow on Dup")?;
                if !vm_kernel::vm_push_ok(stack.len() as u64) { return Err("runtime stack overflow".into()); }
                stack.push(top);
                ip += 1;
            }
            Op::Add | Op::Sub | Op::Mul => {
                if !vm_kernel::vm_pop_ok(stack.len() as u64, 2) { return Err("stack underflow".into()); }
                let b = stack.pop().unwrap();
                let a = stack.pop().unwrap();
                let r = match code[ip] {
                    Op::Add => a.wrapping_add(b),
                    Op::Sub => a.wrapping_sub(b),
                    _ => a.wrapping_mul(b),
                };
                stack.push(r);
                ip += 1;
            }
            Op::Jz(tgt) => {
                let cond = stack.pop().ok_or("stack underflow on Jz")?;
                if cond == 0 { ip = tgt; } else { ip += 1; }
            }
            Op::Jmp(tgt) => { ip = tgt; }
            Op::Halt => break,
        }
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("gas_used", JsonValue::Int(gas as i64)),
        ("static_max_stack", JsonValue::Int(max_sp as i64)),
        ("result", stack.last().map(|&v| JsonValue::Int(v)).unwrap_or(JsonValue::Null)),
    ]))
}
