use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use crate::verified_kernel::huffman_kernel;

pub type HuffCodeMap = BTreeMap<u8, (u32, u8)>;

#[derive(Debug, Clone, Eq, PartialEq)]
enum HuffNode {
    Leaf(u8),
    Branch(Box<HuffNode>, Box<HuffNode>),
}

/// Builds canonical Huffman code table `(byte -> (bits, bit_len))` guarded by `huffman_kernel`.
pub fn build_canonical_codes(data: &[u8]) -> Result<BTreeMap<u8, (u32, u8)>, String> {
    let mut freq = [0usize; 256];
    for &b in data { freq[b as usize] += 1; }
    let mut heap: BinaryHeap<Reverse<(usize, u8, usize)>> = BinaryHeap::new();
    let mut nodes: Vec<HuffNode> = Vec::new();
    for (sym, &count) in freq.iter().enumerate() {
        if count > 0 {
            let id = nodes.len();
            nodes.push(HuffNode::Leaf(sym as u8));
            heap.push(Reverse((count, sym as u8, id)));
        }
    }
    if heap.is_empty() || !huffman_kernel::huff_symbols_ok(heap.len() as u64) {
        return Err("empty or invalid Huffman symbol set".into());
    }
    if heap.len() == 1 {
        let Reverse((_, sym, _)) = heap.pop().unwrap();
        let mut map = BTreeMap::new();
        map.insert(sym, (0, 1));
        return Ok(map);
    }
    while heap.len() > 1 {
        let Reverse((c1, s1, id1)) = heap.pop().unwrap();
        let Reverse((c2, s2, id2)) = heap.pop().unwrap();
        let nid = nodes.len();
        let n1 = nodes[id1].clone();
        let n2 = nodes[id2].clone();
        nodes.push(HuffNode::Branch(Box::new(n1), Box::new(n2)));
        heap.push(Reverse((c1 + c2, s1.min(s2), nid)));
    }
    let Reverse((_, _, root_id)) = heap.pop().unwrap();
    let mut lengths: Vec<(u8, u8)> = Vec::new();
    fn walk(n: &HuffNode, depth: u8, out: &mut Vec<(u8, u8)>) {
        match n {
            HuffNode::Leaf(b) => out.push((*b, depth.max(1))),
            HuffNode::Branch(l, r) => { walk(l, depth + 1, out); walk(r, depth + 1, out); }
        }
    }
    walk(&nodes[root_id], 0, &mut lengths);
    lengths.sort_by_key(|&(sym, len)| (len, sym));

    let mut codes = BTreeMap::new();
    let mut code = 0u32;
    let mut prev_len = 0u8;
    for (sym, len) in lengths {
        if !huffman_kernel::huff_depth_ok(len as u64) {
            return Err("Huffman code depth exceeds MAX_CODE_BITS (32)".into());
        }
        code <<= len - prev_len;
        codes.insert(sym, (code, len));
        code += 1;
        prev_len = len;
    }
    Ok(codes)
}

/// Encodes `data` into `(packed_bytes, total_bits, code_table)` using canonical Huffman codes.
pub fn huffman_encode(data: &[u8]) -> Result<(Vec<u8>, usize, HuffCodeMap), String> {
    if data.is_empty() {
        return Ok((Vec::new(), 0, BTreeMap::new()));
    }
    let codes = build_canonical_codes(data)?;
    let mut total_bits = 0usize;
    for &b in data { total_bits += codes[&b].1 as usize; }
    let byte_len = huffman_kernel::bit_pack_bytes(total_bits.min(10_000_000) as u64) as usize;
    let mut packed = vec![0u8; byte_len];
    let mut bit_pos = 0usize;
    for &b in data {
        let (code, len) = codes[&b];
        for i in (0..len).rev() {
            if ((code >> i) & 1) == 1 {
                packed[bit_pos / 8] |= 1u8 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
    }
    Ok((packed, total_bits, codes))
}

/// Decodes canonical Huffman bitstream back to original bytes.
pub fn huffman_decode(packed: &[u8], total_bits: usize, codes: &BTreeMap<u8, (u32, u8)>) -> Result<Vec<u8>, String> {
    let mut rev: BTreeMap<(u8, u32), u8> = BTreeMap::new();
    for (&sym, &(code, len)) in codes { rev.insert((len, code), sym); }
    let mut out = Vec::new();
    let mut cur_code = 0u32;
    let mut cur_len = 0u8;
    for bit_pos in 0..total_bits {
        let bit = (packed[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1;
        cur_code = (cur_code << 1) | (bit as u32);
        cur_len += 1;
        if let Some(&sym) = rev.get(&(cur_len, cur_code)) {
            out.push(sym);
            cur_code = 0;
            cur_len = 0;
        }
    }
    Ok(out)
}
