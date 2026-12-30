mod merkle

// Pure cryptographic Merkle log and deterministic string/list utilities for ncp-db.
// Declares ZERO capabilities (uses []) — guaranteed free of FS, Net, or Clock I/O.

pub fn ncp_db_zero_hash() -> str {
    return "0000000000000000000000000000000000000000000000000000000000000000"
}

pub fn ncp_db_blake2b_hex(data: str) -> str {
    return crypto_bytes_to_hex(crypto_blake2b(data))
}

pub fn find_char(s: str, ch: str, start: i64) -> i64 {
    let n: i64 = str_len(s)
    let mut i: i64 = start
    while i < n {
        if str_eq(str_slice(s, i, i + 1), ch) {
            return i
        }
        i = i + 1
    }
    return -1
}

pub fn parse_i64(s: str) -> i64 {
    let trimmed: str = str_trim(s)
    let n: i64 = str_len(trimmed)
    if n == 0 {
        return 0
    }
    let mut i: i64 = 0
    let mut neg: bool = false
    if str_eq(str_slice(trimmed, 0, 1), "-") {
        neg = true
        i = 1
    }
    let mut acc: i64 = 0
    while i < n {
        let ch: str = str_slice(trimmed, i, i + 1)
        let mut d: i64 = -1
        if str_eq(ch, "0") { d = 0 }
        if str_eq(ch, "1") { d = 1 }
        if str_eq(ch, "2") { d = 2 }
        if str_eq(ch, "3") { d = 3 }
        if str_eq(ch, "4") { d = 4 }
        if str_eq(ch, "5") { d = 5 }
        if str_eq(ch, "6") { d = 6 }
        if str_eq(ch, "7") { d = 7 }
        if str_eq(ch, "8") { d = 8 }
        if str_eq(ch, "9") { d = 9 }
        if d < 0 {
            if neg { return -acc }
            return acc
        }
        acc = acc * 10 + d
        i = i + 1
    }
    if neg {
        return -acc
    }
    return acc
}

pub fn nl_append(list: str, item: str) -> str {
    if str_len(list) == 0 {
        return item
    }
    return str_concat(list, str_concat("\n", item))
}

pub fn nl_count(s: str) -> i64 {
    if str_len(s) == 0 {
        return 0
    }
    let mut count: i64 = 1
    let mut pos: i64 = 0
    let total: i64 = str_len(s)
    while pos < total {
        let nl: i64 = find_char(s, "\n", pos)
        if nl < 0 {
            return count
        }
        count = count + 1
        pos = nl + 1
    }
    return count
}

pub fn nl_at(s: str, idx: i64) -> str {
    let mut i: i64 = 0
    let mut pos: i64 = 0
    while i < idx {
        let nl: i64 = find_char(s, "\n", pos)
        if nl < 0 {
            return ""
        }
        pos = nl + 1
        i = i + 1
    }
    let end: i64 = find_char(s, "\n", pos)
    if end < 0 {
        return str_slice(s, pos, str_len(s))
    }
    return str_slice(s, pos, end)
}

pub fn nl_contains(list: str, target: str) -> bool {
    let n: i64 = nl_count(list)
    let mut i: i64 = 0
    while i < n {
        if str_eq(nl_at(list, i), target) {
            return true
        }
        i = i + 1
    }
    return false
}

pub fn nl_add_unique(list: str, item: str) -> str {
    if nl_contains(list, item) {
        return list
    }
    return nl_append(list, item)
}

pub fn nl_remove(list: str, target: str) -> str {
    let n: i64 = nl_count(list)
    let mut out: str = ""
    let mut i: i64 = 0
    while i < n {
        let cur: str = nl_at(list, i)
        if !str_eq(cur, target) {
            out = nl_append(out, cur)
        }
        i = i + 1
    }
    return out
}

pub fn field_at(s: str, sep: str, idx: i64) -> str {
    let mut i: i64 = 0
    let mut pos: i64 = 0
    while i < idx {
        let p: i64 = find_char(s, sep, pos)
        if p < 0 {
            return ""
        }
        pos = p + 1
        i = i + 1
    }
    let e: i64 = find_char(s, sep, pos)
    if e < 0 {
        return str_slice(s, pos, str_len(s))
    }
    return str_slice(s, pos, e)
}

pub fn is_safe_ident(s: str) -> bool {
    let n: i64 = str_len(s)
    if n == 0 || n > 128 {
        return false
    }
    if str_contains(s, "..") || str_contains(s, "/") || str_contains(s, "\\") || str_contains(s, "\n") || str_contains(s, "|") {
        return false
    }
    return true
}

// --- BLAKE2b-256 Merkle Tree (domain-separated leaf/node prefixes) ----------

pub fn ncp_db_merkle_leaf(payload: str) -> str {
    return ncp_db_blake2b_hex(str_concat("STR1L|", payload))
}

pub fn ncp_db_merkle_parent(left: str, right: str) -> str {
    return ncp_db_blake2b_hex(str_concat(str_concat("STR1N|", left), right))
}

pub fn ncp_db_merkle_root(leaves_nl: str) -> str {
    if str_len(leaves_nl) == 0 {
        return ncp_db_zero_hash()
    }
    let mut level: str = leaves_nl
    let mut n: i64 = nl_count(level)
    while n > 1 {
        let mut next: str = ""
        let mut i: i64 = 0
        while i < n {
            let left: str = nl_at(level, i)
            let mut right: str = left
            if i + 1 < n {
                right = nl_at(level, i + 1)
            }
            next = nl_append(next, ncp_db_merkle_parent(left, right))
            i = i + 2
        }
        level = next
        n = nl_count(level)
    }
    return level
}

pub fn ncp_db_merkle_proof(leaves_nl: str, index: i64) -> str {
    let n0: i64 = nl_count(leaves_nl)
    if index < 0 || index >= n0 {
        return ""
    }
    let mut proof: str = str_concat(str_concat("M|", i64_to_str(n0)), str_concat("|", i64_to_str(index)))
    let mut level: str = leaves_nl
    let mut n: i64 = n0
    let mut idx: i64 = index
    while n > 1 {
        let mut sib: str = ""
        if idx % 2 == 0 {
            if idx + 1 < n {
                sib = nl_at(level, idx + 1)
            } else {
                sib = nl_at(level, idx)
            }
        } else {
            sib = nl_at(level, idx - 1)
        }
        proof = nl_append(proof, sib)
        let mut next: str = ""
        let mut i: i64 = 0
        while i < n {
            let left: str = nl_at(level, i)
            let mut right: str = left
            if i + 1 < n {
                right = nl_at(level, i + 1)
            }
            next = nl_append(next, ncp_db_merkle_parent(left, right))
            i = i + 2
        }
        level = next
        n = nl_count(level)
        idx = idx / 2
    }
    return proof
}

pub fn ncp_db_merkle_verify(root_hex: str, leaf_hex: str, proof: str) -> bool {
    if str_len(proof) == 0 {
        return false
    }
    let hdr: str = nl_at(proof, 0)
    if !str_eq(field_at(hdr, "|", 0), "M") {
        return false
    }
    let total: i64 = parse_i64(field_at(hdr, "|", 1))
    let mut idx: i64 = parse_i64(field_at(hdr, "|", 2))
    if total <= 0 || idx < 0 || idx >= total {
        return false
    }
    let steps: i64 = nl_count(proof) - 1
    let mut cur: str = leaf_hex
    let mut step: i64 = 0
    while step < steps {
        let sib: str = nl_at(proof, step + 1)
        if idx % 2 == 0 {
            cur = ncp_db_merkle_parent(cur, sib)
        } else {
            cur = ncp_db_merkle_parent(sib, cur)
        }
        idx = idx / 2
        step = step + 1
    }
    return ct_eq(cur, root_hex)
}
