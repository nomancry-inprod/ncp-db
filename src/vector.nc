mod vector

import merkle

// Pure AI-Native dense vector engine (cosine similarity & dot product).
// Zero external math library dependency; deterministic across platforms.

pub fn vec_sqrt(x: f64) -> f64 {
    if x <= 0.0 {
        return 0.0
    }
    let mut g: f64 = x
    if g < 1.0 {
        g = 1.0
    }
    let mut i: i64 = 0
    while i < 28 {
        g = 0.5 * (g + x / g)
        i = i + 1
    }
    return g
}

pub fn vec_parse_f64(s: str) -> f64 {
    let t: str = str_trim(s)
    let n: i64 = str_len(t)
    if n == 0 {
        return 0.0
    }
    let mut i: i64 = 0
    let mut neg: bool = false
    if str_eq(str_slice(t, 0, 1), "-") {
        neg = true
        i = 1
    }
    let mut int_part: f64 = 0.0
    let mut frac_part: f64 = 0.0
    let mut frac_div: f64 = 1.0
    let mut in_frac: bool = false
    while i < n {
        let ch: str = str_slice(t, i, i + 1)
        if str_eq(ch, ".") {
            in_frac = true
        } else {
            let mut d: f64 = -1.0
            if str_eq(ch, "0") { d = 0.0 }
            if str_eq(ch, "1") { d = 1.0 }
            if str_eq(ch, "2") { d = 2.0 }
            if str_eq(ch, "3") { d = 3.0 }
            if str_eq(ch, "4") { d = 4.0 }
            if str_eq(ch, "5") { d = 5.0 }
            if str_eq(ch, "6") { d = 6.0 }
            if str_eq(ch, "7") { d = 7.0 }
            if str_eq(ch, "8") { d = 8.0 }
            if str_eq(ch, "9") { d = 9.0 }
            if d >= 0.0 {
                if !in_frac {
                    int_part = int_part * 10.0 + d
                } else {
                    frac_div = frac_div * 10.0
                    frac_part = frac_part + d / frac_div
                }
            }
        }
        i = i + 1
    }
    let res_val: f64 = int_part + frac_part
    if neg {
        return -res_val
    }
    return res_val
}

pub fn csv_count(csv: str) -> i64 {
    let t: str = str_trim(csv)
    if str_len(t) == 0 {
        return 0
    }
    let mut count: i64 = 1
    let mut pos: i64 = 0
    let n: i64 = str_len(t)
    while pos < n {
        let c: i64 = find_char(t, ",", pos)
        if c < 0 {
            return count
        }
        count = count + 1
        pos = c + 1
    }
    return count
}

pub fn csv_at(csv: str, idx: i64) -> str {
    return field_at(csv, ",", idx)
}

pub fn vec_cosine_csv(a_csv: str, b_csv: str) -> f64 {
    let na: i64 = csv_count(a_csv)
    let nb: i64 = csv_count(b_csv)
    if na == 0 || na != nb {
        return -2.0
    }
    let mut dot: f64 = 0.0
    let mut norm_a: f64 = 0.0
    let mut norm_b: f64 = 0.0
    let mut i: i64 = 0
    while i < na {
        let va: f64 = vec_parse_f64(csv_at(a_csv, i))
        let vb: f64 = vec_parse_f64(csv_at(b_csv, i))
        dot = dot + va * vb
        norm_a = norm_a + va * va
        norm_b = norm_b + vb * vb
        i = i + 1
    }
    let denom: f64 = vec_sqrt(norm_a) * vec_sqrt(norm_b)
    if denom <= 0.000000000001 {
        return 0.0
    }
    return dot / denom
}

pub fn vec_pack_record(vec_csv: str, meta_json: str) -> str {
    return str_concat(str_concat(i64_to_str(str_len(vec_csv)), "|"), str_concat(vec_csv, str_concat("|", meta_json)))
}

pub fn vec_unpack_csv(packed: str) -> str {
    let p: i64 = find_char(packed, "|", 0)
    if p < 0 { return "" }
    let vlen: i64 = parse_i64(str_slice(packed, 0, p))
    let start: i64 = p + 1
    if start + vlen > str_len(packed) { return "" }
    return str_slice(packed, start, start + vlen)
}

pub fn vec_unpack_meta(packed: str) -> str {
    let p: i64 = find_char(packed, "|", 0)
    if p < 0 { return "{}" }
    let vlen: i64 = parse_i64(str_slice(packed, 0, p))
    let mstart: i64 = p + 1 + vlen + 1
    if mstart > str_len(packed) { return "{}" }
    return str_slice(packed, mstart, str_len(packed))
}

// Exact top-K cosine similarity search over stored vectors, returning JSON array.
pub fn vec_search_top_k_json(
    query_csv: str,
    vec_ids_nl: str,
    vectors: map[str, str],
    top_k: i64
) -> str {
    let total: i64 = nl_count(vec_ids_nl)
    if total == 0 || top_k <= 0 {
        return "[]"
    }
    let mut k: i64 = top_k
    if k > total {
        k = total
    }
    let mut picked_nl: str = ""
    let mut out: str = "["
    let mut step: i64 = 0
    while step < k {
        let mut best_id: str = ""
        let mut best_score: f64 = -2.0
        let mut best_meta: str = "{}"
        let mut i: i64 = 0
        while i < total {
            let vid: str = nl_at(vec_ids_nl, i)
            if !nl_contains(picked_nl, vid) {
                let packed: str = vectors.get(vid).unwrap_or("")
                let vcsv: str = vec_unpack_csv(packed)
                let sc: f64 = vec_cosine_csv(query_csv, vcsv)
                if sc > best_score {
                    best_score = sc
                    best_id = vid
                    best_meta = vec_unpack_meta(packed)
                }
            }
            i = i + 1
        }
        if str_len(best_id) == 0 || best_score < -1.5 {
            step = k
        } else {
            picked_nl = nl_append(picked_nl, best_id)
            if step > 0 {
                out = str_concat(out, ",")
            }
            let mut obj: str = "{\"id\":"
            obj = str_concat(obj, json_quote(best_id))
            obj = str_concat(obj, ",\"score\":")
            obj = str_concat(obj, f64_to_str(best_score))
            obj = str_concat(obj, ",\"meta\":")
            if json_is_valid(best_meta) {
                obj = str_concat(obj, best_meta)
            } else {
                obj = str_concat(obj, json_quote(best_meta))
            }
            obj = str_concat(obj, "}")
            out = str_concat(out, obj)
            step = step + 1
        }
    }
    return str_concat(out, "]")
}

// Parse CSV vector into dense `vec[f64]` once for cached similarity searches.
pub fn vec_parse_f64_list(csv: str) -> vec[f64] {
    let mut out: vec[f64] = vec[f64]()
    let n: i64 = csv_count(csv)
    let mut i: i64 = 0
    while i < n {
        out.push(vec_parse_f64(csv_at(csv, i)))
        i = i + 1
    }
    return out
}

// Cosine similarity directly on pre-parsed `vec[f64]` (zero string parsing).
pub fn vec_cosine_f64(a: vec[f64], b: vec[f64]) -> f64 {
    let na: i64 = a.len()
    let nb: i64 = b.len()
    if na == 0 || na != nb {
        return -2.0
    }
    let mut dot: f64 = 0.0
    let mut norm_a: f64 = 0.0
    let mut norm_b: f64 = 0.0
    let mut i: i64 = 0
    while i < na {
        let va: f64 = a[i]
        let vb: f64 = b[i]
        dot = dot + va * vb
        norm_a = norm_a + va * va
        norm_b = norm_b + vb * vb
        i = i + 1
    }
    let denom: f64 = vec_sqrt(norm_a) * vec_sqrt(norm_b)
    if denom <= 0.000000000001 {
        return 0.0
    }
    return dot / denom
}

// Check if a vector's JSON metadata matches an optional `field = value` filter.
pub fn vec_meta_matches(meta_json: str, filter_field: str, filter_val: str) -> bool {
    if str_len(filter_field) == 0 {
        return true
    }
    let f_str: str = json_get_str(meta_json, filter_field).unwrap_or("__NCP_DB_MISS__")
    if !str_eq(f_str, "__NCP_DB_MISS__") {
        return str_eq(f_str, filter_val)
    }
    let f_i64: i64 = json_get_i64(meta_json, filter_field).unwrap_or(-9223372036854775807)
    if f_i64 != -9223372036854775807 {
        return str_eq(i64_to_str(f_i64), filter_val)
    }
    return false
}

// Fast top-K cosine similarity search using pre-parsed `vec[f64]` cache
// and optional metadata equality filter.
pub fn vec_search_top_k_cached_json(
    query_csv: str,
    ids: vec[str],
    cached_vecs: map[str, vec[f64]],
    packed_vecs: map[str, str],
    top_k: i64,
    filter_field: str,
    filter_val: str
) -> str {
    let total: i64 = ids.len()
    if total == 0 || top_k <= 0 {
        return "[]"
    }
    let qvec: vec[f64] = vec_parse_f64_list(query_csv)
    if qvec.len() == 0 {
        return "[]"
    }
    let mut k: i64 = top_k
    if k > total {
        k = total
    }
    let mut picked: map[str, bool] = map[str, bool]()
    let mut out: str = "["
    let mut emitted: i64 = 0
    let mut step: i64 = 0
    while step < k {
        let mut best_id: str = ""
        let mut best_score: f64 = -2.0
        let mut best_meta: str = "{}"
        let mut i: i64 = 0
        while i < total {
            let vid: str = ids[i]
            if !picked.has(vid) {
                let packed: str = packed_vecs.get(vid).unwrap_or("")
                let meta: str = vec_unpack_meta(packed)
                if vec_meta_matches(meta, filter_field, filter_val) {
                    let mut sc: f64 = -2.0
                    if cached_vecs.has(vid) {
                        let cv: vec[f64] = cached_vecs.get(vid).unwrap_or(vec[f64]())
                        sc = vec_cosine_f64(qvec, cv)
                    } else {
                        sc = vec_cosine_f64(qvec, vec_parse_f64_list(vec_unpack_csv(packed)))
                    }
                    if sc > best_score {
                        best_score = sc
                        best_id = vid
                        best_meta = meta
                    }
                }
            }
            i = i + 1
        }
        if str_len(best_id) == 0 || best_score < -1.5 {
            step = k
        } else {
            let mut pm: map[str, bool] = picked
            pm.set(best_id, true)
            picked = pm
            if emitted > 0 {
                out = str_concat(out, ",")
            }
            let mut obj: str = "{\"id\":"
            obj = str_concat(obj, json_quote(best_id))
            obj = str_concat(obj, ",\"score\":")
            obj = str_concat(obj, f64_to_str(best_score))
            obj = str_concat(obj, ",\"meta\":")
            if json_is_valid(best_meta) {
                obj = str_concat(obj, best_meta)
            } else {
                obj = str_concat(obj, json_quote(best_meta))
            }
            obj = str_concat(obj, "}")
            out = str_concat(out, obj)
            emitted = emitted + 1
            step = step + 1
        }
    }
    return str_concat(out, "]")
}
