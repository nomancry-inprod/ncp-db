mod reflex_filter
import nc_reflex

// Bloom-filter negative-lookup guard to skip missing key disk reads.
pub fn reflex_filter_new(width: i64) -> BloomFilter {
    return bloom_new(width)
}

pub fn reflex_filter_insert(bf: BloomFilter, key: str) -> BloomFilter {
    return bloom_add(bf, key)
}

pub fn reflex_filter_should_probe_disk(bf: BloomFilter, key: str) -> bool {
    return bloom_might_contain(bf, key)
}

@test
fn test_strata_reflex_bloom_filter() {
    let mut bf: BloomFilter = reflex_filter_new(256)
    bf = reflex_filter_insert(bf, "kv:users:alice")
    bf = reflex_filter_insert(bf, "kv:runs:run-001")
    assert(reflex_filter_should_probe_disk(bf, "kv:users:alice"))
    assert(reflex_filter_should_probe_disk(bf, "kv:runs:run-001"))
    assert(!reflex_filter_should_probe_disk(bf, "kv:missing:nonexistent_xyz_789"))
}
