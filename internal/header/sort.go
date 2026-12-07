package header

import (
	"net/textproto"
	"sort"
)

type KeyValues struct {
	Key    string
	Values []string
}

// IsListed reports whether key is one of orderedKeys, compared like
// SortKeyValues compares keys (case-insensitive).
func IsListed(orderedKeys []string, key string) bool {
	key = textproto.CanonicalMIMEHeaderKey(key)
	for _, k := range orderedKeys {
		if textproto.CanonicalMIMEHeaderKey(k) == key {
			return true
		}
	}
	return false
}

// SortKeyValues orders kvs by orderedKeys (case-insensitive): the listed
// keys come first, in the listed order, followed by the keys that are not
// listed, sorted by name. The result is deterministic, which matters for
// fingerprints: the previous comparator ranked unlisted keys by their
// current position in the slice, i.e. inconsistently while sorting, and
// HTTP/2 enumerates headers from a map in random order.
func SortKeyValues(kvs []KeyValues, orderedKeys []string) {
	order := make(map[string]int, len(orderedKeys))
	for i, key := range orderedKeys {
		k := textproto.CanonicalMIMEHeaderKey(key)
		if _, dup := order[k]; !dup {
			order[k] = i
		}
	}
	unlisted := len(orderedKeys)
	rank := func(kv KeyValues) (int, string) {
		k := textproto.CanonicalMIMEHeaderKey(kv.Key)
		if i, ok := order[k]; ok {
			return i, k
		}
		return unlisted, k
	}
	sort.SliceStable(kvs, func(i, j int) bool {
		ri, ki := rank(kvs[i])
		rj, kj := rank(kvs[j])
		if ri != rj {
			return ri < rj
		}
		return ri == unlisted && ki < kj
	})
}
