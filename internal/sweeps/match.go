package sweeps

import "strings"

// matcher finds which of many values occur in a text in one pass: every
// value is indexed by its first k bytes, k being the shortest value's
// length capped at 8, and each position of the text is looked up once.
type matcher struct {
	k      int
	byHead map[string][]string
}

func newMatcher(values []string) *matcher {
	m := &matcher{k: 8, byHead: map[string][]string{}}
	for _, v := range values {
		if len(v) < m.k {
			m.k = len(v)
		}
	}
	if m.k < 1 {
		m.k = 1
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		h := v[:m.k]
		m.byHead[h] = append(m.byHead[h], v)
	}
	return m
}

func (m *matcher) empty() bool { return len(m.byHead) == 0 }

// remove stops matching v.
func (m *matcher) remove(v string) {
	h := v[:m.k]
	list := m.byHead[h]
	for i, x := range list {
		if x == v {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(m.byHead, h)
	} else {
		m.byHead[h] = list
	}
}

// find calls hit for each value found in text with its byte offset,
// first occurrence of each value only.
func (m *matcher) find(text string, hit func(value string, offset int)) {
	var seen map[string]bool
	for i := 0; i+m.k <= len(text); i++ {
		cands, ok := m.byHead[text[i:i+m.k]]
		if !ok {
			continue
		}
		for _, v := range cands {
			if strings.HasPrefix(text[i:], v) && !seen[v] {
				if seen == nil {
					seen = map[string]bool{}
				}
				seen[v] = true
				hit(v, i)
			}
		}
	}
}
