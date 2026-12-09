package sweeps

// matcher finds which of many values occur in a text in one pass, with
// an Aho-Corasick automaton: time is linear in the text plus the hits
// reported, whatever the values look like. Each value is reported once
// per find call, and removed values are not reported again.
type matcher struct {
	next  []map[byte]int32
	fail  []int32
	out   [][]int32 // value indexes ending at this state (own and via fail links)
	vals  []string
	alive []bool
	live  int
}

func newMatcher(values []string) *matcher {
	m := &matcher{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}}
	for _, v := range values {
		if v == "" {
			continue
		}
		s := int32(0)
		for i := 0; i < len(v); i++ {
			n, ok := m.next[s][v[i]]
			if !ok {
				n = int32(len(m.next))
				m.next = append(m.next, map[byte]int32{})
				m.fail = append(m.fail, 0)
				m.out = append(m.out, nil)
				m.next[s][v[i]] = n
			}
			s = n
		}
		m.out[s] = append(m.out[s], int32(len(m.vals)))
		m.vals = append(m.vals, v)
		m.alive = append(m.alive, true)
		m.live++
	}
	// Breadth-first fail links; out sets inherit along them.
	queue := make([]int32, 0, len(m.next))
	for _, n := range m.next[0] {
		queue = append(queue, n)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c, n := range m.next[s] {
			f := m.fail[s]
			for {
				if t, ok := m.next[f][c]; ok && t != n {
					m.fail[n] = t
					break
				}
				if f == 0 {
					break
				}
				f = m.fail[f]
			}
			m.out[n] = append(m.out[n], m.out[m.fail[n]]...)
			queue = append(queue, n)
		}
	}
	return m
}

func (m *matcher) empty() bool { return m.live == 0 }

// remove stops reporting v.
func (m *matcher) remove(v string) {
	for i, x := range m.vals {
		if x == v && m.alive[i] {
			m.alive[i] = false
			m.live--
		}
	}
}

// find calls hit for each live value found in text, with the byte offset
// of its first occurrence.
func (m *matcher) find(text string, hit func(value string, offset int)) {
	if m.live == 0 {
		return
	}
	seen := map[int32]bool{}
	s := int32(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		for {
			if n, ok := m.next[s][c]; ok {
				s = n
				break
			}
			if s == 0 {
				break
			}
			s = m.fail[s]
		}
		for _, vi := range m.out[s] {
			if m.alive[vi] && !seen[vi] {
				seen[vi] = true
				hit(m.vals[vi], i+1-len(m.vals[vi]))
			}
		}
	}
}
