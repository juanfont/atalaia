package sweeps

// matcher finds which of many values occur in a text in one pass, with
// an Aho-Corasick automaton: time is linear in the text plus the hits
// reported, whatever the values look like. Each value is reported once
// per find call, and removed values are not reported again.
type matcher struct {
	next []map[byte]int32
	fail []int32
	own  [][]int32 // value indexes ending exactly at this state
	// dict is the nearest state on the fail chain with values of its
	// own (0: none). Following it instead of copying output lists keeps
	// memory linear in the values.
	dict  []int32
	vals  []string
	alive []bool
	live  int
	// index lists each value's positions in vals.
	index map[string][]int32
}

func newMatcher(values []string) *matcher {
	m := &matcher{next: []map[byte]int32{{}}, fail: []int32{0}, own: [][]int32{nil}, dict: []int32{0}, index: map[string][]int32{}}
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
				m.own = append(m.own, nil)
				m.dict = append(m.dict, 0)
				m.next[s][v[i]] = n
			}
			s = n
		}
		m.own[s] = append(m.own[s], int32(len(m.vals)))
		m.index[v] = append(m.index[v], int32(len(m.vals)))
		m.vals = append(m.vals, v)
		m.alive = append(m.alive, true)
		m.live++
	}
	// Breadth-first fail and dictionary links.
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
			if f := m.fail[n]; len(m.own[f]) > 0 {
				m.dict[n] = f
			} else {
				m.dict[n] = m.dict[f]
			}
			queue = append(queue, n)
		}
	}
	return m
}

func (m *matcher) empty() bool { return m.live == 0 }

// remove stops reporting v.
func (m *matcher) remove(v string) {
	for _, i := range m.index[v] {
		if m.alive[i] {
			m.alive[i] = false
			m.live--
		}
	}
}

// find calls hit for each live value found in text, with the byte offset
// of its first occurrence. A state whose own values and whole dictionary
// chain are reported or removed is marked done for this call and never
// walked again, so the work stays linear in the text plus the states.
func (m *matcher) find(text string, hit func(value string, offset int)) {
	if m.live == 0 {
		return
	}
	seen := map[int32]bool{}
	done := map[int32]bool{}
	var chain []int32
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
		t := s
		if len(m.own[t]) == 0 {
			t = m.dict[t]
		}
		chain = chain[:0]
		for t != 0 && !done[t] {
			for _, vi := range m.own[t] {
				if m.alive[vi] && !seen[vi] {
					seen[vi] = true
					hit(m.vals[vi], i+1-len(m.vals[vi]))
				}
			}
			chain = append(chain, t)
			t = m.dict[t]
		}
		// Everything on the walked chain is now reported, and the chain
		// ends at the root or at a done state.
		for _, x := range chain {
			done[x] = true
		}
	}
}
