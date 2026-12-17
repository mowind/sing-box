package rstream

import "sort"

type rangeSet struct {
	r []span
	n uint64
}

type span struct{ start, end uint64 }

func (s *rangeSet) empty() bool { return len(s.r) == 0 }

func (s *rangeSet) from(v uint64) int {
	return sort.Search(len(s.r), func(i int) bool { return s.r[i].end > v })
}

func (s *rangeSet) add(start, end uint64) {
	if start >= end {
		return
	}
	i := sort.Search(len(s.r), func(i int) bool { return s.r[i].end >= start })
	j := i
	var had uint64
	for j < len(s.r) && s.r[j].start <= end {
		if s.r[j].start < start {
			start = s.r[j].start
		}
		if s.r[j].end > end {
			end = s.r[j].end
		}
		had += s.r[j].end - s.r[j].start
		j++
	}
	s.n += end - start - had
	if j == i {
		s.r = append(s.r, span{})
		copy(s.r[i+1:], s.r[i:])
		s.r[i] = span{start, end}
		return
	}
	s.r[i] = span{start, end}
	if j > i+1 {
		s.r = append(s.r[:i+1], s.r[j:]...)
	}
}

func (s *rangeSet) remove(start, end uint64) {
	if start >= end {
		return
	}
	i := s.from(start)
	if i == len(s.r) || s.r[i].start >= end {
		return
	}
	j := i
	var had uint64
	for j < len(s.r) && s.r[j].start < end {
		had += s.r[j].end - s.r[j].start
		j++
	}
	var keep [2]span
	k := 0
	if s.r[i].start < start {
		keep[k] = span{s.r[i].start, start}
		k++
	}
	if s.r[j-1].end > end {
		keep[k] = span{end, s.r[j-1].end}
		k++
	}
	for _, x := range keep[:k] {
		had -= x.end - x.start
	}
	s.n -= had
	switch {
	case k == j-i:
		copy(s.r[i:j], keep[:k])
	case k < j-i:
		if i == 0 && k == 0 {
			s.r = s.r[j:]
			return
		}
		copy(s.r[i:], keep[:k])
		s.r = append(s.r[:i+k], s.r[j:]...)
	default:
		s.r = append(s.r, span{})
		copy(s.r[i+2:], s.r[i+1:])
		s.r[i], s.r[i+1] = keep[0], keep[1]
	}
}

func (s *rangeSet) contains(v uint64) bool {
	i := s.from(v)
	return i < len(s.r) && s.r[i].start <= v
}

func (s *rangeSet) covers(start, end uint64) bool {
	if start >= end {
		return true
	}
	i := s.from(start)
	return i < len(s.r) && s.r[i].start <= start && end <= s.r[i].end
}

func (s *rangeSet) prefixEnd(from uint64) uint64 {
	if i := s.from(from); i < len(s.r) && s.r[i].start <= from {
		return s.r[i].end
	}
	return from
}

func (s *rangeSet) overlapping(start, end uint64) []span {
	if start >= end {
		return nil
	}
	i := s.from(start)
	j := i
	for j < len(s.r) && s.r[j].start < end {
		j++
	}
	return s.r[i:j]
}

func (s *rangeSet) first() (span, bool) {
	if len(s.r) == 0 {
		return span{}, false
	}
	return s.r[0], true
}

func (s *rangeSet) trimBelow(v uint64) { s.remove(0, v) }

func (s *rangeSet) keepNewest(n int) {
	if len(s.r) > n {
		for _, x := range s.r[:len(s.r)-n] {
			s.n -= x.end - x.start
		}
		s.r = append(s.r[:0:0], s.r[len(s.r)-n:]...)
	}
}

func (s *rangeSet) size() uint64 { return s.n }
