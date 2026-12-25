package store

import "testing"

func TestRefill(t *testing.T) {
	s := NewStore()
	Refill(s, "tea")
	if s.Count() != 1 || Limit() != 3 {
		t.Fatal("count")
	}
}
