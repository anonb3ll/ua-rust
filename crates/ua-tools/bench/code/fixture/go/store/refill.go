package store

func Refill(s *Store, name string) {
	if s.Low() {
		s.items = append(s.items, name)
	}
}
