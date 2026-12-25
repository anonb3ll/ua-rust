package store

import "example.com/shop/rate"

type Store struct {
	items []string
}

func New() *Store { return &Store{} }

func NewStore() *Store { return New() }

func (s *Store) Count() int { return len(s.items) }

func (s *Store) Low() bool { return s.Count() < Limit() }

func Limit() int { return 3 }

func Value(s *Store) int { return rate.Convert(s.Count()) }
