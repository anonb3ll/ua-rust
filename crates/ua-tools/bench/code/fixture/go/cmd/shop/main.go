package main

import (
	"fmt"

	rates "example.com/shop/rate"
	"example.com/shop/store"
)

type counter interface{ Count() int }

func show(c counter) { fmt.Println(c.Count()) }

func each(f func(*store.Store, string)) { f(store.NewStore(), "tea") }

func main() {
	s := store.NewStore()
	each(store.Refill)
	fmt.Println(store.Limit(), rates.Limit(), rates.Convert(1), s.Count())
	show(s)
	show(rates.Rate{})
}
