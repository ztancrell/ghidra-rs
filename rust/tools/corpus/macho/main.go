package main

import "os"

type shape interface{ area() int }

type rect struct{ w, h int }

func (r rect) area() int { return r.w * r.h }

type square struct{ s int }

func (q square) area() int { return q.s * q.s }

//go:noinline
func sum(xs []int) int {
	t := 0
	for _, x := range xs {
		t += x
	}
	return t
}

var table = map[string]int{"one": 1, "two": 2}

func main() {
	shapes := []shape{rect{2, 3}, square{4}}
	t := 0
	for _, s := range shapes {
		t += s.area()
	}
	println(sum([]int{1, 2, 3}), t, table["two"])
	if len(os.Args) > 3 {
		os.Exit(t)
	}
}
