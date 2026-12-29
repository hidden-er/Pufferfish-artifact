package main

// build.py uses an in-memory build overlay to specialize the fixed-size
// arrays without rewriting this checkout. Plain go build uses these values.
const (
	committees = 16
	members    = 4
)
