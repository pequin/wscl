// Copyright 2026 Vasiliy Vdovin
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package wscl

// dequeKeep is how many slots an empty deque keeps for later. What a burst
// needed above that is released.
const dequeKeep = 1024

// deque is a FIFO with amortized O(1) push and pop that releases popped
// elements for the garbage collector.
type deque[T any] struct {
	items []T
	head  int
}

func (d *deque[T]) len() int { return len(d.items) - d.head }

func (d *deque[T]) front() *T { return &d.items[d.head] }

func (d *deque[T]) push(v T) { d.items = append(d.items, v) }

func (d *deque[T]) pop() T {
	v := d.items[d.head]
	var zero T
	d.items[d.head] = zero
	d.head++
	switch {
	case d.head == len(d.items):
		d.items, d.head = d.items[:0], 0
		if cap(d.items) > dequeKeep {
			d.items = nil
		}
	case d.head >= 32 && d.head*2 >= len(d.items):
		n := copy(d.items, d.items[d.head:])
		clear(d.items[n:])
		d.items, d.head = d.items[:n], 0
	}
	return v
}

// truncate keeps the first n elements and returns how many were removed.
func (d *deque[T]) truncate(n int) int {
	removed := d.len() - n
	clear(d.items[d.head+n:])
	d.items = d.items[:d.head+n]
	if d.len() == 0 {
		d.items, d.head = d.items[:0], 0
	}
	return removed
}
