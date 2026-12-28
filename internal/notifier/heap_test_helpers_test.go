package notifier

import "container/heap"

func heapPushTest(h *timerHeap, e timerEntry) { heap.Push(h, e) }
func heapPopTest(h *timerHeap) timerEntry     { return heap.Pop(h).(timerEntry) }
