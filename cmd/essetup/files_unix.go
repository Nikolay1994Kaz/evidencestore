//go:build !windows

package main

import "syscall"

// openNonblock — открыть, не ожидая: канал (FIFO) на месте файла не вешает
// программу.
const openNonblock = syscall.O_NONBLOCK
