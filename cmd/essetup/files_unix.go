//go:build !windows

package main

import "syscall"

// openNonblock — открыть, не ожидая: канал (FIFO) на месте файла не вешает
// программу.
const openNonblock = syscall.O_NONBLOCK

// openDir — открыть только папку и не ожидая: канал на месте папки — сразу
// отказ (ENOTDIR), а не ожидание писателя.
const openDir = syscall.O_DIRECTORY | syscall.O_NONBLOCK
