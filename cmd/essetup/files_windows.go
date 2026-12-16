//go:build windows

package main

// openNonblock — на Windows каналов в папке профиля нет.
const openNonblock = 0

// openDir — на Windows папку открывают как файл; что это папка, проверяет
// Stat (files.go).
const openDir = 0
