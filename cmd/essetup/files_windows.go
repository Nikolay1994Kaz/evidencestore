//go:build windows

package main

// openNonblock — на Windows каналов в папке профиля нет.
const openNonblock = 0
