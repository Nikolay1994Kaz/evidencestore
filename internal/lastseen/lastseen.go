// Package lastseen помнит последние версии файла, какими их видел процесс:
// байты и то, что из них разобрано (DECISIONS, п. 142; P-1018).
//
// Файл — голова цепочки шлюза с его состоянием: у двухсот агентов — 750 КБ, и
// меняет его каждая квитанция. Правда — в файле, а не в памяти: его мог сменить
// другой процесс или человек из копии, поэтому файл читается всегда, а разбор
// берётся из памяти, только когда байты те же целиком.
//
// Версий несколько, а не одна. Сеансов у шлюза много: пока один сверяет то,
// что прочёл, другой уже записал следующую. С одной версией первый её не
// находил, разбирал свою заново и клал на место свежей — и разбирать
// приходилось и второму. На пределе скорости шлюз с суточным состоянием только
// этим и был занят (24.12, замер: 81 мс процессора на действие вместо 9).
package lastseen

import (
	"bytes"
	"sync"
)

// versions — сколько последних версий одного файла помнится. Больше двух-трёх
// записей, пока сеанс сверяет прочитанное, не случается: пишут под замком и со
// сбросом на диск.
const versions = 4

// files — сколько файлов помнит процесс: у шлюза он один, у тестов много.
const files = 16

type version[T any] struct {
	data []byte
	v    T
}

// Cache — память процесса о файлах; нулевая готова к работе.
type Cache[T any] struct {
	mu sync.Mutex
	m  map[string][versions]version[T] // по имени файла, новая — первой
}

// Find — разбор байтов data файла name, если процесс их помнит. Это общее
// значение: его не меняют.
func (c *Cache[T]) Find(name string, data []byte) (v T, ok bool) {
	c.mu.Lock()
	known := c.m[name] // массив, а не срез: сверка — уже без замка
	c.mu.Unlock()
	for _, k := range known {
		if k.data != nil && same(k.data, data) {
			return k.v, true
		}
	}
	return v, false
}

// Add — байты data файла name разбираются в v; ни их, ни v больше не меняют.
func (c *Cache[T]) Add(name string, data []byte, v T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[name]; !ok && len(c.m) >= files {
		clear(c.m)
	}
	if c.m == nil {
		c.m = make(map[string][versions]version[T])
	}
	next, n := [versions]version[T]{{data, v}}, 1
	for _, k := range c.m[name] {
		// Те же байты — та же версия: ей хватит одного места.
		if n < versions && k.data != nil && !same(k.data, data) {
			next[n] = k
			n++
		}
	}
	c.m[name] = next
}

// Forget — файла name процесс больше не помнит.
func (c *Cache[T]) Forget(name string) {
	c.mu.Lock()
	delete(c.m, name)
	c.mu.Unlock()
}

// same — a и b — одни байты. Чаще всего это и одно место в памяти, и сверять
// нечего: состояние из головы, которую процесс помнит, — то самое, что он
// записал.
func same(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0] || bytes.Equal(a, b))
}
