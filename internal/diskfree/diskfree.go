// Package diskfree — сколько места на диске, где лежит файл или каталог. Полный
// диск останавливает шлюз и хранилище целиком: квитанция не легла — запрос не
// уходит. Поэтому место — среди их показателей (docs/monitoring.md).
package diskfree

import "errors"

// ErrUnsupported — на этой системе не спросить.
var ErrUnsupported = errors.New("diskfree: not supported on this system")
