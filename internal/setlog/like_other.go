//go:build !unix

package setlog

// like: под Windows права файлу записок даёт установщик (install-server.ps1).
func like(at, path string) error { return nil }
