package diskfree

import (
	"path/filepath"
	"testing"
)

func TestOf(t *testing.T) {
	dir := t.TempDir()
	free, size, err := Of(dir)
	if err != nil {
		t.Fatal(err)
	}
	if size == 0 || free > size {
		t.Fatalf("free %d of %d", free, size)
	}
	if _, _, err := Of(filepath.Join(dir, "no", "such")); err == nil {
		t.Fatal("a folder that is not there has free space")
	}
}
