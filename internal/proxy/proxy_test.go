package proxy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFilterValidAndDeduplicate(t *testing.T) {
	got := Deduplicate(FilterValid([]string{
		"127.0.0.1:8080",
		"http://proxy.example:3128",
		"bad",
		"127.0.0.1:8080",
		"host:0",
	}))
	want := []string{"127.0.0.1:8080", "http://proxy.example:3128"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxies.txt")
	if err := os.WriteFile(path, []byte("# comment\n\n1.1.1.1:80\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"1.1.1.1:80"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}
