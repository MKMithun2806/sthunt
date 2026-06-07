package proxychecker

import (
	"reflect"
	"testing"
)

func TestParseOutput(t *testing.T) {
	got := parseOutput("ok 1.2.3.4:8080\n[http://proxy.example:3128]\nnope\n")
	want := []string{"1.2.3.4:8080", "http://proxy.example:3128"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v want %#v", got, want)
	}
}
