package flow

import "testing"

func TestReassemblerOutOfOrder(t *testing.T) {
	r := NewReassembler(1024)
	first, err := r.Push(100, []byte("hello "))
	if err != nil || string(first) != "hello " {
		t.Fatalf("first segment: %q %v", first, err)
	}
	if out, err := r.Push(112, []byte("world")); err != nil || len(out) != 0 {
		t.Fatalf("out-of-order segment: %q %v", out, err)
	}
	out, err := r.Push(106, []byte("there "))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "there world" {
		t.Fatalf("unexpected reconstructed stream %q", out)
	}
}

func TestReassemblerDropsDuplicate(t *testing.T) {
	r := NewReassembler(1024)
	if _, err := r.Push(10, []byte("abc")); err != nil {
		t.Fatal(err)
	}
	if out, err := r.Push(10, []byte("abc")); err != nil || len(out) != 0 {
		t.Fatalf("duplicate returned bytes: %q %v", out, err)
	}
	_, _, _, duplicates := r.Stats()
	if duplicates != 1 {
		t.Fatalf("duplicates=%d", duplicates)
	}
}
