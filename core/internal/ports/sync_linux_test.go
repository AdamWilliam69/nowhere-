package ports

import "testing"

func TestMergeRangesPreservesSystemReservations(t *testing.T) {
	got, err := mergeRanges("1024-2048,4500-4600,5030", "443,1100,4601,5032")
	if err != nil || got != "443,1024-2048,4500-4601,5030,5032" {
		t.Fatalf("merge = %q, %v", got, err)
	}
	if _, err := mergeRanges("120-100", "443"); err == nil {
		t.Fatal("accepted a reversed port range")
	}
}
