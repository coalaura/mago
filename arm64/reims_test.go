package arm64

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coalaura/mago/internal/host"
)

func TestReimsReport(t *testing.T) {
	input := `OFF present_capture FAIL mid=4 1920x1080 gen=180 reason=no_resident_content present_mapping=4 frame_mapping=0 t=300
present capture fail mid=4 1920x1080 gen=180 keep_prior=0 pages=100 mapped=1 fmt=0x40 t=301
OFF present_capture FAIL mid=4 reason=no_resident_content present_mapping=4 frame_mapping=0 t=350
linux_m2v_draw reason=draw_prepare_pipeline_missing task=123 t=366
draw_encode_fail reason=PRIVATE class=missing_mtlb
PRIVATE reason=credential t=369
linux_clear_store draws_skipped reason=draws_skipped_after_engine_refusal pipe=88 refused_by=m2v_fragment_translate mid=3 t=375
`
	got := reimsReport(strings.NewReader(input))

	expected := []string{"records=7 read_error=false", "refused_by=m2v_fragment_translate count=1", "event=capture_no_resident_content count=2", "event=capture_without_prior count=1", "reason=draw_prepare_pipeline_missing count=1", "class=missing_mtlb count=1", "reason=unclassified count=2"}

	for _, want := range expected {
		if !strings.Contains(got, want+"\n") {
			t.Fatal(got)
		}
	}

	redacted := []string{"PRIVATE", "credential", "mid=", "task=", "pages="}

	for _, bad := range redacted {
		if strings.Contains(got, bad) {
			t.Fatal(got)
		}
	}

	if got != reimsReport(strings.NewReader(input)) {
		t.Fatal("unstable output")
	}

	if !strings.Contains(summarizeReims(t.TempDir()), "unavailable") {
		t.Fatal("missing log reported as zero")
	}

	if !strings.Contains(reimsReport(strings.NewReader(strings.Repeat("x", 5<<20))), "read_error=true") {
		t.Fatal("long record was silently dropped")
	}
}

func TestVerifiedWorker(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "mago-tss49.exe")
	path := filepath.Join(dir, "mago-tss49-vp.exe")
	data := []byte("sample worker")

	sum := host.Digest(data)

	_, err := verifiedWorker(self, sum)
	if err == nil {
		t.Fatal("missing worker accepted")
	}

	err = os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatal(err)
	}

	got, err := verifiedWorker(self, sum)
	if err != nil || got != path {
		t.Fatal(got, err)
	}

	_, err = verifiedWorker(self, host.Digest(nil))
	if err == nil {
		t.Fatal("wrong worker accepted")
	}
}
