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

func TestReimsLogName(t *testing.T) {
	name := reimsLogName("")
	if name != "tss53-reims-pvg-fail.log" {
		t.Fatal(name)
	}

	name = reimsLogName("split")
	if name != "tss49-reims-pvg-fail.log" {
		t.Fatal(name)
	}
}

func TestTSS50LocalDetailsStayLocal(t *testing.T) {
	input := `OFF tss50_start schema=1
OFF tss50_type9 occurrence=1 slot=1 prefix_hex=badcafe slot_state=absent
OFF tss50_type9 occurrence=2 slot_state=PRIVATE
OFF tss50_publish seq=1 w_map_mask=0x40
OFF tss50_request seq=1 w21=0x1234 type_match=false
OFF tss50_capture seq=1 result=mapper_capture_request_type_mismatch
OFF tss50_drained seq=1 mapping=7 internal=false pages=0
OFF tss50_ring seq=1 consumer_before=0 consumer_after=1
OFF tss50_complete seq=1 misses=0
OFF tss50_capture seq=2 result=accepted
rt_resolve reason=rt_wrong_type object_type=9
mapper_capture_fail reason=mapper_capture_request_type_mismatch
OFF linux_m2v_async done pipe=12 stage=Vertex ok spv=5088
metal_draw mrt_request fail task=1 pipe=12 slots=[8, 9]
`
	got := reimsReport(strings.NewReader(input))
	expected := []string{
		"event=type9_sample count=2",
		"slot_state=absent count=1",
		"slot_state=unclassified count=1",
		"event=tss50_publish count=1",
		"event=tss50_request count=1",
		"event=tss50_drained count=1",
		"event=tss50_ring count=1",
		"event=tss50_complete count=1",
		"event=mapper_capture_accepted count=1",
		"event=mapper_capture_declined count=1",
		"reason=mapper_capture_request_type_mismatch count=1",
		"reason=rt_wrong_type count=1",
		"event=shader_translated count=1",
		"event=mrt_request_failed count=1",
	}

	for _, want := range expected {
		if !strings.Contains(got, want+"\n") {
			t.Fatal(want, got)
		}
	}

	privateFields := []string{"badcafe", "PRIVATE", "w21", "seq=", "mask=", "0x1234", "slot=", "slots=", "mapping=", "pages=", "consumer_before="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}

func TestTSS51ReimsStages(t *testing.T) {
	input := `OFF tss51_mapper seq=2 layout=x19_w20_x21
OFF tss51_mapper seq=3 layout=x19_w21_x22
OFF tss51_mapper seq=4 layout=PRIVATE
OFF tss51_identity seq=2 mapping=3 owner_match=true
OFF tss51_backing seq=2 resolved=true pages=1
OFF tss51_descriptor result=accepted
OFF tss51_descriptor result=PRIVATE
OFF tss51_target result=built mask=0
OFF tss51_target result=no_primary_identity
OFF tss51_engine result=executed
OFF tss51_engine result=failed
`
	got := reimsReport(strings.NewReader(input))
	expected := []string{
		"mapper_recovery_layout",
		"mapper_standard_layout",
		"mapper_layout_unmatched",
		"tss51_identity",
		"mapper_backing_resolved",
		"type9_accepted",
		"type9_refused",
		"type9_target_built",
		"type9_target_refused",
		"type9_engine_executed",
		"type9_engine_failed",
	}

	for _, label := range expected {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	if strings.Contains(got, "PRIVATE") || strings.Contains(got, "mapping=") {
		t.Fatal(got)
	}
}

func TestReimsCompactAndSampling(t *testing.T) {
	input := `OFF tss52_plan mapping=1 path=compact result=validated
OFF tss52_plan mapping=2 path=kernel result=validated
OFF tss52_plan mapping=3 path=compact result=PRIVATE
OFF tss52_lifetime mapping=1 result=current
OFF tss52_lifetime mapping=1 result=compact_page_changed
OFF tss52_sample stage=fragment index=3 ref=14 mapping=2 route=bytes
OFF tss52_sample route=guest_runs
OFF tss52_sample route=missing
OFF tss52_sample route=resident
OFF tss52_sample route=PRIVATE
`
	got := reimsReport(strings.NewReader(input))
	labels := []string{"mapper_compact_validated", "mapper_kernel_validated", "mapper_plan_refused",
		"mapper_pages_current", "mapper_pages_revoked", "sample_bytes", "sample_guest_runs",
		"sample_missing", "sample_resident", "sample_unknown"}

	for _, label := range labels {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	privateFields := []string{"PRIVATE", "mapping=", "ref=", "index="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}

func TestReimsFrameProbesStayLocal(t *testing.T) {
	input := `OFF tss53_start schema=4
OFF tss53_pixels kind=texture pipe=17 mid=2 result=ok rgba_hash=PRIVATE rgb_nz=271 rgb_box=PRIVATE
OFF tss53_pixels kind=draw result=ok rgb_nz=0 alpha_nz=5
OFF tss53_pixels kind=present result=read_failed error=PRIVATE
OFF tss53_compositor task_ids=PRIVATE
OFF tss53_property shape=aligned first_le=PRIVATE
OFF tss53_property shape=short
OFF tss53_draw fragment_bindings=PRIVATE
OFF tss53_rejected ch=4 opcode=0xa
OFF tss53_dump file=PRIVATE result=saved
OFF tss53_pixels kind=PRIVATE result=ok
`
	got := reimsReport(strings.NewReader(input))
	labels := []string{"tss53_start", "texture_probe_content", "draw_probe_black", "present_probe_unavailable", "tss53_compositor", "display_property_aligned", "display_property_short", "tss53_draw", "tss53_rejected", "pixel_dump_saved", "pixel_probe_unknown"}

	for _, label := range labels {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	privateFields := []string{"PRIVATE", "mid=", "pipe=", "opcode=", "rgba_hash=", "file="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}
