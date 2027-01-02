package arm64

import (
	"bufio"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// These are overlapping wall-time measurements. Keep the last complete
// sample without forwarding unrelated text from the device trace.
const costFormat = "tss59_cost drains=%d packets=%d decode_us=%d submits=%d submit_us=%d fences=%d fence_us=%d max_fence_us=%d map_us=%d readbacks=%d readback_us=%d reused=%d present_us=%d max_present_us=%d inclusive=%d"

const rgba16FFormat = "tss60_rgba16f reused=%d fallback=%d"

// These are renderer observations. A graphics task is not a guest PID,
// and equal pixel counts alone cannot identify the contents of a frame.
type displayActivity struct {
	presented            bool
	tasks, maps, samples int
	low, high            uint64
}

// WorkerSHA is set by the linker only for a split ARM64 diagnostic build.
// Standard builds keep using the native engine linked into the supervisor.
var WorkerSHA string

var reimsFile = reimsLogName(WorkerSHA)

func (d *displayActivity) observe(event, line string) {
	switch event {
	case "task_define", "task_redefine":
		if d.presented {
			d.tasks++
		}
	case "surface_map":
		if d.presented {
			d.maps++
		}
	case "present_content", "present_black":
		d.presented = true

		_, rest, ok := strings.Cut(line, " rgb_nz=")
		if !ok {
			return
		}

		raw, _, _ := strings.Cut(rest, " ")

		count, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return
		}

		if d.samples == 0 || count < d.low {
			d.low = count
		}

		d.high = max(d.high, count)
		d.samples++
	}
}

// The optional split worker still writes its own TSS49 file. An embedded
// engine writes the filename configured by native/reims-pvg.patch.
func reimsLogName(workerSHA string) string {
	if workerSHA != "" {
		return "tss49-reims-pvg-fail.log"
	}

	return "tss62-reims-pvg-fail.log"
}

func verifiedWorker(supervisor, expected string) (string, error) {
	path := filepath.Join(filepath.Dir(supervisor), "mago-tss49-vp.exe")

	file, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open ARM64 worker: %w", err)
	}

	defer file.Close()

	digest := sha256.New()

	_, err = io.Copy(digest, file)
	if err != nil {
		return "", err
	}

	if fmt.Sprintf("%x", digest.Sum(nil)) != expected {
		return "", fmt.Errorf("ARM64 worker checksum mismatch for %s", filepath.Base(path))
	}

	return path, nil
}

func reimsLabel(line, field, prefix string, labels ...string) string {
	for _, label := range labels {
		if strings.Contains(line+" ", " "+field+"="+label+" ") {
			return prefix + label
		}
	}

	return prefix + "unknown"
}

// Only static labels enter the shareable report. Keep renderer text, addresses,
// guest input, mapping IDs and shader data in the local raw log.
func reimsEvent(line string) string {
	line = strings.TrimPrefix(line, "OFF ")

	switch {
	case strings.HasPrefix(line, "tss54_property "):
		return reimsLabel(line, "stage", "display_property_", "identity", "executed", "unsupported")
	case strings.HasPrefix(line, "tss54_subscription "):
		if !strings.Contains(line+" ", " readable=true ") {
			return "subscription_unreadable"
		}

		switch {
		case strings.Contains(line+" ", " vbl=true present=true "):
			return "subscription_vbl_present"
		case strings.Contains(line+" ", " vbl=true present=false "):
			return "subscription_vbl"
		case strings.Contains(line+" ", " vbl=false present=true "):
			return "subscription_present"
		case strings.Contains(line+" ", " vbl=false present=false "):
			return "subscription_no_vbl_or_present"
		default:
			return "subscription_unknown"
		}
	case strings.HasPrefix(line, "tss54_display "):
		return reimsLabel(line, "site", "display_snapshot_", "register", "ack", "present", "identity")
	case strings.HasPrefix(line, "tss54_task "):
		return reimsLabel(line, "event", "task_", "define", "redefine", "delete", "object_list")
	case strings.HasPrefix(line, "tss54_surface "):
		return reimsLabel(line, "event", "surface_", "map", "unmap", "bind", "geometry", "resolved")
	case strings.HasPrefix(line, "tss53_pixels "):
		kinds := []string{"texture", "draw", "present"}

		for _, kind := range kinds {
			if !strings.Contains(line+" ", " kind="+kind+" ") {
				continue
			}

			if !strings.Contains(line+" ", " result=ok ") {
				return kind + "_probe_unavailable"
			}

			if strings.Contains(line+" ", " rgb_nz=0 ") {
				return kind + "_probe_black"
			}

			return kind + "_probe_content"
		}

		return "pixel_probe_unknown"
	case strings.HasPrefix(line, "tss53_property "):
		shapes := []string{"short", "unaligned", "aligned"}

		for _, shape := range shapes {
			if strings.Contains(line+" ", " shape="+shape+" ") {
				return "display_property_" + shape
			}
		}

		return "display_property_unknown"
	case strings.HasPrefix(line, "tss53_dump "):
		if strings.Contains(line+" ", " result=saved ") {
			return "pixel_dump_saved"
		}

		return "pixel_dump_failed"
	case strings.HasPrefix(line, "tss52_plan "):
		switch {
		case !strings.Contains(line+" ", " result=validated "):
			return "mapper_plan_refused"
		case strings.Contains(line+" ", " path=compact "):
			return "mapper_compact_validated"
		default:
			return "mapper_kernel_validated"
		}
	case strings.HasPrefix(line, "tss52_lifetime "):
		if strings.Contains(line+" ", " result=current ") {
			return "mapper_pages_current"
		}

		return "mapper_pages_revoked"
	case strings.HasPrefix(line, "tss52_sample "):
		routes := []string{"bytes", "guest_runs", "resident", "missing"}

		for _, route := range routes {
			if strings.Contains(line+" ", " route="+route+" ") {
				return "sample_" + route
			}
		}

		return "sample_unknown"
	case strings.HasPrefix(line, "tss51_mapper "):
		switch {
		case strings.Contains(line+" ", " layout=x19_w20_x21 "):
			return "mapper_recovery_layout"
		case strings.Contains(line+" ", " layout=x19_w21_x22 "):
			return "mapper_standard_layout"
		default:
			return "mapper_layout_unmatched"
		}
	case strings.HasPrefix(line, "tss51_backing "):
		if strings.Contains(line+" ", " resolved=true ") {
			return "mapper_backing_resolved"
		}

		return "mapper_backing_unresolved"
	case strings.HasPrefix(line, "tss51_descriptor "):
		if strings.Contains(line+" ", " result=accepted ") {
			return "type9_accepted"
		}

		return "type9_refused"
	case strings.HasPrefix(line, "tss51_target "):
		if strings.Contains(line+" ", " result=built ") {
			return "type9_target_built"
		}

		return "type9_target_refused"
	case strings.HasPrefix(line, "tss51_encode "):
		if strings.Contains(line+" ", " result=ok ") {
			return "type9_encode_ok"
		}

		return "type9_encode_failed"
	case strings.HasPrefix(line, "tss51_engine "):
		if strings.Contains(line+" ", " result=executed ") {
			return "type9_engine_executed"
		}

		return "type9_engine_failed"
	case strings.HasPrefix(line, "tss50_type9 "):
		return "type9_sample"
	case strings.HasPrefix(line, "tss50_capture "):
		if strings.Contains(line+" ", " result=accepted ") {
			return "mapper_capture_accepted"
		}

		return "mapper_capture_declined"
	case strings.HasPrefix(line, "linux_m2v_async done ") && strings.Contains(line, " ok spv="):
		return "shader_translated"
	case strings.HasPrefix(line, "metal_draw mrt_request fail "):
		return "mrt_request_failed"
	case strings.HasPrefix(line, "present_capture FAIL "):
		if strings.Contains(line, " reason=no_resident_content ") || strings.HasSuffix(line, " reason=no_resident_content") {
			return "capture_no_resident_content"
		}

		return "capture_failed"
	case strings.HasPrefix(line, "present capture fail "):
		if strings.Contains(line, " keep_prior=0 ") {
			return "capture_without_prior"
		}

		if strings.Contains(line, " keep_prior=1 ") {
			return "capture_kept_prior"
		}

		return "present_capture_failed"
	case strings.HasPrefix(line, "scanout post_boundary no retain "):
		return "scanout_no_retain"
	case strings.HasPrefix(line, "present_capture "):
		if strings.Contains(line, " src=host_cache ") {
			return "capture_host_cache"
		}

		if strings.Contains(line, " src=resident ") {
			return "capture_resident"
		}
	case strings.HasPrefix(line, "present_paint Painted "):
		return "painted"
	case strings.HasPrefix(line, "present_paint Unchanged "):
		return "unchanged"
	}

	event, _, _ := strings.Cut(line, " ")

	switch event {
	case "tss60_fetch", "tss60_draw", "tss60_rgba16f", "tss59_cost", "tss54_start", "tss53_start", "tss53_compositor", "tss53_draw", "tss53_packet", "tss53_rejected",
		"tss52_start", "tss51_start", "tss51_candidate", "tss51_identity", "tss51_kva", "tss50_start", "tss50_publish", "tss50_request", "tss50_complete", "tss50_ring", "tss50_drained",
		"linux_m2v_draw", "draw_encode_fail", "draw_load_pipeline", "linear_sample_miss",
		"render_unimplemented", "render_draw", "linux_clear_store", "draw_fail_clear_fallback",
		"exec_cmdbuf", "metal_draw", "multi_draw_chain_break", "shader_resource_declared_unbound",
		"present_black_retain", "present_black", "present_content", "present_order_hold",
		"present_order_release", "display_clear", "host_cache_store", "host_cache_evict",
		"present_txn", "present_route", "m2v_store", "m2v_load_seed", "present_paint":
		return event
	}

	return ""
}

func reimsReasons(line string, counts map[string]int) {
	for field := range strings.FieldsSeq(line) {
		key, value, ok := strings.Cut(field, "=")
		if !ok || (key != "reason" && key != "refused_by" && key != "class" && key != "slot_state") {
			continue
		}

		switch value {
		case "compact_list_missing", "compact_directory_invalid", "compact_directory_mismatch",
			"compact_metadata_read", "compact_metadata_outside_ram", "compact_descriptor_missing",
			"compact_directory_alignment", "compact_descriptor_invalid", "compact_directory_overflow",
			"compact_span_invalid", "compact_page_invalid", "compact_page_range", "compact_page_alias",
			"compact_control_alias", "compact_slot_changed", "compact_page_changed",
			"iosurface_page_table_fields_invalid", "draw_vk_nothing_stored", "capture_no_pages",
			"iosurface_validate_mapping_id_mismatch", "iosurface_validate_internal_size_mismatch",
			"iosurface_validate_internal_owner_mismatch", "iosurface_mapper_internal_mapping_id_read",
			"iosurface_mapper_internal_owner_read", "iosurface_mapper_internal_size_read",
			"absent", "table_missing", "unspecified", "invalid_format", "masked", "writable",
			"rt_wrong_type", "mapper_capture_request_type_mismatch", "surface_write_mapping_not_resident",
			"present_backing_restaled", "present_backing_never_stored", "ingress_row_unresolved",
			"mapper_capture_internal_zero", "mapper_capture_internal_kva_invalid", "mapper_capture_mapper_kva_invalid",
			"engine_draw_not_attempted", "engine_drew_store_lost_it", "engine_draw_no_color0_geom",
			"draw_mtl_fragment_buffer_miss", "draw_mtl_fragment_mtlb_load", "draw_mtl_fragment_texture_miss",
			"draw_mtl_no_color_target", "draw_mtl_pipeline_load", "draw_mtl_writeback_none",
			"draw_mtl_vertex_buffer_miss", "draw_mtl_vertex_texture_miss", "draw_prepare_sampler",
			"draw_prepare_fragment_mtlb_missing", "draw_prepare_vertex_mtlb_missing", "draw_prepare_geometry_unsupported",
			"draw_prepare_vertex_translate", "draw_prepare_fragment_translate", "draw_prepare_fragment_buffer_missing",
			"draw_prepare_vertex_buffer_missing", "draw_prepare_reflected_resource_unsupported",
			"draw_prepare_attachment_alias_identity_missing", "draw_prepare_chain_resident_identity_missing",
			"draw_prepare_stage_in_bytes_missing", "draw_prepare_unbound_storage_buffer",
			"m2v_vertex_translate", "m2v_fragment_translate", "m2v_translation_pending_at_sync_boundary",
			"vk_engine_init", "vk_engine_draw", "vk_engine_pipeline", "vk_engine_readback",
			"vk_engine_fence_timeout", "vk_device_lost_exec_submit", "vk_pipeline_driver_refused",
			"vk_engine_storage_read_resident_absent", "vk_exec_map_readback", "vk_exec_invalidate_readback",
			"no_resident_content", "draw_prepare_pipeline_missing", "draw_prepare_texture_resolve_missing",
			"draws_skipped_after_engine_refusal", "frag_declared_descriptor_unbound", "vk_exec_submit",
			"mapper_ref_texture_seed_cache_geom", "mapper_ref_texture_seed_cache_absent",
			"no_list_entry", "no_metal", "missing_mtlb", "draw_mtl_core_failed", "draw_mtl_zero_geom",
			"prior_output_missing", "draw_mtl_vertex_mtlb_load", "render_draw_count_out_of_range",
			"cpu_portability_write_fail", "dst_stride_below_tight", "translation_deferred",
			"readback_texel_not_scanout", "accepted_without_executor", "indexed_without_index_buffer":
			counts[key+"="+value]++
		default:
			counts[key+"=unclassified"]++
		}
	}
}

func summarizeReims(dir string) string {
	file, err := os.Open(filepath.Join(dir, reimsFile))
	if err != nil {
		return "VMApple | Reims log unavailable\n"
	}

	defer file.Close()

	return reimsReport(file)
}

func parseCost(line string) string {
	var (
		values [15]uint64
		args   [15]any
	)

	for i := range values {
		args[i] = &values[i]
	}

	n, err := fmt.Sscanf(strings.TrimPrefix(line, "OFF "), costFormat, args[:]...)
	if err != nil || n != len(values) || values[14] != 1 {
		return ""
	}

	for i := range values {
		args[i] = values[i]
	}

	return fmt.Sprintf(costFormat, args[:]...)
}

func parseRGBA16F(line string) string {
	line = strings.TrimPrefix(line, "OFF ")

	var (
		reused   uint64
		fallback uint64
	)

	_, err := fmt.Sscanf(line, rgba16FFormat, &reused, &fallback)
	if err != nil {
		return ""
	}

	sample := fmt.Sprintf(rgba16FFormat, reused, fallback)
	if line != sample && !strings.HasPrefix(line, sample+" ") {
		return ""
	}

	return sample
}

func reimsReport(reader io.Reader) string {
	var (
		activity     displayActivity
		cost         string
		wide         string
		firstLarge   int
		firstLargeMS uint64
	)

	counts := make(map[string]int)
	lines := 0
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)

	for scanner.Scan() {
		lines++

		line := scanner.Text()

		event := reimsEvent(line)
		before := activity.samples
		activity.observe(event, line)

		switch event {
		case "tss60_rgba16f":
			sample := parseRGBA16F(line)
			if sample != "" {
				wide = sample
			}
		case "tss59_cost":
			sample := parseCost(line)
			if sample != "" {
				cost = sample
			}
		}

		// In the TSS58 capture cursor-only frames had at most 333 lit
		// pixels. This is a pixel-count milestone, not proof of a window.
		if firstLarge == 0 && activity.samples > before && activity.high > 1024 {
			firstLarge = activity.samples

			_, stamp, ok := strings.Cut(line, " t=")
			if ok {
				raw, _, _ := strings.Cut(stamp, " ")
				firstLargeMS, _ = strconv.ParseUint(raw, 10, 64)
			}
		}

		if event != "" {
			counts["event="+event]++
		}

		reimsReasons(line, counts)
	}

	var output strings.Builder

	fmt.Fprintf(&output, "VMApple | Reims records=%d read_error=%t\n", lines, scanner.Err() != nil)

	if cost != "" {
		fmt.Fprintf(&output, "VMApple | %s\n", cost)
	}

	if wide != "" {
		fmt.Fprintf(&output, "VMApple | %s\n", wide)
	}

	if firstLarge != 0 {
		fmt.Fprintf(&output, "VMApple | TSS59 first_over_1024 sample=%d reims_ms=%d\n", firstLarge, firstLargeMS)
	}

	if activity.presented {
		fmt.Fprintf(&output, "VMApple | TSS59 display tasks_after_first=%d maps_after_first=%d pixel_counts=%d min_nonblack=%d max_nonblack=%d\n", activity.tasks, activity.maps, activity.samples, activity.low, activity.high)
	}

	keys := make([]string, 0, len(counts))

	for key := range counts {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	for _, key := range keys {
		fmt.Fprintf(&output, "VMApple | Reims %s count=%d\n", key, counts[key])
	}

	return output.String()
}
