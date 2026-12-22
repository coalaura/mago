package main

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

type audioFlagCase struct {
	command string
	want    string
}

func TestAudioFlags(t *testing.T) {
	cases := []audioFlagCase{
		{command: "start tahoe", want: "host"},
		{command: "start tahoe --gpu off --temporary", want: "host"},
		{command: "start tahoe --headless", want: "silent"},
		{command: "start tahoe --vnc --audio auto", want: "silent"},
		{command: "start tahoe --audio silent", want: "silent"},
		{command: "start tahoe --headless --audio host", want: "host"},
		{command: "start tahoe --audio off"},
		{command: "run tahoe -- true", want: "silent"},
		{command: "run tahoe --gpu shared --audio host -- true", want: "host"},
		{command: "run tahoe --audio off -- true"},
		{command: "create tahoe --accept-license"},
	}

	for _, test := range cases {
		t.Run(test.command, func(t *testing.T) {
			got := "unset"

			err := cliRun(strings.Fields("mago "+test.command), func(_ context.Context, opts options) error {
				got = opts.audio

				return nil
			})

			if err != nil || got != test.want {
				t.Fatalf("got %q, %v, want %q", got, err, test.want)
			}
		})
	}

	invalid := []string{"start tahoe --audio bogus", "create tahoe --accept-license --audio host"}

	for _, command := range invalid {
		err := cliRun(strings.Fields("mago "+command), func(context.Context, options) error {
			return nil
		})

		if err == nil {
			t.Fatalf("accepted %q", command)
		}
	}
}

func TestAudioPorts(t *testing.T) {
	devices := attachDevices(nil, nil, "", "")
	if len(devices) != 0 {
		t.Fatal(devices)
	}

	gpuModes := []string{"", "1920x1080"}

	for _, gpu := range gpuModes {
		audioSlot := maxShares

		if gpu != "" {
			audioSlot--
		}

		mounts := make([]mount, audioSlot-1)

		probe := attachPorts(nil, len(mounts), gpu, "silent")
		boot := attachDevices(nil, mounts, gpu, "silent")

		if len(boot) < len(probe) || !slices.Equal(probe, boot[:len(probe)]) || slices.Contains(probe, "--virtio-fs") {
			t.Fatalf("probe and boot layouts disagree: %v / %v", probe, boot)
		}

		args := strings.Join(probe, " ")
		want := fmt.Sprintf("mago:audio,addr=%d --ovm-audio silent", audioSlot)

		if !strings.Contains(args, want) || strings.Count(args, "--pcie-root-complex") != 1 {
			t.Fatal(args)
		}

		ports := args + " "

		for slot := 1; slot <= maxShares; slot++ {
			if strings.Count(ports, fmt.Sprintf(",addr=%d ", slot)) != 1 {
				t.Fatalf("missing or duplicate PCIe slot %d in %v", slot, probe)
			}
		}
	}

	_, _, err := probeSharedGraphics(t.Context(), "", maxShares, nil, nil)
	if err == nil {
		t.Fatal("expected audio to reserve the last free port")
	}
}
