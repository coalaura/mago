//go:build !openvmm

package main

const nativeAvailable = false

var gpuPacked []byte

func nativeMain() {
	panic("no embedded OpenVMM")
}
