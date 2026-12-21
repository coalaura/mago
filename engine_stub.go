//go:build !openvmm

package main

const nativeAvailable = false

func nativeMain() {
	panic("no embedded OpenVMM")
}
