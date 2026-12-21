//go:build openvmm && cgo

package main

// void mago_openvmm(void);
import "C"

const nativeAvailable = true

func nativeMain() {
	C.mago_openvmm()
}
