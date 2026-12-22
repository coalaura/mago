//go:build openvmm && cgo

package main

// void mago_openvmm(void);
import "C"
import _ "embed"

const nativeAvailable = true

//go:embed assets/gpu.zip
var gpuPacked []byte

func nativeMain() {
	C.mago_openvmm()
}
