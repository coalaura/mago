// The Go supervisor re-execs itself for every boot. OpenVMM terminates
// that process on power-off or reset, leaving the supervisor in control.
extern crate openvmm_hypervisors as _;
extern crate openvmm_resources as _;

crypto::ensure_single_backend!();

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mago_openvmm() {
    openvmm_entry::openvmm_main()
}
