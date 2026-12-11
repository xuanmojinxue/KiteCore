use aya_ebpf::bindings::bpf_sock;
use aya_ebpf::helpers::bpf_sk_fullsock;
use kite_ebpf_common::{CLASSIFIED_MARK, SKB_MARK_RESERVED_MASK};

#[inline(always)]
pub fn bpf_sock_is_dae_socket(sock: *const bpf_sock) -> bool {
    let dae_mark = crate::maps::PARAM.load().dae_socket_mark;
    if dae_mark == 0 || sock.is_null() {
        return false;
    }
    let fullsock = unsafe { bpf_sk_fullsock(sock as *mut _) };
    if fullsock.is_null() {
        return false;
    }
    unsafe { (*fullsock).mark == dae_mark }
}

/// [honk-android] Returns true when the originating fullsock carries honk's
/// bypass mark or CLASSIFIED_MARK. Unlike `skb->mark`, `sk->sk_mark` is not
/// overwritten by Qualcomm's `qcom_qos_reset_POSTROUTING` mangle rule on
/// `rmnet_data+`.
#[inline(always)]
pub fn bpf_sock_is_honk_bypass(sock: *const bpf_sock) -> bool {
    if sock.is_null() {
        return false;
    }
    let fullsock = unsafe { bpf_sk_fullsock(sock as *mut _) };
    if fullsock.is_null() {
        return false;
    }
    let sk_mark = unsafe { (*fullsock).mark };
    let dae_mark = crate::maps::PARAM.load().dae_socket_mark;
    (dae_mark != 0 && sk_mark == dae_mark) || (sk_mark & SKB_MARK_RESERVED_MASK) == CLASSIFIED_MARK
}
