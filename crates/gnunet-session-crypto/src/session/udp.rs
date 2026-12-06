//! UDP communicator keys and acknowledgement markers.
use crate::{Prk, hkdf_extract};
use gnunet_types::Error;

/// Official UDP communicator IV width: AES_IV_SIZE=(96/8).
pub const UDP_IV_BYTES: usize = 12;

/// Complete UDP key32/IV12 KDF only. The separate payload cipher is AES-GCM,
/// which is not implemented by this function; it is never replaced with CTR.
/// The caller must erase both output key buffers when their ownership ends.
pub fn udp_key_iv(
    secret: &Prk,
    serial: u32,
    key: &mut [u8; 32],
    iv: &mut [u8; UDP_IV_BYTES],
) -> Result<(), Error> {
    let serial = serial.to_be_bytes();
    let expand = secret.prepare();
    expand.expand(&[b"gnunet-communicator-udp-key", &serial], key)?;
    expand.expand(&[b"gnunet-communicator-udp-iv", &serial], iv)
}
/// Official KID: Extract(serialBE32,master) then expand the UDP KID context.
pub fn udp_key_id(secret: &Prk, serial: u32) -> Result<[u8; 32], Error> {
    let serial = serial.to_be_bytes();
    let prk = hkdf_extract(&serial, &[secret.0.as_ref()]);
    let mut id = [0; 32];
    prk.expand(&[b"gnunet-communicator-udp-kid"], &mut id)?;
    Ok(id)
}
/// Official64-byte key acknowledgement marker (not a payload MAC algorithm).
pub fn udp_cmac(secret: &Prk) -> Result<[u8; 64], Error> {
    let mut cmac = [0; 64];
    secret.expand(&[b"gnunet-communicator-udp-cmac"], &mut cmac)?;
    Ok(cmac)
}
