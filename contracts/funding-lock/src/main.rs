#![no_std]
#![cfg_attr(not(test), no_main)]

#[cfg(test)]
extern crate alloc;

use ckb_hash::blake2b_256;
#[cfg(not(test))]
use ckb_std::default_alloc;
#[cfg(not(test))]
ckb_std::entry!(program_entry);
#[cfg(not(test))]
default_alloc!();

use alloc::{ffi::CString, vec::Vec};
use ckb_std::{
    ckb_constants::Source,
    ckb_types::{bytes::Bytes, core::ScriptHashType, prelude::*},
    error::SysError,
    high_level::{
        exec_cell, load_cell, load_cell_data, load_input, load_input_since, load_script,
        load_transaction, load_witness,
    },
};
use hex::encode;

include!(concat!(env!("OUT_DIR"), "/auth_code_hash.rs"));

#[repr(i8)]
pub enum Error {
    IndexOutOfBound = 1,
    ItemMissing,
    LengthNotEnough,
    Encoding,
    // Add customized errors here...
    MultipleInputs,
    WitnessLenError,
    EmptyWitnessArgsError,
    AuthError,
    InvalidSighashMode,
    InvalidOutputCount,
}

impl From<SysError> for Error {
    fn from(err: SysError) -> Self {
        match err {
            SysError::IndexOutOfBound => Self::IndexOutOfBound,
            SysError::ItemMissing => Self::ItemMissing,
            SysError::LengthNotEnough(_) => Self::LengthNotEnough,
            SysError::Encoding => Self::Encoding,
            SysError::Unknown(err_code) => panic!("unexpected sys error {}", err_code),
            _ => panic!("unreachable spawn related sys error"),
        }
    }
}

pub fn program_entry() -> i8 {
    match auth() {
        Ok(_) => 0,
        Err(err) => err as i8,
    }
}

// a placeholder for empty witness args, to resolve the issue of xudt compatibility
const EMPTY_WITNESS_ARGS: [u8; 16] = [16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0, 16, 0, 0, 0];
const SCHNORR_WITNESS_PAYLOAD_LEN: usize = 32 + 64;
const LEGACY_WITNESS_LEN: usize = EMPTY_WITNESS_ARGS.len() + SCHNORR_WITNESS_PAYLOAD_LEN;
const SIGHASH_V1_WITNESS_LEN: usize = LEGACY_WITNESS_LEN + 2;
const FUNDING_SIGHASH_V1_DOMAIN: &[u8] = b"fiber-funding-sighash-v1";
const FUNDING_SIGHASH_MODE_PREFIX: u8 = 0x01;

fn auth() -> Result<(), Error> {
    // funding lock will be unlocked by the commitment transaction, it should only have one input
    if load_input_since(1, Source::GroupInput).is_ok() {
        return Err(Error::MultipleInputs);
    }
    let mut witness = load_witness(0, Source::GroupInput)?;
    // Schnorr signature cannot recover the public key, so we need to provide the public key.
    // Legacy 112-byte witness signs full tx.raw() (without cell_deps).
    // Sighash v1 114-byte witness appends [sighash_mode, output_count] and signs
    // input[0] (GroupInput) + output[0..output_count] + outputs_data[0..output_count].
    let is_sighash_v1 = match witness.len() {
        LEGACY_WITNESS_LEN => false,
        SIGHASH_V1_WITNESS_LEN => true,
        _ => return Err(Error::WitnessLenError),
    };
    if witness
        .drain(0..EMPTY_WITNESS_ARGS.len())
        .collect::<Vec<_>>()
        != EMPTY_WITNESS_ARGS
    {
        return Err(Error::EmptyWitnessArgsError);
    }

    let (signature_payload, message) = if !is_sighash_v1 {
        let message = {
            let tx = load_transaction()?
                .raw()
                .as_builder()
                .cell_deps(Default::default())
                .build();
            blake2b_256(tx.as_slice())
        };
        (witness, message)
    } else {
        let sighash_mode = witness[SCHNORR_WITNESS_PAYLOAD_LEN];
        let output_count = witness[SCHNORR_WITNESS_PAYLOAD_LEN + 1];
        if sighash_mode != FUNDING_SIGHASH_MODE_PREFIX {
            return Err(Error::InvalidSighashMode);
        }
        if output_count == 0 {
            return Err(Error::InvalidOutputCount);
        }

        let input0 = load_input(0, Source::GroupInput)?;
        let mut preimage = Vec::new();
        preimage.extend_from_slice(FUNDING_SIGHASH_V1_DOMAIN);
        preimage.push(sighash_mode);
        preimage.push(output_count);
        preimage.extend_from_slice(input0.as_slice());
        for i in 0..usize::from(output_count) {
            let output = load_cell(i, Source::Output)?;
            let output_data = load_cell_data(i, Source::Output)?;
            preimage.extend_from_slice(output.as_slice());
            preimage.extend_from_slice(&(output_data.len() as u32).to_le_bytes());
            preimage.extend_from_slice(&output_data);
        }
        let message = blake2b_256(&preimage);
        witness.truncate(SCHNORR_WITNESS_PAYLOAD_LEN);
        (witness, message)
    };

    let mut pubkey_hash = [0u8; 20];
    let script = load_script()?;
    let args: Bytes = script.args().unpack();
    pubkey_hash.copy_from_slice(&args[0..20]);

    // AuthAlgorithmIdSchnorr = 7
    let algorithm_id_str = CString::new(encode([7u8])).unwrap();
    let signature_str = CString::new(encode(signature_payload)).unwrap();
    let message_str = CString::new(encode(message)).unwrap();
    let pubkey_hash_str = CString::new(encode(pubkey_hash)).unwrap();

    let args = [
        algorithm_id_str.as_c_str(),
        signature_str.as_c_str(),
        message_str.as_c_str(),
        pubkey_hash_str.as_c_str(),
    ];

    exec_cell(&AUTH_CODE_HASH, ScriptHashType::Data1, &args).map_err(|_| Error::AuthError)?;
    Ok(())
}
