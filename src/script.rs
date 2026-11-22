//! Information about Bitcoin PubKeys, Signatures and MultiSig constructs.

use crate::input::{InputError, InputType, InputTypeDetection, ScriptHashInput};
use crate::output::{OutputError, OutputType, OutputTypeDetection};
use bitcoin::blockdata::opcodes::all as opcodes;
use bitcoin::blockdata::script;
use bitcoin::secp256k1::{ecdsa, schnorr};
use std::convert::TryInto;

const SECP256K1_HALF_CURVE_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];
const LOW_R_THRESHOLD: [u8; 32] = [
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

const ECDSA_SIG_MIN_LEN: usize = 9;
// Longest I've seen on mainnet.
const ECDSA_SIG_MAX_LAX_DER_LEN: usize = 123;
const ECDSA_SIG_MAX_STRICT_DER_LEN: usize = 73;

// Helper function collecting the Instructions iterator into a
// `Vec<script::Instruction>` for easier handling.
pub fn instructions_as_vec(
    script: &bitcoin::Script,
) -> Result<Vec<script::Instruction<'_>>, script::Error> {
    script
        .instructions()
        .collect::<Result<Vec<script::Instruction>, script::Error>>()
}

pub trait PublicKey {
    fn is_pubkey(&self) -> bool {
        self.is_ecdsa_pubkey()
    }
    fn is_ecdsa_pubkey(&self) -> bool;
    fn is_schnorr_pubkey(&self) -> bool;
}

impl PublicKey for script::Instruction<'_> {
    fn is_ecdsa_pubkey(&self) -> bool {
        match self {
            script::Instruction::PushBytes(bytes) => bytes.as_bytes().is_ecdsa_pubkey(),
            script::Instruction::Op(_) => false,
        }
    }

    fn is_schnorr_pubkey(&self) -> bool {
        match self {
            script::Instruction::PushBytes(bytes) => bytes.as_bytes().is_schnorr_pubkey(),
            script::Instruction::Op(_) => false,
        }
    }
}

impl PublicKey for [u8] {
    fn is_ecdsa_pubkey(&self) -> bool {
        // ECDSA Public keys should either be 33 bytes or 65 bytes long
        if self.len() != bitcoin::key::constants::PUBLIC_KEY_SIZE
            && self.len() != bitcoin::key::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE
        {
            return false;
        }
        bitcoin::PublicKey::from_slice(self).is_ok()
    }

    fn is_schnorr_pubkey(&self) -> bool {
        // Schnorr public keys should be 32 byte long
        if self.len() != bitcoin::key::constants::SCHNORR_PUBLIC_KEY_SIZE {
            return false;
        }
        bitcoin::key::XOnlyPublicKey::from_slice(self).is_ok()
    }
}

impl PublicKey for Vec<u8> {
    fn is_ecdsa_pubkey(&self) -> bool {
        // ECDSA Public keys should either be 33 bytes or 65 bytes long
        if self.len() != bitcoin::key::constants::PUBLIC_KEY_SIZE
            && self.len() != bitcoin::key::constants::UNCOMPRESSED_PUBLIC_KEY_SIZE
        {
            return false;
        }
        bitcoin::PublicKey::from_slice(self).is_ok()
    }

    fn is_schnorr_pubkey(&self) -> bool {
        // Schnorr public keys should be 32 byte long
        if self.len() != bitcoin::key::constants::SCHNORR_PUBLIC_KEY_SIZE {
            return false;
        }
        bitcoin::key::XOnlyPublicKey::from_slice(self).is_ok()
    }
}

pub trait Signature {
    fn is_signature(&self) -> bool {
        self.is_ecdsa_signature(false) || self.is_schnorr_signature()
    }
    /// Checks if the underlying bytes represent a Bitcoin ECDSA signature.
    /// This function expects that the SigHash is included.
    fn is_ecdsa_signature(&self, strict_der: bool) -> bool;

    /// Checks if the underlying bytes represent a Bitcoin Schnoor signature.
    /// This function expects that the SigHash is included.
    fn is_schnorr_signature(&self) -> bool;
}

impl Signature for script::Instruction<'_> {
    fn is_ecdsa_signature(&self, strict_der: bool) -> bool {
        match self {
            script::Instruction::PushBytes(bytes) => {
                bytes.as_bytes().is_ecdsa_signature(strict_der)
            }
            script::Instruction::Op(_) => false,
        }
    }
    fn is_schnorr_signature(&self) -> bool {
        match self {
            script::Instruction::PushBytes(bytes) => bytes.as_bytes().is_schnorr_signature(),
            script::Instruction::Op(_) => false,
        }
    }
}

impl Signature for [u8] {
    fn is_ecdsa_signature(&self, strict_der: bool) -> bool {
        if self.len() < ECDSA_SIG_MIN_LEN
            || ((strict_der && self.len() > ECDSA_SIG_MAX_STRICT_DER_LEN)
                || self.len() > ECDSA_SIG_MAX_LAX_DER_LEN)
        {
            false
        } else {
            let sighash_stripped = &self[..self.len() - 1];
            if strict_der {
                ecdsa::Signature::from_der(sighash_stripped).is_ok()
            } else {
                ecdsa::Signature::from_der_lax(sighash_stripped).is_ok()
            }
        }
    }

    fn is_schnorr_signature(&self) -> bool {
        if self.len() == 64 {
            // As long as we see excatly 64 bytes here, we assume it's a Schnoor signature.
            return true;
        } else if self.len() == 65 {
            let sighash = self[self.len() - 1];
            return sighash == 0x01u8
                || sighash == 0x02u8
                || sighash == 0x03u8
                || sighash == 0x81u8
                || sighash == 0x82u8
                || sighash == 0x83u8;
        }
        false
    }
}

impl Signature for Vec<u8> {
    fn is_ecdsa_signature(&self, strict_der: bool) -> bool {
        self.as_slice().is_ecdsa_signature(strict_der)
    }

    fn is_schnorr_signature(&self) -> bool {
        self.as_slice().is_schnorr_signature()
    }
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub enum SignatureType {
    Ecdsa(ecdsa::Signature),
    Schnorr(schnorr::Signature),
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub enum DEREncoding {
    /// The signature is not meant to be DER encoded. This is the case for
    /// e.g. Schnorr signatures.
    NotApplicable,

    /// The ECDSA signature is DER encoded.
    Valid,

    /// The ECDSA signature is too short to be DER encoded.
    SigTooShort,
    /// The ECDSA signature is too long to be DER encoded.
    SigTooLong,
    /// The ECDSA signature does not have a compound marker.
    NoCompoundMarker,
    /// The compound length descriptor does not match the signature length.
    InvalidCompoundLengthDescriptor,
    /// The ECDSA signature does not have a S-value length descriptor.
    NoSValueLengthDescriptor,
    /// The encoded length of the r + S-value + markers + descriptors doesn't match the signature
    /// length.
    DescribedLengthMismatch,
    /// The R element marker does not indicate an integer.
    RElementNotAnInteger,
    /// The R element length is zero.
    RLengthIsZero,
    /// The R element is negative.
    NegativeRValue,
    /// The R element starts with a NULL byte.
    NullByteAtRValueStart,
    /// The S element marker does not indicate an integer.
    SElementNotAnInteger,
    /// The S element length is zero.
    SLengthIsZero,
    /// The S element is negative.
    NegativeSValue,
    /// The S element starts with a NULL byte.
    NullByteAtSValueStart,
}

/// Checks if an ECDSA signature (with a sighash flag) is DER encoded.
/// Based on https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki#der-encoding-reference
pub fn is_strict_der_encoded_ecdsa_sig(sig: &[u8]) -> DEREncoding {
    // Format: 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S] [sighash]
    // * total-length: 1-byte length descriptor of everything that follows,
    //   excluding the sighash byte.
    // * R-length: 1-byte length descriptor of the R value that follows.
    // * R: arbitrary-length big-endian encoded R value. It must use the shortest
    //   possible encoding for a positive integers (which means no null bytes at
    //   the start, except a single one when the next byte has its highest bit set).
    // * S-length: 1-byte length descriptor of the S value that follows.
    // * S: arbitrary-length big-endian encoded S value. The same rules apply.
    // * sighash: 1-byte value indicating what data is hashed (not part of the DER
    //   signature)

    // Minimum and maximum size constraints.
    if sig.len() < ECDSA_SIG_MIN_LEN {
        return DEREncoding::SigTooShort;
    }
    if sig.len() > ECDSA_SIG_MAX_STRICT_DER_LEN {
        return DEREncoding::SigTooLong;
    }

    // A signature is of type 0x30 (compound).
    if sig[0] != 0x30 {
        return DEREncoding::NoCompoundMarker;
    }

    // Make sure the length covers the entire signature.
    if usize::from(sig[1]) != sig.len() - 3 {
        return DEREncoding::InvalidCompoundLengthDescriptor;
    }

    // Extract the length of the R element. The length descriptors are
    // attacker controlled, so all arithmetic on them is done in usize to
    // avoid overflowing.
    let len_r: usize = usize::from(sig[3]);

    // Make sure the length of the S element is still inside the signature.
    if 5 + len_r >= sig.len() {
        return DEREncoding::NoSValueLengthDescriptor;
    }

    // Extract the length of the S element.
    let len_s: usize = usize::from(sig[5 + len_r]);

    // Verify that the length of the signature matches the sum of the length
    // of the elements.
    if len_r + len_s + 7 != sig.len() {
        return DEREncoding::DescribedLengthMismatch;
    }

    // Check whether the R element is an integer.
    if sig[2] != 0x02 {
        return DEREncoding::RElementNotAnInteger;
    }

    // Zero-length integers are not allowed for R.
    if len_r == 0 {
        return DEREncoding::RLengthIsZero;
    }

    // Negative numbers are not allowed for R.
    if sig[4] & 0x80 > 0 {
        return DEREncoding::NegativeRValue;
    }

    // Null bytes at the start of R are not allowed, unless R would
    // otherwise be interpreted as a negative number.
    #[allow(clippy::nonminimal_bool)]
    if len_r > 1 && (sig[4] == 0x00) && !(sig[5] & 0x80 > 0) {
        return DEREncoding::NullByteAtRValueStart;
    }

    // Check whether the S element is an integer.
    if sig[len_r + 4] != 0x02 {
        return DEREncoding::SElementNotAnInteger;
    }

    // Zero-length integers are not allowed for S.
    if len_s == 0 {
        return DEREncoding::SLengthIsZero;
    }

    // Negative numbers are not allowed for S.
    if sig[len_r + 6] & 0x80 > 0 {
        return DEREncoding::NegativeSValue;
    }

    // Null bytes at the start of R are not allowed, unless R would
    // otherwise be interpreted as a negative number.
    #[allow(clippy::nonminimal_bool)]
    if len_s > 1 && (sig[len_r + 6] == 0x00) && !(sig[len_r + 7] & 0x80 > 0) {
        return DEREncoding::NullByteAtSValueStart;
    }

    DEREncoding::Valid
}

// Contains information about a Bitcoin signature.
#[derive(PartialEq, Eq, Debug, Clone)]
pub struct SignatureInfo {
    /// The actual signature wrapped in a type enum.
    pub signature: SignatureType,
    /// Inidcates if a ECDSA signature is strictly DER encoded. A
    /// Schnorr signature will never be DER encoded always be [DEREncoding::NotApplicable].
    pub der_encoded: DEREncoding,
    /// SigHash flag of the signature.
    pub sig_hash: u8,
    /// length of the encoded signature.
    pub length: usize,
}

impl SignatureInfo {
    pub fn low_s(&self) -> bool {
        let compact: [u8; 64] = match self.signature {
            SignatureType::Ecdsa(s) => s.serialize_compact(),
            SignatureType::Schnorr(s) => *s.as_ref(),
        };

        let (_, s) = compact.split_at(32);
        let s: [u8; 32] = s
            .try_into()
            .expect("Splitting a 64 byte array in half should procude two 32 byte arrays.");

        s <= SECP256K1_HALF_CURVE_ORDER
    }

    pub fn low_r(&self) -> bool {
        let compact: [u8; 64] = match self.signature {
            SignatureType::Ecdsa(s) => s.serialize_compact(),
            SignatureType::Schnorr(s) => *s.as_ref(),
        };
        let (r, _) = compact.split_at(32);
        let r: [u8; 32] = r
            .try_into()
            .expect("Splitting a 64 byte array in half should procude two 32 byte arrays.");

        r < LOW_R_THRESHOLD
    }

    /// Returns Some(SignatureInfo) if the Instruction is a Bitcoin ECDSA Signature,
    /// otherwise None is returned.
    pub fn from_instruction_ecdsa(instruction: &script::Instruction) -> Option<SignatureInfo> {
        if instruction.is_ecdsa_signature(false) {
            match instruction {
                script::Instruction::PushBytes(bytes) => {
                    return SignatureInfo::from_u8_slice_ecdsa(bytes.as_bytes());
                }
                script::Instruction::Op(_) => return None,
            }
        }
        None
    }

    /// Returns Some(SignatureInfo) if the Instruction is a Bitcoin Schnorr Signature,
    /// otherwise None is returned.
    pub fn from_instruction_schnorr(instruction: &script::Instruction) -> Option<SignatureInfo> {
        if instruction.is_schnorr_signature() {
            match instruction {
                script::Instruction::PushBytes(bytes) => {
                    return SignatureInfo::from_u8_slice_schnorr(bytes.as_bytes());
                }
                script::Instruction::Op(_) => return None,
            }
        }
        None
    }

    /// Returns Some(SignatureInfo) if the Instruction is a Bitcoin ECDSA Signature,
    /// otherwise None is returned.
    pub fn from_u8_slice_ecdsa(bytes: &[u8]) -> Option<SignatureInfo> {
        if bytes.len() < ECDSA_SIG_MIN_LEN || bytes.len() > ECDSA_SIG_MAX_LAX_DER_LEN {
            return None;
        }

        let sighash_stripped = &bytes[..bytes.len() - 1];
        if let Ok(sig) = ecdsa::Signature::from_der(sighash_stripped) {
            if is_strict_der_encoded_ecdsa_sig(bytes) == DEREncoding::Valid {
                return Some(SignatureInfo {
                    signature: SignatureType::Ecdsa(sig),
                    sig_hash: *bytes.last().unwrap(),
                    length: bytes.len(),
                    der_encoded: DEREncoding::Valid,
                });
            }
        }

        if let Ok(sig) = ecdsa::Signature::from_der_lax(sighash_stripped) {
            return Some(SignatureInfo {
                signature: SignatureType::Ecdsa(sig),
                sig_hash: *bytes.last().unwrap(),
                length: bytes.len(),
                der_encoded: is_strict_der_encoded_ecdsa_sig(bytes),
            });
        }

        None
    }

    /// Returns Some(SignatureInfo) if the Instruction is a Bitcoin Schnorr Signature,
    /// otherwise None is returned.
    pub fn from_u8_slice_schnorr(bytes: &[u8]) -> Option<SignatureInfo> {
        if bytes.is_schnorr_signature() {
            let sighash: u8;
            let signature: schnorr::Signature = if bytes.len() == 64 {
                sighash = 0x01u8;
                match schnorr::Signature::from_slice(bytes) {
                    Ok(sig) => sig,
                    Err(_) => return None,
                }
            } else {
                sighash = *bytes.last().unwrap();
                match schnorr::Signature::from_slice(&bytes[..bytes.len() - 1]) {
                    Ok(sig) => sig,
                    Err(_) => return None,
                }
            };

            return Some(SignatureInfo {
                signature: SignatureType::Schnorr(signature),
                sig_hash: sighash,
                length: bytes.len(),
                der_encoded: DEREncoding::NotApplicable,
            });
        }
        None
    }

    /// Constructs a vector of SignatureInfo for all Signatures in the input. If
    /// the inputs script_sig and witness don't contain any signatures, an empty
    /// vector is returned.
    pub fn all_from(input: &bitcoin::TxIn) -> Result<Vec<SignatureInfo>, InputError> {
        Self::all_from_with_type(input, input.get_type()?)
    }

    pub fn all_from_with_type(
        input: &bitcoin::TxIn,
        input_type: InputType,
    ) -> Result<Vec<SignatureInfo>, InputError> {
        let mut signature_infos = vec![];

        match input_type {
            InputType::P2pk | InputType::P2pkLaxDer => {
                // a P2PK script_sig consists of a single push of a signature.
                // Depending on the length of the signature, that push can be a
                // PUSH_BYTES_XX or an OP_PUSHDATA1, so the script is parsed
                // instead of assuming a one byte push opcode.
                let instructions = match instructions_as_vec(&input.script_sig) {
                    Ok(ins) => ins,
                    Err(e) => return Err(InputError::SignatureInfo(e)),
                };
                signature_infos
                    .push(SignatureInfo::from_instruction_ecdsa(&instructions[0]).unwrap());
            }
            InputType::P2ms | InputType::P2msLaxDer => {
                // a P2MS script_sig contains up to three signatures after an
                // initial OP_FALSE.
                let instructions = match instructions_as_vec(&input.script_sig) {
                    Ok(ins) => ins,
                    Err(e) => return Err(InputError::SignatureInfo(e)),
                };
                for instruction in instructions[1..].iter() {
                    signature_infos
                        .push(SignatureInfo::from_instruction_ecdsa(instruction).unwrap());
                }
            }
            InputType::P2pkh | InputType::P2pkhLaxDer => {
                // P2PKH inputs have a signature as the first element of the
                // script_sig.
                let instructions = match instructions_as_vec(&input.script_sig) {
                    Ok(ins) => ins,
                    Err(e) => return Err(InputError::SignatureInfo(e)),
                };
                signature_infos
                    .push(SignatureInfo::from_instruction_ecdsa(&instructions[0]).unwrap());
            }
            InputType::P2shP2wpkh => {
                // P2SH wrapped P2WPKH inputs contain the signature as the
                // first element of the witness.
                signature_infos.push(
                    SignatureInfo::from_u8_slice_ecdsa(input.witness.nth(0).unwrap()).unwrap(),
                );
            }
            InputType::P2wpkh => {
                // P2WPKH inputs contain the signature as the first element of
                // the witness.
                signature_infos.push(
                    SignatureInfo::from_u8_slice_ecdsa(input.witness.nth(0).unwrap()).unwrap(),
                )
            }
            InputType::P2sh => {
                // P2SH inputs can contain zero or multiple signatures in
                // the script sig. It's very uncommon that signatures are placed
                // in the redeem script.
                let instructions = match instructions_as_vec(&input.script_sig) {
                    Ok(ins) => ins,
                    Err(e) => return Err(InputError::SignatureInfo(e)),
                };
                for instruction in instructions[..instructions.len() - 1].iter() {
                    if let Some(signature_info) = SignatureInfo::from_instruction_ecdsa(instruction)
                    {
                        signature_infos.push(signature_info);
                    }
                }
            }
            InputType::P2shP2wsh => {
                // P2SH wrapped P2WSH inputs can contain zero or multiple signatures in
                // the witness. It's very uncommon that signatures are placed
                // in the witness (redeem) script.
                for bytes in input.witness.iter().take(input.witness.len() - 1) {
                    if let Some(signature_info) = SignatureInfo::from_u8_slice_ecdsa(bytes) {
                        signature_infos.push(signature_info);
                    }
                }
            }
            InputType::P2wsh => {
                // P2WSH inputs can contain zero or multiple signatures in
                // the witness. It's very uncommon that signatures are placed
                // in the witness (redeem) script.
                for bytes in input.witness.iter().take(input.witness.len() - 1) {
                    if let Some(signature_info) = SignatureInfo::from_u8_slice_ecdsa(bytes) {
                        signature_infos.push(signature_info);
                    }
                }
            }
            InputType::P2trkp => {
                // P2TR key-path spends contain exactly one Schnorr signature in the
                // witness.
                signature_infos.push(
                    SignatureInfo::from_u8_slice_schnorr(input.witness.nth(0).unwrap()).unwrap(),
                )
            }
            InputType::P2trsp => {
                // P2TR script-path spends contain zero or multiple signatures in the witness.
                // There can't be any signatures in the annex, control block or script part.
                // https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki#script-validation-rules
                //
                // Drop the script + control block, plus the annex when present.
                let to_drop = if input.witness.taproot_annex().is_some() {
                    3
                } else {
                    2
                };
                // The input type is passed in by the caller and might not match the
                // witness, so the witness can be shorter than the items we drop.
                for bytes in input
                    .witness
                    .iter()
                    .take(input.witness.len().saturating_sub(to_drop))
                {
                    if let Some(signature_info) = SignatureInfo::from_u8_slice_schnorr(bytes) {
                        signature_infos.push(signature_info);
                    }
                }
            }
            // exhaustive so the compiler warns us if we forget to add an input
            // type here.
            InputType::P2a => (),
            InputType::Unknown => (),
            InputType::Coinbase => (),
            InputType::CoinbaseWitness => (),
        }

        Ok(signature_infos)
    }
}

pub trait Multisig {
    fn is_opcheckmultisig(&self) -> bool;
    fn get_opcheckmultisig_n_m(&self) -> Result<Option<(u8, u8)>, script::Error>;
}

impl Multisig for bitcoin::Script {
    /// Tests if the script is OP_CHECKMULTISIG conform.
    /// Expected: <OP_PUSHNUM_N>   M * <pubkey>   <OP_PUSHNUM_M> <OP_CHECKMULTISIG>
    fn is_opcheckmultisig(&self) -> bool {
        if let Ok(res_option) = self.get_opcheckmultisig_n_m() {
            if res_option.is_some() {
                return true;
            }
        }
        false
    }

    /// Returns a tuple of `(n, m)` (`n-of-m`) of the OP_CHECKMULTISIG script.
    /// If the script is not a OP_CHECKMULTISIG script `Ok(None)` is returned.
    /// n: number of signatures required
    /// m: number of possible public keys
    fn get_opcheckmultisig_n_m(&self) -> Result<Option<(u8, u8)>, script::Error> {
        let script_bytes = self.to_bytes();

        if script_bytes.is_empty() {
            return Ok(None);
        }

        if let Some(last_byte) = script_bytes.last() {
            if *(last_byte) != opcodes::OP_CHECKMULTISIG.to_u8() {
                return Ok(None);
            }
        }

        // <OP_PUSHNUM_N>   M * <pubkey>   <OP_PUSHNUM_M> <OP_CHECKMULTISIG>
        let instructions = instructions_as_vec(self)?;

        if instructions.len() < 4 {
            return Ok(None);
        }

        let n: u8; // number of signatures required
        let m: u8; // number of possible public keys

        if let script::Instruction::Op(op) = instructions[0] {
            if op.to_u8() >= opcodes::OP_PUSHNUM_1.to_u8()
                && op.to_u8() <= opcodes::OP_PUSHNUM_16.to_u8()
            {
                n = (op.to_u8() - opcodes::OP_PUSHNUM_1.to_u8()) + 1;
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }

        if let script::Instruction::Op(op) = instructions[instructions.len() - 2] {
            if op.to_u8() >= opcodes::OP_PUSHNUM_1.to_u8()
                && op.to_u8() <= opcodes::OP_PUSHNUM_16.to_u8()
            {
                m = (op.to_u8() - opcodes::OP_PUSHNUM_1.to_u8()) + 1;
            } else {
                return Ok(None);
            }
        } else {
            return Ok(None);
        }

        // check that there is space for exactly M public keys between
        // OP_PUSHNUM_N and OP_PUSHNUM_M.
        if instructions.len() - 2 - 1 != m as usize {
            return Ok(None);
        }

        // Normally, the instructions between OP_PUSHNUM_N and OP_PUSHNUM_M should be public keys.
        // However, these data pushes are sometimes used to store arbitraity data in P2MS output.
        // They are still multisig n-of-m's.
        if !instructions[1..instructions.len() - 2]
            .iter()
            .any(|inst| inst.push_bytes().is_some())
        {
            return Ok(None);
        }

        // If n is larger than m, the output is not considered a multisig here.
        // This happens, for example, in the the following testnet transaction:
        // 157c8495334e86b9422e656aa2c1a2fe977ed91fd27e2db71f6f64576f0456d9
        if n > m {
            return Ok(None);
        }

        Ok(Some((n, m)))
    }
}

pub enum PubkeyError {
    Script(script::Error),
}

#[derive(PartialEq, Eq, Debug, Clone)]
pub enum PubkeyType {
    ECDSA,
    Schnorr,
}

/// Information about a Pubkey
#[derive(PartialEq, Eq, Debug, Clone)]
pub struct PubKeyInfo {
    /// If the pubkey is compressed. Only ECDSA pubkey can be uncompressed.
    pub compressed: bool,
    pub pubkey_type: PubkeyType,
}

impl PubKeyInfo {
    pub fn from_instruction_ecdsa(instruction: &script::Instruction) -> Option<PubKeyInfo> {
        match instruction {
            script::Instruction::PushBytes(bytes) => {
                PubKeyInfo::from_u8_slice_ecdsa(bytes.as_bytes())
            }
            script::Instruction::Op(_) => None,
        }
    }

    pub fn from_u8_slice_ecdsa(bytes: &[u8]) -> Option<PubKeyInfo> {
        if bytes.is_ecdsa_pubkey() {
            return Some(PubKeyInfo {
                compressed: bytes.len() == bitcoin::key::constants::PUBLIC_KEY_SIZE,
                pubkey_type: PubkeyType::ECDSA,
            });
        }
        None
    }

    pub fn from_input(input: &bitcoin::TxIn) -> Result<Vec<PubKeyInfo>, InputError> {
        Self::from_input_with_type(input, input.get_type()?)
    }

    pub fn from_input_with_type(
        input: &bitcoin::TxIn,
        input_type: InputType,
    ) -> Result<Vec<PubKeyInfo>, InputError> {
        let mut pubkey_infos = vec![];

        match input_type {
            // a P2PK script_sig consists of a single signature. No public key.
            InputType::P2pk | InputType::P2pkLaxDer => (),
            // a P2MS script_sig contains up to three signatures after an
            // initial OP_FALSE. No public key.
            InputType::P2ms | InputType::P2msLaxDer => (),
            InputType::P2pkh | InputType::P2pkhLaxDer => {
                // P2PKH inputs have a signature as the first element and a public key as the second element of the script_sig.
                // If we can't parse the the script, we assume there are no pubkeys in there..
                if let Ok(instructions) = instructions_as_vec(&input.script_sig) {
                    pubkey_infos
                        .push(PubKeyInfo::from_instruction_ecdsa(&instructions[1]).unwrap());
                }
            }
            InputType::P2shP2wpkh => {
                // P2SH wrapped P2WPKH inputs contain the signature as the first and
                // the pubkey as the second element of the witness.
                pubkey_infos
                    .push(PubKeyInfo::from_u8_slice_ecdsa(input.witness.nth(1).unwrap()).unwrap());
            }
            InputType::P2wpkh => {
                // P2WPKH inputs contain the signature as the first and
                // the pubkey as the second element of the witness.
                pubkey_infos
                    .push(PubKeyInfo::from_u8_slice_ecdsa(input.witness.nth(1).unwrap()).unwrap())
            }
            InputType::P2sh | InputType::P2shP2wsh | InputType::P2wsh => {
                // Script-hash inputs usually contain public keys in the redeem script
                if let Some(redeem_script) = input.redeem_script_with_type(input_type).unwrap() {
                    // If we can't parse the the script, we assume there are no pubkeys in there..
                    if let Ok(instructions) = instructions_as_vec(&redeem_script) {
                        for instruction in instructions.iter() {
                            if let Some(pubkey_info) =
                                PubKeyInfo::from_instruction_ecdsa(instruction)
                            {
                                pubkey_infos.push(pubkey_info);
                            }
                        }
                    }
                }
            }
            // P2TR key-path spends do not contain a public key.
            InputType::P2trkp => (),
            // TODO: there could be multiple public keys in the script path spent
            // However, this is currently not implemented here.
            InputType::P2trsp => (),
            // exhaustive so the compiler warns us if we forget to add an input
            // type here.
            InputType::P2a => (),
            InputType::Unknown => (),
            InputType::Coinbase => (),
            InputType::CoinbaseWitness => (),
        }

        Ok(pubkey_infos)
    }

    pub fn from_output(output: &bitcoin::TxOut) -> Result<Vec<PubKeyInfo>, OutputError> {
        Self::from_output_with_type(output, output.get_type())
    }

    pub fn from_output_with_type(
        output: &bitcoin::TxOut,
        output_type: OutputType,
    ) -> Result<Vec<PubKeyInfo>, OutputError> {
        let mut pubkey_infos = vec![];

        match output_type {
            OutputType::P2pk => {
                let instructions = match instructions_as_vec(&output.script_pubkey) {
                    Ok(ins) => ins,
                    Err(e) => return Err(OutputError::PubkeyInfo(e)),
                };
                if let Some(pk_info) = PubKeyInfo::from_instruction_ecdsa(&instructions[0]) {
                    pubkey_infos.push(pk_info);
                }
            }
            OutputType::P2ms => {
                // There can be up to three ECDSA public keys in P2MS outputs
                let instructions = match instructions_as_vec(&output.script_pubkey) {
                    Ok(ins) => ins,
                    Err(e) => return Err(OutputError::PubkeyInfo(e)),
                };
                for instruction in instructions.iter() {
                    if let Some(pk_info) = PubKeyInfo::from_instruction_ecdsa(instruction) {
                        pubkey_infos.push(pk_info);
                    }
                }
            }
            OutputType::P2tr => {
                pubkey_infos.push(PubKeyInfo {
                    compressed: true,
                    pubkey_type: PubkeyType::Schnorr,
                });
            }
            OutputType::P2pkh
            | OutputType::P2wpkhV0
            | OutputType::P2wshV0
            | OutputType::P2sh
            | OutputType::P2a
            | OutputType::OpReturn(_)
            | OutputType::Unknown => (),
        }

        Ok(pubkey_infos)
    }
}

#[cfg(test)]
mod tests {
    use super::Multisig;
    use crate::script::{DEREncoding, PubkeyType, PublicKey};
    use crate::{input::InputInfo, output::OutputInfo, script::PubKeyInfo};
    use bitcoin::{ScriptBuf, Transaction};

    #[test]
    fn test_input_pubkey_info() {
        struct TestCase {
            rawtx: Vec<u8>,
            pkinfos_input: Vec<Vec<PubKeyInfo>>,
            pkinfos_output: Vec<Vec<PubKeyInfo>>,
        }

        let testcases = vec![
            TestCase{
                // mainnet f779186cfea652ef661c21a83c90ad680402ea12d440e18f86e3e5f55355c497
                // inputs: P2PKH, P2TR; outputs: P2PKH, P2TR
                // The P2PKH input has an ECDSA pubkey and the P2TR output has a
                // Schnorr pubkey
                rawtx: hex::decode("02000000000102ad4d1f661a4251621d23aa52abc9d21f3dabfac7de2d771a831a7263ebc47e14000000006a473044022066fa04395f3d595a45a7687ab4e0260035a4796f7f6f974046ca6628a275b54902206a5183122336252cc4aa63e54030d4f3f5eb12965889f8f9929cc36ca11bab0601210201973a41bb610e199a1fbb208398fbacc732c3658d132dbf9f3a394bedc9a7b5ffffffff028b130336c335a1049fde9115470610f00ec6e7199c8f1aa32dfcc7087faa730100000000ffffffff0222020000000000001976a914234f39022fa4372c0e41f484a8f80644094fc75088acd442030000000000225120aed85526197b4cc9913aa2715b52001131a83eadbdadd2d6bdd0d303362539bc000140d30ee1b9be7f27630c93056b13faa5745e73e9642d8e3d41fa3f37cd715901eef9a00d5df17752d80c3c2388e1a1246aa398c91f347f0517f219e66548aa2b8500000000").unwrap(),
                pkinfos_input: vec![vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], vec![]],
                pkinfos_output: vec![vec![], vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::Schnorr }]],
            },

            TestCase{
                // mainnet 581d30e2a73a2db683ac2f15d53590bd0cd72de52555c2722d9d6a78e9fea510
                // inputs: P2PKH; outputs: P2MS
                // The P2PKH input has one uncompressed pubkey and the P2MS
                // output has three uncompressed pubkeys.
                rawtx: hex::decode("01000000014563f26698c0ea3ebd85d4767457370d7e2ebbe922a7736dbf70e1d0f8a9aa9c000000008a473044022039294d5c8843a6776d4a2032cf03549f41c634ba5e65898c7816973919e485b902205af1f61f6d7d6a5f32cbe46676303c141fe499288b1be0d8f0c4e80d4c0ecb5701410454ffbc96ef3c26acffa431066915308865d990e044c507e0ab3d26af34a8ba5b4cb3028fe7c91926bb8be47d652dc70ab300e3022f8259db5f79306b601fc66effffffff0190c9190000000000c9524104d81fd577272bbe73308c93009eec5dc9fc319fc1ee2e7066e17220a5d47a18314578be2faea34b9f1f8ca078f8621acd4bc22897b03daa422b9bf56646b342a24104ec3afff0b2b66e8152e9018fe3be3fc92b30bf886b3487a525997d00fd9da2d012dce5d5275854adc3106572a5d1e12d4211b228429f5a7b2f7ba92eb0475bb14104b49b496684b02855bc32f5daefa2e2e406db4418f3b86bca5195600951c7d918cdbe5e6d3736ec2abf2dd7610995c3086976b2c0c7b4e459d10b34a316d5a5e753ae00000000").unwrap(),
                pkinfos_input: vec![vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }]],
                pkinfos_output: vec![vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }]],
            },

            TestCase{
                // mainnet 60a20bd93aa49ab4b28d514ec10b06e1829ce6818ec06cd3aabd013ebcdc4bb1
                // inputs: P2PKH, P2PKH, P2PKH; outputs: P2MS, P2PKH, P2PKH
                // The three P2PKH inputs have one uncompressed pubkey each and
                // the P2MS output has two uncompressed pubkeys while the P2PKH
                // outputs have none.
                rawtx: hex::decode("010000000337bd40a022eea1edd40a678cddabe200b131afd5797b232ac21861d8e97eb367020000008a4730440220e8343f8ac7e96582d92a450ce314668db4f7a0e2c94a97aa6df026f93ebee2290220866b5728d4247688d91b4a30144762bc8bfd7f385de7f7d326d665ff5e3e900301410461cbdcc5409fb4b4d42b51d33381354d80e550078cb532a34bfa2fcfdeb7d76519aecc62770f5b0e4ef8551946d8a540911abe3e7854a26f39f58b25c15342afffffffff96420befb14a9357181e5da089824a3e6ea5a95856ff74c06c7d5ea98d633cf9020000008a4730440220b7227a8f816f3810f97057102edf8be4434c1e00f48b4440976bcc478f1431030220af3cba150afdd44618de4369cdc65fea73e447d7b5fbe135d2f08f86d82aa85f01410461cbdcc5409fb4b4d42b51d33381354d80e550078cb532a34bfa2fcfdeb7d76519aecc62770f5b0e4ef8551946d8a540911abe3e7854a26f39f58b25c15342afffffffff96420befb14a9357181e5da089824a3e6ea5a95856ff74c06c7d5ea98d633cf9010000008a47304402207d689e1a61e06440eab18d961517a97c49219a91f2c59d9630e902fcb2f4ea8b0220dcd274349ca264d8bd2bee5135664a92899e94a319a349d6d6e3660d04b564ad0141047a4c5d104002ebc203bef5cab6f13ff57ab624bb5f9f1186beb64c83a396da0d912e11a18ea15a2c784a62fed2bbd8258c3413c18bf4c3f2ba28f3d5565e328bffffffff0340420f000000000087514104cc71eb30d653c0c3163990c47b976f3fb3f37cccdcbedb169a1dfef58bbfbfaff7d8a473e7e2e6d317b87bafe8bde97e3cf8f065dec022b51d11fcdd0d348ac4410461cbdcc5409fb4b4d42b51d33381354d80e550078cb532a34bfa2fcfdeb7d76519aecc62770f5b0e4ef8551946d8a540911abe3e7854a26f39f58b25c15342af52ae50cec402000000001976a914c812a297b8e0e778d7a22bb2cd6d23c3e789472b88ac20a10700000000001976a914641ad5051edd97029a003fe9efb29359fcee409d88ac00000000").unwrap(),
                pkinfos_input: vec![vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }], vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }], vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }]],
                pkinfos_output: vec![vec![PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }], vec![], vec![]],
            },

            TestCase{
                // mainnet f91d0a8a78462bc59398f2c5d7a84fcff491c26ba54c4833478b202796c8aafd
                // inputs: P2WPKH; outputs: P2WPKH, P2WPKH, OP_RETURN
                // The P2WPKH input has one compressed pubkey and the P2WPKH outputs
                // have none. OP_RETURN neither.
                rawtx: hex::decode("01000000000101ad2bb91208eef398def3ed3e784d9ee9b7befeb56a3053c3561849b88bc4cedf0000000000ffffffff037a3e0100000000001600148d7a0a3461e3891723e5fdf8129caa0075060cff7a3e0100000000001600148d7a0a3461e3891723e5fdf8129caa0075060cff0000000000000000256a2342697462616e6b20496e632e204a6170616e20737570706f727473205365675769742102483045022100a6e33a7aff720ba9f33a0a8346a16fdd022196862796d511d31978c40c9ad48b02206fb8f67bd699a8c952b3386a81d122c366d2d36cd08e2de21207e6aa6f96ce9501210283409659355b6d1cc3c32decd5d561abaac86c37a353b52895a5e6c196d6f44800000000").unwrap(),
                pkinfos_input: vec![vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }]],
                pkinfos_output: vec![vec![], vec![], vec![]],
            },

            TestCase{
                // mainnet b10c0000004da5a9d1d9b4ae32e09f0b3e62d21a5cce5428d4ad714fb444eb5d
                // inputs: all of them; outputs: all of them
                rawtx: hex::decode("0100000000010a9b9653ae4536f14723f5e7fdd730af3e41536a0c57807de8d67b1d2c96246ad40000000048473044022004f027ae0b19bb7a7aa8fcdf135f1da769d087342020359ef4099a9f0f0ba4ec02206a83a9b78df3fed89a3b6052e69963e1fb08d8f6d17d945e43b51b5214aa41e601f78c3201e36747271635683f16a2c9574cd79fac51f34af08e3a63fb293b0204ac479bcb000000006946304302204dc2939be89ab6626457fff40aec2cc4e6213e64bcb4d2c43bf6b49358ff638c021f33d2f8fdf6d54a2c82bb7cddc62becc2cbbaca6fd7f3ec927ea975f29ad8510221028b98707adfd6f468d56c1a6067a6f0c7fef43afbacad45384017f8be93a18d4087693201e36747271635683f16a2c9574cd79fac51f34af08e3a63fb293b0204ac479bcb010000008300453042021e4f6ff73d7b304a5cbf3bb7738abb5f81a4af6335962134ce27a1cc45fec702201b95e3acb7db93257b20651cdcb79af66bf0bb86a8ae5b4e0a5df4e3f86787e2033b303802153b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63021f34793e2878497561e7616291ebdda3024b681cdacc8b863b5b0804cd30c2a481685e2d01d6ca61cbfb1bab46294999b8f5650861d71bb701c8cc101807cb9a5933cbe14500000000fdaa0100443041021d1313459a48bd1d0628eec635495f793e970729684394f9b814d2b24012022050be6d9918444e283da0136884f8311ec465d0fed2f8d24b75a8485ebdc13aea013a303702153b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63021e78644ba72eab69fefb5fe50700671bfb91dda699f72ffbb325edc6a3c4ef8239303602153b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63021d2c2db104e70720c39af43b6ba3edd930c26e0818aa59ff9c886281d8ba834ced532103e0a220d36f6f7ed5f3f58c279d055707c454135baf18fd00d798fec3cb52dfbc2103cf689db9313b9f7fc0b984dd9cac750be76041b392919b06f6bf94813da34cd421027f8af2eb6e904deddaa60d5af393d430575eb35e4dfd942a8a5882734b078906410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a34104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84c55ae10000000e36747271635683f16a2c9574cd79fac51f34af08e3a63fb293b0204ac479bcb02000000171600149b27f072e4b972927c445d1946162a550b0914d88d000000e36747271635683f16a2c9574cd79fac51f34af08e3a63fb293b0204ac479bcb0300000023220020a18160de7291554f349c7d5cbee4ab97fb542e94cf302ce8d7e9747e4188ca75efbeaddee36747271635683f16a2c9574cd79fac51f34af08e3a63fb293b0204ac479bcb0400000000406f400101d08b572974320b3d3650d672b1e53776ee38c72df9812bb2b18f8a92b37d630000000000d9b4bef9412c98a33b0d9ae72b87c117287b5722ffeb89d1ac5baeeb625012df02db2000000000000055010000b4061297f91ef316f4ed912e45f6d48f97d317d02d8d1c4bb131c4f9ec41577900000000005601000009400200000000000023210261542eb020b36c1da48e2e607b90a8c1f2ccdbd06eaf5fb4bb0d7cc34293d32aac22020000000000001976a9140240539af6c68431e4ce9cc5ef464f12c1741b3c88ac4602000000000000255121028b45a50f795be0413680036665d17a3eca099648ea80637bc3a70a7d2b52ae2851ae1c0200000000000017a91449ed2c96e33b6134408af8484508bcc3248c8dbd872601000000000000160014c8e51cf6891c0a2101aecea8cd5ce9bbbfaf7bba4a01000000000000220020c485bbb80c4be276e77eac3a983a391cc8b1a1b5f160995a36c3dff18296385a4a01000000000000225120a7a42b268957a06c9de4d7260f1df392ce4d6e7b743f5adc27415ce2afceb3b9f0000000000000000451024e730000000000000000356a224e6f7420796f757220696e707574732c206e6f7420796f7572206f7574707574732e005152535455565758595a5b5c5d5e5f600000000002433040021c23902a01d4c5cff2c33c8bdb778a5aadea78a9a0d6d4db60aaa0fba1022069237d9dbf2db8cff9c260ba71250493682d01a746f4a45c5c7ea386e56d2bc902210240187acd3e2fd3d8e1acffefa85907b6550730c24f78dfd3301c829fc4daf3cc0342303f021c65aee6696e80be6e14545cfd64b44f17b0514c150eefdb090c0f0bd9021f3fef4aa95c252a225622aba99e4d5af5a6fe40d177acd593e64cf2f8557ccc032103b55c6f0749e0f3e2caeca05f68e3699f1b3c62a550730f704985a6a9aae437a18576a914db865fd920959506111079995f1e4017b489bfe38763ac6721024d560f7f5d28aae5e1a8aa2b7ba615d7fc48e4ea27e5d27336e6a8f5fa0f5c8c7c820120876475527c2103443e8834fa7d79d7b5e95e0e9d0847f6b03ac3ea977979858b4104947fca87ca52ae67a91446c3747322b220fdb925c9802f0e949c1feab99988ac68680241303e021c11f60486afd0f5d6573603fb2076ef2f676455b92ada257d2f25558a021e317719c946f951d49bf4df4285a618629cd9e554fcbf787c319a0c4dd2260121032467f24cc31664f0cf34ff8d5cbb590888ddc1dcfec724a32ae3dd5338b8508e0340303d021c32f9454db85cb1a4ca63a9883d4347c5e13f3654e884ae44e9efa3c8021d62f07fe452c06b084bc3e09afd3aac4039136549a465533bc1ca6696790201014c632102fd6db4de50399b2aa086edb23f8e140bbc823d6651e024a0eb871288068789cd67012ab27521034134a2bb35c3f83dab2489d96160741888b8b5589bb694dea6e7bc24486e9c6f68ac0140d822f203827852998cad370232e8c57294540a5da51107fa26cf466bdd2b8b0b3d161999cc80aed8de7386a2bd5d5313aea159a231cc26fa53aaa702b7fa21ed0940fe6eb715dceffefc067fdc787d250a9a9116682d216f6356ea38fc1f112bd74995faa90315e81981d2c2260b7eaca3c41a16b280362980f0d8faf4c05ebb82c541e34ad0ad33885a473831f8ba8d9339123cb19d0e642e156d8e0d6e2ab2691aedb30e55a35637a806927225e1aa72223d41e59f92c6579b819e7d331a7ada9d2e01412a4861fb4cb951c791bf6c93859ef65abccd90034f91b9b77abb918e13b6fce75d5fa3e2d2f6eeeae105315178c2cb9db2ef238fe89b282f691c06db43bc71ca0241fc97bb2be673c3bf388aaf58178ef14d354caf83c92aca8ef1831d619b8511e928f4f5fdea3962067b11e7cecfe094cd0f66a4ea9af9ec836d70d18f2b37df028141a5781a0adaa80ab7f7f164172dd1a1cb127e523daa0d6949aba074a15c589f12dfb8183182afec9230cb7947b7422a4abc1bb78173550d66274ea19f6c9dd92c820000f0205f4237bd7dae576b34abc8a9c6fa4f0e4787c04234ca963e9e96c8f9b67b56d1ac205f4237bd7f93c69403a30c6b641f27ccf5201090152fcf1596474221307831c3ba205ac8ff25ce63564963d1148b84627f614af1f3c77d7caa23adc61264fa5e4996ba20b210c83e6f5b3f866837112d023d9ae8da2a6412168d54968ab87860ab970690ba20d3ee3b7a8b8149122b3c886330b3241538ba4b935c4040f4a73ddab917241bc5ba20cdfabb9d0e5c8f09a83f19e36e100d8f5e882f1b60aa60dacd9e6d072c117bc0ba20aab038c238e95fb54cdd0a6705dc1b1f8d135a9e9b20ab9c7ff96eef0e9bf545ba559cfdc102c0b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f5534a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33bf4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e166f7cf9580f1c2dfb3c4d5d043cdbb128c640e3f20161245aa7372e9666168516a1075db55d416d3ca199f55b6084e2115b9345e16c5cf302fc80e9d5fbf5d48dd5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599e3bf3d07d4b0375638d5f1db5255fe07ba2c4cb067cd81b84ee974b6585fb46829a3efd3ef04f9153d47a990bd7b048a4b2d213daaa5fb8ed670fb85f13bdbcf54e48e5f5c656b26c3bca14a8c95aa583d07ebe84dde3b7dd4a78f4e4186e713d29c9c0e8e4d2a9790922af73f0b8d51f0bd4bb19940d9cf910ead8fbe85bc9bbb41a757f405890fb0f5856228e23b715702d714d59bf2b1feb70d8b2b4e3e089fdbcf0ef9d8d00f66e47917f67cc5d78aec1ac786e2abb8d2facb4e4790aad6cc455ae816e6cdafdb58d54e35d4f46d860047458eacf1c7405dc634631c570d8d31992805518fd62daa3bdd2a5c4fd2cd3054c9b3dca1d78055e9528cff6adc8f907925d2ebe48765103e6845c06f1f2bb77c6adc1cc002865865eb5cfd5c1cb10c007c60e14f9d087e0291d4d0c7869697c6681d979c6639dbd960792b4d4133e794d097969002ee05d336686fc03c9e15a597c1b9827669460fac9879903637777defed8717c581b4c0509329550e344bdc14ac38f71fc050096887e535c8fd456524104a6674693c29946543f8a0befccce5a352bda55ec8559fc630f5f37393096d97bfee8660f4100ffd61874d62f9a65de9fb6acf740c4c386990ef7373be398c4bdc43709db7398106609eea2a7841aaf3a4fa2000dc18184faa2a7eb5a2af5845a8d3796308ff9840e567b14cf6bb158ff26c999e6f9a1f5448f9aa29ab5f49").unwrap(),
                pkinfos_input: vec![
                    vec![], // P2PK
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2PKH
                    vec![], // P2MS
                    vec![   // 3-of-5 P2SH
                        PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA },PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: false, pubkey_type: PubkeyType::ECDSA }],
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2SH
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2WPKH
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2WPKH
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }, PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2WSH
                    vec![], // P2TR key-path
                    vec![]  // P2TR script-path TODO: this tx pushes pubkey-like data, but that's not implemented here...
                ],
                pkinfos_output: vec![
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2PK
                    vec![], // P2PKH
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2MS
                    vec![], // P2SH
                    vec![], // P2WPKH
                    vec![], // P2WSH
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::Schnorr }], // P2TR
                    vec![], // Unknown!
                    vec![], // OP_RETURN
                ],
            },

            TestCase{
                // signet 9becb93a15ab4b47eaca85c852d4309f82a28677a0a557df3c0fa6b82ef9293d
                // inputs: P2WPKH; outputs: 1-of-3 P2MS (2x uncompressed, not-on-curve 'pubkeys' and a compressed pk), P2PKH
                rawtx: hex::decode("01000000000101cd49818bb48793b0f5a2445517f64665805dd934d5bb5fe3f2443db18c3f63450000000000ffffffff02a00f000000000000a95141044a6572656d6961682032390d0a0d0a313120466f722049206b6e6f77207468652074686f756768747320746861742049207468696e6b20746f7761726420796f4104752c20736169746820746865204c6f72642c2074686f7567687473206f662070656163652c20616e64206e6f74206f66206576696c2c20746f206769766520792103c0e0bf0bbcdc53be9542359aeb1dde7c6289743b7b3460c12e2d57a478c6e48953aef7300f00000000001976a9148c51ed42f050b1bde974fb6649e25b782d168f4088ac0247304402206b41bae6dcec9129276d3df71e7d1f1f41097b338111a8932e034ca8747fdfaa0220447ab24f6d8f66fc0cc5a8a8c61928b63469bb28d6f51b7fc55f987509c57460012103c0e0bf0bbcdc53be9542359aeb1dde7c6289743b7b3460c12e2d57a478c6e48900000000").unwrap(),
                pkinfos_input: vec![
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2WPKH
                ],
                pkinfos_output: vec![
                    vec![PubKeyInfo { compressed: true, pubkey_type: PubkeyType::ECDSA }], // P2MS (the two uncompressed pubkeys aren't on the curve..)
                    vec![], // P2PKH
                ],
            },

        ];

        for testcase in testcases {
            let tx: Transaction = bitcoin::consensus::deserialize(&testcase.rawtx).unwrap();
            assert_eq!(testcase.pkinfos_input.len(), tx.input.len());
            for (input, expected) in tx.input.iter().zip(testcase.pkinfos_input) {
                let input_info = InputInfo::new(input).unwrap();
                println!("--  info: {:?}\n\n", input_info);
                assert_eq!(input_info.pubkey_stats, expected);
            }
            assert_eq!(testcase.pkinfos_output.len(), tx.output.len());
            for (output, expected) in tx.output.iter().zip(testcase.pkinfos_output) {
                let output_info = OutputInfo::new(output).unwrap();
                println!("--  info: {:?}\n\n", output_info);
                assert_eq!(output_info.pubkey_stats, expected);
            }
        }
    }

    #[test]
    fn test_is_ecdsa_pubkey() {
        struct Testcase {
            raw: Vec<u8>,
            expected: bool,
        }

        let testcases = vec![
            Testcase { // not on curve (PK in P2MS output of signet 9becb93a15ab4b47eaca85c852d4309f82a28677a0a557df3c0fa6b82ef9293d)
                raw: hex::decode("044a6572656d6961682032390d0a0d0a313120466f722049206b6e6f77207468652074686f756768747320746861742049207468696e6b20746f7761726420796f").unwrap(),
                expected: false,
            },
            Testcase { // not on curve (PK in P2MS output of signet 9becb93a15ab4b47eaca85c852d4309f82a28677a0a557df3c0fa6b82ef9293d)
                raw: hex::decode("04752c20736169746820746865204c6f72642c2074686f7567687473206f662070656163652c20616e64206e6f74206f66206576696c2c20746f20676976652079").unwrap(),
                expected: false,
            },
            Testcase { // (PK in P2MS output of signet 9becb93a15ab4b47eaca85c852d4309f82a28677a0a557df3c0fa6b82ef9293d)
                raw: hex::decode("03c0e0bf0bbcdc53be9542359aeb1dde7c6289743b7b3460c12e2d57a478c6e489").unwrap(),
                expected: true,
            },
            Testcase { // Hal Finney's pubkey from f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
                raw: hex::decode("04ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84c").unwrap(),
                expected: true,
            },
            Testcase { // Satoshis pubkey from f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
                raw: hex::decode("0411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3").unwrap(),
                expected: true,
            },
        ];

        for testcase in testcases {
            assert_eq!(testcase.raw.is_pubkey(), testcase.expected);
        }
    }

    #[test]
    fn multisig_opcheckmultisig_2of2() {
        // from mainnet f72d52eaae494da7c438a8456a9b20d2791fdf2b1c818825458f8f707d7b8011 input 0
        let redeem_script_ms_2of2 = ScriptBuf::from_hex("522103a2ea7e0b94c48fd799bf123c1f19b50fb6d15da310db8223fd7a6afd8b03e6932102eba627e6ea5bb7e0f4c981596872d0a97d800fb836b5b3a585c3f2b99c77a0e552ae").unwrap();
        assert_eq!(
            redeem_script_ms_2of2.get_opcheckmultisig_n_m(),
            Ok(Some((2, 2)))
        )
    }

    #[test]
    fn multisig_opcheckmultisig_1of3() {
        // from mainnet d5a02fd4d7e3cf5ca02d2a4c02c8124ba00907eb85801dddfe984428714e3946 output 0
        let p2ms_output_1of3 = ScriptBuf::from_hex("512102d7f69a1fc373a72468ae84634d9949fdeab4d1c903c6f23a3465f79c889342a421028836687b0c942c94801ce11b2601cbb1e900e6544ef28369e69977195794d47b2102dc6546ba58b9bc26365357a428516d48c9bbc230dd6fc72912654aaad460ef1953ae").unwrap();
        assert_eq!(p2ms_output_1of3.get_opcheckmultisig_n_m(), Ok(Some((1, 3))))
    }

    #[test]
    fn multisig_opcheckmultisig_1of3_2() {
        // from mainnet 6e45ba2e4f71497291170c40e7161fb47675ff0a7d6c67c1fda485832ed7c923 output 1
        let p2ms_output_1of3 = ScriptBuf::from_hex("5121027f86d68a007dc5c214c67f964350136c69fa5c783f70b9e7e13935b3f4a1c60e21032e6d71977d2685a41eecdfc260c2463903bef6cc83eaaa77555d90ea7ba09e7a2103030303030303030303030303030303030303030303030303030303030303030353ae").unwrap();
        assert_eq!(p2ms_output_1of3.get_opcheckmultisig_n_m(), Ok(Some((1, 3))))
    }

    #[test]
    fn multisig_opcheckmultisig_4of5() {
        // from mainnet 391f812dcce57d1b60669dfdc538d34fe25eec27134122d1fec8cd3208cb3ad4 input 0
        let redeem_script_ms_2of2 = ScriptBuf::from_hex("542102916d4144e950066e729b6142e6b0e24edeed8203303113c71bdf0fc8e1daad1e210236a7c19695857bacd26921ba932a287bfdc622498296166cd6ff5488525abf782103db287a99a4d208dd912e366494b1828c0046fd76cb2277f4a3abf4b43d9d6f6921034597594080142f4492f5f39a01c2ee203e1d9efedfebbccf77d0d5c6f54b92202102003af4953da0b10f848ce81c9564ff7cbe289fc9beda4e70d66176c12ec622e255ae").unwrap();
        assert_eq!(
            redeem_script_ms_2of2.get_opcheckmultisig_n_m(),
            Ok(Some((4, 5)))
        )
    }

    #[test]
    fn multisig_opcheckmultisig_non_multiscript_sig() {
        let redeem_script_non_multisig = ScriptBuf::from_hex("6382012088a820697ce4e1d91cdc96d53d1bc591367bd48855a076301972842aa5ffcb8fcb8b618876a9142c3a8a495c16839d5d975c1ca0ee504af825b52188ac6704c9191960b17576a9145a59f40f4ecb1f86efb13752b600ea3b8d4c633988ac68").unwrap();
        assert_eq!(
            redeem_script_non_multisig.get_opcheckmultisig_n_m(),
            Ok(None)
        )
    }

    #[test]
    fn multisig_opcheckmultisig_broken_2of3() {
        // A 2-of-2 script modified to have n = 2 and m = 3, but only 2 PubKeys
        let redeem_script_non_multisig = ScriptBuf::from_hex("522103a2ea7e0b94c48fd799bf123c1f19b50fb6d15da310db8223fd7a6afd8b03e6932102eba627e6ea5bb7e0f4c981596872d0a97d800fb836b5b3a585c3f2b99c77a0e553ae").unwrap();
        assert_eq!(
            redeem_script_non_multisig.get_opcheckmultisig_n_m(),
            Ok(None)
        )
    }

    #[test]
    fn multisig_opcheckmultisig_broken_2of1() {
        // A 2-of-1 script e.g. found twice in the testnet transaction 157c8495334e86b9422e656aa2c1a2fe977ed91fd27e2db71f6f64576f0456d9
        let redeem_script_non_multisig = ScriptBuf::from_hex(
            "5221021f5e6d618cf1beb74c79f42b0aae796094b3112bbe003209a2c1f757f1215bfd51ae",
        )
        .unwrap();
        assert_eq!(
            redeem_script_non_multisig.get_opcheckmultisig_n_m(),
            Ok(None)
        )
    }

    #[test]
    fn multisig_opcheckmultisig_invalid_script() {
        let redeem_script_non_multisig = ScriptBuf::from_hex("b10cabcdae").unwrap();
        assert!(redeem_script_non_multisig
            .get_opcheckmultisig_n_m()
            .is_err())
    }

    pub struct SignatureInfoTestcase {
        pub sig: String,
        pub length: usize,
        pub sighash: u8,
        pub low_r: bool,
        pub low_s: bool,
        pub der_encoded: DEREncoding,
    }

    #[test]
    fn schnorr_signature_info_test() {
        use super::Signature;
        use super::SignatureInfo;

        let testcases = [
            // #0 from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
            SignatureInfoTestcase {
                sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0".to_string(),
                length: 64,
                sighash: 0x01,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::NotApplicable,
            },
            // #0 from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv with explicit sighash flag
            SignatureInfoTestcase {
                sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C001".to_string(),
                length: 65,
                sighash: 0x01,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::NotApplicable,
            },
            // #0 from https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv with non-default sighash flag
            SignatureInfoTestcase {
                sig: "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C002".to_string(),
                length: 65,
                sighash: 0x02,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::NotApplicable,
            },
            // just above r-threshold (not-low r) & half curve order (-> low s)
            SignatureInfoTestcase {
                sig: "80000000AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA67fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0".to_string(),
                length: 64,
                sighash: 0x01,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::NotApplicable,
            },
            // just below r-threshold (low r) & half curve order + 1(-> not-low s)
            SignatureInfoTestcase {
                sig: "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1".to_string(),
                length: 64,
                sighash: 0x01,
                low_s: false,
                low_r: true,
                der_encoded: DEREncoding::NotApplicable,
            },
        ];

        for testcase in testcases.iter() {
            let s = ScriptBuf::from_hex(&testcase.sig).unwrap().into_bytes();
            assert!(s.is_schnorr_signature());
            assert!(!s.is_ecdsa_signature(false));
            let si = SignatureInfo::from_u8_slice_schnorr(&s).unwrap();

            println!("test signature: {}", testcase.sig);
            assert_eq!(si.der_encoded, DEREncoding::NotApplicable);
            assert_eq!(si.length, testcase.length, "");
            assert_eq!(si.sig_hash, testcase.sighash, "sighash flag");
            assert_eq!(si.low_s(), testcase.low_s, "low s?");
            assert_eq!(si.low_r(), testcase.low_r, "low r?");
        }
    }

    #[test]
    fn ecdsa_signature_info_test() {
        use super::Signature;
        use super::SignatureInfo;

        let testcases = [
            // BIP 66 example 1 (DER encoded)
            SignatureInfoTestcase {
                sig: "30440220d7a0417c3f6d1a15094d1cf2a3378ca0503eb8a57630953a9e2987e21ddd0a6502207a6266d686c99090920249991d3d42065b6d43eb70187b219c0db82e4f94d1a201".to_string(),
                length: 71,
                sighash: 0x01,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::NegativeRValue,
            },
            SignatureInfoTestcase {
                sig: "30440220cad9530d55219cf16ed352385961288fb50f162f791dce23aafef91ede284fe60220a890a5608f42a2ece4c9e6d078f94ba7f93ff9f978ae4373abe97f1bd6c6af3201".to_string(),
                length: 71,
                sighash: 0x01,
                low_s: false,
                low_r: false,
                der_encoded: DEREncoding::NegativeRValue,
            },
            // Input 0 of 39baeb3b2579dac22cec858be3a4d70d8d229206127b43fa4133ed63fb7b1b40
            SignatureInfoTestcase {
                sig: "304502200064ddabf1af28c21103cf61cf19dbef814aff2eba0440c5e5e20a605d16d780022100f45c4bc6a4ab317dc3a600129fc6a87a0df6329dbc71c5fcca9effdb30f1857901".to_string(),
                length: 72,
                sighash: 0x01,
                low_s: false,
                low_r: true,
                der_encoded: DEREncoding::NullByteAtRValueStart,
            },
            // Input 0 of f4597ab5b6d45ba3a04486f3edf1a27f9f2cc3ab23300eb16d6b7067b8cf47dd
            SignatureInfoTestcase {
                sig: "3046022100eb232172f28bc933f8bd0b5c40c83f98d01792ed45c4832a887d4e95bff3322a022100f4d7ee1d3b8f71995f197ffcdd4e5b2327a735c5edca12724502051f33cb18c081".to_string(),
                length: 73,
                sighash: 0x81,
                low_s: false,
                low_r: false,
                der_encoded: DEREncoding::Valid,
            },
            // Input 0 of fb0a1d8d34fa5537e461ac384bac761125e1bfa7fec286fa72511240fa66864d
            SignatureInfoTestcase {
                sig: "3048022200002b83d59c1d23c08efd82ee0662fec23309c3adbcbd1f0b8695378db4b14e736602220000334a96676e58b1bb01784cb7c556dd8ce1c220171904da22e18fe1e7d1510db501".to_string(),
                length: 75,
                sighash: 0x01,
                low_s: true,
                low_r: true,
                der_encoded: DEREncoding::SigTooLong,
            },
            // Input 0 of 23befff6eea3dded0e34574af65c266c9398e7d7d9d07022bf1cd526c5cdbc94
            SignatureInfoTestcase {
                sig: "304502210099d6f5897eec6f2c4aeb3ccb43dc19f45f4a43372fd68a9e835bec463159e6620220365d554d87d656907af6a9c98768900c7e8cfbd3352d108c48d383cd6b08f6a02a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a01".to_string(),
                length: 123,
                sighash: 0x01,
                low_s: true,
                low_r: false,
                der_encoded: DEREncoding::SigTooLong,
            },
            // Input 0 of bf4bc335d1a76dd47aaa8fe21b22c18ba22018c7ca8f27b21f943e9004ffa335
            SignatureInfoTestcase {
                sig: "3044022036f7dd9863dc3a42447a28533009530a5090b24f4d71f64248def0c3bd2ba0a40220a17d437e715e5e4eb4703b5477df94b88e5eb3d7fb1704f7a035eba6b25e617501".to_string(),
                length: 71,
                sighash: 0x01,
                low_s: false,
                low_r: true,
                der_encoded: DEREncoding::NegativeSValue,
            },
        ];

        for testcase in testcases.iter() {
            println!("Testcase: {}", testcase.sig);
            let s = ScriptBuf::from_hex(&testcase.sig).unwrap().into_bytes();
            let si = SignatureInfo::from_u8_slice_ecdsa(&s).unwrap();

            assert_eq!(si.der_encoded, testcase.der_encoded, "der encoded?");
            assert_eq!(si.length, testcase.length, "length");
            assert_eq!(si.sig_hash, testcase.sighash, "sighash flag");
            assert_eq!(si.low_s(), testcase.low_s, "low s?");
            assert_eq!(si.low_r(), testcase.low_r, "low r?");

            assert!(s.is_ecdsa_signature(testcase.der_encoded == DEREncoding::Valid));
            assert!(!s.is_schnorr_signature());
        }
    }

    /// Regression test: P2TR script-path spends with an annex must skip the
    /// annex *and* the script when collecting signatures. Slicing
    /// `witness[..len-2]` unconditionally would include the script item,
    /// which can be miscounted as a Schnorr signature when its serialised
    /// length happens to be 64 or 65 bytes.
    #[test]
    fn signature_info_all_from_p2trsp_with_annex() {
        use crate::input::InputTypeDetection;
        use bitcoin::{OutPoint, Sequence, TxIn, Witness};

        // Witness layout: [ sig, script (64 bytes), control_block, annex ]
        let sig = vec![0u8; 64];
        let script = vec![0u8; 64];
        let mut control_block = vec![0xc0u8];
        control_block.extend_from_slice(&[0u8; 32]);
        let annex = vec![0x50u8, 0x00u8];

        let witness = Witness::from_slice(&[
            sig.as_slice(),
            script.as_slice(),
            control_block.as_slice(),
            annex.as_slice(),
        ]);

        let txin = TxIn {
            previous_output: OutPoint::new(
                bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([1u8; 32])),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        };

        assert_eq!(txin.get_type().unwrap(), crate::input::InputType::P2trsp);
        let sigs = super::SignatureInfo::all_from(&txin).unwrap();
        assert_eq!(
            sigs.len(),
            1,
            "annex must be excluded; only the actual signature should be counted"
        );
    }

    /// Regression test: `all_from_with_type()` trusts the input type passed by
    /// the caller. A caller can pass `P2trsp` for a witness that `is_p2trsp()`
    /// rejects, for example a two item witness holding only a control block and
    /// an annex. Dropping three items from a two item witness must not underflow.
    #[test]
    fn signature_info_all_from_with_type_p2trsp_short_witness_with_annex() {
        use crate::input::{InputType, InputTypeDetection};
        use bitcoin::{OutPoint, Sequence, TxIn, Witness};

        // Witness layout: [ control_block, annex ]
        let mut control_block = vec![0xc0u8];
        control_block.extend_from_slice(&[0u8; 32]);
        let annex = vec![0x50u8, 0x00u8];

        let witness = Witness::from_slice(&[control_block.as_slice(), annex.as_slice()]);

        let txin = TxIn {
            previous_output: OutPoint::new(
                bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([1u8; 32])),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        };

        // The classifier does not treat this witness as a P2TR script-path spend.
        assert!(!txin.is_p2trsp());

        let sigs = super::SignatureInfo::all_from_with_type(&txin, InputType::P2trsp).unwrap();
        assert!(sigs.is_empty());
    }

    /// A 73 byte, strictly DER encoded signature taken from input 0 of
    /// mainnet f4597ab5b6d45ba3a04486f3edf1a27f9f2cc3ab23300eb16d6b7067b8cf47dd.
    ///
    /// Layout: 0x30 0x46 | 0x02 0x21 <33 byte R> | 0x02 0x21 <33 byte S> | 0x81
    const STRICT_DER_SIG: &str = "3046022100eb232172f28bc933f8bd0b5c40c83f98d01792ed45c4832a887d4e95bff3322a022100f4d7ee1d3b8f71995f197ffcdd4e5b2327a735c5edca12724502051f33cb18c081";

    #[test]
    fn der_encoding_long_r_length_descriptor_does_not_overflow() {
        use super::is_strict_der_encoded_ecdsa_sig;

        // The R length descriptor (0xFF) is much larger than the signature
        // itself. Computing `5 + len_r` in a u8 overflows here.
        let sig: [u8; 9] = [0x30, 0x06, 0x02, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x01];

        assert_eq!(
            is_strict_der_encoded_ecdsa_sig(&sig),
            DEREncoding::NoSValueLengthDescriptor
        );
    }

    #[test]
    fn der_encoding_summed_element_lengths_do_not_overflow() {
        use super::is_strict_der_encoded_ecdsa_sig;

        // len_r (0x20) + len_s (0xF0) + 7 = 279, which overflows a u8.
        let mut sig: Vec<u8> = vec![0x30, 0x46, 0x02, 0x20];
        sig.extend_from_slice(&[0x11u8; 32]); // the R value
        sig.push(0x02); // the S element marker
        sig.push(0xF0); // the (bogus) S length descriptor
        sig.extend_from_slice(&[0x22u8; 35]); // filler

        assert_eq!(sig.len(), 73);
        // the earlier checks need to pass before we reach the summing
        assert_eq!(usize::from(sig[1]), sig.len() - 3);
        assert!(5 + usize::from(sig[3]) < sig.len());

        assert_eq!(
            is_strict_der_encoded_ecdsa_sig(&sig),
            DEREncoding::DescribedLengthMismatch
        );
    }

    #[test]
    fn der_encoding_table_test() {
        use super::is_strict_der_encoded_ecdsa_sig;

        let valid = ScriptBuf::from_hex(STRICT_DER_SIG).unwrap().into_bytes();
        assert_eq!(valid.len(), 73);

        // Returns the known-good signature with single bytes replaced.
        let patched = |patches: &[(usize, u8)]| -> Vec<u8> {
            let mut sig = valid.clone();
            for (index, byte) in patches {
                sig[*index] = *byte;
            }
            sig
        };

        let mut too_long = valid.clone();
        too_long.push(0x01);

        let testcases: Vec<(&str, Vec<u8>, DEREncoding)> = vec![
            ("untouched", valid.clone(), DEREncoding::Valid),
            ("truncated", valid[..8].to_vec(), DEREncoding::SigTooShort),
            ("one byte too long", too_long, DEREncoding::SigTooLong),
            (
                "compound marker replaced",
                patched(&[(0, 0x31)]),
                DEREncoding::NoCompoundMarker,
            ),
            (
                "compound length too small",
                patched(&[(1, 0x45)]),
                DEREncoding::InvalidCompoundLengthDescriptor,
            ),
            (
                "R length covers the whole signature",
                patched(&[(3, 0x44)]),
                DEREncoding::NoSValueLengthDescriptor,
            ),
            (
                "R length one byte too large",
                patched(&[(3, 0x22)]),
                DEREncoding::DescribedLengthMismatch,
            ),
            (
                "R element marker replaced",
                patched(&[(2, 0x03)]),
                DEREncoding::RElementNotAnInteger,
            ),
            (
                "zero length R",
                patched(&[(3, 0x00), (5, 0x42)]),
                DEREncoding::RLengthIsZero,
            ),
            (
                "R with the highest bit set",
                patched(&[(4, 0xFF)]),
                DEREncoding::NegativeRValue,
            ),
            (
                "R with a superfluous null byte",
                patched(&[(5, 0x01)]),
                DEREncoding::NullByteAtRValueStart,
            ),
            (
                "S element marker replaced",
                patched(&[(37, 0x03)]),
                DEREncoding::SElementNotAnInteger,
            ),
            (
                "zero length S",
                patched(&[(3, 0x42), (70, 0x02), (71, 0x00)]),
                DEREncoding::SLengthIsZero,
            ),
            (
                "S with the highest bit set",
                patched(&[(39, 0x80)]),
                DEREncoding::NegativeSValue,
            ),
            (
                "S with a superfluous null byte",
                patched(&[(40, 0x01)]),
                DEREncoding::NullByteAtSValueStart,
            ),
        ];

        for (name, sig, expected) in testcases.iter() {
            assert_eq!(
                is_strict_der_encoded_ecdsa_sig(sig),
                *expected,
                "testcase: {}",
                name
            );
        }
    }

    #[test]
    fn p2pk_lax_der_signature_pushed_with_pushdata1() {
        use super::{SignatureInfo, SignatureType};
        use crate::input::{InputType, InputTypeDetection};
        use bitcoin::script::PushBytesBuf;
        use std::convert::TryFrom;

        // Borrow the r and s values from a known-good signature so that the
        // signature we build below is actually parsable.
        let strict = ScriptBuf::from_hex(STRICT_DER_SIG).unwrap().into_bytes();
        let compact = match SignatureInfo::from_u8_slice_ecdsa(&strict)
            .unwrap()
            .signature
        {
            SignatureType::Ecdsa(sig) => sig.serialize_compact(),
            SignatureType::Schnorr(_) => panic!("expected an ECDSA signature"),
        };
        let (r, s) = compact.split_at(32);

        // A non-strict (lax) DER signature with r zero-padded to 64 bytes.
        // Including the sighash flag this is 103 bytes long, so it's pushed
        // with OP_PUSHDATA1 rather than a single push opcode.
        let mut sig: Vec<u8> = vec![0x30, 0x64, 0x02, 0x40];
        sig.extend_from_slice(&[0x00u8; 32]); // the zero padding of r
        sig.extend_from_slice(r);
        sig.push(0x02);
        sig.push(0x20);
        sig.extend_from_slice(s);
        sig.push(0x01); // sighash flag
        assert_eq!(sig.len(), 103);

        let script_sig = bitcoin::script::Builder::new()
            .push_slice(PushBytesBuf::try_from(sig).unwrap())
            .into_script();
        // OP_PUSHDATA1, the length byte and the signature
        assert_eq!(script_sig.len(), 1 + 1 + 103);

        let tx: Transaction =
            bitcoin::consensus::deserialize(&hex::decode(crate::testdata::TX_P2PK).unwrap())
                .unwrap();
        let mut input = tx.input[0].clone();
        input.script_sig = script_sig;

        assert_eq!(input.get_type().unwrap(), InputType::P2pkLaxDer);

        let signature_infos = SignatureInfo::all_from(&input).unwrap();
        assert_eq!(signature_infos.len(), 1);
        assert_ne!(signature_infos[0].der_encoded, DEREncoding::Valid);

        assert!(InputInfo::new(&input).is_ok());
    }

    /// The x-only public key of the first P2TR output of
    /// signet 9f3d438ab92e86bd86c64749416df8d3a48bcef97b7c32ccefc2ec4f02caac74.
    const SCHNORR_PUBKEY: &str = "7a61c588fd357d8ed58f624fa7f97a651d1ac00b53b055e9b852507dd319a3d4";

    /// A 64 byte Schnorr signature: #0 from
    /// <https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv>
    const SCHNORR_SIG: &str = "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0";

    /// Wraps the bytes in a script and returns them as a single instruction.
    fn as_instruction(bytes: &[u8]) -> ScriptBuf {
        use bitcoin::script::PushBytesBuf;
        use std::convert::TryFrom;

        bitcoin::script::Builder::new()
            .push_slice(PushBytesBuf::try_from(bytes.to_vec()).unwrap())
            .into_script()
    }

    /// Returns a script holding a single opcode.
    fn as_opcode_instruction() -> ScriptBuf {
        bitcoin::script::Builder::new()
            .push_opcode(super::opcodes::OP_CHECKSIG)
            .into_script()
    }

    #[test]
    fn schnorr_pubkeys_are_32_bytes_on_the_curve() {
        let key = hex::decode(SCHNORR_PUBKEY).unwrap();
        assert_eq!(key.len(), 32);

        let mut one_byte_too_long = key.clone();
        one_byte_too_long.push(0x00);

        // An x coordinate of all one bits is larger than the field prime, so
        // it isn't a valid field element.
        let not_a_field_element = vec![0xFFu8; 32];
        assert!(bitcoin::key::XOnlyPublicKey::from_slice(&not_a_field_element).is_err());

        // An x coordinate of zero is a valid field element, but there is no
        // point on the curve with it: y^2 = 0^3 + 7 has no solution.
        let not_on_curve = vec![0x00u8; 32];
        assert!(bitcoin::key::XOnlyPublicKey::from_slice(&not_on_curve).is_err());

        let testcases = [
            ("a key from a P2TR output", key.clone(), true),
            ("one byte too short", key[..31].to_vec(), false),
            ("one byte too long", one_byte_too_long, false),
            ("not a valid field element", not_a_field_element, false),
            ("not on the curve", not_on_curve, false),
        ];

        for (name, bytes, expected) in testcases.iter() {
            // once as a Vec<u8>, once as a [u8] and once as an instruction
            assert_eq!(bytes.is_schnorr_pubkey(), *expected, "Vec<u8>: {}", name);
            assert_eq!(
                bytes.as_slice().is_schnorr_pubkey(),
                *expected,
                "[u8]: {}",
                name
            );

            let script = as_instruction(bytes);
            let instructions = super::instructions_as_vec(&script).unwrap();
            assert_eq!(instructions.len(), 1);
            assert_eq!(
                instructions[0].is_schnorr_pubkey(),
                *expected,
                "instruction: {}",
                name
            );
        }

        // An opcode is never a public key.
        let script = as_opcode_instruction();
        let instructions = super::instructions_as_vec(&script).unwrap();
        assert!(!instructions[0].is_schnorr_pubkey());
        assert!(!instructions[0].is_ecdsa_pubkey());
    }

    #[test]
    fn schnorr_signatures_are_64_bytes_with_an_optional_sighash_flag() {
        use super::Signature;

        let sig = hex::decode(SCHNORR_SIG).unwrap();
        assert_eq!(sig.len(), 64);

        // Without a sighash flag a Schnorr signature is exactly 64 bytes long.
        assert!(sig.is_schnorr_signature());
        assert!(sig.as_slice().is_schnorr_signature());

        // One byte shorter is not a Schnorr signature.
        assert!(!sig[..63].is_schnorr_signature());

        // Neither are 66 bytes, even with a valid sighash flag.
        let mut two_bytes_too_long = sig.clone();
        two_bytes_too_long.extend_from_slice(&[0x01, 0x01]);
        assert_eq!(two_bytes_too_long.len(), 66);
        assert!(!two_bytes_too_long.is_schnorr_signature());

        // With an explicit sighash flag, only the six defined flags are
        // accepted.
        for flag in 0x00u8..=0xFFu8 {
            let mut with_flag = sig.clone();
            with_flag.push(flag);
            assert_eq!(with_flag.len(), 65);

            let expected = matches!(flag, 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83);
            assert_eq!(
                with_flag.is_schnorr_signature(),
                expected,
                "Vec<u8> with sighash flag {:#04x}",
                flag
            );
            assert_eq!(
                with_flag.as_slice().is_schnorr_signature(),
                expected,
                "[u8] with sighash flag {:#04x}",
                flag
            );
            assert_eq!(
                super::SignatureInfo::from_u8_slice_schnorr(&with_flag).is_some(),
                expected,
                "signature info with sighash flag {:#04x}",
                flag
            );
        }
    }

    #[test]
    fn schnorr_signature_instructions() {
        use super::{Signature, SignatureInfo};

        let sig = hex::decode(SCHNORR_SIG).unwrap();

        let script = as_instruction(&sig);
        let instructions = super::instructions_as_vec(&script).unwrap();
        assert!(instructions[0].is_schnorr_signature());
        assert!(!instructions[0].is_ecdsa_signature(false));

        let info = SignatureInfo::from_instruction_schnorr(&instructions[0]).unwrap();
        assert_eq!(info.length, 64);
        // The library reports 0x01 for the implicit sighash of a 64 byte
        // Schnorr signature. BIP-341 defines it as 0x00 (SIGHASH_DEFAULT).
        assert_eq!(info.sig_hash, 0x01);
        assert_eq!(info.der_encoded, DEREncoding::NotApplicable);

        // An opcode is never a signature.
        let script = as_opcode_instruction();
        let instructions = super::instructions_as_vec(&script).unwrap();
        assert!(!instructions[0].is_schnorr_signature());
        assert!(!instructions[0].is_ecdsa_signature(false));
        assert!(SignatureInfo::from_instruction_schnorr(&instructions[0]).is_none());
        assert!(SignatureInfo::from_instruction_ecdsa(&instructions[0]).is_none());
    }

    #[test]
    fn is_signature_accepts_both_ecdsa_and_schnorr_signatures() {
        use super::Signature;

        let ecdsa = ScriptBuf::from_hex(STRICT_DER_SIG).unwrap().into_bytes();
        assert!(ecdsa.is_signature());
        assert!(!ecdsa.is_schnorr_signature());

        let schnorr = hex::decode(SCHNORR_SIG).unwrap();
        assert!(schnorr.is_signature());
        assert!(!schnorr.is_ecdsa_signature(false));

        // A public key is neither.
        let pubkey = hex::decode(SCHNORR_PUBKEY).unwrap();
        assert!(!pubkey.is_signature());
    }

    /// The shortest signature we accept: the R and the S value are a single
    /// byte each. Together with the sighash flag that's nine bytes.
    ///
    /// Layout: 0x30 0x06 | 0x02 0x01 0x01 | 0x02 0x01 0x01 | 0x01
    const MIN_LEN_DER_SIG: [u8; 9] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];

    /// A 123 byte signature with 51 bytes of padding after the DER encoded
    /// part, taken from input 0 of mainnet
    /// 23befff6eea3dded0e34574af65c266c9398e7d7d9d07022bf1cd526c5cdbc94.
    /// This is the longest signature we accept.
    const LAX_DER_SIG: &str = "304502210099d6f5897eec6f2c4aeb3ccb43dc19f45f4a43372fd68a9e835bec463159e6620220365d554d87d656907af6a9c98768900c7e8cfbd3352d108c48d383cd6b08f6a02a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a01";

    #[test]
    fn ecdsa_signature_length_limits() {
        use super::{Signature, SignatureInfo};

        // The shortest signature we accept is nine bytes long.
        assert!(MIN_LEN_DER_SIG[..].is_ecdsa_signature(false));
        assert!(MIN_LEN_DER_SIG[..].is_ecdsa_signature(true));
        let info = SignatureInfo::from_u8_slice_ecdsa(&MIN_LEN_DER_SIG).unwrap();
        assert_eq!(info.length, 9);
        assert_eq!(info.sig_hash, 0x01);
        assert_eq!(info.der_encoded, DEREncoding::Valid);

        // One byte less and it's too short.
        assert!(!MIN_LEN_DER_SIG[..8].is_ecdsa_signature(false));
        assert!(!MIN_LEN_DER_SIG[..8].is_ecdsa_signature(true));
        assert!(SignatureInfo::from_u8_slice_ecdsa(&MIN_LEN_DER_SIG[..8]).is_none());

        // A strictly DER encoded signature is at most 73 bytes long.
        let strict = ScriptBuf::from_hex(STRICT_DER_SIG).unwrap().into_bytes();
        assert_eq!(strict.len(), 73);
        assert!(strict.is_ecdsa_signature(true));

        // Appending a byte makes it 74 bytes long, which strict mode rejects.
        // This doesn't isolate the 73 byte cap though: with the last byte
        // stripped as the sighash flag, the original sighash byte trails the
        // DER encoding, and from_der() rejects that on its own.
        let mut strict_too_long = strict.clone();
        strict_too_long.push(0x01);
        assert_eq!(strict_too_long.len(), 74);
        assert!(!strict_too_long.is_ecdsa_signature(true));
        // The lax parser ignores the trailing byte, so without the strict DER
        // requirement the same bytes are accepted.
        assert!(strict_too_long.is_ecdsa_signature(false));

        // A non-strict signature is at most 123 bytes long.
        let lax = ScriptBuf::from_hex(LAX_DER_SIG).unwrap().into_bytes();
        assert_eq!(lax.len(), 123);
        assert!(lax.is_ecdsa_signature(false));
        assert!(!lax.is_ecdsa_signature(true));
        assert!(SignatureInfo::from_u8_slice_ecdsa(&lax).is_some());

        let mut lax_too_long = lax.clone();
        lax_too_long.push(0x01);
        assert_eq!(lax_too_long.len(), 124);
        assert!(!lax_too_long.is_ecdsa_signature(false));
        assert!(!lax_too_long.is_ecdsa_signature(true));
        assert!(SignatureInfo::from_u8_slice_ecdsa(&lax_too_long).is_none());
    }

    #[test]
    fn der_encoding_of_single_byte_r_and_s_values() {
        use super::is_strict_der_encoded_ecdsa_sig;

        // A single null byte is the shortest encoding of a zero value, so the
        // "no null byte at the start" rule must not apply to it.
        let zero_r: [u8; 9] = [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x01];
        assert_eq!(
            is_strict_der_encoded_ecdsa_sig(&zero_r),
            DEREncoding::Valid,
            "a single null byte as the R value"
        );

        let zero_s: [u8; 9] = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x01];
        assert_eq!(
            is_strict_der_encoded_ecdsa_sig(&zero_s),
            DEREncoding::Valid,
            "a single null byte as the S value"
        );
    }

    #[test]
    fn ecdsa_signatures_are_parsed_without_the_sighash_flag() {
        use super::SignatureInfo;
        use bitcoin::secp256k1::ecdsa;

        // The compound length descriptor (0x08) claims all of the remaining
        // bytes, including the one that is the sighash flag. Only parsing the
        // signature with the sighash flag still attached makes this succeed.
        let sig: [u8; 10] = [0x30, 0x08, 0x02, 0x01, 0x01, 0x02, 0x03, 0x01, 0x01, 0x01];
        assert!(ecdsa::Signature::from_der_lax(&sig).is_ok());
        assert!(ecdsa::Signature::from_der_lax(&sig[..sig.len() - 1]).is_err());

        assert!(SignatureInfo::from_u8_slice_ecdsa(&sig).is_none());
    }

    /// Builds a SignatureInfo for an ECDSA signature with the given R and S
    /// values.
    fn ecdsa_signature_info(r: [u8; 32], s: [u8; 32]) -> super::SignatureInfo {
        use super::{SignatureInfo, SignatureType};
        use bitcoin::secp256k1::ecdsa;

        let mut compact = [0u8; 64];
        compact[..32].copy_from_slice(&r);
        compact[32..].copy_from_slice(&s);

        SignatureInfo {
            signature: SignatureType::Ecdsa(ecdsa::Signature::from_compact(&compact).unwrap()),
            der_encoded: DEREncoding::Valid,
            sig_hash: 0x01,
            length: 71,
        }
    }

    #[test]
    fn low_r_and_low_s_boundaries() {
        // A low R value has its highest bit unset, which means it is encoded
        // in 32 bytes rather than 33.
        let mut just_below_threshold = [0xFFu8; 32];
        just_below_threshold[0] = 0x7F;

        let mut at_threshold = [0x00u8; 32];
        at_threshold[0] = 0x80;

        let mut above_threshold = at_threshold;
        above_threshold[31] = 0x01;

        // A small, valid S value that is well below the half curve order.
        let mut small_s = [0x00u8; 32];
        small_s[31] = 0x01;

        let testcases = [
            ("just below the threshold", just_below_threshold, true),
            ("exactly at the threshold", at_threshold, false),
            ("above the threshold", above_threshold, false),
        ];

        for (name, r, expected) in testcases.iter() {
            let info = ecdsa_signature_info(*r, small_s);
            assert_eq!(info.low_r(), *expected, "low r: {}", name);
            assert!(info.low_s(), "low s: {}", name);
        }

        // An S value is low as long as it isn't larger than half the curve
        // order.
        let half_curve_order = super::SECP256K1_HALF_CURVE_ORDER;
        let mut one_above = half_curve_order;
        one_above[31] += 1;
        let mut one_below = half_curve_order;
        one_below[31] -= 1;

        assert!(ecdsa_signature_info(small_s, one_below).low_s());
        assert!(ecdsa_signature_info(small_s, half_curve_order).low_s());
        assert!(!ecdsa_signature_info(small_s, one_above).low_s());
    }

    /// A compressed public key, taken from the P2MS output of signet
    /// 9becb93a15ab4b47eaca85c852d4309f82a28677a0a557df3c0fa6b82ef9293d.
    const COMPRESSED_PUBKEY: &str =
        "03c0e0bf0bbcdc53be9542359aeb1dde7c6289743b7b3460c12e2d57a478c6e489";

    /// Builds a `<n> <pubkey>.. <m> OP_CHECKMULTISIG` script from the opcodes
    /// in the n and m slots and the number of public keys in between.
    fn multisig_script(
        n: bitcoin::opcodes::Opcode,
        pubkeys: usize,
        m: bitcoin::opcodes::Opcode,
    ) -> ScriptBuf {
        use bitcoin::script::PushBytesBuf;
        use std::convert::TryFrom;

        let pubkey = hex::decode(COMPRESSED_PUBKEY).unwrap();
        let mut builder = bitcoin::script::Builder::new().push_opcode(n);
        for _ in 0..pubkeys {
            builder = builder.push_slice(PushBytesBuf::try_from(pubkey.clone()).unwrap());
        }
        builder
            .push_opcode(m)
            .push_opcode(super::opcodes::OP_CHECKMULTISIG)
            .into_script()
    }

    #[test]
    fn multisig_n_and_m_push_opcodes() {
        use super::opcodes::{
            OP_NOP, OP_PUSHBYTES_0, OP_PUSHNUM_1, OP_PUSHNUM_16, OP_PUSHNUM_2, OP_PUSHNUM_3,
            OP_PUSHNUM_NEG1,
        };

        let testcases = [
            ("1-of-1", OP_PUSHNUM_1, 1, OP_PUSHNUM_1, Some((1, 1))),
            ("2-of-3", OP_PUSHNUM_2, 3, OP_PUSHNUM_3, Some((2, 3))),
            ("16-of-16", OP_PUSHNUM_16, 16, OP_PUSHNUM_16, Some((16, 16))),
            // n is larger than m
            ("3-of-2", OP_PUSHNUM_3, 2, OP_PUSHNUM_2, None),
            // the number of public keys doesn't match m
            ("2-of-3 with 4 keys", OP_PUSHNUM_2, 4, OP_PUSHNUM_3, None),
            ("2-of-3 with 2 keys", OP_PUSHNUM_2, 2, OP_PUSHNUM_3, None),
            // the opcode in the n or m slot is just below the push number
            // opcodes
            ("OP_1NEGATE as n", OP_PUSHNUM_NEG1, 3, OP_PUSHNUM_3, None),
            ("OP_1NEGATE as m", OP_PUSHNUM_3, 3, OP_PUSHNUM_NEG1, None),
            // .. or just above them
            ("OP_NOP as n", OP_NOP, 3, OP_PUSHNUM_3, None),
            ("OP_NOP as m", OP_PUSHNUM_3, 3, OP_NOP, None),
            // OP_0 pushes an empty byte vector rather than being an opcode
            ("OP_0 as n", OP_PUSHBYTES_0, 3, OP_PUSHNUM_3, None),
            ("OP_0 as m", OP_PUSHNUM_3, 3, OP_PUSHBYTES_0, None),
        ];

        for (name, n, pubkeys, m, expected) in testcases.iter() {
            let script = multisig_script(*n, *pubkeys, *m);
            assert_eq!(
                script.get_opcheckmultisig_n_m(),
                Ok(*expected),
                "testcase: {}",
                name
            );
            assert_eq!(script.is_opcheckmultisig(), expected.is_some(), "{}", name);
        }

        // An empty script isn't a multisig script either.
        let empty = ScriptBuf::new();
        assert_eq!(empty.get_opcheckmultisig_n_m(), Ok(None));
        assert!(!empty.is_opcheckmultisig());
    }

    #[test]
    fn multisig_check_currently_accepts_a_single_data_push_between_n_and_m() {
        use super::opcodes::{OP_NOP, OP_PUSHNUM_1, OP_PUSHNUM_2};
        use bitcoin::script::PushBytesBuf;
        use std::convert::TryFrom;

        let pubkey = hex::decode(COMPRESSED_PUBKEY).unwrap();

        // This pins the current, lenient behaviour of the check: it only
        // requires *any* element between the push number opcodes to be a
        // data push, not all of them. The script below is not a valid 1-of-2
        // multisig, as OP_2 claims two keys but only one is pushed, yet it is
        // reported as one. If the check is tightened from `any` to `all`,
        // the expectation here should flip to Ok(None). The data push is the
        // last element, so that the end of the checked range matters.
        let one_push = bitcoin::script::Builder::new()
            .push_opcode(OP_PUSHNUM_1)
            .push_opcode(OP_NOP)
            .push_slice(PushBytesBuf::try_from(pubkey).unwrap())
            .push_opcode(OP_PUSHNUM_2)
            .push_opcode(super::opcodes::OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(one_push.get_opcheckmultisig_n_m(), Ok(Some((1, 2))));

        // Without any data push it's not considered a multisig script.
        let no_push = bitcoin::script::Builder::new()
            .push_opcode(OP_PUSHNUM_1)
            .push_opcode(OP_NOP)
            .push_opcode(OP_NOP)
            .push_opcode(OP_PUSHNUM_2)
            .push_opcode(super::opcodes::OP_CHECKMULTISIG)
            .into_script();
        assert_eq!(no_push.get_opcheckmultisig_n_m(), Ok(None));
        assert!(!no_push.is_opcheckmultisig());
    }

    /// Returns the first input of the given raw transaction with an empty
    /// script_sig and no witness.
    fn empty_input(rawtx: &str) -> bitcoin::TxIn {
        let tx: Transaction =
            bitcoin::consensus::deserialize(&hex::decode(rawtx).unwrap()).unwrap();
        let mut input = tx.input[0].clone();
        input.script_sig = ScriptBuf::new();
        input.witness = bitcoin::Witness::new();
        input
    }

    #[test]
    fn script_hash_redeem_script_is_not_counted_as_a_signature() {
        use super::SignatureInfo;
        use crate::input::InputType;
        use bitcoin::script::PushBytesBuf;
        use std::convert::TryFrom;

        // The last element of a script hash spend is the redeem or witness
        // script. Here it happens to be a byte string that parses as a
        // signature, so only the position tells the two apart.
        let sig = ScriptBuf::from_hex(STRICT_DER_SIG).unwrap().into_bytes();

        let mut input = empty_input(crate::testdata::TX_P2SH);

        input.script_sig = bitcoin::script::Builder::new()
            .push_opcode(super::opcodes::OP_PUSHBYTES_0)
            .push_slice(PushBytesBuf::try_from(sig.clone()).unwrap())
            .push_slice(PushBytesBuf::try_from(sig.clone()).unwrap())
            .push_slice(PushBytesBuf::try_from(sig.clone()).unwrap())
            .into_script();
        assert_eq!(
            SignatureInfo::all_from_with_type(&input, InputType::P2sh)
                .unwrap()
                .len(),
            2
        );
        input.script_sig = ScriptBuf::new();

        input.witness =
            bitcoin::Witness::from_slice(&[Vec::new(), sig.clone(), sig.clone(), sig.clone()]);
        for input_type in [InputType::P2wsh, InputType::P2shP2wsh].iter() {
            assert_eq!(
                SignatureInfo::all_from_with_type(&input, *input_type)
                    .unwrap()
                    .len(),
                2,
                "input type: {:?}",
                input_type
            );
        }
    }

    #[test]
    fn signatures_of_a_multisig_input() {
        use super::SignatureInfo;
        use crate::input::{InputType, InputTypeDetection};

        // Each of these spends a multisig. The redeem or witness script
        // holding the public keys must not be counted as a signature.
        let testcases = [
            // raw transaction, input type, signatures, public keys
            (crate::testdata::TX_P2SH, InputType::P2sh, 1, 2),
            (crate::testdata::TX_P2SH_P2WSH, InputType::P2shP2wsh, 2, 3),
            (crate::testdata::TX_P2WSH, InputType::P2wsh, 2, 2),
        ];

        for (rawtx, expected_type, signatures, pubkeys) in testcases.iter() {
            let tx: Transaction =
                bitcoin::consensus::deserialize(&hex::decode(rawtx).unwrap()).unwrap();
            let input = &tx.input[0];
            assert_eq!(input.get_type().unwrap(), *expected_type);

            let signature_infos = SignatureInfo::all_from(input).unwrap();
            assert_eq!(
                signature_infos.len(),
                *signatures,
                "input type: {:?}",
                expected_type
            );
            for info in signature_infos.iter() {
                assert_eq!(info.sig_hash, 0x01);
                assert_eq!(info.der_encoded, DEREncoding::Valid);
            }

            let pubkey_infos = PubKeyInfo::from_input(input).unwrap();
            assert_eq!(
                pubkey_infos,
                vec![
                    PubKeyInfo {
                        compressed: true,
                        pubkey_type: PubkeyType::ECDSA
                    };
                    *pubkeys
                ],
                "input type: {:?}",
                expected_type
            );
        }
    }

    #[test]
    fn signatures_and_pubkeys_of_an_input_and_an_output() {
        use super::SignatureInfo;

        let tx: Transaction =
            bitcoin::consensus::deserialize(&hex::decode(crate::testdata::TX_P2PKH).unwrap())
                .unwrap();

        // A P2PKH input has one signature and one public key in its
        // script_sig.
        let signature_infos = SignatureInfo::all_from(&tx.input[0]).unwrap();
        assert_eq!(signature_infos.len(), 1);
        assert_eq!(signature_infos[0].length, 71);
        assert_eq!(signature_infos[0].sig_hash, 0x01);
        assert_eq!(signature_infos[0].der_encoded, DEREncoding::Valid);

        assert_eq!(
            PubKeyInfo::from_input(&tx.input[0]).unwrap(),
            vec![PubKeyInfo {
                compressed: true,
                pubkey_type: PubkeyType::ECDSA
            }]
        );
        // The P2PKH output only holds a hash of the public key.
        assert!(PubKeyInfo::from_output(&tx.output[0]).unwrap().is_empty());

        // A P2TR output holds a Schnorr public key.
        let tx: Transaction =
            bitcoin::consensus::deserialize(&hex::decode(crate::testdata::TX_P2TR_OUTPUT).unwrap())
                .unwrap();
        assert_eq!(
            PubKeyInfo::from_output(&tx.output[0]).unwrap(),
            vec![PubKeyInfo {
                compressed: true,
                pubkey_type: PubkeyType::Schnorr
            }]
        );
    }
}
