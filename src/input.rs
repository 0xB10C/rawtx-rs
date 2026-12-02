//! Information about Bitcoin transaction inputs.

use bitcoin::blockdata::opcodes::all as opcodes;
use bitcoin::blockdata::script;
use bitcoin::script::Instruction;
use bitcoin::{Sequence, TxIn};
use std::{error, fmt};

use crate::script::{
    instructions_as_vec, Multisig, PubKeyInfo, PublicKey, Signature, SignatureInfo,
};

pub const TAPROOT_ANNEX_INDICATOR: u8 = 0x50;
pub const TAPROOT_LEAF_TAPSCRIPT: u8 = 0xc0;
pub const TAPROOT_LEAF_MASK: u8 = 0xfe;
// BIP-341 requires the taproot control block to have a length of 33 + 32m
// bytes, for an m between 0 and 128 inclusive. The Merkle path is therefore
// capped at 128 levels, which puts the longest valid control block at 4129
// bytes.
pub const TAPROOT_MAX_MERKLE_PATH_LEN: usize = 128;
pub const TAPROOT_MAX_CONTROL_BLOCK_LEN: usize = 1 + 32 + 32 * TAPROOT_MAX_MERKLE_PATH_LEN;
pub const ORDINALS_INSCRIPTION_MARKER: [u8; 3] = [0x6f, 0x72, 0x64]; // ASCII "ord"

#[derive(Clone, Debug)]
pub enum InputError {
    TypeInfo(script::Error),
    MultisigInfo(script::Error),
    SignatureInfo(script::Error),
    PubkeyInfo(script::Error),
    SigOpsInfo(script::Error),
    ScriptHashInfo(script::Error),
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            InputError::TypeInfo(e) => write!(f, "Could not determine type of input: {}", e),
            InputError::MultisigInfo(e) => {
                write!(f, "Could not extract multisig infos from input: {}", e)
            }
            InputError::SignatureInfo(e) => {
                write!(f, "Could not extract signature infos from input: {}", e)
            }
            InputError::PubkeyInfo(e) => {
                write!(f, "Could not extract pubkey infos from input: {}", e)
            }
            InputError::SigOpsInfo(e) => {
                write!(f, "Could not extract sigops infos from input: {}", e)
            }
            InputError::ScriptHashInfo(e) => {
                write!(f, "Could not extract script hash infos from input: {}", e)
            }
        }
    }
}

impl error::Error for InputError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match *self {
            InputError::TypeInfo(ref e) => Some(e),
            InputError::MultisigInfo(ref e) => Some(e),
            InputError::SignatureInfo(ref e) => Some(e),
            InputError::PubkeyInfo(ref e) => Some(e),
            InputError::SigOpsInfo(ref e) => Some(e),
            InputError::ScriptHashInfo(ref e) => Some(e),
        }
    }
}

#[derive(Debug)]
pub struct InputInfo {
    pub in_type: InputType,
    pub sequence: Sequence,
    pub multisig_info: Option<MultisigInputInfo>,
    pub signature_info: Vec<SignatureInfo>,
    pub pubkey_stats: Vec<PubKeyInfo>,
    /// Number of sigops this input contributes to the block sigop limit. Sigops
    /// in legacy and P2SH scripts are scaled by a factor of four.
    pub sigops: usize,
    // TODO: OpCodes vec?
    // TODO: is_ln_unilateral_closing: bool,
}

impl InputInfo {
    pub fn new(input: &TxIn) -> Result<InputInfo, InputError> {
        let in_type = input.get_type()?;
        Ok(InputInfo {
            sequence: input.sequence,
            multisig_info: input.multisig_info_with_type(in_type)?,
            signature_info: SignatureInfo::all_from_with_type(input, in_type)?,
            pubkey_stats: PubKeyInfo::from_input_with_type(input, in_type)?,
            sigops: input.sigops_with_type(in_type)?,
            in_type,
        })
    }

    /// Returns true if the input spends a SegWit output
    pub fn is_spending_segwit(&self) -> bool {
        match self.in_type {
            InputType::P2shP2wpkh
            | InputType::P2shP2wsh
            | InputType::P2wpkh
            | InputType::P2wsh
            | InputType::P2trkp
            | InputType::P2trsp
            | InputType::P2a => true,
            InputType::P2ms
            | InputType::P2msLaxDer
            | InputType::P2pk
            | InputType::P2pkLaxDer
            | InputType::P2pkh
            | InputType::P2pkhLaxDer
            | InputType::P2sh
            | InputType::Unknown
            | InputType::Coinbase
            | InputType::CoinbaseWitness => false,
        }
    }

    /// Returns true if the input spends Taproot either with a key-path or script-path spend.
    pub fn is_spending_taproot(&self) -> bool {
        match self.in_type {
            InputType::P2trkp | InputType::P2trsp => true,
            InputType::P2ms
            | InputType::P2msLaxDer
            | InputType::P2pk
            | InputType::P2pkLaxDer
            | InputType::P2pkh
            | InputType::P2pkhLaxDer
            | InputType::P2sh
            | InputType::Unknown
            | InputType::P2shP2wpkh
            | InputType::P2shP2wsh
            | InputType::P2wpkh
            | InputType::P2wsh
            | InputType::P2a
            | InputType::Coinbase
            | InputType::CoinbaseWitness => false,
        }
    }

    /// Returns true if the input spends either a P2SH-nested-P2WPKH or a P2SH-nested-P2WSH input
    pub fn is_spending_nested_segwit(&self) -> bool {
        match self.in_type {
            InputType::P2shP2wpkh | InputType::P2shP2wsh => true,
            InputType::P2pk
            | InputType::P2pkLaxDer
            | InputType::P2pkh
            | InputType::P2pkhLaxDer
            | InputType::P2ms
            | InputType::P2msLaxDer
            | InputType::P2wpkh
            | InputType::P2wsh
            | InputType::P2trkp
            | InputType::P2trsp
            | InputType::P2sh
            | InputType::P2a
            | InputType::Coinbase
            | InputType::Unknown
            | InputType::CoinbaseWitness => false,
        }
    }

    /// Returns true if the input spends either a native P2WPKH, a native P2WSH, a P2TR or P2A input
    pub fn is_spending_native_segwit(&self) -> bool {
        match self.in_type {
            InputType::P2wpkh
            | InputType::P2wsh
            | InputType::P2trkp
            | InputType::P2trsp
            | InputType::P2a => true,
            InputType::P2pk
            | InputType::P2pkLaxDer
            | InputType::P2pkh
            | InputType::P2pkhLaxDer
            | InputType::P2ms
            | InputType::P2msLaxDer
            | InputType::P2shP2wsh
            | InputType::P2shP2wpkh
            | InputType::P2sh
            | InputType::Coinbase
            | InputType::Unknown
            | InputType::CoinbaseWitness => false,
        }
    }

    /// Returns true if the input spends a legacy output.
    pub fn is_spending_legacy(&self) -> bool {
        match self.in_type {
            InputType::P2ms
            | InputType::P2msLaxDer
            | InputType::P2pk
            | InputType::P2pkLaxDer
            | InputType::P2pkh
            | InputType::P2pkhLaxDer
            | InputType::P2sh
            | InputType::Unknown => true,
            InputType::P2wpkh
            | InputType::P2wsh
            | InputType::P2trkp
            | InputType::P2trsp
            | InputType::P2shP2wpkh
            | InputType::P2shP2wsh
            | InputType::P2a
            | InputType::Coinbase
            | InputType::CoinbaseWitness => false,
        }
    }

    /// Returns true if the input spends a Multisig input.
    pub fn is_spending_multisig(&self) -> bool {
        self.multisig_info.is_some()
    }
}

/// Contains information about a multi-signature construct used in an input.
#[derive(PartialEq, Eq, Debug, Clone)]
pub struct MultisigInputInfo {
    /// Represents the number of needed signatures `m` from the possible
    /// signatures `n`. Example: In a 2-of-3 (m = 2, n = 3) multisig there must
    /// be signatures corresponding to two out of 3 possibly allowed Public Keys
    /// supplied.
    pub m_of_n: (u8, u8),
    /// For P2MS inputs the n value (number of possible signatures) can not be
    /// retrieved from the P2MS input. This is indicated by this boolean set to
    /// `true`.
    pub unknown_n: bool,
}

pub trait InputMultisigDetection {
    fn multisig_info(&self) -> Result<Option<MultisigInputInfo>, InputError>;
    fn multisig_info_with_type(
        &self,
        in_type: InputType,
    ) -> Result<Option<MultisigInputInfo>, InputError>;
}

impl InputMultisigDetection for TxIn {
    /// Returns Some([MultisigInputInfo]) when the input detectably spends a
    /// multisig, If the multisig spend is not detected, None() is returned.
    fn multisig_info(&self) -> Result<Option<MultisigInputInfo>, InputError> {
        self.multisig_info_with_type(self.get_type()?)
    }

    fn multisig_info_with_type(
        &self,
        in_type: InputType,
    ) -> Result<Option<MultisigInputInfo>, InputError> {
        let is_scripthash = matches!(
            in_type,
            InputType::P2sh | InputType::P2shP2wsh | InputType::P2wsh
        );
        if is_scripthash {
            if let Ok(Some(redeemscript)) = self.redeem_script_with_type(in_type) {
                if let Ok(Some(multisig)) = redeemscript.get_opcheckmultisig_n_m() {
                    return Ok(Some(MultisigInputInfo {
                        m_of_n: multisig,
                        unknown_n: false,
                    }));
                }
            }
        } else if in_type == InputType::P2ms {
            if let Ok(instructions) = crate::script::instructions_as_vec(&self.script_sig) {
                // P2MS sigscripts consist of an OP_0 followed by up to 3 ECDSA signatures.
                let instructions_count = instructions.len();
                assert!(instructions_count <= 4);
                return Ok(Some(MultisigInputInfo {
                    m_of_n: ((instructions_count - 1) as u8, 0),
                    unknown_n: true,
                }));
            }
        }
        Ok(None)
    }
}

pub trait InputSigops {
    fn sigops(&self) -> Result<usize, InputError>;
    fn sigops_with_type(&self, in_type: InputType) -> Result<usize, InputError>;
}

impl InputSigops for TxIn {
    fn sigops(&self) -> Result<usize, InputError> {
        self.sigops_with_type(self.get_type()?)
    }

    /// Counts the sigops of an input with an already known [InputType]. Callers
    /// that built an [InputInfo] should use this to avoid re-running the
    /// comparatively expensive input type detection.
    fn sigops_with_type(&self, in_type: InputType) -> Result<usize, InputError> {
        const SIGOPS_SCALE_FACTOR: usize = 4;

        // No sigops are counted in P2TR and P2A scripts.
        //
        // For a coinbase input, only the legacy sigops of its scriptSig count:
        // Bitcoin Core's GetTransactionSigOpCost() starts with
        // GetLegacySigOpCount(), which walks the scriptSig of every input
        // including the coinbase, and only afterwards returns early for
        // coinbase transactions. The witness and P2SH sigops of a coinbase
        // input are therefore never counted.
        match in_type {
            InputType::P2a | InputType::P2trkp | InputType::P2trsp => return Ok(0),
            InputType::Coinbase | InputType::CoinbaseWitness => {
                return Ok(SIGOPS_SCALE_FACTOR * self.script_sig.count_sigops_legacy())
            }
            _ => (),
        }

        // While very very seldom, there can be sigops in the inputs script_sig
        let mut sigops: usize = SIGOPS_SCALE_FACTOR * self.script_sig.count_sigops_legacy();

        match in_type {
            // sigops in P2SH redeem scripts (pre SegWit) are scaled by 4
            InputType::P2sh => {
                if let Some(redeem_script) = self.redeem_script_with_type(in_type)? {
                    sigops += SIGOPS_SCALE_FACTOR * redeem_script.count_sigops();
                }
            }
            InputType::P2shP2wsh | InputType::P2wsh => {
                if let Some(redeem_script) = self.redeem_script_with_type(in_type)? {
                    sigops += redeem_script.count_sigops();
                }
            }
            // P2SH-P2WPKH and P2WPKH always have one sigop
            InputType::P2shP2wpkh | InputType::P2wpkh => {
                sigops += 1;
            }
            _ => (),
        };

        Ok(sigops)
    }
}

pub trait ScriptHashInput {
    fn redeem_script(&self) -> Result<Option<bitcoin::ScriptBuf>, InputError>;
    fn redeem_script_with_type(
        &self,
        in_type: InputType,
    ) -> Result<Option<bitcoin::ScriptBuf>, InputError>;
}

impl ScriptHashInput for TxIn {
    /// Returns the redeem script of the input. The caller must make sure the
    /// input is script hash based, otherwise None is returned.
    fn redeem_script(&self) -> Result<Option<bitcoin::ScriptBuf>, InputError> {
        self.redeem_script_with_type(self.get_type()?)
    }

    fn redeem_script_with_type(
        &self,
        in_type: InputType,
    ) -> Result<Option<bitcoin::ScriptBuf>, InputError> {
        match in_type {
            InputType::P2sh => {
                // redeem script is the last element of the script sig
                if let Some(instruction_result) = self.script_sig.instructions().last() {
                    let instruction = match instruction_result {
                        Ok(ins) => ins,
                        Err(e) => return Err(InputError::ScriptHashInfo(e)),
                    };
                    if let script::Instruction::PushBytes(push_bytes) = instruction {
                        return Ok(Some(bitcoin::ScriptBuf::from(
                            push_bytes.as_bytes().to_vec(),
                        )));
                    }
                }
                Ok(None)
            }
            InputType::P2shP2wsh | InputType::P2wsh => {
                // redeem script is the last element of the witness
                if let Some(bytes) = self.witness.last() {
                    return Ok(Some(bitcoin::ScriptBuf::from(bytes.to_vec())));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

pub trait PubkeyInput {
    fn get_pubkey(&self) -> bitcoin::Script;
    fn get_signature(&self) -> bitcoin::Script;
}

pub trait InputTypeDetection {
    fn get_type(&self) -> Result<InputType, InputError>;
    fn has_witness(&self) -> bool;

    fn is_scripthash_input(&self) -> Result<bool, InputError>;

    // detection:
    fn is_p2ms(&self, strict_der_sig: bool) -> Result<bool, InputError>;
    fn is_p2pk(&self, strict_der_sig: bool) -> Result<bool, InputError>;
    fn is_p2pkh(&self, strict_der_sig: bool) -> Result<bool, InputError>;
    fn is_p2sh(&self) -> Result<bool, InputError>;
    fn is_nested_p2wpkh(&self) -> bool;
    fn is_nested_p2wsh(&self) -> bool;
    fn is_p2wpkh(&self) -> bool;
    fn is_p2wsh(&self) -> bool;
    fn is_p2trkp(&self) -> bool;
    fn is_p2trsp(&self) -> bool;
    fn is_p2a(&self) -> bool;
    fn is_coinbase(&self) -> bool;
    fn is_coinbase_witness(&self) -> bool;
}

#[derive(PartialEq, Eq, Hash, Debug, Clone, Copy)]
pub enum InputType {
    /// Pay-to-Public-Key input
    P2pk,
    /// Pay-to-Public-Key input when parsing the signature with non-strict DER encoding rules.
    /// This should only appear in transactions created before [BIP-66](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki)
    /// activation in 2015.
    P2pkLaxDer,
    /// Pay-to-Public-Key-Hash input
    P2pkh,
    /// Pay-to-Public-Key-Hash input when parsing the signature with non-strict DER encoding rules.
    /// This should only appear in transactions created before [BIP-66](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki)
    /// activation in 2015.
    P2pkhLaxDer,
    /// Pay-to-Script-Hash wrapped Pay-to-Witness-Public-Key-Hash input
    P2shP2wpkh,
    /// Pay-to-Witness-Public-Key-Hash input
    P2wpkh,
    /// Pay-to-Multisig input
    P2ms,
    /// Pay-to-Multisig input when parsing the signature with non-strict DER encoding rules.
    /// This should only appear in transactions created before [BIP-66](https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki)
    /// activation in 2015.
    P2msLaxDer,
    /// Pay-to-Script-Hash input
    P2sh,
    /// Pay-to-Script-Hash wrapped Pay-to-Witness-Script-Hash input
    P2shP2wsh,
    /// Pay-to-Witness-Script-Hash input
    P2wsh,
    /// Pay-to-Taproot key path input
    P2trkp,
    /// Pay-to-Taproot script path input
    P2trsp,
    /// Pay-to-Anchor input
    P2a,
    /// Coinbase transaction input
    Coinbase,
    /// Coinbase transaction input with a witness
    CoinbaseWitness,
    /// Unknown or unhandled input
    Unknown,
}

impl fmt::Display for InputType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputType::P2pk => write!(f, "P2PK"),
            InputType::P2pkLaxDer => write!(f, "P2PK (lax DER)"),
            InputType::P2pkh => write!(f, "P2PKH"),
            InputType::P2pkhLaxDer => write!(f, "P2PKH (lax DER)"),
            InputType::P2shP2wpkh => write!(f, "P2SH-P2WPKH"),
            InputType::P2wpkh => write!(f, "P2WPKH"),
            InputType::P2msLaxDer => write!(f, "P2MS (lax DER)"),
            InputType::P2ms => write!(f, "P2MS"),
            InputType::P2sh => write!(f, "P2SH"),
            InputType::P2shP2wsh => write!(f, "P2SH-P2WSH"),
            InputType::P2wsh => write!(f, "P2WSH"),
            InputType::P2trkp => write!(f, "P2TR key-path"),
            InputType::P2trsp => write!(f, "P2TR script-path"),
            InputType::P2a => write!(f, "P2A"),
            InputType::Coinbase => write!(f, "Coinbase"),
            InputType::CoinbaseWitness => write!(f, "Coinbase with Witness"),
            InputType::Unknown => write!(f, "UNKNOWN"),
        }
    }
}

impl InputTypeDetection for TxIn {
    fn get_type(&self) -> Result<InputType, InputError> {
        if self.has_witness() {
            // check for coinbase_wittness first as coinbases can have weird
            // input scripts which might cause an EarlyEndOfScript error in the
            // other checks.
            if self.is_coinbase_witness() {
                return Ok(InputType::CoinbaseWitness);
            } else if self.is_nested_p2wpkh() {
                return Ok(InputType::P2shP2wpkh);
            } else if self.is_p2wpkh() {
                return Ok(InputType::P2wpkh);
            } else if self.is_nested_p2wsh() {
                return Ok(InputType::P2shP2wsh);
            } else if self.is_p2wsh() {
                return Ok(InputType::P2wsh);
            } else if self.is_p2trkp() {
                return Ok(InputType::P2trkp);
            } else if self.is_p2trsp() {
                return Ok(InputType::P2trsp);
            }
            return Ok(InputType::Unknown);
        }

        // check for coinbase first as coinbases can have weird input scripts
        // which might cause an EarlyEndOfScript error in the other checks.
        if self.is_coinbase() {
            return Ok(InputType::Coinbase);
        }

        if self.script_sig.is_empty() {
            if self.is_p2a() {
                return Ok(InputType::P2a);
            }
            return Ok(InputType::Unknown);
        }

        // Parse script_sig instructions once and classify from the result,
        // avoiding redundant parsing in each is_p2* method.
        let instructions = match crate::script::instructions_as_vec(&self.script_sig) {
            Ok(ins) => ins,
            Err(e) => return Err(InputError::TypeInfo(e)),
        };

        // P2PKH: [ <ECDSA Signature> <PublicKey> ]
        if instructions.len() == 2 && instructions[1].is_pubkey() {
            if instructions[0].is_ecdsa_signature(/* strict DER */ true) {
                return Ok(InputType::P2pkh);
            }
            if instructions[0].is_ecdsa_signature(/* strict DER */ false) {
                return Ok(InputType::P2pkhLaxDer);
            }
        }

        // P2PK: [ <ECDSA Signature> ]
        if instructions.len() == 1 {
            if instructions[0].is_ecdsa_signature(/* strict DER */ true) {
                return Ok(InputType::P2pk);
            }
            if instructions[0].is_ecdsa_signature(/* strict DER */ false) {
                return Ok(InputType::P2pkLaxDer);
            }
        }

        // P2MS: [ OP_0 <ECDSA Signature> (<ECDSA Signature>) (<ECDSA Signature>) ]
        if instructions.len() >= 2 && instructions.len() <= 4 {
            if let script::Instruction::PushBytes(bytes) = &instructions[0] {
                if bytes.is_empty() {
                    let sigs = &instructions[1..];
                    if sigs
                        .iter()
                        .all(|i| i.is_ecdsa_signature(/* strict DER */ true))
                    {
                        return Ok(InputType::P2ms);
                    }
                    if sigs
                        .iter()
                        .all(|i| i.is_ecdsa_signature(/* strict DER */ false))
                    {
                        return Ok(InputType::P2msLaxDer);
                    }
                }
            }
        }

        // P2SH: anything else with a non-empty script_sig and no witness
        // (already ruled out P2PKH, P2PK, P2MS, coinbase above)
        Ok(InputType::P2sh)
    }

    /// Indicates if the witness contains data.
    fn has_witness(&self) -> bool {
        !self.witness.is_empty()
    }

    /// Indicates if the input is script hash based.
    fn is_scripthash_input(&self) -> Result<bool, InputError> {
        match self.get_type()? {
            InputType::P2sh | InputType::P2shP2wsh | InputType::P2wsh => Ok(true),
            _ => Ok(false),
        }
    }

    /// Checks if an input spends a P2PK output.
    ///
    /// The caller can decide if the signature must be strictly DER encoded.
    /// All transactions present in the blockchain after July 4th, 2015 have to
    /// be strictly DER encoded as per [BIP-66]. Setting this to `false` only
    /// makes sense when working with historical data.
    ///
    /// [BIP-66]: https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki).
    ///
    /// A P2PK spend has only a signature in the script_sig and no witness.
    /// `script_sig: [ <ECDSA Signature> ]`
    /// `witness: [ ]`
    ///
    /// # Errors
    ///
    /// Returns a [`script::Error`] if the script_sig can't be parsed.
    fn is_p2pk(&self, strict_der_sig: bool) -> Result<bool, InputError> {
        if self.has_witness() || self.script_sig.is_empty() {
            return Ok(false);
        }

        let instructions = match crate::script::instructions_as_vec(&self.script_sig) {
            Ok(ins) => ins,
            Err(e) => return Err(InputError::TypeInfo(e)),
        };
        Ok(instructions.len() == 1 && instructions[0].is_ecdsa_signature(strict_der_sig))
    }

    /// Checks if an input spends an P2MS output.
    ///
    /// The caller can decide if the signature must be strictly DER encoded.
    /// All transactions present in the blockchain after July 4th, 2015 have to
    /// be strictly DER encoded as per [BIP-66]. Setting this to `false` only
    /// makes sense when working with historical data.
    ///
    /// [BIP-66]: https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki).
    ///
    /// A P2MS spend has a OP_0 followed by one to three signatures in the script_sig.
    /// It doesn't have a witness.
    /// `script_sig: [ OP_0 <ECDSA Signature> (<ECDSA Signature>) (<ECDSA Signature>) ]`
    /// `witness: [ ]`
    fn is_p2ms(&self, strict_der_sig: bool) -> Result<bool, InputError> {
        if self.has_witness() {
            return Ok(false);
        }

        let instructions = match crate::script::instructions_as_vec(&self.script_sig) {
            Ok(ins) => ins,
            Err(e) => return Err(InputError::TypeInfo(e)),
        };

        if instructions.len() < 2 || instructions.len() > 4 {
            return Ok(false);
        }

        for (i, instruction) in instructions.iter().enumerate() {
            match i {
                0 => {
                    // checks that the first instruction is a OP_0
                    if let script::Instruction::PushBytes(bytes) = instruction {
                        if !bytes.is_empty() {
                            return Ok(false);
                        };
                    } else {
                        return Ok(false);
                    };
                }
                1..=3 => {
                    // and all following are ECDSA Signatures
                    if !instruction.is_ecdsa_signature(strict_der_sig) {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }

        Ok(true)
    }

    /// Checks if an input spends a P2PKH output.
    ///
    /// The caller can decide if the signature must be strictly DER encoded.
    /// All transactions present in the blockchain after July 4th, 2015 have to
    /// be strictly DER encoded as per [BIP-66]. Setting this to `false` only
    /// makes sense when working with historical data.
    ///
    /// [BIP-66]: https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki).
    ///
    /// A P2PKH spend has a public key and a signature in the script_sig. It
    /// doesn't have a witness.
    /// `script_sig: [ <ECDSA Signature> <PublicKey> ]`
    /// `witness: [ ]`
    ///
    /// # Errors
    ///
    /// Returns a [`script::Error`] if the script_sig can't be parsed.
    fn is_p2pkh(&self, strict_der_sig: bool) -> Result<bool, InputError> {
        if self.has_witness() {
            return Ok(false);
        }

        let instructions = match crate::script::instructions_as_vec(&self.script_sig) {
            Ok(ins) => ins,
            Err(e) => return Err(InputError::TypeInfo(e)),
        };
        Ok(instructions.len() == 2
            && instructions[0].is_ecdsa_signature(strict_der_sig)
            && instructions[1].is_pubkey())
    }

    /// Checks if an input spends a P2SH output.
    ///
    /// A P2SH output has at least an redeem script as last script_sig element.
    /// We can test this by making sure The witness is empty.
    /// `script_sig: [ .. <redeem script> ]`
    /// `witness: [  ]`
    ///
    /// # Errors
    ///
    /// Returns a [`script::Error`] if the script can't be parsed.
    fn is_p2sh(&self) -> Result<bool, InputError> {
        let is_other_input_type = self.has_witness()
            || self.is_p2pkh(false)?
            || self.is_p2pk(false)?
            || self.is_p2ms(false)?
            || self.is_p2pkh(true)?
            || self.is_p2pk(true)?
            || self.is_p2ms(true)?
            || self.is_coinbase()
            || self.script_sig.is_empty();

        Ok(!is_other_input_type)
    }

    /// Checks if an input spends a Nested P2WPKH output.
    ///
    /// A nested P2WPKH output has a OP_PUSHBYTES_22 in the script_sig. The
    /// pushed data contains an OP_0 and an OP_PUSHBYTES_20 pushing a 20 byte
    /// hash. The witness contains an ECDSA signature and a public key. The
    /// signature must be strictly DER encoded.
    /// `script_sig: [ <OP_PUSHBYTES_22 [<OP_0 OP_PUSHBYTES_20 [20-byte hash]>]>]`
    /// `witness: [ <ECDSA Signature> <PublicKey> ]`
    fn is_nested_p2wpkh(&self) -> bool {
        if self.script_sig.len() != 23 || self.witness.len() != 2 {
            return false;
        }

        let script_sig = self.script_sig.as_bytes();
        if script_sig[0] == opcodes::OP_PUSHBYTES_22.to_u8()
            && script_sig[1] == opcodes::OP_PUSHBYTES_0.to_u8()
            && script_sig[2] == opcodes::OP_PUSHBYTES_20.to_u8()
            && self
                .witness
                .nth(0)
                .unwrap()
                .is_ecdsa_signature(/* strict DER */ true)
            && self.witness.nth(1).unwrap().is_pubkey()
        {
            return true;
        }

        false
    }

    /// Checks if an input spends a nested P2WSH output.
    ///
    /// A nested P2WSH input has a single PUSH_BYTE_34 instruction which pushes
    /// a nested script containing two instructions: a OP_0 and a PUSH_BYTES_32.
    /// The witness contains at least the redeem script as last element.
    /// `script_sig: [ <OP_PUSH_BYTE_34> [OP_0 PUSH_BYTES_32 <32 byte hash>] ]`
    /// `witness: [ .. <redeem script> ]`
    ///
    /// Returns a [`script::Error`] if the script can't be parsed.
    fn is_nested_p2wsh(&self) -> bool {
        if self.script_sig.len() != 35 || self.witness.is_empty() {
            return false;
        }

        let script_sig = self.script_sig.as_bytes();
        script_sig[0] == opcodes::OP_PUSHBYTES_34.to_u8()
            && script_sig[1] == opcodes::OP_PUSHBYTES_0.to_u8()
            && script_sig[2] == opcodes::OP_PUSHBYTES_32.to_u8()
    }

    /// Checks if an input spends a P2WPKH output.
    ///
    /// A P2WPKH output has an empty script_sig. The witness contains an ECDSA
    /// signature and a public key. The signature must be strictly DER encoded.
    /// `script_sig: [ ]`
    /// `witness: [ <ECDSA Signature> <PublicKey> ]`
    fn is_p2wpkh(&self) -> bool {
        if !self.script_sig.is_empty() || self.witness.len() != 2 {
            return false;
        }

        if self
            .witness
            .nth(0)
            .unwrap()
            .is_ecdsa_signature(/* strict DER */ true)
            && self.witness.nth(1).unwrap().is_pubkey()
        {
            return true;
        }

        false
    }

    /// Checks if an input spends a P2WSH output.
    ///
    /// A P2WSH output has an empty script_sig. The data is contained in the witness.
    /// `script_sig: [ ]`
    /// `witness: [ .. ]`
    fn is_p2wsh(&self) -> bool {
        self.script_sig.is_empty()
            && self.has_witness()
            && !self.is_p2wpkh()
            && !self.is_p2trkp()
            && !self.is_p2trsp()
    }

    /// Checks if an input spends a P2TR-keypath output.
    ///
    /// A P2TR output has an empty script_sig. The witness contains a Schnorr signature
    /// and optionally an annex.
    /// `script_sig: [ ]`
    /// `witness: [ <schnorr signature> (<annex>) ]`
    fn is_p2trkp(&self) -> bool {
        if !self.script_sig.is_empty() || !self.has_witness() || self.witness.len() > 2 {
            return false;
        }
        if self.witness.len() == 1 || self.witness.taproot_annex().is_some() {
            return self.witness.nth(0).unwrap().is_schnorr_signature();
        }

        false
    }

    /// Checks if an input spends a P2TR-scriptpath output.
    ///
    /// A P2TR output has an empty script_sig. The witness script-input-data (zero-to-many),
    /// a script, a control block, and optionally an annex.
    /// `script_sig: [ ]`
    /// `witness: [ (<script input data>, <script input data>, ...) <script> <control block> (<annex>) ]`
    fn is_p2trsp(&self) -> bool {
        if !self.script_sig.is_empty() || !self.has_witness() || self.witness.len() < 2 {
            return false;
        }

        let control_block = match self.witness.taproot_control_block() {
            Some(control_block) => control_block,
            None => return false,
        };
        if control_block.len() < 1 + 32
            || control_block.len() > TAPROOT_MAX_CONTROL_BLOCK_LEN
            || !(control_block.len() - 1).is_multiple_of(32)
        {
            return false;
        }

        if control_block[0] & TAPROOT_LEAF_MASK == TAPROOT_LEAF_TAPSCRIPT {
            return true;
        }

        false
    }

    /// Checks if an input spends a P2A output.
    ///
    /// A P2A output has an empty script_sig and an empty witness.
    fn is_p2a(&self) -> bool {
        self.script_sig.is_empty() && !self.has_witness()
    }

    /// Checks if an input is a coinbase without witness data.
    ///
    /// A coinbase has a an Outpoint with an all zero txid and an output index
    /// of 0xffffffff. The witness is empty.
    fn is_coinbase(&self) -> bool {
        !self.has_witness()
            && self.previous_output.vout == 0xffffffff
            && self.previous_output.is_null()
    }

    /// Checks if an input is a coinbase with witness data. On mainnet, this
    /// input type is expected after SegWit activation at height 481824
    /// (24 August 2017).
    ///
    /// A coinbase has a an Outpoint with an all zero txid and an output index
    /// of 0xffffffff. The witness is not empty.
    fn is_coinbase_witness(&self) -> bool {
        self.has_witness()
            && self.previous_output.vout == 0xffffffff
            && self.previous_output.is_null()
    }
}

pub trait InputInscriptionDetection {
    fn reveals_inscription(&self) -> Result<bool, script::Error>;
}

impl InputInscriptionDetection for TxIn {
    fn reveals_inscription(&self) -> Result<bool, script::Error> {
        if !self.is_p2trsp() {
            return Ok(false);
        }
        // Inscription reveals can be identified by inspecting the tapscript
        if let Some(tapscript) = self.witness.taproot_leaf_script() {
            if let Ok(instructions) = instructions_as_vec(tapscript.script) {
                let mut instruction_iter = instructions.iter();
                while let Some(instruction) = instruction_iter.next() {
                    if matches!(instruction, Instruction::PushBytes(bytes) if bytes.is_empty())
                        && matches!(instruction_iter.next(), Some(Instruction::Op(op)) if op == &opcodes::OP_IF)
                        && matches!(instruction_iter.next(), Some(Instruction::PushBytes(bytes)) if bytes.as_bytes() == ORDINALS_INSCRIPTION_MARKER)
                    {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::opcodes;
    use super::{
        InputError, InputInfo, InputInscriptionDetection, InputMultisigDetection, InputSigops,
        InputType, InputTypeDetection, MultisigInputInfo, ORDINALS_INSCRIPTION_MARKER,
        TAPROOT_ANNEX_INDICATOR, TAPROOT_LEAF_TAPSCRIPT,
    };
    use crate::testdata;
    use bitcoin::blockdata::script;
    use bitcoin::{Transaction, TxIn};
    use std::convert::TryFrom;

    fn decode_tx(hex: &str) -> Transaction {
        bitcoin::consensus::deserialize(&hex::decode(hex).unwrap()).unwrap()
    }

    /// The first input of the given test transaction.
    fn first_input(hex: &str) -> bitcoin::TxIn {
        decode_tx(hex).input[0].clone()
    }

    /// The data pushes in the script_sig of the first input of the given test
    /// transaction.
    fn script_sig_pushes(hex: &str) -> Vec<Vec<u8>> {
        crate::script::instructions_as_vec(&first_input(hex).script_sig)
            .unwrap()
            .iter()
            .map(|instruction| match instruction {
                script::Instruction::PushBytes(bytes) => bytes.as_bytes().to_vec(),
                script::Instruction::Op(op) => panic!("unexpected opcode {}", op),
            })
            .collect()
    }

    /// The witness elements of an input.
    fn witness_elements(input: &bitcoin::TxIn) -> Vec<Vec<u8>> {
        input
            .witness
            .iter()
            .map(|element| element.to_vec())
            .collect()
    }

    /// Builds a script that only pushes the given data.
    fn push_script(pushes: &[Vec<u8>]) -> bitcoin::ScriptBuf {
        let mut builder = script::Builder::new();
        for push in pushes {
            builder = builder.push_slice(<&script::PushBytes>::try_from(push.as_slice()).unwrap());
        }
        builder.into_script()
    }

    /// An input spending a regular, non-null outpoint with the given script_sig
    /// and witness.
    fn input_with(script_sig: bitcoin::ScriptBuf, witness: &[Vec<u8>]) -> bitcoin::TxIn {
        let mut input = first_input(testdata::TX_P2PKH);
        assert!(!input.previous_output.is_null());
        input.script_sig = script_sig;
        input.witness = bitcoin::Witness::from_slice(witness);
        input
    }

    #[test]
    fn input_error_messages_name_the_failing_step() {
        let inner = script::Error::EarlyEndOfScript;
        let inner_text = inner.to_string();
        let cases: Vec<(InputError, &str)> = vec![
            (
                InputError::TypeInfo(inner.clone()),
                "Could not determine type of input: ",
            ),
            (
                InputError::MultisigInfo(inner.clone()),
                "Could not extract multisig infos from input: ",
            ),
            (
                InputError::SignatureInfo(inner.clone()),
                "Could not extract signature infos from input: ",
            ),
            (
                InputError::PubkeyInfo(inner.clone()),
                "Could not extract pubkey infos from input: ",
            ),
            (
                InputError::SigOpsInfo(inner.clone()),
                "Could not extract sigops infos from input: ",
            ),
            (
                InputError::ScriptHashInfo(inner.clone()),
                "Could not extract script hash infos from input: ",
            ),
        ];

        for (error, prefix) in cases.iter() {
            assert_eq!(error.to_string(), format!("{}{}", prefix, inner_text));
            // the wrapped script error is reachable as the error source
            let source = std::error::Error::source(error);
            assert!(source.is_some(), "no source for {:?}", error);
            assert_eq!(source.unwrap().to_string(), inner_text);
        }

        // every variant has its own message
        let mut messages: Vec<String> = cases.iter().map(|(e, _)| e.to_string()).collect();
        messages.sort();
        messages.dedup();
        assert_eq!(messages.len(), cases.len());
    }

    #[test]
    fn input_type_labels() {
        let cases = [
            (InputType::P2pk, "P2PK"),
            (InputType::P2pkLaxDer, "P2PK (lax DER)"),
            (InputType::P2pkh, "P2PKH"),
            (InputType::P2pkhLaxDer, "P2PKH (lax DER)"),
            (InputType::P2shP2wpkh, "P2SH-P2WPKH"),
            (InputType::P2wpkh, "P2WPKH"),
            (InputType::P2ms, "P2MS"),
            (InputType::P2msLaxDer, "P2MS (lax DER)"),
            (InputType::P2sh, "P2SH"),
            (InputType::P2shP2wsh, "P2SH-P2WSH"),
            (InputType::P2wsh, "P2WSH"),
            (InputType::P2trkp, "P2TR key-path"),
            (InputType::P2trsp, "P2TR script-path"),
            (InputType::P2a, "P2A"),
            (InputType::Coinbase, "Coinbase"),
            (InputType::CoinbaseWitness, "Coinbase with Witness"),
            (InputType::Unknown, "UNKNOWN"),
        ];

        for (in_type, label) in cases.iter() {
            assert_eq!(&in_type.to_string(), label);
        }

        // every variant has its own label
        let mut labels: Vec<&str> = cases.iter().map(|(_, l)| *l).collect();
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), cases.len());
    }

    #[test]
    fn reveals_inscription() {
        let tx = decode_tx(testdata::TX_INSCRIPTION);
        let in0 = &tx.input[0];
        assert!(in0.is_p2trsp());
        assert!(in0.reveals_inscription().unwrap());

        let tx = decode_tx(testdata::TX_INSCRIPTION_2);
        let in0 = &tx.input[0];
        assert!(in0.is_p2trsp());
        assert!(in0.reveals_inscription().unwrap());
    }

    #[test]
    fn input_type_detection_p2pk() {
        let tx = decode_tx(testdata::TX_P2PK);
        let in0 = &tx.input[0];
        assert!(in0.is_p2pk(true).unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2pk);
    }

    #[test]
    fn input_type_detection_p2pkh() {
        let tx = decode_tx(testdata::TX_P2PKH);
        let in0 = &tx.input[0];
        assert!(in0.is_p2pkh(true).unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2pkh);
    }

    #[test]
    fn input_type_detection_nested_p2wpkh() {
        let tx = decode_tx(testdata::TX_P2SH_P2WPKH);
        let in0 = &tx.input[0];
        assert!(in0.is_nested_p2wpkh());
        assert_eq!(in0.get_type().unwrap(), InputType::P2shP2wpkh);
    }

    #[test]
    fn input_type_detection_p2wpkh() {
        let tx = decode_tx(testdata::TX_P2WPKH);
        let in0 = &tx.input[0];
        assert!(in0.is_p2wpkh());
        assert_eq!(in0.get_type().unwrap(), InputType::P2wpkh);
    }

    #[test]
    fn input_type_detection_p2sh() {
        let tx = decode_tx(testdata::TX_P2SH);
        let in0 = &tx.input[0];
        assert!(in0.is_p2sh().unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2sh);
    }

    #[test]
    fn input_sigops_nonstandard_rsk_p2sh() {
        let tx = decode_tx(testdata::TX_P2SH_RSK);
        let in0 = &tx.input[0];
        assert!(in0.is_p2sh().unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2sh);
        assert_eq!(in0.sigops().unwrap(), 80);
    }

    #[test]
    fn input_type_detection_nested_p2wsh() {
        let tx = decode_tx(testdata::TX_P2SH_P2WSH);
        let in0 = &tx.input[0];
        assert!(in0.is_nested_p2wsh());
        assert_eq!(in0.get_type().unwrap(), InputType::P2shP2wsh);
    }

    #[test]
    fn input_type_detection_p2ms_1of2() {
        let tx = decode_tx(testdata::TX_P2MS_1OF2);
        let in0 = &tx.input[0];
        assert!(in0.is_p2ms(true).unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2ms);
        assert_eq!(
            in0.multisig_info().unwrap().unwrap(),
            MultisigInputInfo {
                m_of_n: (1, 0),
                unknown_n: true
            }
        );
    }

    #[test]
    fn input_type_detection_p2ms_2of3() {
        let tx = decode_tx(testdata::TX_P2MS_2OF3);
        let in0 = &tx.input[0];
        assert!(in0.is_p2ms(true).unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2ms);
        assert_eq!(
            in0.multisig_info().unwrap().unwrap(),
            MultisigInputInfo {
                m_of_n: (2, 0),
                unknown_n: true
            }
        );
    }

    #[test]
    fn input_type_detection_unknown() {
        let tx = decode_tx(testdata::TX_UNKNOWN_INPUT);
        let in0 = &tx.input[0];
        assert!(in0.is_p2sh().unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2sh);
    }

    #[test]
    fn input_type_detection_p2wsh_2of2() {
        let tx = decode_tx(testdata::TX_P2WSH);
        let in0 = &tx.input[0];
        assert!(in0.is_p2wsh());
        assert_eq!(in0.get_type().unwrap(), InputType::P2wsh);
        assert_eq!(
            in0.multisig_info().unwrap().unwrap(),
            MultisigInputInfo {
                m_of_n: (2, 2),
                unknown_n: false
            }
        );
    }

    #[test]
    fn input_type_detection_p2wsh_non_multisig() {
        let tx = decode_tx(testdata::TX_P2WSH_NON_MULTISIG);
        let in0 = &tx.input[0];
        assert!(in0.is_p2wsh());
        assert_eq!(in0.get_type().unwrap(), InputType::P2wsh);
        assert_eq!(in0.multisig_info().unwrap(), None);
    }

    #[test]
    fn coinbase_input_detection() {
        let tx = decode_tx(testdata::TX_COINBASE);
        let in0 = &tx.input[0];
        assert!(in0.is_coinbase());
        assert_eq!(in0.get_type().unwrap(), InputType::Coinbase);
    }

    #[test]
    fn coinbase_input_detection2() {
        let tx = decode_tx(testdata::TX_COINBASE_2);
        let in0 = &tx.input[0];
        assert!(in0.is_coinbase());
        assert_eq!(in0.get_type().unwrap(), InputType::Coinbase);
    }

    #[test]
    fn coinbase_input_sigops_counts_script_sig() {
        // This coinbase scriptSig contains a bare OP_CHECKSIG, which Bitcoin
        // Core counts in GetLegacySigOpCount() (scaled by four).
        let tx = decode_tx(testdata::TX_COINBASE_2);
        let in0 = &tx.input[0];
        assert_eq!(in0.get_type().unwrap(), InputType::Coinbase);
        assert_eq!(in0.script_sig.count_sigops_legacy(), 1);
        assert_eq!(in0.sigops().unwrap(), 4);
    }

    #[test]
    fn coinbase_input_sigops_without_sigop_opcodes() {
        // This coinbase scriptSig has no sigop opcodes.
        let tx = decode_tx(testdata::TX_COINBASE);
        let in0 = &tx.input[0];
        assert_eq!(in0.get_type().unwrap(), InputType::Coinbase);
        assert_eq!(in0.sigops().unwrap(), 0);
    }

    #[test]
    fn p2trkp_input_detection() {
        let tx = decode_tx(testdata::TX_P2TRKP);
        let in0 = &tx.input[0];
        assert!(in0.is_p2trkp());
        assert_eq!(in0.get_type().unwrap(), InputType::P2trkp);
        assert!(InputInfo::new(in0).unwrap().is_spending_taproot());
        assert!(InputInfo::new(in0).unwrap().is_spending_segwit());
    }

    #[test]
    fn p2trkp_input_detection_with_annex() {
        use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, Witness};

        let sig = vec![0u8; 64];
        let annex = vec![0x50u8, 0x00u8];
        let witness = Witness::from_slice(&[sig.as_slice(), annex.as_slice()]);
        let txin = TxIn {
            previous_output: OutPoint::new(
                bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([1u8; 32])),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        };

        assert!(txin.is_p2trkp());
        assert_eq!(txin.get_type().unwrap(), InputType::P2trkp);
    }

    #[test]
    fn p2trsp_input_detection_rejects_two_item_annex() {
        use bitcoin::{OutPoint, ScriptBuf, Sequence, TxIn, Witness};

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

        assert!(!txin.is_p2trsp());
        assert_ne!(txin.get_type().unwrap(), InputType::P2trsp);
    }

    #[test]
    fn p2trsp_input_detection() {
        let tx = decode_tx(testdata::TX_P2TRSP);
        let in0 = &tx.input[0];
        assert!(in0.is_p2trsp());
        assert_eq!(in0.get_type().unwrap(), InputType::P2trsp);
        assert!(InputInfo::new(in0).unwrap().is_spending_taproot());
        assert!(InputInfo::new(in0).unwrap().is_spending_segwit());
        assert!(!in0.reveals_inscription().unwrap());
    }

    /// Builds a control block with a tapscript leaf version, an internal key
    /// and a Merkle path of `m` 32 byte hashes. Its length is `33 + 32m`.
    fn control_block_with_merkle_path_len(m: usize) -> Vec<u8> {
        let mut control_block = vec![TAPROOT_LEAF_TAPSCRIPT];
        control_block.extend_from_slice(&[0u8; 32]);
        control_block.resize(33 + 32 * m, 0u8);
        control_block
    }

    /// Builds a P2TR script-path spend input with the given control block as
    /// the last witness item: `[ <signature> <script> <control block> ]`.
    fn p2trsp_input_with_control_block(control_block: &[u8]) -> TxIn {
        use bitcoin::{OutPoint, ScriptBuf, Sequence, Witness};

        let sig = vec![0u8; 64];
        let script = vec![0x51u8]; // OP_TRUE
        let witness = Witness::from_slice(&[sig.as_slice(), script.as_slice(), control_block]);

        TxIn {
            previous_output: OutPoint::new(
                bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([1u8; 32])),
                0,
            ),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness,
        }
    }

    #[test]
    fn p2trsp_input_detection_accepts_empty_merkle_path() {
        // m = 0: a 33 byte control block is the shortest valid one.
        let control_block = control_block_with_merkle_path_len(0);
        assert_eq!(control_block.len(), 33);

        let txin = p2trsp_input_with_control_block(&control_block);
        assert!(txin.is_p2trsp());
        assert_eq!(txin.get_type().unwrap(), InputType::P2trsp);
    }

    #[test]
    fn p2trsp_input_detection_accepts_max_merkle_path() {
        // m = 128: a 4129 byte control block is the longest BIP-341 allows.
        let control_block = control_block_with_merkle_path_len(128);
        assert_eq!(control_block.len(), 4129);

        let txin = p2trsp_input_with_control_block(&control_block);
        assert!(txin.is_p2trsp());
        assert_eq!(txin.get_type().unwrap(), InputType::P2trsp);
    }

    #[test]
    fn p2trsp_input_detection_rejects_too_long_control_block() {
        // m = 129: a 4161 byte control block has the right shape, but exceeds
        // the 128 level Merkle path cap of BIP-341.
        let control_block = control_block_with_merkle_path_len(129);
        assert_eq!(control_block.len(), 4161);

        let txin = p2trsp_input_with_control_block(&control_block);
        assert!(!txin.is_p2trsp());
        assert_ne!(txin.get_type().unwrap(), InputType::P2trsp);
    }

    #[test]
    fn p2a_input_detection() {
        let tx = decode_tx(testdata::TX_P2A);
        let in0 = &tx.input[0];
        assert!(in0.is_p2a());
        assert_eq!(in0.get_type().unwrap(), InputType::P2a);
        assert!(!InputInfo::new(in0).unwrap().is_spending_taproot());
        assert!(InputInfo::new(in0).unwrap().is_spending_segwit());
        assert!(!in0.reveals_inscription().unwrap());
    }

    #[test]
    fn coinbase_witness_input_detection() {
        let tx = decode_tx(testdata::TX_COINBASE_WITNESS);
        let in0 = &tx.input[0];
        assert!(in0.is_coinbase_witness());
        assert_eq!(in0.get_type().unwrap(), InputType::CoinbaseWitness);
    }

    #[test]
    fn non_der_sig_p2pkh_input_detection() {
        let tx = decode_tx(testdata::TX_P2PKH_LAX_DER);
        let in0 = &tx.input[0];
        assert!(in0.is_p2pkh(false).unwrap());
        assert_eq!(in0.get_type().unwrap(), InputType::P2pkhLaxDer);
    }

    #[test]
    fn scripthash_input_detection() {
        let cases = [
            (testdata::TX_P2SH, true),
            (testdata::TX_P2SH_RSK, true),
            (testdata::TX_P2SH_P2WSH, true),
            (testdata::TX_P2WSH, true),
            (testdata::TX_P2WSH_NON_MULTISIG, true),
            (testdata::TX_UNKNOWN_INPUT, true),
            (testdata::TX_P2PK, false),
            (testdata::TX_P2PKH, false),
            (testdata::TX_P2PKH_LAX_DER, false),
            (testdata::TX_P2MS_1OF2, false),
            (testdata::TX_P2MS_2OF3, false),
            (testdata::TX_P2SH_P2WPKH, false),
            (testdata::TX_P2WPKH, false),
            (testdata::TX_P2TRKP, false),
            (testdata::TX_P2TRSP, false),
            (testdata::TX_P2A, false),
            (testdata::TX_COINBASE, false),
            (testdata::TX_COINBASE_WITNESS, false),
        ];

        for (hex, expected) in cases.iter() {
            let input = first_input(hex);
            assert_eq!(
                input.is_scripthash_input().unwrap(),
                *expected,
                "wrong result for a {} input",
                input.get_type().unwrap()
            );
        }
    }

    #[test]
    fn p2pk_input_detection_negatives() {
        let input = first_input(testdata::TX_P2PK);
        assert!(input.is_p2pk(true).unwrap());
        assert!(input.is_p2pk(false).unwrap());

        let signature = script_sig_pushes(testdata::TX_P2PK);
        assert_eq!(signature.len(), 1);

        // the same script_sig together with a witness is not a P2PK spend
        let with_witness = input_with(push_script(&signature), &[vec![0x11; 20]]);
        assert!(!with_witness.is_p2pk(true).unwrap());
        assert!(!with_witness.is_p2pk(false).unwrap());

        // an empty script_sig without a witness is not a P2PK spend
        let empty = input_with(bitcoin::ScriptBuf::new(), &[]);
        assert!(!empty.is_p2pk(true).unwrap());
        assert!(!empty.is_p2pk(false).unwrap());

        // a P2PKH script_sig pushes a public key as well
        let p2pkh = first_input(testdata::TX_P2PKH);
        assert!(!p2pkh.is_p2pk(true).unwrap());
        assert!(!p2pkh.is_p2pk(false).unwrap());

        // the single push must be a signature
        let not_a_signature = input_with(push_script(&[vec![0x11; 20]]), &[]);
        assert!(!not_a_signature.is_p2pk(true).unwrap());
        assert!(!not_a_signature.is_p2pk(false).unwrap());
    }

    #[test]
    fn p2ms_input_detection_signature_count_bounds() {
        let signature = script_sig_pushes(testdata::TX_P2MS_2OF3)[1].clone();
        let op_0: Vec<u8> = Vec::new();

        let with_signatures = |count: usize| {
            let mut pushes = vec![op_0.clone()];
            for _ in 0..count {
                pushes.push(signature.clone());
            }
            input_with(push_script(&pushes), &[])
        };

        // an OP_0 on its own is not a P2MS spend
        assert!(!with_signatures(0).is_p2ms(true).unwrap());
        // an OP_0 followed by one, two or three signatures is
        assert!(with_signatures(1).is_p2ms(true).unwrap());
        assert!(with_signatures(2).is_p2ms(true).unwrap());
        assert!(with_signatures(3).is_p2ms(true).unwrap());
        // four signatures are not detected: three is the standardness limit
        // for bare multisig, and larger (non-standard but consensus-valid)
        // bare multisig spends are a known limitation of the detection
        assert!(!with_signatures(4).is_p2ms(true).unwrap());

        // the leading push must be empty
        let leading_signature =
            input_with(push_script(&[signature.clone(), signature.clone()]), &[]);
        assert!(!leading_signature.is_p2ms(true).unwrap());

        // the leading instruction must be a push and not an opcode
        let leading_opcode = script::Builder::new()
            .push_opcode(opcodes::OP_NOP)
            .push_slice(<&script::PushBytes>::try_from(signature.as_slice()).unwrap())
            .into_script();
        assert!(!input_with(leading_opcode, &[]).is_p2ms(true).unwrap());

        // everything after the OP_0 must be a signature
        let not_a_signature = input_with(push_script(&[op_0.clone(), vec![0x11; 20]]), &[]);
        assert!(!not_a_signature.is_p2ms(true).unwrap());

        // a witness rules out a P2MS spend
        let with_witness = input_with(push_script(&[op_0, signature]), &[vec![0x11; 20]]);
        assert!(!with_witness.is_p2ms(true).unwrap());
    }

    #[test]
    fn p2pkh_input_detection_negatives() {
        let pushes = script_sig_pushes(testdata::TX_P2PKH);
        assert_eq!(pushes.len(), 2);
        let (signature, pubkey) = (pushes[0].clone(), pushes[1].clone());

        assert!(first_input(testdata::TX_P2PKH).is_p2pkh(true).unwrap());

        // a script_sig with a single push is not a P2PKH spend
        let p2pk = first_input(testdata::TX_P2PK);
        assert!(!p2pk.is_p2pkh(true).unwrap());
        assert!(!p2pk.is_p2pkh(false).unwrap());

        // a third push after the signature and the public key
        let three_pushes = input_with(
            push_script(&[signature.clone(), pubkey.clone(), vec![0x11; 4]]),
            &[],
        );
        assert!(!three_pushes.is_p2pkh(true).unwrap());

        // the first push must be a signature
        let not_a_signature = input_with(push_script(&[vec![0x11; 20], pubkey.clone()]), &[]);
        assert!(!not_a_signature.is_p2pkh(true).unwrap());

        // the second push must be a public key
        let not_a_pubkey = input_with(push_script(&[signature.clone(), vec![0x11; 20]]), &[]);
        assert!(!not_a_pubkey.is_p2pkh(true).unwrap());

        // a witness rules out a P2PKH spend
        let with_witness = input_with(push_script(&[signature, pubkey]), &[vec![0x11; 20]]);
        assert!(!with_witness.is_p2pkh(true).unwrap());
    }

    #[test]
    fn p2sh_input_detection_rules_out_the_other_legacy_types() {
        assert!(first_input(testdata::TX_P2SH).is_p2sh().unwrap());
        assert!(first_input(testdata::TX_UNKNOWN_INPUT).is_p2sh().unwrap());

        let op_0: Vec<u8> = Vec::new();
        let lax_signature = script_sig_pushes(testdata::TX_P2PKH_LAX_DER)[0].clone();

        // a P2PK and a P2MS script_sig that only parse with lax DER rules
        let lax_p2pk = input_with(push_script(std::slice::from_ref(&lax_signature)), &[]);
        assert!(lax_p2pk.is_p2pk(false).unwrap());
        assert!(!lax_p2pk.is_p2pk(true).unwrap());
        let lax_p2ms = input_with(push_script(&[op_0, lax_signature]), &[]);
        assert!(lax_p2ms.is_p2ms(false).unwrap());
        assert!(!lax_p2ms.is_p2ms(true).unwrap());

        // a coinbase whose script_sig is a plain data push
        let mut coinbase = input_with(push_script(&[vec![0x11; 8]]), &[]);
        coinbase.previous_output = bitcoin::OutPoint::null();
        assert!(coinbase.is_coinbase());
        assert!(!coinbase.is_p2pkh(false).unwrap());
        assert!(!coinbase.is_p2pk(false).unwrap());
        assert!(!coinbase.is_p2ms(false).unwrap());

        // every clause that rules out a P2SH spend, one at a time
        let cases: Vec<(&str, bitcoin::TxIn)> = vec![
            ("witness", first_input(testdata::TX_P2SH_P2WPKH)),
            ("lax DER P2PKH", first_input(testdata::TX_P2PKH_LAX_DER)),
            ("lax DER P2PK", lax_p2pk),
            ("lax DER P2MS", lax_p2ms),
            ("P2PKH", first_input(testdata::TX_P2PKH)),
            ("P2PK", first_input(testdata::TX_P2PK)),
            ("P2MS", first_input(testdata::TX_P2MS_2OF3)),
            ("coinbase", coinbase),
            ("empty script_sig", first_input(testdata::TX_P2A)),
        ];
        for (name, input) in cases.iter() {
            assert!(
                !input.is_p2sh().unwrap(),
                "a {} input was reported as P2SH",
                name
            );
        }
    }

    #[test]
    fn nested_p2wpkh_input_detection_negatives() {
        let input = first_input(testdata::TX_P2SH_P2WPKH);
        assert!(input.is_nested_p2wpkh());
        let script_sig = input.script_sig.as_bytes().to_vec();
        assert_eq!(script_sig.len(), 23);
        let witness = witness_elements(&input);
        assert_eq!(witness.len(), 2);

        // all three script_sig prefix bytes have to match
        for i in 0..3 {
            let mut bytes = script_sig.clone();
            bytes[i] = bytes[i].wrapping_add(1);
            let changed = input_with(bitcoin::ScriptBuf::from(bytes), &witness);
            assert!(
                !changed.is_nested_p2wpkh(),
                "script_sig byte {} is not checked",
                i
            );
        }

        // the first witness element must be a strictly DER encoded signature
        let bad_signature = input_with(
            input.script_sig.clone(),
            &[vec![0x11; 20], witness[1].clone()],
        );
        assert!(!bad_signature.is_nested_p2wpkh());

        // the second witness element must be a public key
        let bad_pubkey = input_with(
            input.script_sig.clone(),
            &[witness[0].clone(), vec![0x11; 20]],
        );
        assert!(!bad_pubkey.is_nested_p2wpkh());

        // the script_sig must be 23 bytes long and the witness must have two elements
        let short = input_with(
            bitcoin::ScriptBuf::from(script_sig[..22].to_vec()),
            &witness,
        );
        assert!(!short.is_nested_p2wpkh());
        let single_element = input_with(input.script_sig.clone(), &witness[..1]);
        assert!(!single_element.is_nested_p2wpkh());

        // a native P2WPKH input has no script_sig at all
        assert!(!first_input(testdata::TX_P2WPKH).is_nested_p2wpkh());
    }

    #[test]
    fn nested_p2wsh_input_detection_negatives() {
        let input = first_input(testdata::TX_P2SH_P2WSH);
        assert!(input.is_nested_p2wsh());
        let script_sig = input.script_sig.as_bytes().to_vec();
        assert_eq!(script_sig.len(), 35);
        let witness = witness_elements(&input);

        // all three script_sig prefix bytes have to match
        for i in 0..3 {
            let mut bytes = script_sig.clone();
            bytes[i] = bytes[i].wrapping_add(1);
            let changed = input_with(bitcoin::ScriptBuf::from(bytes), &witness);
            assert!(
                !changed.is_nested_p2wsh(),
                "script_sig byte {} is not checked",
                i
            );
        }

        // the script_sig must be 35 bytes long and the witness must not be empty
        let short = input_with(
            bitcoin::ScriptBuf::from(script_sig[..34].to_vec()),
            &witness,
        );
        assert!(!short.is_nested_p2wsh());
        let no_witness = input_with(input.script_sig.clone(), &[]);
        assert!(!no_witness.is_nested_p2wsh());
    }

    #[test]
    fn p2wpkh_input_detection_negatives() {
        let input = first_input(testdata::TX_P2WPKH);
        assert!(input.is_p2wpkh());
        let witness = witness_elements(&input);
        assert_eq!(witness.len(), 2);

        // the first witness element must be a strictly DER encoded signature
        let bad_signature = input_with(
            bitcoin::ScriptBuf::new(),
            &[vec![0x11; 20], witness[1].clone()],
        );
        assert!(!bad_signature.is_p2wpkh());

        // the second witness element must be a public key
        let bad_pubkey = input_with(
            bitcoin::ScriptBuf::new(),
            &[witness[0].clone(), vec![0x11; 20]],
        );
        assert!(!bad_pubkey.is_p2wpkh());

        // the witness must have exactly two elements
        let single_element = input_with(bitcoin::ScriptBuf::new(), &witness[..1]);
        assert!(!single_element.is_p2wpkh());

        // a nested P2WPKH input has a script_sig
        assert!(!first_input(testdata::TX_P2SH_P2WPKH).is_p2wpkh());
    }

    #[test]
    fn p2wsh_input_detection_negatives() {
        assert!(first_input(testdata::TX_P2WSH).is_p2wsh());
        assert!(first_input(testdata::TX_P2WSH_NON_MULTISIG).is_p2wsh());

        // a nested P2WSH input has a script_sig
        assert!(!first_input(testdata::TX_P2SH_P2WSH).is_p2wsh());
        // an input without a witness is not a P2WSH spend
        assert!(!first_input(testdata::TX_P2A).is_p2wsh());
        // P2WPKH and both taproot spend types are ruled out
        assert!(!first_input(testdata::TX_P2WPKH).is_p2wsh());
        assert!(!first_input(testdata::TX_P2TRKP).is_p2wsh());
        assert!(!first_input(testdata::TX_P2TRSP).is_p2wsh());
    }

    #[test]
    fn p2a_input_detection_negatives() {
        assert!(first_input(testdata::TX_P2A).is_p2a());
        // an empty script_sig is not enough, the witness must be empty too
        assert!(!first_input(testdata::TX_P2WPKH).is_p2a());
        // an empty witness is not enough either
        assert!(!first_input(testdata::TX_P2PKH).is_p2a());
    }

    #[test]
    fn coinbase_detection_needs_a_null_outpoint() {
        let coinbase = first_input(testdata::TX_COINBASE);
        assert!(coinbase.is_coinbase());
        assert!(!coinbase.is_coinbase_witness());

        let coinbase_witness = first_input(testdata::TX_COINBASE_WITNESS);
        assert!(coinbase_witness.is_coinbase_witness());
        assert!(!coinbase_witness.is_coinbase());

        // regular inputs are neither
        let p2pkh = first_input(testdata::TX_P2PKH);
        assert!(!p2pkh.is_coinbase());
        assert!(!p2pkh.is_coinbase_witness());
        let p2wpkh = first_input(testdata::TX_P2WPKH);
        assert!(!p2wpkh.is_coinbase());
        assert!(!p2wpkh.is_coinbase_witness());

        // an output index of 0xffffffff on its own is not enough, the spent
        // txid has to be all zeros as well
        let mut odd_vout = p2pkh.clone();
        odd_vout.previous_output.vout = 0xffffffff;
        assert!(!odd_vout.previous_output.is_null());
        assert!(!odd_vout.is_coinbase());
        let mut odd_vout_witness = p2wpkh.clone();
        odd_vout_witness.previous_output.vout = 0xffffffff;
        assert!(!odd_vout_witness.is_coinbase_witness());
    }

    #[test]
    fn get_type_falls_back_to_p2sh_for_unusual_script_sigs() {
        let op_0: Vec<u8> = Vec::new();
        let signature = script_sig_pushes(testdata::TX_P2MS_2OF3)[1].clone();

        // a lone OP_0 has too few pushes for a P2MS spend
        let only_op_0 = input_with(push_script(std::slice::from_ref(&op_0)), &[]);
        assert!(!only_op_0.is_p2ms(true).unwrap());
        assert_eq!(only_op_0.get_type().unwrap(), InputType::P2sh);

        // An OP_0 followed by four signatures is not detected as P2MS: three
        // signatures is the standardness limit for bare multisig, and larger
        // (non-standard but consensus-valid) bare multisig spends are a known
        // limitation of the detection. What get_type() falls back to for them
        // is deliberately not pinned here.
        let mut pushes = vec![op_0];
        for _ in 0..4 {
            pushes.push(signature.clone());
        }
        let four_signatures = input_with(push_script(&pushes), &[]);
        assert!(!four_signatures.is_p2ms(true).unwrap());
    }

    #[test]
    fn p2trkp_input_detection_annex_handling() {
        let input = first_input(testdata::TX_P2TRKP);
        assert!(input.is_p2trkp());
        let witness = witness_elements(&input);
        assert_eq!(witness.len(), 1);
        let signature = witness[0].clone();
        let annex = vec![TAPROOT_ANNEX_INDICATOR];

        // a key path spend with an annex
        let with_annex = input_with(
            bitcoin::ScriptBuf::new(),
            &[signature.clone(), annex.clone()],
        );
        assert!(with_annex.is_p2trkp());

        // the second element is only an annex when it starts with 0x50
        let not_an_annex = input_with(
            bitcoin::ScriptBuf::new(),
            &[signature.clone(), vec![TAPROOT_ANNEX_INDICATOR + 1]],
        );
        assert!(!not_an_annex.is_p2trkp());

        // an empty second element is not an annex either
        let empty_annex = input_with(bitcoin::ScriptBuf::new(), &[signature.clone(), Vec::new()]);
        assert!(!empty_annex.is_p2trkp());

        // a key path spend has at most two witness elements
        let three_elements = input_with(
            bitcoin::ScriptBuf::new(),
            &[signature.clone(), signature.clone(), annex.clone()],
        );
        assert!(!three_elements.is_p2trkp());

        // the first element must be a schnorr signature
        let bad_signature = input_with(bitcoin::ScriptBuf::new(), &[vec![0x11; 20]]);
        assert!(!bad_signature.is_p2trkp());
        let bad_signature_with_annex =
            input_with(bitcoin::ScriptBuf::new(), &[vec![0x11; 20], annex]);
        assert!(!bad_signature_with_annex.is_p2trkp());

        // the same witness together with a script_sig
        let with_script_sig = input_with(push_script(&[vec![0x11; 4]]), &[signature]);
        assert!(!with_script_sig.is_p2trkp());

        // an input without a witness
        assert!(!first_input(testdata::TX_P2A).is_p2trkp());
    }

    #[test]
    fn p2trsp_input_detection_control_block_and_annex() {
        assert!(first_input(testdata::TX_P2TRSP).is_p2trsp());

        let tapscript = push_script(&[vec![0x11; 4]]).into_bytes();
        let control_block = |len: usize, leaf_version: u8| {
            let mut block = vec![0u8; len];
            block[0] = leaf_version;
            block
        };
        let valid = control_block(33, TAPROOT_LEAF_TAPSCRIPT);

        // a script and a control block are enough
        let minimal = input_with(
            bitcoin::ScriptBuf::new(),
            &[tapscript.clone(), valid.clone()],
        );
        assert!(minimal.is_p2trsp());

        // a single element is not, even when it is a valid control block
        let single = input_with(bitcoin::ScriptBuf::new(), std::slice::from_ref(&valid));
        assert!(!single.is_p2trsp());

        // a control block grows by 32 bytes per merkle path element
        for len in [33usize, 65, 97] {
            let input = input_with(
                bitcoin::ScriptBuf::new(),
                &[
                    tapscript.clone(),
                    control_block(len, TAPROOT_LEAF_TAPSCRIPT),
                ],
            );
            assert!(input.is_p2trsp(), "control block of {} bytes rejected", len);
        }
        for len in [1usize, 32, 34, 64, 66] {
            let input = input_with(
                bitcoin::ScriptBuf::new(),
                &[
                    tapscript.clone(),
                    control_block(len, TAPROOT_LEAF_TAPSCRIPT),
                ],
            );
            assert!(
                !input.is_p2trsp(),
                "control block of {} bytes accepted",
                len
            );
        }

        // the leaf version is read through a mask, so the parity bit in the
        // lowest position does not matter
        let odd_parity = input_with(
            bitcoin::ScriptBuf::new(),
            &[
                tapscript.clone(),
                control_block(33, TAPROOT_LEAF_TAPSCRIPT + 1),
            ],
        );
        assert!(odd_parity.is_p2trsp());
        // but any other leaf version is not a tapscript
        let other_leaf_version = input_with(
            bitcoin::ScriptBuf::new(),
            &[tapscript.clone(), control_block(33, 0x52)],
        );
        assert!(!other_leaf_version.is_p2trsp());

        // a last element starting with 0x50 is an annex, the control block is
        // then the element before it
        let with_annex = input_with(
            bitcoin::ScriptBuf::new(),
            &[
                tapscript.clone(),
                valid.clone(),
                vec![TAPROOT_ANNEX_INDICATOR],
            ],
        );
        assert!(with_annex.is_p2trsp());

        // an element starting with any other byte is not an annex, so it is
        // read as the control block
        let not_an_annex = input_with(
            bitcoin::ScriptBuf::new(),
            &[
                tapscript.clone(),
                valid.clone(),
                vec![TAPROOT_ANNEX_INDICATOR + 1],
            ],
        );
        assert!(!not_an_annex.is_p2trsp());

        // an empty last element is not an annex either
        let empty_last = input_with(
            bitcoin::ScriptBuf::new(),
            &[tapscript.clone(), valid.clone(), Vec::new()],
        );
        assert!(!empty_last.is_p2trsp());

        // the same witness together with a script_sig
        let with_script_sig = input_with(push_script(&[vec![0x11; 4]]), &[tapscript, valid]);
        assert!(!with_script_sig.is_p2trsp());

        // an input without a witness
        assert!(!first_input(testdata::TX_P2A).is_p2trsp());
    }

    /// A taproot script-path input revealing the given tapscript.
    fn tapscript_input(tapscript: bitcoin::ScriptBuf) -> bitcoin::TxIn {
        let mut control_block = vec![0u8; 33];
        control_block[0] = TAPROOT_LEAF_TAPSCRIPT;
        let input = input_with(
            bitcoin::ScriptBuf::new(),
            &[vec![0x11; 64], tapscript.into_bytes(), control_block],
        );
        assert!(input.is_p2trsp());
        input
    }

    #[test]
    fn inscription_detection_near_misses() {
        // an OP_0 followed by an OP_IF and the "ord" marker reveals an
        // inscription
        let reveal = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .push_opcode(opcodes::OP_IF)
            .push_slice(ORDINALS_INSCRIPTION_MARKER)
            .into_script();
        assert!(tapscript_input(reveal).reveals_inscription().unwrap());

        // the pattern is also found further into the script
        let later = script::Builder::new()
            .push_opcode(opcodes::OP_NOP)
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .push_opcode(opcodes::OP_IF)
            .push_slice(ORDINALS_INSCRIPTION_MARKER)
            .into_script();
        assert!(tapscript_input(later).reveals_inscription().unwrap());

        // a marker with a different third byte
        let other_marker = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .push_opcode(opcodes::OP_IF)
            .push_slice(*b"orc")
            .into_script();
        assert!(!tapscript_input(other_marker).reveals_inscription().unwrap());

        // another opcode in place of the OP_IF
        let other_opcode = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .push_opcode(opcodes::OP_ELSE)
            .push_slice(ORDINALS_INSCRIPTION_MARKER)
            .into_script();
        assert!(!tapscript_input(other_opcode).reveals_inscription().unwrap());

        // the push in front of the OP_IF must be empty
        let non_empty_push = script::Builder::new()
            .push_slice([0x01u8])
            .push_opcode(opcodes::OP_IF)
            .push_slice(ORDINALS_INSCRIPTION_MARKER)
            .into_script();
        assert!(!tapscript_input(non_empty_push)
            .reveals_inscription()
            .unwrap());

        // an opcode in place of the OP_0
        let opcode_first = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHNUM_1)
            .push_opcode(opcodes::OP_IF)
            .push_slice(ORDINALS_INSCRIPTION_MARKER)
            .into_script();
        assert!(!tapscript_input(opcode_first).reveals_inscription().unwrap());

        // the script ends before the marker
        let cut_short = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .push_opcode(opcodes::OP_IF)
            .into_script();
        assert!(!tapscript_input(cut_short).reveals_inscription().unwrap());

        // an OP_0 on its own
        let only_op_0 = script::Builder::new()
            .push_opcode(opcodes::OP_PUSHBYTES_0)
            .into_script();
        assert!(!tapscript_input(only_op_0).reveals_inscription().unwrap());

        // a key-path spend has no tapscript to inspect
        assert!(!first_input(testdata::TX_P2TRKP)
            .reveals_inscription()
            .unwrap());
    }

    #[test]
    fn lax_der_input_types() {
        let lax_signature = script_sig_pushes(testdata::TX_P2PKH_LAX_DER)[0].clone();

        let p2pk = input_with(push_script(std::slice::from_ref(&lax_signature)), &[]);
        assert_eq!(p2pk.get_type().unwrap(), InputType::P2pkLaxDer);

        let p2ms = input_with(push_script(&[Vec::new(), lax_signature]), &[]);
        assert_eq!(p2ms.get_type().unwrap(), InputType::P2msLaxDer);
    }

    #[test]
    fn witness_with_unmatched_script_sig_is_unknown() {
        // a witness together with a script_sig that matches none of the known
        // nested SegWit shapes
        let input = input_with(push_script(&[vec![0x11; 4]]), &[vec![0x11; 20]]);
        assert_eq!(input.get_type().unwrap(), InputType::Unknown);
        assert!(!input.is_scripthash_input().unwrap());
    }
}
