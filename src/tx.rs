//! Information about Bitcoin transactions.

use crate::{input, output};
use bitcoin::blockdata::locktime::absolute::LockTime;
use bitcoin::hash_types::Txid;
use bitcoin::hashes::Hash;
use bitcoin::script;
use bitcoin::{Amount, Transaction, TxIn, TxOut};
use input::{InputInfo, InputSigops};
use output::{OutputInfo, OutputSigops};
use std::collections::HashMap;
use std::{error, fmt};

#[cfg(feature = "counterparty")]
use crate::input::ScriptHashInput;
#[cfg(feature = "counterparty")]
use crate::output::OutputTypeDetection;
#[cfg(feature = "counterparty")]
use crate::script::{instructions_as_vec, Multisig};
#[cfg(feature = "counterparty")]
use bitcoin::blockdata::opcodes::all as opcodes;
#[cfg(feature = "counterparty")]
use bitcoin::blockdata::script::Instruction;
#[cfg(feature = "counterparty")]
use rc4::{consts::U32, Key, KeyInit, Rc4, StreamCipher};

#[derive(Clone, Debug)]
pub enum TxInfoError {
    Input(input::InputError),
    Output(output::OutputError),
    SigOps(script::Error),
}

impl fmt::Display for TxInfoError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            TxInfoError::Input(e) => write!(f, "Transaction input error: {}", e),
            TxInfoError::Output(e) => write!(f, "Transaction output error: {}", e),
            TxInfoError::SigOps(e) => write!(f, "Transaction sigops error: {}", e),
        }
    }
}

impl error::Error for TxInfoError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match *self {
            TxInfoError::Input(ref e) => Some(e),
            TxInfoError::Output(ref e) => Some(e),
            TxInfoError::SigOps(ref e) => Some(e),
        }
    }
}

impl From<input::InputError> for TxInfoError {
    fn from(e: input::InputError) -> Self {
        TxInfoError::Input(e)
    }
}

impl From<output::OutputError> for TxInfoError {
    fn from(e: output::OutputError) -> Self {
        TxInfoError::Output(e)
    }
}

#[derive(Debug)]
pub struct TxInfo {
    pub txid: Txid,
    pub version: i32,
    pub vsize: u64,
    pub weight: u64,
    /// Information about the transactions absolute time-lock.
    pub locktime: LockTime,
    /// Information about the transaction inputs.
    pub input_infos: Vec<InputInfo>,
    /// Information about the transaction outputs.
    pub output_infos: Vec<OutputInfo>,
    // is_coinbase struct field is not yet used.
    #[allow(dead_code)]
    is_coinbase: bool,
    is_bip69_compliant: bool,
}

impl TxInfo {
    /// Creates an new [TxInfo] from a [Transaction].
    /// Can return a TxInfoError if the transaction and it's scripts can't be parsed.
    pub fn new(tx: &Transaction) -> Result<TxInfo, TxInfoError> {
        let mut input_infos = Vec::with_capacity(tx.input.len());
        for input in tx.input.iter() {
            input_infos.push(InputInfo::new(input)?);
        }

        let mut output_infos = Vec::with_capacity(tx.output.len());
        for output in tx.output.iter() {
            output_infos.push(OutputInfo::new(output)?);
        }

        Ok(TxInfo {
            txid: tx.compute_txid(),
            version: tx.version.0,
            vsize: tx.vsize() as u64,
            weight: tx.weight().to_wu(),
            is_coinbase: tx.is_coinbase(),
            is_bip69_compliant: is_bip69_compliant(&tx.input, &tx.output),
            locktime: tx.lock_time,
            input_infos,
            output_infos,
        })
    }

    /// Number of sigops of the transaction. Sigops in legacy and P2SH scripts
    /// are scaled by a factor of four.
    ///
    /// These are counted while the inputs and outputs are processed in
    /// [TxInfo::new]. Prefer this over [TransactionSigops::sigops] on the
    /// [Transaction], which has to re-run input and output type detection.
    pub fn sigops(&self) -> usize {
        self.input_infos.iter().map(|i| i.sigops).sum::<usize>()
            + self.output_infos.iter().map(|o| o.sigops).sum::<usize>()
    }

    /// Number of non-OP_RETURN outputs minus one change output if there is more than one
    /// non-OP_RETURN output. This should approximate the number of real-world "payments"
    /// happening in this transaction. However, we don't actually know if a certain transaction
    /// really made X payments. It's more a guess-timate and helpful when looking at many
    /// transactions and blocks over time to observe changes in a payment trends.
    pub fn payments(&self) -> u32 {
        let non_opreturn_outputs = self
            .output_infos
            .iter()
            .filter(|o| !o.is_opreturn())
            .count();
        match non_opreturn_outputs {
            0 => 0,
            1 => 1u32,
            _ => (non_opreturn_outputs - 1) as u32,
        }
    }

    /// Returns true if the transaction signals explicit RBF replicability by
    /// having the sequence of at least one input set to a value lower than
    /// 0xFFFF_FFFE.
    ///
    /// See [BIP-125](https://github.com/bitcoin/bips/blob/master/bip-0125.mediawiki):
    /// "A transaction is considered to have opted in to allowing replacement of
    /// itself if any of its inputs have an nSequence number less than
    /// (0xffffffff - 1)."
    pub fn is_signaling_explicit_rbf_replicability(&self) -> bool {
        self.input_infos.iter().any(|i| i.sequence.is_rbf())
    }

    /// Returns true if at least one input spends either nested or native SegWit.
    pub fn is_spending_segwit(&self) -> bool {
        self.input_infos.iter().any(|i| i.is_spending_segwit())
    }

    /// Returns true if at least one input spends a Taproot output.
    pub fn is_spending_taproot(&self) -> bool {
        self.input_infos.iter().any(|i| i.is_spending_taproot())
    }

    /// Returns true if at least one input spends nested SegWit.
    pub fn is_spending_nested_segwit(&self) -> bool {
        self.input_infos
            .iter()
            .any(|i| i.is_spending_nested_segwit())
    }

    /// Returns true if at least one input spends native SegWit.
    pub fn is_spending_native_segwit(&self) -> bool {
        self.input_infos
            .iter()
            .any(|i| i.is_spending_native_segwit())
    }

    /// Returns true if all inputs spend SegWit outputs.
    pub fn is_only_spending_segwit(&self) -> bool {
        self.input_infos.iter().all(|i| i.is_spending_segwit())
    }

    /// Returns true if all inputs spend legacy outputs.
    pub fn is_only_spending_legacy(&self) -> bool {
        self.input_infos.iter().all(|i| i.is_spending_legacy())
    }

    /// Returns true if all inputs spend taproot outputs.
    pub fn is_only_spending_taproot(&self) -> bool {
        self.input_infos.iter().all(|i| i.is_spending_taproot())
    }

    /// Returns true if the inputs spend legacy and SegWit outputs.
    pub fn is_spending_segwit_and_legacy(&self) -> bool {
        let mut legacy = false;
        let mut segwit = false;
        for i in self.input_infos.iter() {
            legacy |= i.is_spending_legacy();
            segwit |= i.is_spending_segwit();
            if legacy && segwit {
                return true;
            }
        }
        legacy && segwit
    }

    /// Returns true if all inputs spend nested SegWit.
    pub fn is_only_spending_nested_segwit(&self) -> bool {
        self.input_infos
            .iter()
            .all(|i| i.is_spending_nested_segwit())
    }

    /// Returns true if all inputs spend native SegWit.
    pub fn is_only_spending_native_segwit(&self) -> bool {
        self.input_infos
            .iter()
            .all(|i| i.is_spending_native_segwit())
    }

    /// Returns true if at least one input spends native SegWit.
    pub fn is_spending_multisig(&self) -> bool {
        self.input_infos.iter().any(|i| i.is_spending_multisig())
    }

    /// Returns true if at the inputs and outputs are sorted according to BIP-69.
    pub fn is_bip69_compliant(&self) -> bool {
        self.is_bip69_compliant
    }

    /// Returns true if at least one output is an OP_RETURN output.
    pub fn has_opreturn_output(&self) -> bool {
        self.output_infos.iter().any(|o| o.is_opreturn())
    }

    /// Returns true if the transaction could be a equal-output-value coinjoin.
    /// Coinjoins require at least two inputs and at least two outputs. We also
    /// require more than two outputs to share the same value and at least
    /// `outputs / 3` outputs (integer division) to have that value.
    pub fn potentially_coinjoin(&self) -> bool {
        if !(self.input_infos.len() < 2 || self.output_infos.len() < 2) {
            let mut a: HashMap<Amount, usize> = HashMap::new();
            for amount in self.output_infos.iter().map(|o| o.value) {
                *a.entry(amount).or_insert(0) += 1;
            }

            // a third of the outputs must have an equal-output-value
            let max_count = *a.values().max().unwrap();
            if max_count >= self.output_infos.len() / 3 && max_count > 2 {
                return true;
            }
        }
        false
    }

    pub fn potentially_consolidation(&self) -> bool {
        // Consolidations here are defined to have at least 10 inputs and up to two outputs.
        self.input_infos.len() >= 10 && self.output_infos.len() <= 2
    }

    /// Returns true if the transaction has a non-opreturn output with a value smaller than `value`.
    pub fn has_non_opretrun_output_smaller_than(&self, value: Amount) -> bool {
        self.output_infos
            .iter()
            .any(|o| o.value < value && !o.is_opreturn())
    }

    /// Returns true if the transaction has an output with a value larger than `value`.
    pub fn has_output_larger_than(&self, value: Amount) -> bool {
        self.output_infos.iter().any(|o| o.value > value)
    }

    /// Returns the sum of all output values.
    ///
    /// Transactions can't have more than 21 million bitcoin in their outputs to
    /// be valid, but a deserialized transaction can have arbitrary output
    /// values. If the sum of the output values doesn't fit into an [Amount], it
    /// saturates at [Amount::MAX] instead of panicking.
    pub fn output_value_sum(&self) -> Amount {
        self.output_infos
            .iter()
            .fold(Amount::from_sat(0), |acc, o| {
                acc.checked_add(o.value).unwrap_or(Amount::MAX)
            })
    }
}
pub trait TransactionSigops {
    fn sigops(&self) -> Result<usize, TxInfoError>;
}

impl TransactionSigops for Transaction {
    fn sigops(&self) -> Result<usize, TxInfoError> {
        let mut sigops: usize = 0;
        for input in self.input.iter() {
            sigops += input.sigops()?
        }
        for output in self.output.iter() {
            sigops += output.sigops()
        }
        Ok(sigops)
    }
}

fn is_bip69_compliant(inputs: &[TxIn], outputs: &[TxOut]) -> bool {
    let inputs_sorted = inputs.windows(2).all(|w| {
        let mut a_txid = w[0].previous_output.txid.to_byte_array();
        a_txid.reverse();
        let mut b_txid = w[1].previous_output.txid.to_byte_array();
        b_txid.reverse();

        a_txid
            .cmp(&b_txid)
            .then_with(|| w[0].previous_output.vout.cmp(&w[1].previous_output.vout))
            .is_le()
    });

    let outputs_sorted = outputs.windows(2).all(|w| {
        w[0].value
            .cmp(&w[1].value)
            .then_with(|| w[0].script_pubkey.cmp(&w[1].script_pubkey))
            .is_le()
    });

    inputs_sorted && outputs_sorted
}

#[cfg(feature = "counterparty")]
/// Returns true if the transaction is an OP_RETURN CounterParty transaction.
pub fn is_opreturn_counterparty(tx: &Transaction) -> bool {
    if tx.is_coinbase() {
        return false;
    }

    // find OP_RETURN output
    for output in tx.output.iter() {
        if output.script_pubkey.is_op_return() {
            // expected: OP_RETURN <data push>
            // The data push can use a OP_PUSHBYTES_X opcode or, for pushes of
            // more than 75 bytes, a OP_PUSHDATA1 followed by a length byte.
            // Parsing the script gives us the pushed bytes in both cases.
            let instructions = match instructions_as_vec(&output.script_pubkey) {
                Ok(instructions) => instructions,
                Err(_) => continue,
            };

            if instructions.len() != 2 {
                continue;
            }

            match instructions[0] {
                Instruction::Op(op) if op == opcodes::OP_RETURN => (),
                _ => continue,
            }

            let pushed_bytes = match instructions[1] {
                Instruction::PushBytes(bytes) => bytes.as_bytes(),
                Instruction::Op(_) => continue,
            };

            // check if the OP_RETRUN message is long enough to hold the
            // CNTRPRTY prefix
            if pushed_bytes.len() > 8 {
                let first_input = match tx.input.first() {
                    Some(input) => input,
                    None => return false,
                };

                // CounterParty uses the human readable hex (block-explorer) representation
                // of the txid for encryption
                let mut first_outpoint_txid = first_input.previous_output.txid.to_byte_array();
                first_outpoint_txid.reverse();
                let key = Key::<U32>::from_slice(&first_outpoint_txid);

                let mut payload = pushed_bytes.to_vec();

                // decrypt the payload with the txid as key
                let mut rc4 = Rc4::new(key);
                rc4.apply_keystream(&mut payload);

                if payload.starts_with(&[0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59]) {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(feature = "counterparty")]
/// Returns true if the transaction is a multisig (P2MS) CounterParty transaction.
pub fn is_p2ms_counterparty(tx: &Transaction) -> bool {
    if tx.is_coinbase() {
        return false;
    }

    // find P2MS output
    for output in tx.output.iter() {
        if output.is_p2ms() {
            if let Ok(Some(n_of_m)) = output.script_pubkey.get_opcheckmultisig_n_m() {
                // for CounterParty, n == 1 and m == 3
                if n_of_m.0 == 1 && n_of_m.1 == 3 {
                    if let Ok(instructions) = instructions_as_vec(&output.script_pubkey) {
                        // expected: OP_PUSHNUM_1 PUSH(<pk1>) PUSH(<pk2>) PUSH(<pk3>) OP_PUSHNUM_3 OP_CHECKMULTISIG
                        if instructions.len() != 6 {
                            continue;
                        }

                        let first_pubkey = match instructions[1] {
                            Instruction::PushBytes(x) => x,
                            Instruction::Op(_) => continue,
                        };

                        let first_input = match tx.input.first() {
                            Some(input) => input,
                            None => continue,
                        };

                        // CounterParty uses the human readable hex (block-explorer) representation
                        // of the txid for encryption
                        let mut first_outpoint_txid =
                            first_input.previous_output.txid.to_byte_array();
                        first_outpoint_txid.reverse();
                        let key = Key::<U32>::from_slice(&first_outpoint_txid);

                        // expected: PUBKEYMARKER (02 or 03), PAYLOAD_LENGTH and
                        // the payload. Check the push is long enough to hold a
                        // PUBKEYMARKER, a PAYLOAD_LENGTH and the CNTRPRTY prefix.
                        if first_pubkey.len() < 1 + 1 + 8 {
                            continue;
                        }

                        // drop the PUBKEYMARKER
                        let mut payload: Vec<u8> = first_pubkey.as_bytes()[1..].to_vec();

                        // decrypt the payload with the txid as key
                        let mut rc4 = Rc4::new(key);
                        rc4.apply_keystream(&mut payload);

                        // expected: PAYLOAD_LENGTH + PAYLOAD
                        // drop PAYLOAD_LENGTH
                        if payload[1..]
                            .starts_with(&[0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59])
                        {
                            return true;
                        }
                    } else {
                        continue;
                    }
                }
            }
        }
    }
    false
}

#[cfg(feature = "counterparty")]
/// Returns true if the transaction is a P2SH CounterParty transaction.
pub fn is_p2sh_counterparty(tx: &Transaction) -> bool {
    if tx.is_coinbase() {
        return false;
    }

    // find P2SH input
    for input in tx.input.iter() {
        let redeem_script = match input.redeem_script() {
            Ok(script) => match script {
                Some(script) => script,
                None => continue,
            },
            Err(_) => continue,
        };

        if let Ok(instructions) = instructions_as_vec(&redeem_script) {
            if instructions.len() < 8 {
                continue;
            }
            let payload = match instructions[0] {
                Instruction::PushBytes(x) => x.as_bytes(),
                Instruction::Op(_) => continue,
            };
            if payload.starts_with(&[0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59]) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{TransactionSigops, TxInfo, TxInfoError};
    use crate::testdata;
    use crate::{input, output};
    use bitcoin::hashes::Hash;
    use bitcoin::script;
    use bitcoin::{Amount, Sequence, Transaction, TxIn, TxOut};

    #[cfg(feature = "counterparty")]
    use crate::tx::is_opreturn_counterparty;
    #[cfg(feature = "counterparty")]
    use crate::tx::is_p2ms_counterparty;
    #[cfg(feature = "counterparty")]
    use crate::tx::is_p2sh_counterparty;

    fn decode_tx(hex: &str) -> Transaction {
        bitcoin::consensus::deserialize(&hex::decode(hex).unwrap()).unwrap()
    }

    #[test]
    fn short_input_script() {
        let tx = decode_tx(testdata::TX_UNKNOWN_INPUT);
        TxInfo::new(&tx).unwrap();
    }

    #[test]
    fn bip69_compliance_1in_1out() {
        let tx = decode_tx(testdata::TX_BIP69_1IN_1OUT);
        assert!(TxInfo::new(&tx).unwrap().is_bip69_compliant());
    }

    #[test]
    fn bip69_compliance_3in_4out_compliant() {
        let tx = decode_tx(testdata::TX_BIP69_3IN_4OUT);
        assert!(TxInfo::new(&tx).unwrap().is_bip69_compliant());
    }

    #[test]
    fn bip69_compliance_3in_3out_not_compliant() {
        let tx = decode_tx(testdata::TX_BIP69_NOT_COMPLIANT);
        assert!(!TxInfo::new(&tx).unwrap().is_bip69_compliant());
    }

    /// A transaction input spending the output `vout` of the transaction with
    /// the given internal (not display order) txid bytes.
    fn test_input(txid_bytes: [u8; 32], vout: u32) -> TxIn {
        use bitcoin::{OutPoint, ScriptBuf, Sequence, Txid, Witness};
        TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array(txid_bytes),
                vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    fn test_output(sat: u64, script_pubkey: &[u8]) -> TxOut {
        TxOut {
            value: Amount::from_sat(sat),
            script_pubkey: bitcoin::ScriptBuf::from(script_pubkey.to_vec()),
        }
    }

    /// A transaction with output values summing up to more than [u64::MAX]
    /// satoshi can't be valid, but it can be deserialized. Summing the output
    /// values up must saturate instead of panicking. Found by the `tx_info`
    /// fuzz target.
    #[test]
    fn output_value_sum_saturates_instead_of_overflowing() {
        use bitcoin::absolute::LockTime;
        use bitcoin::blockdata::transaction::Version;

        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![test_input([0x11u8; 32], 0)],
            output: vec![
                test_output(u64::MAX, &[0xaa]),
                test_output(u64::MAX, &[0xaa]),
            ],
        };

        assert_eq!(TxInfo::new(&tx).unwrap().output_value_sum(), Amount::MAX);
    }

    /// BIP-69 sorts the inputs by the txid as it is displayed, which is the
    /// internal byte order reversed.
    #[test]
    fn bip69_sorts_inputs_by_displayed_txid() {
        // displayed as 0100..0000
        let mut txid_a = [0u8; 32];
        txid_a[31] = 0x01;
        // displayed as 0000..0002
        let mut txid_b = [0u8; 32];
        txid_b[0] = 0x02;

        // sorted: the txid displayed as 0000..0002 comes first
        assert!(super::is_bip69_compliant(
            &[test_input(txid_b, 0), test_input(txid_a, 0)],
            &[]
        ));
        assert!(!super::is_bip69_compliant(
            &[test_input(txid_a, 0), test_input(txid_b, 0)],
            &[]
        ));
    }

    /// Inputs spending the same transaction are sorted by their output index.
    #[test]
    fn bip69_sorts_equal_input_txids_by_vout() {
        let txid = [0x33u8; 32];
        assert!(super::is_bip69_compliant(
            &[test_input(txid, 0), test_input(txid, 1)],
            &[]
        ));
        assert!(!super::is_bip69_compliant(
            &[test_input(txid, 1), test_input(txid, 0)],
            &[]
        ));
        // two identical inputs are sorted
        assert!(super::is_bip69_compliant(
            &[test_input(txid, 1), test_input(txid, 1)],
            &[]
        ));
    }

    /// Outputs are sorted by value and, for equal values, by script pubkey.
    #[test]
    fn bip69_sorts_outputs_by_value_then_script_pubkey() {
        assert!(super::is_bip69_compliant(
            &[],
            &[test_output(1, &[0xaa]), test_output(2, &[0xaa])]
        ));
        assert!(!super::is_bip69_compliant(
            &[],
            &[test_output(2, &[0xaa]), test_output(1, &[0xaa])]
        ));
        assert!(super::is_bip69_compliant(
            &[],
            &[test_output(7, &[0xaa]), test_output(7, &[0xbb])]
        ));
        assert!(!super::is_bip69_compliant(
            &[],
            &[test_output(7, &[0xbb]), test_output(7, &[0xaa])]
        ));
        // two identical outputs are sorted
        assert!(super::is_bip69_compliant(
            &[],
            &[test_output(7, &[0xaa]), test_output(7, &[0xaa])]
        ));
    }

    /// Both the inputs and the outputs have to be sorted.
    #[test]
    fn bip69_needs_sorted_inputs_and_sorted_outputs() {
        let txid = [0x44u8; 32];
        let sorted_inputs = [test_input(txid, 0), test_input(txid, 1)];
        let unsorted_inputs = [test_input(txid, 1), test_input(txid, 0)];
        let sorted_outputs = [test_output(1, &[0xaa]), test_output(2, &[0xaa])];
        let unsorted_outputs = [test_output(2, &[0xaa]), test_output(1, &[0xaa])];

        assert!(super::is_bip69_compliant(&sorted_inputs, &sorted_outputs));
        assert!(!super::is_bip69_compliant(
            &unsorted_inputs,
            &sorted_outputs
        ));
        assert!(!super::is_bip69_compliant(
            &sorted_inputs,
            &unsorted_outputs
        ));
        assert!(!super::is_bip69_compliant(
            &unsorted_inputs,
            &unsorted_outputs
        ));
    }

    #[test]
    fn txinfo_error_display() {
        let script_error = script::Error::EarlyEndOfScript;

        assert_eq!(
            TxInfoError::Input(input::InputError::TypeInfo(script_error.clone())).to_string(),
            format!(
                "Transaction input error: {}",
                input::InputError::TypeInfo(script_error.clone())
            )
        );
        assert_eq!(
            TxInfoError::Output(output::OutputError::PubkeyInfo(script_error.clone())).to_string(),
            format!(
                "Transaction output error: {}",
                output::OutputError::PubkeyInfo(script_error.clone())
            )
        );
        assert_eq!(
            TxInfoError::SigOps(script_error.clone()).to_string(),
            format!("Transaction sigops error: {}", script_error)
        );
    }

    #[test]
    fn txinfo_error_source() {
        use std::error::Error;

        let script_error = script::Error::EarlyEndOfScript;

        let input_error = input::InputError::TypeInfo(script_error.clone());
        let error = TxInfoError::Input(input_error.clone());
        assert_eq!(
            error.source().unwrap().to_string(),
            input_error.to_string(),
            "the input error is the source of the transaction error"
        );

        let output_error = output::OutputError::PubkeyInfo(script_error.clone());
        let error = TxInfoError::Output(output_error.clone());
        assert_eq!(
            error.source().unwrap().to_string(),
            output_error.to_string(),
            "the output error is the source of the transaction error"
        );

        let error = TxInfoError::SigOps(script_error.clone());
        assert_eq!(
            error.source().unwrap().to_string(),
            script_error.to_string(),
            "the script error is the source of the transaction error"
        );
    }

    #[test]
    fn tx_payments() {
        let testcases = [
            (3, testdata::TX_2IN_4OUT),
            (1, testdata::TX_1IN_1OUT),
            (1, testdata::TX_1IN_2OUT),
            (1, testdata::TX_1IN_3OUT_OPRETURN),
            // mainnet 6f660e9f1bbfcc8435593eb8ff70a501275ad6cdbaa536747bd9d55bdbeda65a
            // same hex as TX_1IN_3OUT_OPRETURN (two OP_RETURN outputs)
            (1, testdata::TX_1IN_3OUT_OPRETURN),
            (1, testdata::TX_1IN_6OUT_5OPRETURN),
        ];
        for c in testcases.iter() {
            let tx = decode_tx(c.1);
            assert_eq!(TxInfo::new(&tx).unwrap().payments(), c.0);
        }
    }

    /// BIP-125 opt-in replace-by-fee only needs a single input with a sequence
    /// number below 0xFFFFFFFE, not all of them.
    #[test]
    fn signaling_explicit_rbf_replicability() {
        let tx = decode_tx(testdata::TX_BIP69_3IN_4OUT);
        assert!(tx.input.len() > 1);

        // none of the inputs signals RBF
        let mut no_rbf = tx.clone();
        for input in no_rbf.input.iter_mut() {
            input.sequence = Sequence::MAX;
        }
        assert!(!TxInfo::new(&no_rbf)
            .unwrap()
            .is_signaling_explicit_rbf_replicability());

        // only the first input signals RBF
        let mut one_rbf = no_rbf.clone();
        one_rbf.input[0].sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
        assert!(TxInfo::new(&one_rbf)
            .unwrap()
            .is_signaling_explicit_rbf_replicability());

        // all inputs signal RBF
        let mut all_rbf = tx.clone();
        for input in all_rbf.input.iter_mut() {
            input.sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;
        }
        assert!(TxInfo::new(&all_rbf)
            .unwrap()
            .is_signaling_explicit_rbf_replicability());
    }

    #[test]
    fn test_transaction_sigops() {
        let tx_sigops_pairs = [
            (6usize, testdata::TX_SIGOPS_6),
            (29, testdata::TX_SIGOPS_29),
            (9, testdata::TX_SIGOPS_9),
            (86, testdata::TX_SIGOPS_86),
            (5, testdata::TX_SIGOPS_5),
            (8, testdata::TX_SIGOPS_8),
            (0, testdata::TX_SIGOPS_0_WITNESS_COINBASE),
            (0, testdata::TX_SIGOPS_0_COINBASE),
            (84, testdata::TX_P2SH_RSK),
        ];

        for (sigops, rawtx) in tx_sigops_pairs.iter() {
            let tx = decode_tx(rawtx);
            assert_eq!(*sigops, tx.sigops().unwrap());
            // TxInfo counts the sigops while it processes the inputs and
            // outputs. It must agree with the standalone counting above.
            assert_eq!(*sigops, TxInfo::new(&tx).unwrap().sigops());
        }
    }

    /// The sigops counted during TxInfo::new() (which reuses the already
    /// detected input and output types) must match the standalone sigops
    /// counting (which detects the types itself) for all test transactions.
    #[test]
    fn test_txinfo_sigops_matches_transaction_sigops() {
        for rawtx in testdata::ALL_TRANSACTIONS.iter() {
            let tx = decode_tx(rawtx);
            let tx_info = TxInfo::new(&tx).unwrap();
            assert_eq!(
                tx.sigops().unwrap(),
                tx_info.sigops(),
                "sigops mismatch for {}",
                tx_info.txid
            );
        }
    }

    /// Bitcoin Core counts the legacy sigops of a coinbase scriptSig in
    /// GetLegacySigOpCount(), so our sigop count must match the sigop cost
    /// rust-bitcoin computes for coinbase transactions too.
    #[test]
    fn test_coinbase_sigops_match_rust_bitcoin() {
        let tx_sigops_pairs = [
            (8usize, testdata::TX_COINBASE_2),
            (4, testdata::TX_COINBASE),
        ];

        for (sigops, rawtx) in tx_sigops_pairs.iter() {
            let tx = decode_tx(rawtx);
            assert!(tx.is_coinbase());
            assert_eq!(*sigops, tx.total_sigop_cost(|_| None::<bitcoin::TxOut>));
            assert_eq!(*sigops, TxInfo::new(&tx).unwrap().sigops());
            assert_eq!(*sigops, tx.sigops().unwrap());
        }
    }

    /// mainnet b10c0000004da5a9d1d9b4ae32e09f0b3e62d21a5cce5428d4ad714fb444eb5d
    /// spends ten different input types and pays to nine different output
    /// types, so a single transaction covers almost all of the type detection.
    #[test]
    fn many_input_and_output_types_in_one_transaction() {
        use crate::input::InputType;
        use crate::output::{OpReturnFlavor, OutputType};

        let tx = decode_tx(testdata::TX_MANY_TYPES);
        assert_eq!(
            tx.compute_txid().to_string(),
            "b10c0000004da5a9d1d9b4ae32e09f0b3e62d21a5cce5428d4ad714fb444eb5d"
        );
        assert_eq!(
            tx.compute_wtxid().to_string(),
            "0000000001d549a7df6bb3346ab8d390ea517bb284fc0c081647068f9b72e641"
        );

        let info = TxInfo::new(&tx).unwrap();

        // Ten inputs, each of a different input type.
        assert_eq!(info.input_infos.len(), 10);
        assert_eq!(
            info.input_infos
                .iter()
                .map(|i| i.in_type)
                .collect::<Vec<InputType>>(),
            vec![
                InputType::P2pk,
                InputType::P2pkh,
                InputType::P2ms,
                InputType::P2sh,
                InputType::P2shP2wpkh,
                InputType::P2shP2wsh,
                InputType::P2wpkh,
                InputType::P2wsh,
                InputType::P2trkp,
                InputType::P2trsp,
            ]
        );

        // Nine outputs, each of a different output type.
        assert_eq!(info.output_infos.len(), 9);
        assert_eq!(
            info.output_infos
                .iter()
                .map(|o| o.out_type)
                .collect::<Vec<OutputType>>(),
            vec![
                OutputType::P2pk,
                OutputType::P2pkh,
                OutputType::P2ms,
                OutputType::P2sh,
                OutputType::P2wpkhV0,
                OutputType::P2wshV0,
                OutputType::P2tr,
                OutputType::P2a,
                OutputType::OpReturn(OpReturnFlavor::Unspecified),
            ]
        );

        assert!(info.is_spending_segwit());
        assert!(info.is_spending_taproot());
        assert!(info.is_signaling_explicit_rbf_replicability());
        assert!(!info.is_bip69_compliant());
        assert!(!info.potentially_coinjoin());
    }

    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_opreturn_counterparty_tx() {
        // mainnet e08c3d808317731ef6040799646de2f567590ff890c8fe920a12e36502d8ceb0
        let raw_tx = hex::decode("0100000001c05b048e0964c3db4a87c33e00503ccdc3d7bff75892639029ba311ce7829745010000006b483045022100df78463aa570274bb2be52ee7410265f5165c0f9f00fb67285582a3e365711ed022074eb1c368569164bb1ad4bca9833b8398e1bb90409e58ac92a98d5ecd117e7e4012103a6e6e5baa76d34499b6b895bccf5a7b5f0d6b264637dd1cddad72cea2c4a1499ffffffff0200000000000000004b6a49f7032ee8d7f20e860d177068a124158cebaa066a209a916e2e6fa26637468bfa7742f6c58724fb1d36aa209aa394245b94afbe385df237e9c4821c6e9d8b9c234f8de5c68760561d03ebd0eb01000000001976a9142e9943921a473dee1e04a579c1762ff6e9ac34e488ac00000000").unwrap();
        let tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).unwrap();
        assert!(is_opreturn_counterparty(&tx));

        // mainnet 229028368caadfbab2654f888e919062f117e24da5b3a1974ea9796162191a56
        let raw_tx = hex::decode("01000000011378419519eebd4034e6eae696e98eee4f247f2103394740844a1cc5462fa465010000006b483045022100f592b2df2e8b9dcf6bc77bd0e8cc1064b74c6119cfb3482f96d03d1442d60f82022040372b55fd7aba6d7474ddce7e6d6a7b9219018e925e31379d06f4216104e51e0121021f6dc395418fed2bce5eb47485b2945e3681ba0a690c57779b09f4b15cb66afbffffffff020000000000000000386a36a61966fd345606c378b4ccd3596ab28200b3cb90398c0babbd1ef635a6dfd106e89794feae9a58d7700e6d3b41782e2181118a94eb9117390000000000001976a914bcb7dadb45b78b33653d38789ac14d54dff6de1388ac00000000").unwrap();
        let tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).unwrap();
        assert!(is_opreturn_counterparty(&tx));
    }

    /// Applies the RC4 keystream CounterParty uses for a transaction spending
    /// `txid` first: the key is the human readable (block-explorer)
    /// representation of the txid. Encrypts and decrypts alike.
    #[cfg(feature = "counterparty")]
    fn counterparty_rc4(txid: bitcoin::Txid, data: &mut [u8]) {
        use rc4::{consts::U32, Key, KeyInit, Rc4, StreamCipher};

        let mut key_bytes = txid.to_byte_array();
        key_bytes.reverse();
        let key = Key::<U32>::from_slice(&key_bytes);
        let mut rc4 = Rc4::new(key);
        rc4.apply_keystream(data);
    }

    /// Builds a transaction with a single OP_RETURN output carrying the given
    /// plaintext, encrypted the way CounterParty does it: RC4 with the human
    /// readable (block-explorer) representation of the first input's outpoint
    /// txid as key.
    #[cfg(feature = "counterparty")]
    fn counterparty_opreturn_tx(plaintext: &[u8]) -> Transaction {
        use bitcoin::{OutPoint, Txid};

        // An asymmetric byte pattern (0x00..=0x1f): a txid that reads the same
        // forwards and backwards would not catch a key byte-order bug.
        let txid = Txid::from_byte_array(std::array::from_fn(|i| i as u8));
        counterparty_opreturn_tx_spending(plaintext, txid, OutPoint { txid, vout: 0 })
    }

    /// Builds a transaction with a single OP_RETURN output carrying the given
    /// plaintext, encrypted with `key_txid` as CounterParty would for a
    /// transaction spending `key_txid` first. The single input of the
    /// transaction spends `previous_output`, which may be an outpoint of a
    /// different transaction.
    #[cfg(feature = "counterparty")]
    fn counterparty_opreturn_tx_spending(
        plaintext: &[u8],
        key_txid: bitcoin::Txid,
        previous_output: bitcoin::OutPoint,
    ) -> Transaction {
        use bitcoin::absolute::LockTime;
        use bitcoin::blockdata::opcodes::all::OP_RETURN;
        use bitcoin::blockdata::transaction::Version;
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Witness};
        use std::convert::TryFrom;

        let mut payload = plaintext.to_vec();
        counterparty_rc4(key_txid, &mut payload);

        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(0),
                script_pubkey: Builder::new()
                    .push_opcode(OP_RETURN)
                    .push_slice(PushBytesBuf::try_from(payload).unwrap())
                    .into_script(),
            }],
        }
    }

    /// CounterParty allows up to 80 bytes of OP_RETURN data. Pushes of more
    /// than 75 bytes use OP_PUSHDATA1, which needs an extra length byte in the
    /// script.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_opreturn_counterparty_payload_lengths() {
        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        // 80 bytes of data, pushed with OP_PUSHDATA1
        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 72]);
        assert_eq!(plaintext.len(), 80);
        let tx = counterparty_opreturn_tx(&plaintext);
        assert_eq!(tx.output[0].script_pubkey.as_bytes()[1], 0x4c); // OP_PUSHDATA1
        assert!(is_opreturn_counterparty(&tx));

        // 60 bytes of data, pushed with OP_PUSHBYTES_60
        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 52]);
        assert_eq!(plaintext.len(), 60);
        let tx = counterparty_opreturn_tx(&plaintext);
        assert_eq!(tx.output[0].script_pubkey.as_bytes()[1], 60);
        assert!(is_opreturn_counterparty(&tx));

        // 80 bytes of data without the CounterParty prefix
        let tx = counterparty_opreturn_tx(&[0x42; 80]);
        assert!(!is_opreturn_counterparty(&tx));
    }

    /// Multiple OP_RETURN outputs per transaction are standard. An OP_RETURN
    /// output that is not shaped like `OP_RETURN <single push>` must not stop
    /// the scan for the actual CounterParty payload in a later output.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_opreturn_counterparty_with_leading_junk_opreturn() {
        use bitcoin::{Amount, ScriptBuf, TxOut};

        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 52]);

        // A bare OP_RETURN (no data push at all) and an OP_RETURN followed by
        // an opcode instead of a data push.
        for junk in [vec![0x6a], vec![0x6a, 0x51]] {
            let mut tx = counterparty_opreturn_tx(&plaintext);
            tx.output.insert(
                0,
                TxOut {
                    value: Amount::from_sat(0),
                    script_pubkey: ScriptBuf::from_bytes(junk.clone()),
                },
            );
            assert_eq!(tx.input.len(), 1);
            assert_eq!(tx.output.len(), 2);
            assert!(tx.output[0].script_pubkey.is_op_return());
            assert!(
                is_opreturn_counterparty(&tx),
                "not detected with leading junk OP_RETURN {}",
                hex::encode(&junk)
            );
        }
    }

    /// A well-formed OP_RETURN output that doesn't carry CounterParty data (a
    /// memo, an Omni marker, a Runestone, ...) is common. It must not stop the
    /// scan for the actual CounterParty payload in a later output.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_opreturn_counterparty_with_leading_non_counterparty_opreturn() {
        use bitcoin::blockdata::opcodes::all::OP_RETURN;
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::{Amount, TxOut};
        use std::convert::TryFrom;

        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 52]);

        // baseline: the transaction is detected without a decoy output
        assert!(is_opreturn_counterparty(&counterparty_opreturn_tx(
            &plaintext
        )));

        // Well formed OP_RETURN outputs pushing more than 8 bytes, but not a
        // CounterParty payload: a 20 byte memo and a maximum length 80 byte
        // push.
        for decoy_push in [vec![0x61; 20], vec![0x61; 80]] {
            let decoy = TxOut {
                value: Amount::from_sat(0),
                script_pubkey: Builder::new()
                    .push_opcode(OP_RETURN)
                    .push_slice(PushBytesBuf::try_from(decoy_push.clone()).unwrap())
                    .into_script(),
            };

            let mut tx = counterparty_opreturn_tx(&plaintext);
            tx.output.insert(0, decoy.clone());

            assert!(tx.output[0].script_pubkey.is_op_return());
            assert!(
                !is_opreturn_counterparty(&Transaction {
                    output: vec![decoy],
                    ..tx.clone()
                }),
                "the decoy output alone must not be detected as CounterParty"
            );
            assert!(
                is_opreturn_counterparty(&tx),
                "not detected with a leading {} byte non-CounterParty OP_RETURN push",
                decoy_push.len()
            );
        }
    }

    /// The OP_RETURN data has to be longer than the eight byte CounterParty
    /// prefix, as the prefix alone carries no message.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_opreturn_counterparty_prefix_length_boundary() {
        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        // exactly the eight byte prefix and nothing else
        let tx = counterparty_opreturn_tx(&CNTRPRTY);
        assert_eq!(tx.output[0].script_pubkey.len(), 2 + 8);
        assert!(!is_opreturn_counterparty(&tx));

        // the prefix plus a single byte of data
        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.push(0x00);
        let tx = counterparty_opreturn_tx(&plaintext);
        assert_eq!(tx.output[0].script_pubkey.len(), 2 + 9);
        assert!(is_opreturn_counterparty(&tx));

        // seven bytes of data, shorter than the prefix
        let tx = counterparty_opreturn_tx(&CNTRPRTY[..7]);
        assert!(!is_opreturn_counterparty(&tx));
    }

    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2ms_counterparty_tx() {
        assert!(is_p2ms_counterparty(&counterparty_p2ms_tx()));

        // mainnet 229028368caadfbab2654f888e919062f117e24da5b3a1974ea9796162191a56
        // OP_RETURN CounterParty tx
        let raw_tx = hex::decode("01000000011378419519eebd4034e6eae696e98eee4f247f2103394740844a1cc5462fa465010000006b483045022100f592b2df2e8b9dcf6bc77bd0e8cc1064b74c6119cfb3482f96d03d1442d60f82022040372b55fd7aba6d7474ddce7e6d6a7b9219018e925e31379d06f4216104e51e0121021f6dc395418fed2bce5eb47485b2945e3681ba0a690c57779b09f4b15cb66afbffffffff020000000000000000386a36a61966fd345606c378b4ccd3596ab28200b3cb90398c0babbd1ef635a6dfd106e89794feae9a58d7700e6d3b41782e2181118a94eb9117390000000000001976a914bcb7dadb45b78b33653d38789ac14d54dff6de1388ac00000000").unwrap();
        let tx: Transaction = bitcoin::consensus::deserialize(&raw_tx).unwrap();
        assert!(!is_p2ms_counterparty(&tx));
    }

    /// A P2MS output requiring `n` of `m` signatures. The pushed "public keys"
    /// are not real public keys, which P2MS outputs carrying data don't have
    /// either.
    #[cfg(feature = "counterparty")]
    fn multisig_output(n: u8, m: u8) -> TxOut {
        use bitcoin::blockdata::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1};
        use bitcoin::blockdata::opcodes::Opcode;
        use bitcoin::script::Builder;

        let push_num = |x: u8| Opcode::from(OP_PUSHNUM_1.to_u8() + x - 1);
        let mut builder = Builder::new().push_opcode(push_num(n));
        for i in 0..m {
            builder = builder.push_slice([0x02u8 + i; 33]);
        }
        TxOut {
            value: Amount::from_sat(1234),
            script_pubkey: builder
                .push_opcode(push_num(m))
                .push_opcode(OP_CHECKMULTISIG)
                .into_script(),
        }
    }

    /// CounterParty only uses 1-of-3 P2MS outputs. Multisig outputs of other
    /// sizes are skipped, so that a 1-of-3 output behind them is still found.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2ms_counterparty_skips_other_multisig_sizes() {
        use crate::output::OutputTypeDetection;

        for (n, m) in [(1u8, 2u8), (2, 3), (2, 2), (3, 3)] {
            let decoy = multisig_output(n, m);
            assert!(decoy.is_p2ms(), "the decoy output is a P2MS output");

            // on its own the decoy is not a CounterParty transaction
            let mut tx = counterparty_p2ms_tx();
            tx.output = vec![decoy.clone()];
            assert!(
                !is_p2ms_counterparty(&tx),
                "a {}-of-{} P2MS output is not CounterParty",
                n,
                m
            );

            // the 1-of-3 CounterParty output behind the decoy is still found
            let mut tx = counterparty_p2ms_tx();
            tx.output.insert(0, decoy);
            assert!(
                is_p2ms_counterparty(&tx),
                "a {}-of-{} P2MS output must not hide the CounterParty output",
                n,
                m
            );
        }
    }

    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2sh_counterparty_tx() {
        assert!(is_p2sh_counterparty(&counterparty_p2sh_tx()));

        // a transaction without P2SH inputs
        assert!(!is_p2sh_counterparty(&decode_tx(testdata::TX_P2WPKH)));
    }

    /// A CounterParty transaction storing its data in two 1-of-3 P2MS outputs.
    /// mainnet cf01557d4e6b0eec45d07d871e37253285e33672a3a9c0708a593c096ea98e16
    #[cfg(feature = "counterparty")]
    fn counterparty_p2ms_tx() -> Transaction {
        decode_tx("0100000001b731c05ddc859c44326689fb588e81e054def1baff4cdc368a038abc26e9b197010000008b483045022100926a2470ccee567d806fd9697dbcb8b2ae5525888403132ab6da2bc66b36e8500220170d6ae7b5ea57946eb9f0479a83da96c1622057551059ffd645df8f628410a00141046e2298d86527d08589cf81eefb0857f5dda1167b49d99cf03f3fb2b01098e1e3cedcbb6da3c7dbdc893f15bdef80d51f9b2e3099949e7d7c9bbb2ec1c19aef4effffffff03781e000000000000895121021fab2c6657cd39baaf6fe10d9cb6731a6f221f57c5d65e6c34f69e62ed6aa9d92103fc9831f32e44cd7f8e88af4815d0be5aed5af278f3cc055031ceb16075c7709541046e2298d86527d08589cf81eefb0857f5dda1167b49d99cf03f3fb2b01098e1e3cedcbb6da3c7dbdc893f15bdef80d51f9b2e3099949e7d7c9bbb2ec1c19aef4e53ae781e0000000000008951210306ab2c6657cd39baaf546fe1af06444c763947788b97152d72dfd523a025fd552102b3b65b804142b90bfefb95673ab7cc349c28860addaf6a3d1eafc21310b3038541046e2298d86527d08589cf81eefb0857f5dda1167b49d99cf03f3fb2b01098e1e3cedcbb6da3c7dbdc893f15bdef80d51f9b2e3099949e7d7c9bbb2ec1c19aef4e53ae5bd14200000000001976a914a925bca955a11b6c07c2767acfb3f1dabce7ae5688ac00000000")
    }

    /// A CounterParty transaction storing its data in a P2SH redeem script.
    /// testnet 66ca3ba2df81d9c1da8ef4c253fab2ab5eda1db699ab028050c4d261d3716181
    #[cfg(feature = "counterparty")]
    fn counterparty_p2sh_tx() -> Transaction {
        decode_tx("010000000187e88fa930f1843d690db12fdb98b12efc9c52cc27b160aa4d128d82d4e8824500000000fd6201483045022100985cf3628b082c3af81509c048b13bf747251e869aee22133fc7a73dcfdfcc6a0220074fa0d9d1e0151e6f5cf84bccaf83f6f42c51aabec65c123bf327bdc13214a3014d16014ceb434e5452505254590300046f4a2fdff4db96b99f33972f11b9b32b545a824d086f5e1872b887654a3c44e5a3bd811e0ed8e911f58e6f78a50bfaf0e6a8dab23b0c802e7200d5a0d905c96fd8a4bff843c2ecd12b82b12b77e7151cd7928ef940000000584bf050f80000000000000007028000000000000000184746573744000000000000000619d989e5d195cf00000000000000018773656e64696e678000000000000000f0000000003253aac4c2a32b9ba1038bab4ba329030903637b7339039ba3934b7338000000000dc617b106b2cae6800000000533a84c4124ba60000000014f64d7104d2e60752102b1a624aadeb689e79e53c66cb282cbaaf9b381be4436ddcf48f99b5e403f2679ad0075740087ffffffff0100000000000000000e6a0cb18961d65a9207474701a54e00000000")
    }

    /// Multiple P2MS outputs per transaction are normal. A 1-of-3 bare multisig
    /// output that does not carry a CounterParty payload must not stop the scan
    /// for the payload in a later output.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2ms_counterparty_with_leading_decoy_p2ms() {
        use crate::output::OutputTypeDetection;
        use bitcoin::blockdata::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1, OP_PUSHNUM_3};
        use bitcoin::script::Builder;
        use bitcoin::{Amount, TxOut};

        // baseline: the transaction is detected without a decoy output
        assert!(is_p2ms_counterparty(&counterparty_p2ms_tx()));

        // A well-formed 1-of-3 bare multisig output that does not hold a
        // CounterParty payload.
        let pubkey = [
            0x02, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
            0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a,
            0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let decoy = Builder::new()
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(pubkey)
            .push_slice(pubkey)
            .push_slice(pubkey)
            .push_opcode(OP_PUSHNUM_3)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script();

        let mut tx = counterparty_p2ms_tx();
        tx.output.insert(
            0,
            TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: decoy,
            },
        );

        assert!(tx.output[0].is_p2ms());
        assert!(
            !is_p2ms_counterparty(&Transaction {
                output: vec![tx.output[0].clone()],
                ..tx.clone()
            }),
            "the decoy output alone must not be detected as CounterParty"
        );
        assert!(
            is_p2ms_counterparty(&tx),
            "not detected with a leading decoy 1-of-3 P2MS output"
        );
    }

    /// An input spending a P2SH output with a redeem script that happens to
    /// have eight or more instructions and starts with a data push must not
    /// stop the scan for the CounterParty payload in a later input.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2sh_counterparty_with_leading_decoy_p2sh_input() {
        use crate::input::{InputType, InputTypeDetection};
        use bitcoin::hashes::Hash;
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::{OutPoint, TxIn, Txid, Witness};
        use std::convert::TryFrom;

        // baseline: the transaction is detected without a decoy input
        assert!(is_p2sh_counterparty(&counterparty_p2sh_tx()));

        // A redeem script with eight data pushes, none of them a CounterParty
        // payload.
        let mut redeem_script = Builder::new();
        for i in 0..8u8 {
            redeem_script = redeem_script.push_slice([0x22, i]);
        }
        let redeem_script = redeem_script.into_script();

        let script_sig = Builder::new()
            .push_slice([0x11; 8])
            .push_slice(PushBytesBuf::try_from(redeem_script.into_bytes()).unwrap())
            .into_script();

        let mut tx = counterparty_p2sh_tx();
        tx.input.insert(
            0,
            TxIn {
                // a null outpoint would make this input a coinbase input
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([0x33; 32]),
                    vout: 0,
                },
                script_sig,
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        );

        assert_eq!(tx.input[0].get_type().unwrap(), InputType::P2sh);
        assert!(
            !is_p2sh_counterparty(&Transaction {
                input: vec![tx.input[0].clone()],
                ..tx.clone()
            }),
            "the decoy input alone must not be detected as CounterParty"
        );
        assert!(
            is_p2sh_counterparty(&tx),
            "not detected with a leading decoy P2SH input"
        );
    }

    /// Builds a 1-of-3 bare multisig output script with the given pushes in
    /// place of the three public keys.
    #[cfg(feature = "counterparty")]
    fn one_of_three_p2ms_script(pushes: [&[u8]; 3]) -> bitcoin::ScriptBuf {
        use bitcoin::blockdata::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_1, OP_PUSHNUM_3};
        use bitcoin::script::{Builder, PushBytesBuf};
        use std::convert::TryFrom;

        let mut builder = Builder::new().push_opcode(OP_PUSHNUM_1);
        for push in pushes {
            builder = builder.push_slice(PushBytesBuf::try_from(push.to_vec()).unwrap());
        }
        builder
            .push_opcode(OP_PUSHNUM_3)
            .push_opcode(OP_CHECKMULTISIG)
            .into_script()
    }

    /// A 1-of-3 bare multisig output whose "public key" pushes are too short
    /// to hold a CounterParty payload must neither panic nor stop the scan
    /// for the payload in a later output.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2ms_counterparty_with_leading_short_push_p2ms() {
        use crate::output::{OutputType, OutputTypeDetection};
        use bitcoin::{Amount, TxOut};

        // baseline: the transaction is detected without a decoy output
        assert!(is_p2ms_counterparty(&counterparty_p2ms_tx()));

        // 0 bytes (OP_0), 1 byte, and 9 bytes: one byte short of a
        // PUBKEYMARKER, a PAYLOAD_LENGTH and the 8 byte CNTRPRTY prefix.
        let short_pushes: [&[u8]; 3] = [&[], &[0x02], &[0x02; 9]];
        for short_push in short_pushes {
            let decoy = one_of_three_p2ms_script([short_push, short_push, short_push]);

            let mut tx = counterparty_p2ms_tx();
            tx.output.insert(
                0,
                TxOut {
                    value: Amount::from_sat(1000),
                    script_pubkey: decoy,
                },
            );

            assert_eq!(
                tx.output[0].get_type(),
                OutputType::P2ms,
                "the decoy output with {} byte pushes must be P2MS",
                short_push.len()
            );
            assert!(
                !is_p2ms_counterparty(&Transaction {
                    output: vec![tx.output[0].clone()],
                    ..tx.clone()
                }),
                "the decoy output with {} byte pushes alone must not be detected as CounterParty",
                short_push.len()
            );
            assert!(
                is_p2ms_counterparty(&tx),
                "not detected with a leading 1-of-3 P2MS output with {} byte pushes",
                short_push.len()
            );
        }
    }

    /// A first push of exactly 10 bytes is the shortest that can hold a
    /// PUBKEYMARKER, a PAYLOAD_LENGTH and the 8 byte CNTRPRTY prefix. It must
    /// be checked for the prefix without panicking.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2ms_counterparty_with_ten_byte_first_push() {
        use crate::output::{OutputType, OutputTypeDetection};
        use bitcoin::hashes::Hash;
        use bitcoin::{Amount, TxOut};
        use rc4::{consts::U32, Key, KeyInit, Rc4, StreamCipher};

        // baseline: the transaction is detected without a decoy output
        assert!(is_p2ms_counterparty(&counterparty_p2ms_tx()));

        // a 10 byte first push that is not a CounterParty payload
        let decoy = one_of_three_p2ms_script([&[0x02; 10], &[0x02; 10], &[0x02; 10]]);

        let mut tx = counterparty_p2ms_tx();
        tx.output.insert(
            0,
            TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: decoy,
            },
        );

        assert_eq!(tx.output[0].get_type(), OutputType::P2ms);
        assert!(
            !is_p2ms_counterparty(&Transaction {
                output: vec![tx.output[0].clone()],
                ..tx.clone()
            }),
            "the decoy output with a 10 byte first push alone must not be detected as CounterParty"
        );
        assert!(
            is_p2ms_counterparty(&tx),
            "not detected with a leading 1-of-3 P2MS output with a 10 byte first push"
        );

        // A 10 byte first push that does hold a CounterParty payload: a
        // PUBKEYMARKER followed by a PAYLOAD_LENGTH and the CNTRPRTY prefix,
        // encrypted with the txid of the first input's outpoint as key.
        let mut key = tx.input[0].previous_output.txid.to_byte_array();
        key.reverse();
        let mut encrypted = vec![0x08, 0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];
        Rc4::new(Key::<U32>::from_slice(&key)).apply_keystream(&mut encrypted);
        let mut first_push = vec![0x02];
        first_push.extend(encrypted);
        assert_eq!(first_push.len(), 10);

        let minimal = TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: one_of_three_p2ms_script([&first_push, &[0x02; 33], &[0x03; 33]]),
        };
        assert_eq!(minimal.get_type(), OutputType::P2ms);
        assert!(
            is_p2ms_counterparty(&Transaction {
                output: vec![minimal],
                ..tx.clone()
            }),
            "a CounterParty payload in a 10 byte first push must be detected"
        );
    }

    /// A P2SH input whose redeem script holds `script_pushes` data pushes,
    /// optionally preceded by an opcode. The first push is `first_push`, the
    /// others push a single byte. The script_sig is just the push of the
    /// redeem script.
    #[cfg(feature = "counterparty")]
    fn p2sh_input_with_redeem_script(
        first_push: &[u8],
        script_pushes: usize,
        leading_opcode: bool,
    ) -> TxIn {
        use bitcoin::blockdata::opcodes::all::OP_DUP;
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::{OutPoint, Sequence, Witness};
        use std::convert::TryFrom;

        let mut builder = Builder::new();
        if leading_opcode {
            builder = builder.push_opcode(OP_DUP);
        }
        for i in 0..script_pushes {
            if i == 0 {
                builder = builder.push_slice(PushBytesBuf::try_from(first_push.to_vec()).unwrap());
            } else {
                builder = builder.push_slice([0x42u8]);
            }
        }
        let redeem_script = builder.into_script();

        TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([0x55; 32]),
                vout: 0,
            },
            script_sig: Builder::new()
                .push_slice(PushBytesBuf::try_from(redeem_script.to_bytes()).unwrap())
                .into_script(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }
    }

    /// Redeem scripts with fewer than eight instructions are not considered
    /// CounterParty redeem scripts. They are skipped, so that a CounterParty
    /// input behind them is still found.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_is_p2sh_counterparty_redeem_script_length() {
        use crate::input::{InputType, InputTypeDetection};

        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];
        let mut cntrprty_push = CNTRPRTY.to_vec();
        cntrprty_push.extend_from_slice(&[0x42; 4]);

        // A redeem script with eight instructions whose first push starts
        // with the CNTRPRTY prefix is detected. This pins the library's
        // current threshold: the real CounterParty P2SH redeem scripts seen
        // so far have nine instructions; the eight is not taken from the
        // CounterParty spec.
        let eight = p2sh_input_with_redeem_script(&cntrprty_push, 8, false);
        assert_eq!(eight.get_type().unwrap(), InputType::P2sh);
        let mut tx = counterparty_p2sh_tx();
        tx.input = vec![eight];
        assert!(is_p2sh_counterparty(&tx));

        // With seven instructions and the same first push it is not.
        let seven = p2sh_input_with_redeem_script(&cntrprty_push, 7, false);
        assert_eq!(seven.get_type().unwrap(), InputType::P2sh);
        let mut tx = counterparty_p2sh_tx();
        tx.input = vec![seven];
        assert!(!is_p2sh_counterparty(&tx));

        // a redeem script with seven instructions is skipped
        let short = p2sh_input_with_redeem_script(&[0x42], 7, false);
        assert_eq!(short.get_type().unwrap(), InputType::P2sh);
        let mut tx = counterparty_p2sh_tx();
        tx.input.insert(0, short);
        assert!(
            is_p2sh_counterparty(&tx),
            "a short redeem script must not hide the CounterParty input"
        );

        // a redeem script starting with an opcode instead of a data push is
        // skipped as well
        let opcode_first = p2sh_input_with_redeem_script(&[0x42], 8, true);
        assert_eq!(opcode_first.get_type().unwrap(), InputType::P2sh);
        let mut tx = counterparty_p2sh_tx();
        tx.input.insert(0, opcode_first);
        assert!(
            is_p2sh_counterparty(&tx),
            "a redeem script starting with an opcode must not hide the CounterParty input"
        );
    }

    /// Coinbase transactions are never CounterParty transactions, even when
    /// they carry data that decrypts to the CNTRPRTY prefix. The outpoint of
    /// a coinbase input has an all-zero txid, so such data is encrypted with
    /// an all-zero key.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_counterparty_detection_skips_coinbase() {
        use bitcoin::{OutPoint, Txid};

        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        for rawtx in [
            testdata::TX_COINBASE,
            testdata::TX_COINBASE_2,
            testdata::TX_COINBASE_WITNESS,
        ] {
            let tx = decode_tx(rawtx);
            assert!(tx.is_coinbase());
            assert!(!is_opreturn_counterparty(&tx));
            assert!(!is_p2ms_counterparty(&tx));
            assert!(!is_p2sh_counterparty(&tx));
        }

        let zero_txid = Txid::all_zeros();
        // Spends an output of the transaction with the all-zero txid. Unlike
        // the null outpoint, this is not a coinbase input.
        let non_null = OutPoint {
            txid: zero_txid,
            vout: 0,
        };
        assert!(!non_null.is_null());

        // OP_RETURN data encrypted with the all-zero key
        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 4]);
        let tx = counterparty_opreturn_tx_spending(&plaintext, zero_txid, non_null);
        assert!(!tx.is_coinbase());
        assert!(is_opreturn_counterparty(&tx));
        let tx = counterparty_opreturn_tx_spending(&plaintext, zero_txid, OutPoint::null());
        assert!(tx.is_coinbase());
        assert!(!is_opreturn_counterparty(&tx));

        // P2MS data re-encrypted with the all-zero key. Only the first
        // 1-of-3 output is kept, so the transaction has a single candidate.
        let mut tx = counterparty_p2ms_tx();
        let real_txid = tx.input[0].previous_output.txid;
        tx.output.truncate(1);
        let mut script = tx.output[0].script_pubkey.to_bytes();
        // OP_PUSHNUM_1 OP_PUSHBYTES_33 <pubkey marker> <31 byte payload> ...
        let payload = &mut script[3..35];
        counterparty_rc4(real_txid, payload);
        assert!(payload[1..].starts_with(&CNTRPRTY));
        counterparty_rc4(zero_txid, payload);
        tx.output[0].script_pubkey = bitcoin::ScriptBuf::from_bytes(script);

        tx.input[0].previous_output = non_null;
        assert!(!tx.is_coinbase());
        assert!(is_p2ms_counterparty(&tx));
        tx.input[0].previous_output = OutPoint::null();
        assert!(tx.is_coinbase());
        assert!(!is_p2ms_counterparty(&tx));

        // The P2SH detection cannot be tested like this: in a coinbase
        // transaction no redeem script is extracted from the input, so the
        // CounterParty data of a real transaction is not detected even
        // without the coinbase check.
        let mut tx = counterparty_p2sh_tx();
        tx.input[0].previous_output = OutPoint::null();
        assert!(tx.is_coinbase());
        assert!(!is_p2sh_counterparty(&tx));
    }

    /// CounterParty data encrypted for a transaction spending a different
    /// outpoint txid is not detected.
    #[test]
    #[cfg(feature = "counterparty")]
    fn test_counterparty_detection_with_wrong_key() {
        use bitcoin::{OutPoint, Txid};

        const CNTRPRTY: [u8; 8] = [0x43, 0x4e, 0x54, 0x52, 0x50, 0x52, 0x54, 0x59];

        // OP_RETURN: encrypted for one txid, spending another
        let mut plaintext = CNTRPRTY.to_vec();
        plaintext.extend_from_slice(&[0x42; 4]);
        let key_txid = Txid::from_byte_array([0x11; 32]);
        let tx = counterparty_opreturn_tx_spending(
            &plaintext,
            key_txid,
            OutPoint {
                txid: key_txid,
                vout: 0,
            },
        );
        assert!(is_opreturn_counterparty(&tx));
        let tx = counterparty_opreturn_tx_spending(
            &plaintext,
            key_txid,
            OutPoint {
                txid: Txid::from_byte_array([0x22; 32]),
                vout: 0,
            },
        );
        assert!(!is_opreturn_counterparty(&tx));

        // P2MS: a real transaction with a different first outpoint txid
        let mut tx = counterparty_p2ms_tx();
        assert!(is_p2ms_counterparty(&tx));
        tx.input[0].previous_output.txid = Txid::from_byte_array([0x22; 32]);
        assert!(!is_p2ms_counterparty(&tx));
    }
}
