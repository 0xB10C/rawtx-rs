//! Checks the signatures and public keys of a selection of the test
//! transactions against a table of expected values.

use rawtx_rs::bitcoin::consensus::deserialize;
use rawtx_rs::bitcoin::Transaction;
use rawtx_rs::input::{InputType, InputTypeDetection};
use rawtx_rs::output::{OpReturnFlavor, OutputType, OutputTypeDetection};
use rawtx_rs::script::{
    DEREncoding, PubKeyInfo, PubkeyType, Signature, SignatureInfo, SignatureType,
};
use rawtx_rs::testdata;

struct Testcase {
    name: &'static str,
    rawtx: &'static str,
    inputs: Vec<Input>,
    outputs: Vec<Output>,
}

struct Input {
    in_type: InputType,
    signatures: Vec<ExpectedSignature>,
    pubkeys: Vec<PubKeyInfo>,
}

struct Output {
    out_type: OutputType,
    pubkeys: Vec<PubKeyInfo>,
}

struct ExpectedSignature {
    length: usize,
    sig_hash: u8,
    low_r: bool,
    low_s: bool,
    der_encoded: DEREncoding,
}

/// Shorthand for an expected signature.
fn sig(
    length: usize,
    sig_hash: u8,
    low_r: bool,
    low_s: bool,
    der_encoded: DEREncoding,
) -> ExpectedSignature {
    ExpectedSignature {
        length,
        sig_hash,
        low_r,
        low_s,
        der_encoded,
    }
}

/// Shorthand for an expected public key.
fn pk(compressed: bool, pubkey_type: PubkeyType) -> PubKeyInfo {
    PubKeyInfo {
        compressed,
        pubkey_type,
    }
}

/// Shorthand for a number of identical compressed ECDSA public keys.
fn compressed_ecdsa_keys(count: usize) -> Vec<PubKeyInfo> {
    (0..count).map(|_| pk(true, PubkeyType::ECDSA)).collect()
}

fn testcases() -> Vec<Testcase> {
    vec![
        Testcase {
            name: "TX_P2PK",
            rawtx: testdata::TX_P2PK,
            inputs: vec![Input {
                in_type: InputType::P2pk,
                signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2PKH",
            rawtx: testdata::TX_P2PKH,
            inputs: vec![Input {
                in_type: InputType::P2pkh,
                signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2PKH_LAX_DER",
            rawtx: testdata::TX_P2PKH_LAX_DER,
            inputs: vec![Input {
                in_type: InputType::P2pkhLaxDer,
                signatures: vec![sig(75, 0x01, true, true, DEREncoding::SigTooLong)],
                pubkeys: vec![pk(false, PubkeyType::ECDSA)],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2SH",
            rawtx: testdata::TX_P2SH,
            inputs: vec![Input {
                in_type: InputType::P2sh,
                signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA), pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![
                Output {
                    out_type: OutputType::P2pkh,
                    pubkeys: vec![],
                },
                Output {
                    out_type: OutputType::P2sh,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_P2SH_RSK",
            rawtx: testdata::TX_P2SH_RSK,
            inputs: vec![Input {
                in_type: InputType::P2sh,
                signatures: vec![
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                    sig(71, 0x01, true, true, DEREncoding::Valid),
                    sig(71, 0x01, true, true, DEREncoding::Valid),
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                ],
                pubkeys: compressed_ecdsa_keys(13),
            }],
            outputs: vec![
                Output {
                    out_type: OutputType::P2pkh,
                    pubkeys: vec![],
                },
                Output {
                    out_type: OutputType::P2sh,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_P2SH_P2WPKH",
            rawtx: testdata::TX_P2SH_P2WPKH,
            inputs: vec![Input {
                in_type: InputType::P2shP2wpkh,
                signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2sh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2SH_P2WSH",
            rawtx: testdata::TX_P2SH_P2WSH,
            inputs: vec![Input {
                in_type: InputType::P2shP2wsh,
                signatures: vec![
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                    sig(71, 0x01, true, true, DEREncoding::Valid),
                ],
                pubkeys: vec![
                    pk(true, PubkeyType::ECDSA),
                    pk(true, PubkeyType::ECDSA),
                    pk(true, PubkeyType::ECDSA),
                ],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2WPKH",
            rawtx: testdata::TX_P2WPKH,
            inputs: vec![Input {
                in_type: InputType::P2wpkh,
                signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2wpkhV0,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2WSH",
            rawtx: testdata::TX_P2WSH,
            inputs: vec![Input {
                in_type: InputType::P2wsh,
                signatures: vec![
                    sig(71, 0x01, true, true, DEREncoding::Valid),
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                ],
                pubkeys: vec![pk(true, PubkeyType::ECDSA), pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![
                Output {
                    out_type: OutputType::P2sh,
                    pubkeys: vec![],
                },
                Output {
                    out_type: OutputType::P2wshV0,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_P2WSH_NON_MULTISIG",
            rawtx: testdata::TX_P2WSH_NON_MULTISIG,
            inputs: vec![Input {
                in_type: InputType::P2wsh,
                signatures: vec![sig(72, 0x01, false, true, DEREncoding::Valid)],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2wpkhV0,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2TRKP",
            rawtx: testdata::TX_P2TRKP,
            inputs: vec![
                Input {
                    in_type: InputType::P2trkp,
                    signatures: vec![sig(65, 0x01, true, true, DEREncoding::NotApplicable)],
                    pubkeys: vec![],
                },
                Input {
                    in_type: InputType::P2wpkh,
                    signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                    pubkeys: vec![pk(true, PubkeyType::ECDSA)],
                },
            ],
            outputs: vec![
                Output {
                    out_type: OutputType::P2tr,
                    pubkeys: vec![pk(true, PubkeyType::Schnorr)],
                },
                Output {
                    out_type: OutputType::P2wpkhV0,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_P2TRSP",
            rawtx: testdata::TX_P2TRSP,
            inputs: vec![Input {
                in_type: InputType::P2trsp,
                // The library reports 0x01 for the implicit sighash of a 64
                // byte Schnorr signature. BIP-341 defines it as 0x00
                // (SIGHASH_DEFAULT).
                signatures: vec![sig(64, 0x01, true, false, DEREncoding::NotApplicable)],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2wpkhV0,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2MS_1OF2",
            rawtx: testdata::TX_P2MS_1OF2,
            inputs: vec![Input {
                in_type: InputType::P2ms,
                signatures: vec![sig(73, 0x01, false, false, DEREncoding::Valid)],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2ms,
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
        },
        Testcase {
            name: "TX_P2MS_2OF3",
            rawtx: testdata::TX_P2MS_2OF3,
            inputs: vec![Input {
                in_type: InputType::P2ms,
                signatures: vec![
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                    sig(72, 0x01, false, true, DEREncoding::Valid),
                ],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_P2TR_OUTPUT",
            rawtx: testdata::TX_P2TR_OUTPUT,
            inputs: vec![
                Input {
                    in_type: InputType::P2wpkh,
                    signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                    pubkeys: vec![pk(true, PubkeyType::ECDSA)],
                },
                Input {
                    in_type: InputType::P2wpkh,
                    signatures: vec![sig(71, 0x01, true, true, DEREncoding::Valid)],
                    pubkeys: vec![pk(true, PubkeyType::ECDSA)],
                },
            ],
            outputs: vec![
                Output {
                    out_type: OutputType::P2tr,
                    pubkeys: vec![pk(true, PubkeyType::Schnorr)],
                },
                Output {
                    out_type: OutputType::P2tr,
                    pubkeys: vec![pk(true, PubkeyType::Schnorr)],
                },
                Output {
                    out_type: OutputType::P2wpkhV0,
                    pubkeys: vec![],
                },
                Output {
                    out_type: OutputType::P2tr,
                    pubkeys: vec![pk(true, PubkeyType::Schnorr)],
                },
            ],
        },
        Testcase {
            name: "TX_P2MS_OUTPUT",
            rawtx: testdata::TX_P2MS_OUTPUT,
            inputs: vec![Input {
                in_type: InputType::P2pkh,
                signatures: vec![sig(70, 0x01, true, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![
                Output {
                    out_type: OutputType::P2ms,
                    pubkeys: vec![pk(true, PubkeyType::ECDSA)],
                },
                Output {
                    out_type: OutputType::P2pkh,
                    pubkeys: vec![],
                },
                Output {
                    out_type: OutputType::P2pkh,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_P2MS_OUTPUT_2",
            rawtx: testdata::TX_P2MS_OUTPUT_2,
            inputs: vec![Input {
                in_type: InputType::P2pkh,
                signatures: vec![sig(72, 0x01, false, true, DEREncoding::Valid)],
                pubkeys: vec![pk(true, PubkeyType::ECDSA)],
            }],
            outputs: vec![
                Output {
                    out_type: OutputType::P2ms,
                    pubkeys: vec![pk(true, PubkeyType::ECDSA)],
                },
                Output {
                    out_type: OutputType::P2pkh,
                    pubkeys: vec![],
                },
            ],
        },
        Testcase {
            name: "TX_INSCRIPTION",
            rawtx: testdata::TX_INSCRIPTION,
            inputs: vec![Input {
                in_type: InputType::P2trsp,
                // 0x01 is the library's value for the implicit sighash of a
                // 64 byte Schnorr signature, BIP-341 defines it as 0x00.
                signatures: vec![sig(64, 0x01, false, true, DEREncoding::NotApplicable)],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::P2tr,
                pubkeys: vec![pk(true, PubkeyType::Schnorr)],
            }],
        },
        Testcase {
            name: "TX_P2A",
            rawtx: testdata::TX_P2A,
            inputs: vec![Input {
                in_type: InputType::P2a,
                signatures: vec![],
                pubkeys: vec![],
            }],
            outputs: vec![Output {
                out_type: OutputType::OpReturn(OpReturnFlavor::Unspecified),
                pubkeys: vec![],
            }],
        },
        Testcase {
            name: "TX_UNKNOWN_INPUT",
            rawtx: testdata::TX_UNKNOWN_INPUT,
            inputs: vec![
                Input {
                    in_type: InputType::P2sh,
                    signatures: vec![],
                    pubkeys: vec![],
                },
                Input {
                    in_type: InputType::P2sh,
                    signatures: vec![],
                    pubkeys: vec![],
                },
                Input {
                    in_type: InputType::P2sh,
                    signatures: vec![],
                    pubkeys: vec![],
                },
            ],
            outputs: vec![Output {
                out_type: OutputType::P2pkh,
                pubkeys: vec![],
            }],
        },
    ]
}

/// Covers the transactions in `testcases()`, which is a selection of the
/// transactions in `testdata::ALL_TRANSACTIONS`, not all of them.
#[test]
fn signatures_and_pubkeys_of_the_test_transactions() {
    for testcase in testcases().iter() {
        let tx: Transaction = deserialize(&hex::decode(testcase.rawtx).unwrap()).unwrap();
        assert_eq!(tx.input.len(), testcase.inputs.len(), "{}", testcase.name);
        assert_eq!(tx.output.len(), testcase.outputs.len(), "{}", testcase.name);

        for (index, (input, expected)) in tx.input.iter().zip(testcase.inputs.iter()).enumerate() {
            let at = format!("{} input {}", testcase.name, index);

            assert_eq!(input.get_type().unwrap(), expected.in_type, "{}", at);

            let signature_infos = SignatureInfo::all_from(input).unwrap();
            assert_eq!(
                signature_infos.len(),
                expected.signatures.len(),
                "number of signatures of {}",
                at
            );
            // Passing the input type explicitly must give the same result.
            assert_eq!(
                SignatureInfo::all_from_with_type(input, expected.in_type).unwrap(),
                signature_infos,
                "{}",
                at
            );

            for (i, (info, expected)) in signature_infos
                .iter()
                .zip(expected.signatures.iter())
                .enumerate()
            {
                let at = format!("{} signature {}", at, i);
                assert_eq!(info.length, expected.length, "length of {}", at);
                assert_eq!(info.sig_hash, expected.sig_hash, "sighash flag of {}", at);
                assert_eq!(info.low_r(), expected.low_r, "low r of {}", at);
                assert_eq!(info.low_s(), expected.low_s, "low s of {}", at);
                assert_eq!(
                    info.der_encoded, expected.der_encoded,
                    "DER encoding of {}",
                    at
                );

                // The DER verdict always applies to an ECDSA signature, even
                // when it isn't strictly DER encoded, and never to a Schnorr
                // signature.
                match info.signature {
                    SignatureType::Ecdsa(_) => {
                        assert_ne!(info.der_encoded, DEREncoding::NotApplicable, "{}", at)
                    }
                    SignatureType::Schnorr(_) => {
                        assert_eq!(info.der_encoded, DEREncoding::NotApplicable, "{}", at)
                    }
                }
            }

            assert_eq!(
                PubKeyInfo::from_input(input).unwrap(),
                expected.pubkeys,
                "public keys of {}",
                at
            );
            assert_eq!(
                PubKeyInfo::from_input_with_type(input, expected.in_type).unwrap(),
                expected.pubkeys,
                "public keys of {}",
                at
            );
        }

        for (index, (output, expected)) in tx.output.iter().zip(testcase.outputs.iter()).enumerate()
        {
            let at = format!("{} output {}", testcase.name, index);

            assert_eq!(output.get_type(), expected.out_type, "{}", at);
            assert_eq!(
                PubKeyInfo::from_output(output).unwrap(),
                expected.pubkeys,
                "public keys of {}",
                at
            );
            assert_eq!(
                PubKeyInfo::from_output_with_type(output, expected.out_type).unwrap(),
                expected.pubkeys,
                "public keys of {}",
                at
            );
        }
    }
}

/// Returns every data push of the script_sig followed by every witness item
/// of the input, as they appear in the transaction. The signatures that
/// `SignatureInfo::all_from()` finds are taken from these, in this order.
/// Parsing stops at the first error, as some script_sigs (e.g. of coinbase
/// inputs) aren't valid scripts.
fn pushed_items(input: &rawtx_rs::bitcoin::TxIn) -> Vec<Vec<u8>> {
    let mut items: Vec<Vec<u8>> = input
        .script_sig
        .instructions()
        .map_while(Result::ok)
        .filter_map(|instruction| instruction.push_bytes().map(|b| b.as_bytes().to_vec()))
        .collect();
    items.extend(input.witness.iter().map(|item| item.to_vec()));
    items
}

/// Every signature found in a test transaction must also be recognized as a
/// signature by the byte slice based helpers when they are given the bytes
/// exactly as they appear in the transaction, including any lax DER encoding
/// or padding.
#[test]
fn found_signatures_are_recognized_as_signatures() {
    let mut ecdsa = 0;
    let mut lax_ecdsa = 0;
    let mut schnorr = 0;
    let mut schnorr_with_sighash = 0;

    for rawtx in testdata::ALL_TRANSACTIONS.iter() {
        let tx: Transaction = deserialize(&hex::decode(rawtx).unwrap()).unwrap();

        for (index, input) in tx.input.iter().enumerate() {
            let items = pushed_items(input);
            let mut remaining = items.iter();

            for info in SignatureInfo::all_from(input).unwrap().iter() {
                let at = format!("input {} of {}", index, tx.compute_txid());

                // Find the pushed item the signature was parsed from. The
                // signatures are found in the order they are pushed, so the
                // search continues after the previous match.
                let bytes = remaining
                    .find(|bytes| {
                        let parsed = match info.signature {
                            SignatureType::Ecdsa(_) => SignatureInfo::from_u8_slice_ecdsa(bytes),
                            SignatureType::Schnorr(_) => {
                                SignatureInfo::from_u8_slice_schnorr(bytes)
                            }
                        };
                        parsed.as_ref() == Some(info)
                    })
                    .unwrap_or_else(|| panic!("no pushed item holds the signature of {}", at));
                assert_eq!(bytes.len(), info.length, "{}", at);

                match info.signature {
                    SignatureType::Ecdsa(_) => {
                        ecdsa += 1;
                        assert_eq!(*bytes.last().unwrap(), info.sig_hash, "{}", at);
                        assert!(bytes.is_ecdsa_signature(false), "{}", at);
                        assert!(bytes.is_signature(), "{}", at);
                        // The strict helper only accepts the signatures that
                        // are strictly DER encoded. The others, like the 75
                        // byte one of TX_P2PKH_LAX_DER, are only recognized
                        // by the lax helper above.
                        assert_eq!(
                            bytes.is_ecdsa_signature(true),
                            info.der_encoded == DEREncoding::Valid,
                            "strict DER of {}",
                            at
                        );
                        if info.der_encoded != DEREncoding::Valid {
                            lax_ecdsa += 1;
                        }
                        // is_schnorr_signature() is a length check, so a DER
                        // signature with short R and S values can pass it:
                        // including the sighash byte, such a signature can be
                        // 64 or 65 bytes long. Those lengths are skipped.
                        if !matches!(bytes.len(), 64 | 65) {
                            assert!(!bytes.is_schnorr_signature(), "{}", at);
                        }
                    }
                    SignatureType::Schnorr(signature) => {
                        schnorr += 1;
                        assert!(bytes.is_schnorr_signature(), "{}", at);
                        assert!(bytes.is_signature(), "{}", at);
                        assert!(!bytes.is_ecdsa_signature(false), "{}", at);
                        assert_eq!(&bytes[..64], signature.as_ref(), "{}", at);
                        // Only a 65 byte signature carries a sighash flag. For
                        // a 64 byte one the reported flag is implied and not
                        // part of the pushed bytes.
                        if info.length == 65 {
                            schnorr_with_sighash += 1;
                            assert_eq!(bytes[64], info.sig_hash, "{}", at);
                        } else {
                            assert_eq!(info.length, 64, "{}", at);
                        }
                    }
                }
            }
        }
    }

    // Make sure we actually looked at signatures of all kinds.
    assert!(ecdsa > 20, "only found {} ECDSA signatures", ecdsa);
    assert!(
        lax_ecdsa > 0,
        "found no ECDSA signature that isn't strict DER"
    );
    assert!(schnorr > 2, "only found {} Schnorr signatures", schnorr);
    assert!(
        schnorr_with_sighash > 0,
        "found no Schnorr signature with a sighash flag"
    );
}
