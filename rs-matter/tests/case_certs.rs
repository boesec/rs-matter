/*
 *
 *    Copyright (c) 2026 Project CHIP Authors
 *
 *    Licensed under the Apache License, Version 2.0 (the "License");
 *    you may not use this file except in compliance with the License.
 *    You may obtain a copy of the License at
 *
 *        http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing, software
 *    distributed under the License is distributed on an "AS IS" BASIS,
 *    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *    See the License for the specific language governing permissions and
 *    limitations under the License.
 */

//! What a node does in CASE with the certificates of its peer: those outside their validity
//! period are accepted, other faults are not. Each in both directions, i.e. with the faulty
//! chain at the device and at the controller.

#![cfg(all(feature = "std", feature = "async-io"))]

use core::pin::pin;

use rs_matter::cert::gen::Validity;
use rs_matter::cert::{CertRef, MAX_CERT_TLV_AND_ASN1_LEN};
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKeyRef, CanonPkcSecretKey, CanonPkcSignature, Crypto, SecretKey,
    SigningSecretKey,
};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::onboard::cac::{IcacGenerator, RcacGenerator};
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::respond::Responder;
use rs_matter::rtc::{TimeGranularity, TimeSource};
use rs_matter::sc::case::CaseInitiator;
use rs_matter::sc::SecureChannel;
use rs_matter::tlv::TLVElement;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, NoNetwork};
use rs_matter::utils::futures::{select, Coalesce};
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::Matter;

use crate::common::{
    create_localhost_socket_pair, init_env_logger, run_device_controller, run_with_transport,
    secure_sessions_peer_mrp_params, TEST_CTL_DET_MRP, TEST_DEV_DET_MRP,
};

#[allow(dead_code)]
mod common;

const FABRIC_ID: u64 = 1;
const CONTROLLER_NODE_ID: u64 = 100;
const DEVICE_NODE_ID: u64 = 200;

/// The time of the node that checks, in seconds of the Matter epoch
const NOW: u32 = 800_000_000;
const HOUR: u32 = 3600;

const CURRENT: Validity = Validity {
    not_before: NOW - 24 * HOUR,
    not_after: NOW + 24 * HOUR,
};
const EXPIRED: Validity = Validity {
    not_before: NOW - 24 * HOUR,
    not_after: NOW - 2 * HOUR,
};
const NOT_YET: Validity = Validity {
    not_before: NOW + 2 * HOUR,
    not_after: 0,
};

/// The key purposes `serverAuth` and `clientAuth` of a NOC, and the former twice
const SERVER_AND_CLIENT_AUTH: &[u8] = &[0x36, 3, 0x04, 1, 0x04, 2, 0x18];
const SERVER_AUTH: &[u8] = &[0x36, 3, 0x04, 1, 0x04, 1, 0x18];

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Side {
    /// The responder of CASE
    Device,
    /// The initiator
    Controller,
}

/// What is wrong with the chain of the peer, besides its validity periods
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Fault {
    None,
    /// The signature of the NOC is changed
    Signature,
    /// NOC and ICAC are of another root, for the same fabric ID
    Issuer,
    /// The NOC is not for clients
    Usage,
}

/// The validity periods of the root, of the ICAC and of the NOC
type Validities = (Validity, Validity, Validity);

/// The certificates and the key of a node, and the time it has
struct Credentials {
    rcac: Vec<u8>,
    icac: Vec<u8>,
    noc: Vec<u8>,
    key: CanonPkcSecretKey,
    now: u32,
}

/// Signs intermediate certificates and NOCs
struct Root {
    key: CanonPkcSecretKey,
    cert: Vec<u8>,
}

impl Root {
    fn new<C: Crypto>(crypto: &C, validity: Validity) -> Self {
        let mut buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut generator = RcacGenerator::new(&mut buf);
        let (key, cert) = generator.generate(crypto, FABRIC_ID, validity).unwrap();

        Self {
            key: CanonPkcSecretKey::new_from_ref(key.reference()),
            cert: cert.to_vec(),
        }
    }

    /// The credentials of a node, whose NOC is issued over an ICAC
    fn issue<C: Crypto>(
        &self,
        crypto: &C,
        node_id: u64,
        (icac, noc): (Validity, Validity),
        fault: Fault,
        now: u32,
    ) -> Credentials {
        let mut icac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut noc_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut csr_buf = [0; 256];

        let mut icac_gen = IcacGenerator::new(&mut icac_buf);
        let (icac_key, icac) = icac_gen
            .generate(crypto, self.key.reference(), &self.cert, icac)
            .unwrap();

        let secret_key = crypto.generate_secret_key().unwrap();
        let csr = secret_key.csr(&mut csr_buf).unwrap();
        let mut key = CanonPkcSecretKey::new();
        secret_key.write_canon(&mut key).unwrap();

        let mut noc = NocGenerator::create(icac_key.reference(), &self.cert, icac, &mut noc_buf)
            .unwrap()
            .generate(crypto, csr, node_id, &[], noc)
            .unwrap()
            .to_vec();

        // The signature, of 64 bytes, is right before the end of the certificate
        let end = noc.len() - 1;
        match fault {
            Fault::Signature => noc[end - 1] ^= 1,
            Fault::Usage => {
                let len = SERVER_AUTH.len();
                let pos = noc
                    .windows(len)
                    .position(|part| part == SERVER_AND_CLIENT_AUTH)
                    .unwrap();
                noc[pos..pos + len].copy_from_slice(SERVER_AUTH);

                let mut asn1 = [0; 1024];
                let len = CertRef::new(TLVElement::new(&noc))
                    .as_asn1(&mut asn1)
                    .unwrap();
                let mut signature = CanonPkcSignature::new();
                crypto
                    .secret_key(icac_key.reference())
                    .unwrap()
                    .sign(&asn1[..len], &mut signature)
                    .unwrap();
                noc[end - 64..end].copy_from_slice(signature.access());
            }
            Fault::None | Fault::Issuer => (),
        }

        Credentials {
            rcac: self.cert.clone(),
            icac: icac.to_vec(),
            noc,
            key,
            now,
        }
    }
}

/// Install `credentials` in `matter`, and set its clock
fn install<C: Crypto>(matter: &Matter<'_>, crypto: &C, credentials: &Credentials) {
    matter.with_state(|state| {
        state.rtc.set_utc_time(
            credentials.now as u64 * 1_000_000,
            TimeGranularity::Microseconds,
            TimeSource::Admin,
            &(),
        );
        assert!(state.rtc.utc_time().reliable_secs().is_some());

        state
            .fabrics
            .add(
                crypto,
                credentials.key.reference(),
                &credentials.rcac,
                &credentials.noc,
                &credentials.icac,
                Some(CanonAeadKeyRef::new(&[2; 16])),
                0xfff1,
                CONTROLLER_NODE_ID,
            )
            .unwrap();
    });
}

/// A CASE handshake where the chain of `peer` has the given periods and the given fault.
///
/// For the clock of the other side they are as [`NOW`] has it. The clock of `peer` is within
/// all of them, so that only one side can have something to refuse.
fn handshake(peer: Side, validities: Validities, fault: Fault) -> Result<(), ErrorCode> {
    init_env_logger();

    let crypto = test_only_crypto();
    let (of_root, of_icac, of_noc) = validities;

    let root = Root::new(&crypto, of_root);
    let other_root = Root::new(&crypto, of_root);

    let peer_now = [of_root, of_icac, of_noc]
        .iter()
        .map(|validity| validity.not_before)
        .max()
        .unwrap()
        + HOUR;

    let credentials = |side, node_id| {
        if side != peer {
            return root.issue(&crypto, node_id, (CURRENT, CURRENT), Fault::None, NOW);
        }

        let issuer = match fault {
            Fault::Issuer => &other_root,
            _ => &root,
        };
        let mut credentials = issuer.issue(&crypto, node_id, (of_icac, of_noc), fault, peer_now);
        credentials.rcac = root.cert.clone();
        credentials
    };

    let device = Matter::new(&TEST_DEV_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    let controller = Matter::new(&TEST_CTL_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
    install(&device, &crypto, &credentials(Side::Device, DEVICE_NODE_ID));
    install(
        &controller,
        &crypto,
        &credentials(Side::Controller, CONTROLLER_NODE_ID),
    );

    let (device_socket, controller_socket) = create_localhost_socket_pair();
    let addr = Address::Udp(device_socket.get_ref().local_addr().unwrap());

    let sc = SecureChannel::new(&device, &crypto, &());
    let responder = Responder::new("device", sc, &device, 0);

    let run_device = async {
        select(
            device.run(&crypto, &device_socket, &device_socket, NoNetwork),
            responder.run::<4>(),
        )
        .coalesce()
        .await
    };

    let initiate = async {
        let exchange = Exchange::initiate_plaintext(controller.transport(), &crypto, addr).await?;
        let fab_idx = 1.try_into().unwrap();

        CaseInitiator::perform(
            &controller,
            exchange,
            &crypto,
            fab_idx,
            DEVICE_NODE_ID,
            None,
        )
        .await
    };
    let run_controller = run_with_transport(
        controller.run(&crypto, &controller_socket, &controller_socket, NoNetwork),
        async {
            let mut timeout = pin!(async {
                Timer::after(Duration::from_secs(30)).await;
                panic!("CASE handshake timed out after 30 seconds")
            });

            select(&mut pin!(initiate), &mut timeout).coalesce().await
        },
    );

    let result: Result<(), Error> =
        futures_lite::future::block_on(run_device_controller(run_device, run_controller));

    // Both sides have a session, or none
    let sessions = usize::from(result.is_ok());
    assert_eq!(secure_sessions_peer_mrp_params(&controller).len(), sessions);
    assert_eq!(secure_sessions_peer_mrp_params(&device).len(), sessions);

    result.map_err(|err| err.code())
}

/// A handshake where one certificate at a time of `peer`, or all, have the period `validity`
fn handshakes_outside(peer: Side, validity: Validity) {
    for (certs, validities) in [
        ("root", (validity, CURRENT, CURRENT)),
        ("ICAC", (CURRENT, validity, CURRENT)),
        ("NOC", (CURRENT, CURRENT, validity)),
        ("all", (validity, validity, validity)),
    ] {
        assert_eq!(
            handshake(peer, validities, Fault::None),
            Ok(()),
            "{certs} of the {peer:?}"
        );
    }
}

#[test]
fn expired_certificates_of_the_controller_are_accepted() {
    handshakes_outside(Side::Controller, EXPIRED);
}

#[test]
fn expired_certificates_of_the_device_are_accepted() {
    handshakes_outside(Side::Device, EXPIRED);
}

#[test]
fn certificates_of_the_controller_that_are_not_valid_yet_are_accepted() {
    handshakes_outside(Side::Controller, NOT_YET);
}

#[test]
fn certificates_of_the_device_that_are_not_valid_yet_are_accepted() {
    handshakes_outside(Side::Device, NOT_YET);
}

/// The other faults are refused, whether the chain is within its validity periods or not.
#[test]
fn other_faults_are_refused() {
    for validity in [CURRENT, EXPIRED, NOT_YET] {
        for (fault, reason) in [
            (Fault::Signature, ErrorCode::InvalidSignature),
            (Fault::Issuer, ErrorCode::InvalidAuthKey),
            (Fault::Usage, ErrorCode::InvalidData),
        ] {
            let validities = (validity, validity, validity);

            assert_eq!(handshake(Side::Device, validities, fault), Err(reason));
            // Here the device refuses. The controller only gets a status report.
            assert_eq!(
                handshake(Side::Controller, validities, fault),
                Err(ErrorCode::Invalid),
                "{fault:?}"
            );
        }
    }
}
