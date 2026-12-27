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

#![cfg(all(feature = "std", feature = "async-io"))]

#[allow(dead_code)]
mod common;

use core::pin::pin;

use log::info;

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::respond::Responder;
use rs_matter::sc::pase::{PaseInitiator, MAX_COMM_WINDOW_TIMEOUT_SECS};
use rs_matter::sc::{
    complete_with_status, ExchangeInitiator as _, OpCode, SCStatusCodes, SecureChannel,
};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, NoNetwork};
use rs_matter::utils::futures::{select, Coalesce, Either};
use rs_matter::utils::timers::{Duration, Timer};

use rs_matter::Matter;

use crate::common::{
    create_localhost_socket_pair, init_env_logger, run_device_controller, run_with_transport,
    secure_sessions_peer_mrp_params, TEST_CTL_DET_MRP, TEST_DEV_DET_MRP,
};

/// Test that a full PASE handshake succeeds between two in-process Matter instances.
///
/// The controller initiates a PASE session using `PaseInitiator`, while the device
/// runs a `SecureChannel` responder that handles the handshake. On success the
/// unsecured session is upgraded to a secure PASE session.
#[test]
fn test_pase_handshake() {
    init_env_logger();

    futures_lite::future::block_on(async {
        let device_matter = Matter::new(&TEST_DEV_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);

        let controller_matter = Matter::new(&TEST_CTL_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);

        let crypto = test_only_crypto();

        let (device_socket, controller_socket) = create_localhost_socket_pair();
        let peer_addr = Address::Udp(device_socket.get_ref().local_addr().unwrap());

        // Open commissioning window so the device accepts PBKDFParamRequest
        device_matter
            .open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())
            .unwrap();

        // Device side: transport + SecureChannel responder
        let sc = SecureChannel::new(&device_matter, &crypto, &());
        let responder = Responder::new("device", sc, &device_matter, 0);

        let device_fut = async {
            select(
                device_matter.run(&crypto, &device_socket, &device_socket, NoNetwork),
                responder.run::<4>(),
            )
            .coalesce()
            .await
        };

        // Controller side: transport + PASE handshake
        let controller_fut = run_with_transport(
            controller_matter.run(&crypto, &controller_socket, &controller_socket, NoNetwork),
            run_pase_handshake(&controller_matter, &crypto, peer_addr),
        );

        run_device_controller(device_fut, controller_fut)
            .await
            .unwrap();

        // The PASE session paces the device by the SAI / SII it advertised in
        // PBKDFParamResponse.
        let params = secure_sessions_peer_mrp_params(&controller_matter);
        assert_eq!(params.len(), 1);
        for (sai, sii, _) in params {
            assert_eq!((sai, sii), (700, 9000));
        }

        // ... and the device paces the controller by what it advertised in
        // PBKDFParamRequest.
        let params = secure_sessions_peer_mrp_params(&device_matter);
        assert_eq!(params.len(), 1);
        for (sai, sii, _) in params {
            assert_eq!((sai, sii), (650, 8000));
        }
    });
}

/// Test that the initiator tells a busy device from one with another passcode.
///
/// The device does one PASE handshake at a time. While another commissioner is at it, it says
/// that it is busy, and takes the next one afterwards.
#[test]
fn test_pase_busy_and_passcode_mismatch() {
    init_env_logger();

    futures_lite::future::block_on(async {
        let device_matter = Matter::new(&TEST_DEV_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
        let controller_matter = Matter::new(&TEST_CTL_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
        let crypto = test_only_crypto();

        let (device_socket, controller_socket) = create_localhost_socket_pair();
        let peer_addr = Address::Udp(device_socket.get_ref().local_addr().unwrap());

        device_matter
            .open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())
            .unwrap();

        let sc = SecureChannel::new(&device_matter, &crypto, &());
        let responder = Responder::new("device", sc, &device_matter, 0);

        let device_fut = async {
            select(
                device_matter.run(&crypto, &device_socket, &device_socket, NoNetwork),
                responder.run::<4>(),
            )
            .coalesce()
            .await
        };

        let establish =
            |passcode| Exchange::establish_pase(&controller_matter, &crypto, peer_addr, passcode);

        let test = async {
            // Another commissioner begins and leaves the device waiting for its Pake1.
            let mut other =
                Exchange::initiate_plaintext(controller_matter.transport(), &crypto, peer_addr)
                    .await?;
            other
                .send_with(|_, wb| {
                    wb.copy_from_slice(&PBKDF_PARAM_REQUEST)?;
                    Ok(Some(OpCode::PBKDFParamRequest.into()))
                })
                .await?;
            let answer = other.recv().await?.meta().proto_opcode;
            assert_eq!(answer, OpCode::PBKDFParamResponse as u8);
            other.acknowledge().await?;

            for _ in 0..2 {
                assert_eq!(
                    establish(20202021).await.unwrap_err().code(),
                    ErrorCode::Busy
                );
            }

            // It gives up, and the device is free again.
            complete_with_status(&mut other, SCStatusCodes::InvalidParameter, &[]).await?;
            drop(other);

            assert_eq!(
                establish(31415926).await.unwrap_err().code(),
                ErrorCode::PasscodeMismatch
            );

            establish(20202021).await.map(|_| ())
        };

        let controller_fut = run_with_transport(
            controller_matter.run(&crypto, &controller_socket, &controller_socket, NoNetwork),
            async {
                let mut test = pin!(test);
                let mut timeout = pin!(Timer::after(Duration::from_secs(30)));

                match select(&mut test, &mut timeout).await {
                    Either::First(result) => result,
                    Either::Second(_) => panic!("PASE handshakes timed out after 30 seconds"),
                }
            },
        );

        run_device_controller(device_fut, controller_fut)
            .await
            .unwrap();
    });
}

/// A PBKDFParamRequest: the initiator random, the session ID 1, the passcode ID 0 and no PBKDF
/// parameters.
const PBKDF_PARAM_REQUEST: [u8; 45] = {
    let mut req = [0; 45];
    let head = [0x15, 0x30, 0x01, 32];
    let tail = [0x24, 0x02, 0x01, 0x24, 0x03, 0x00, 0x28, 0x04, 0x18];
    let mut i = 0;
    while i < head.len() {
        req[i] = head[i];
        i += 1;
    }
    i = 0;
    while i < tail.len() {
        req[head.len() + 32 + i] = tail[i];
        i += 1;
    }
    req
};

async fn run_pase_handshake<C: Crypto>(
    matter: &Matter<'_>,
    crypto: &C,
    peer_addr: Address,
) -> Result<(), Error> {
    info!("Creating unsecured session and initiating PASE handshake...");

    let exchange = Exchange::initiate_plaintext(matter.transport(), crypto, peer_addr).await?;
    info!("Exchange initiated: {}", exchange.id());

    info!("Starting PASE handshake...");

    let mut pase_fut = pin!(PaseInitiator::perform(
        matter, exchange, crypto, 20202021, None
    ));
    let mut timeout = pin!(Timer::after(Duration::from_secs(30)));

    let result = match select(&mut pase_fut, &mut timeout).await {
        Either::First(result) => result,
        Either::Second(_) => panic!("PASE handshake timed out after 30 seconds"),
    };

    result?;

    info!("PASE handshake completed successfully - secure session established");
    Ok(())
}
