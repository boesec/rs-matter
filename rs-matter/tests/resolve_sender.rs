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

//! A node that is reached at the address its mDNS answer came from, as it does
//! not answer at the one it announced.
//!
//! Device and controller each run the built-in mDNS responder, on an in-memory
//! link where the device's packets come from its link-local address. The device
//! announces a global address only, and packets to that one are lost.

#![cfg(all(
    feature = "std",
    feature = "async-io",
    not(feature = "case-responder-only"),
    not(feature = "max-resolve-candidates-1")
))]

use core::num::NonZeroU8;
use core::pin::pin;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::sync::Mutex;

use async_io::Async;

use rs_matter::cert::gen::VALID_FOREVER;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKey, CanonAeadKeyRef, CanonPkcSecretKey, Crypto, SecretKey,
    SigningSecretKey,
};
use rs_matter::dm::clusters::basic_info::BasicInfoConfig;
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::onboard::cac::RcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::respond::Responder;
use rs_matter::sc::{ExchangeInitiator, SecureChannel};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::mdns::builtin::{BuiltinMdns, Host};
use rs_matter::transport::network::mdns::MDNS_PORT;
use rs_matter::transport::network::{Address, NetworkReceive, NetworkSend, NoNetwork};
use rs_matter::utils::futures::{select, select3, Either};
use rs_matter::utils::sync::Notification;
use rs_matter::utils::timers::{with_timeout, Duration};
use rs_matter::{Matter, MATTER_PORT};

use crate::common::{create_localhost_socket_pair, init_env_logger};

#[allow(dead_code)]
mod common;

const FABRIC_ID: u64 = 1;
const CONTROLLER_NODE_ID: u64 = 100;
const DEVICE_NODE_ID: u64 = 200;

/// The interface both nodes are on
const INTERFACE: u32 = 7;

const CONTROLLER_LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const CONTROLLER_GLOBAL: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);

const DEVICE_LINK_LOCAL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const DEVICE_ON_LINK: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 2);
const DEVICE_OFF_LINK: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 2);

/// Short intervals, so that an address without an answer is given up soon
const DEV_DET: BasicInfoConfig = BasicInfoConfig {
    sai: Some(50),
    sii: Some(50),
    ..TEST_DEV_DET
};

/// The retry intervals a node has when it advertises none
const DEFAULT_INTERVALS_DEV_DET: BasicInfoConfig = BasicInfoConfig {
    sai: Some(300),
    sii: Some(500),
    ..TEST_DEV_DET
};

/// The mDNS packets on the way to one node
struct MdnsQueue {
    /// Where the packets come from
    from: Ipv6Addr,
    packets: Mutex<VecDeque<Vec<u8>>>,
    available: Notification,
}

impl MdnsQueue {
    fn new(from: Ipv6Addr) -> Self {
        Self {
            from,
            packets: Mutex::new(VecDeque::new()),
            available: Notification::new(),
        }
    }
}

impl NetworkSend for &MdnsQueue {
    async fn send_to(&mut self, data: &[u8], _addr: Address) -> Result<(), Error> {
        self.packets.lock().unwrap().push_back(data.to_vec());
        self.available.notify();

        Ok(())
    }
}

impl NetworkReceive for &MdnsQueue {
    async fn wait_available(&mut self) -> Result<(), Error> {
        while self.packets.lock().unwrap().is_empty() {
            self.available.wait().await;
        }

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        self.wait_available().await?;

        let packet = self.packets.lock().unwrap().pop_front().unwrap();
        buffer[..packet.len()].copy_from_slice(&packet);

        Ok((packet.len(), udp(self.from, MDNS_PORT, INTERFACE)))
    }
}

/// The controller's Matter socket. Only the device's link-local address leads to
/// the socket of the device; packets to any other one are lost.
struct ControllerSocket<'a> {
    socket: &'a Async<UdpSocket>,
    device: SocketAddr,
    /// Where the controller has sent to, without repetitions in a row
    sent_to: &'a Mutex<Vec<Address>>,
}

impl NetworkSend for ControllerSocket<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        {
            let mut sent_to = self.sent_to.lock().unwrap();

            if sent_to.last() != Some(&addr) {
                sent_to.push(addr);
            }
        }

        if addr == udp(DEVICE_LINK_LOCAL, MATTER_PORT, INTERFACE) {
            let mut socket = self.socket;
            NetworkSend::send_to(&mut socket, data, Address::Udp(self.device)).await?;
        }

        Ok(())
    }
}

impl NetworkReceive for ControllerSocket<'_> {
    async fn wait_available(&mut self) -> Result<(), Error> {
        let mut socket = self.socket;
        NetworkReceive::wait_available(&mut socket).await
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        let mut socket = self.socket;
        let (len, _) = NetworkReceive::recv_from(&mut socket, buffer).await?;

        Ok((len, udp(DEVICE_LINK_LOCAL, MATTER_PORT, INTERFACE)))
    }
}

fn udp(ip: Ipv6Addr, port: u16, scope_id: u32) -> Address {
    Address::Udp(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)))
}

/// The announced address is silent, so the session is established at the address
/// the answer came from.
#[test]
fn silent_announced_address_falls_back_to_the_sender() {
    let (result, sent_to) = connect(DEVICE_ON_LINK);

    result.unwrap();
    assert_eq!(
        sent_to,
        [
            udp(DEVICE_ON_LINK, MATTER_PORT, 0),
            udp(DEVICE_LINK_LOCAL, MATTER_PORT, INTERFACE),
        ]
    );
}

/// With the retry intervals of the specification, the address the answer came
/// from is tried while the announced one is still silent, not after its ten
/// seconds of retransmissions.
#[test]
fn silent_announced_address_holds_up_the_sender_for_a_moment_only() {
    let started = std::time::Instant::now();
    let (result, sent_to) = connect_with(DEVICE_ON_LINK, &DEFAULT_INTERVALS_DEV_DET);
    let took = started.elapsed();

    result.unwrap();
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    assert_eq!(
        sent_to,
        [
            udp(DEVICE_ON_LINK, MATTER_PORT, 0),
            udp(DEVICE_LINK_LOCAL, MATTER_PORT, INTERFACE),
        ]
    );
}

/// An answer about a node on another link comes from a proxy, so its sender is not
/// tried, and the attempt ends with the announced address.
#[test]
fn sender_of_an_answer_for_another_link_is_not_tried() {
    let (result, sent_to) = connect(DEVICE_OFF_LINK);

    assert_eq!(result.unwrap_err().code(), ErrorCode::TxTimeout);
    assert_eq!(sent_to, [udp(DEVICE_OFF_LINK, MATTER_PORT, 0)]);
}

/// Open an exchange with a device which announces `announced` only, and return
/// how it ended and the addresses that were tried.
fn connect(announced: Ipv6Addr) -> (Result<(), Error>, Vec<Address>) {
    connect_with(announced, &DEV_DET)
}

/// As `connect`, for nodes with the retry intervals of `dev_det`.
fn connect_with(
    announced: Ipv6Addr,
    dev_det: &BasicInfoConfig<'_>,
) -> (Result<(), Error>, Vec<Address>) {
    init_env_logger();

    let crypto = test_only_crypto();

    let device = Matter::new(dev_det, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);
    let controller = Matter::new(dev_det, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);
    let fab_idx = join_fabric(&crypto, &device, &controller);

    let (device_socket, controller_socket) = create_localhost_socket_pair();
    let sent_to = Mutex::new(Vec::new());
    let controller_net = || ControllerSocket {
        socket: &controller_socket,
        device: device_socket.get_ref().local_addr().unwrap(),
        sent_to: &sent_to,
    };

    let to_device = MdnsQueue::new(CONTROLLER_LINK_LOCAL);
    let to_controller = MdnsQueue::new(DEVICE_LINK_LOCAL);

    let result = futures_lite::future::block_on(async {
        let device_host = Host {
            hostname: "DEVICE",
            ip: Ipv4Addr::UNSPECIFIED,
            ipv6: &[announced],
        };
        let controller_host = Host {
            hostname: "CONTROLLER",
            ip: Ipv4Addr::UNSPECIFIED,
            ipv6: &[CONTROLLER_LINK_LOCAL, CONTROLLER_GLOBAL],
        };

        let mut device_mdns = BuiltinMdns::new();
        let mut controller_mdns = BuiltinMdns::new();

        let responder = Responder::new(
            "device",
            SecureChannel::new(&device, &crypto, &()),
            &device,
            0,
        );

        let device_run = pin!(async {
            let transport = pin!(device.run(&crypto, &device_socket, &device_socket, NoNetwork));
            let respond = pin!(responder.run::<1>());
            let mdns = pin!(device_mdns.run(
                &to_controller,
                &to_device,
                &device_host,
                None,
                Some(INTERFACE),
                &device,
                &crypto,
            ));

            select3(transport, respond, mdns).await
        });

        let transport =
            pin!(controller.run(&crypto, controller_net(), controller_net(), NoNetwork));
        let mdns = pin!(controller_mdns.run(
            &to_device,
            &to_controller,
            &controller_host,
            None,
            Some(INTERFACE),
            &controller,
            &crypto,
        ));

        let test = pin!(with_timeout(
            Duration::from_secs(30),
            Exchange::initiate(&controller, &crypto, fab_idx, DEVICE_NODE_ID),
        ));

        match select(select3(device_run, transport, mdns), test).await {
            Either::First(_) => panic!("A node quit"),
            Either::Second(result) => result.expect("Neither connected nor given up").map(|_| ()),
        }
    });

    (result, sent_to.into_inner().unwrap())
}

/// Put both nodes on the same new fabric, and return its index on the controller.
fn join_fabric<C: Crypto>(crypto: &C, device: &Matter<'_>, controller: &Matter<'_>) -> NonZeroU8 {
    let mut rcac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
    let (rcac_key, rcac) = rcac_gen.generate(crypto, FABRIC_ID, VALID_FOREVER).unwrap();

    let mut noc_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut noc_gen = NocGenerator::create(rcac_key.reference(), rcac, &[], &mut noc_buf).unwrap();

    let ipk = CanonAeadKey::new();
    let ipk: CanonAeadKeyRef<'_> = ipk.reference();

    let mut join = |matter: &Matter<'_>, node_id| {
        let key = crypto.generate_secret_key().unwrap();
        let mut csr_buf = [0; 256];
        let csr = key.csr(&mut csr_buf).unwrap();
        let mut key_canon = CanonPkcSecretKey::new();
        key.write_canon(&mut key_canon).unwrap();

        let noc = noc_gen
            .generate(crypto, csr, node_id, &[], VALID_FOREVER)
            .unwrap();

        matter.with_state(|state| {
            state
                .fabrics
                .add(
                    crypto,
                    key_canon.reference(),
                    rcac,
                    noc,
                    &[],
                    Some(ipk),
                    0xFFF1,
                    CONTROLLER_NODE_ID,
                )
                .unwrap()
                .fab_idx()
        })
    };

    join(device, DEVICE_NODE_ID);
    join(controller, CONTROLLER_NODE_ID)
}
