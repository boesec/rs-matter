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

//! A node which announces two addresses, where the first one that is tried
//! stays silent, answers late or answers at once.
//!
//! Device and controller each run the built-in mDNS responder on an in-memory
//! link. The Matter packets of the controller go through a link that treats each
//! of the two addresses in its own way. The nodes keep the retry intervals of the
//! specification, so the tests run in real time.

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
use std::time::Instant;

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
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{select, select3, select4, Either};
use rs_matter::utils::sync::Notification;
use rs_matter::utils::timers::{with_timeout, Duration, Timer};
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
/// Two addresses of another prefix than the controller's, so that these are all
/// the addresses to try, whatever else a resolve may take from an answer
const DEVICE_ADDRS: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 2),
    Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 3),
];

/// The retry intervals a node has when it advertises none
const DEV_DET: BasicInfoConfig = BasicInfoConfig {
    sai: Some(300),
    sii: Some(500),
    ..TEST_DEV_DET
};

/// How many times a message is sent to a peer that never acknowledges it
const TRANSMISSIONS: usize = 6;

/// How long a node may take to remove what a handshake has left behind. A
/// handshake that the peer has dropped is given up after the retransmissions.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(20);

/// What happens to the packets the controller sends to one address of the device
#[derive(Copy, Clone, Debug)]
enum Path {
    /// They arrive at once
    Open,
    /// They are lost
    Silent,
    /// The first ones are lost, the others arrive at once
    LosesFirst(usize),
    /// They arrive after so many milliseconds
    Late(u64),
}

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

/// The link between the Matter sockets of controller and device
struct Link {
    /// The paths to the address the controller sends to first, and to the other one
    paths: [Path; 2],
    state: Mutex<LinkState>,
}

#[derive(Default)]
struct LinkState {
    /// The addresses of the device in the order the controller first sent to them
    addrs: Vec<Address>,
    /// How many packets the controller has sent to each of `addrs`
    sent: Vec<usize>,
    /// The packets under way: when they arrive, and the index of their address
    late: Vec<(Instant, usize, Vec<u8>)>,
    /// The index of the address at which the device last received a packet. Its
    /// own packets come from there.
    answers_from: Option<usize>,
}

impl Link {
    fn new(paths: [Path; 2]) -> Self {
        Self {
            paths,
            state: Mutex::new(LinkState::default()),
        }
    }

    /// How many packets the controller has sent to the address it tried first,
    /// and to the other one
    fn sent(&self) -> [usize; 2] {
        let state = self.state.lock().unwrap();

        [0, 1].map(|index| state.sent.get(index).copied().unwrap_or(0))
    }
}

/// The controller's Matter socket, on the link
struct ControllerSocket<'a> {
    socket: &'a Async<UdpSocket>,
    device: SocketAddr,
    link: &'a Link,
}

impl ControllerSocket<'_> {
    /// Pass on the packets which arrive late, when their time has come
    async fn deliver_late(&self) -> Result<(), Error> {
        loop {
            Timer::after(Duration::from_millis(5)).await;

            let due = {
                let mut state = self.link.state.lock().unwrap();
                let now = Instant::now();

                let due = state
                    .late
                    .iter()
                    .position(|(at, _, _)| *at <= now)
                    .map(|index| state.late.remove(index));

                if let Some((_, index, _)) = &due {
                    state.answers_from = Some(*index);
                }

                due
            };

            if let Some((_, _, data)) = due {
                let mut socket = self.socket;
                NetworkSend::send_to(&mut socket, &data, Address::Udp(self.device)).await?;
            }
        }
    }
}

impl NetworkSend for ControllerSocket<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        let arrives = {
            let mut state = self.link.state.lock().unwrap();

            let index = match state.addrs.iter().position(|known| *known == addr) {
                Some(index) => index,
                None => {
                    state.addrs.push(addr);
                    state.sent.push(0);
                    state.addrs.len() - 1
                }
            };

            state.sent[index] += 1;

            let path = *self
                .link
                .paths
                .get(index)
                .expect("The device has two addresses");

            match path {
                Path::Open => true,
                Path::Silent => false,
                Path::LosesFirst(lost) => state.sent[index] > lost,
                Path::Late(ms) => {
                    let at = Instant::now() + std::time::Duration::from_millis(ms);
                    state.late.push((at, index, data.to_vec()));

                    false
                }
            }
            .then(|| state.answers_from = Some(index))
            .is_some()
        };

        if arrives {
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

        let state = self.link.state.lock().unwrap();
        let from = state.addrs[state.answers_from.expect("The device has received nothing")];

        Ok((len, from))
    }
}

fn udp(ip: Ipv6Addr, port: u16, scope_id: u32) -> Address {
    Address::Udp(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id)))
}

/// How an attempt to open an exchange with the device went
struct Outcome {
    result: Result<(), Error>,
    /// How long the attempt took
    took: std::time::Duration,
    /// How many packets the controller sent to the address it tried first, and to
    /// the other one
    sent: [usize; 2],
    /// The sessions the controller and the device are left with
    sessions: [Vec<SessionMode>; 2],
}

impl Outcome {
    /// Assert that both nodes are left with the CASE session and nothing else:
    /// neither an unsecured session, which would still have an exchange, nor a
    /// session that was reserved for a handshake.
    fn assert_one_session_each(&self) {
        for sessions in &self.sessions {
            assert_eq!(sessions.len(), 1, "{sessions:?}");
            assert!(
                matches!(sessions[0], SessionMode::Case { .. }),
                "{sessions:?}"
            );
        }
    }
}

/// The first address is silent. The second one is tried after a moment, not after
/// all retransmissions to the first one, which take about ten seconds.
#[test]
fn silent_first_address_holds_up_the_second_for_a_moment_only() {
    let outcome = connect([Path::Silent, Path::Open]);

    outcome.result.as_ref().unwrap();
    assert!(
        outcome.took < std::time::Duration::from_secs(3),
        "{:?}",
        outcome.took
    );
    // Not before the first address had its chance
    assert!(
        outcome.took >= std::time::Duration::from_secs(1),
        "{:?}",
        outcome.took
    );
    assert!(outcome.sent[0] >= 3, "{:?}", outcome.sent);
    outcome.assert_one_session_each();
}

/// Both addresses answer, so the second one is not needed.
#[test]
fn second_address_is_left_alone_when_the_first_answers() {
    let outcome = connect([Path::Open, Path::Open]);

    outcome.result.as_ref().unwrap();
    assert_eq!(outcome.sent[1], 0);
    assert!(
        outcome.took < std::time::Duration::from_secs(1),
        "{:?}",
        outcome.took
    );
    outcome.assert_one_session_each();
}

/// The first address loses one packet. That is what the first retransmission is
/// for, so the second address is still not needed.
#[test]
fn second_address_is_left_alone_when_the_first_loses_a_packet() {
    let outcome = connect([Path::LosesFirst(1), Path::Open]);

    outcome.result.as_ref().unwrap();
    assert_eq!(outcome.sent[1], 0);
    outcome.assert_one_session_each();
}

/// The packets to the first address take longer than the second one is held
/// back, and longer than the handshake at the second one. To the device, those
/// that arrive after the handshake are a new one, which the controller knows
/// nothing of. The device gives it up after its retransmissions, as it does for
/// every peer that went away, and the session that was established stays.
#[test]
fn first_address_delivers_after_the_handshake() {
    let outcome = connect([Path::Late(1500), Path::Open]);

    outcome.result.as_ref().unwrap();
    assert!(
        outcome.took < std::time::Duration::from_secs(3),
        "{:?}",
        outcome.took
    );
    outcome.assert_one_session_each();
}

/// The first address starts to answer when the second one is tried, so the
/// device gets the same message at both addresses at the same time.
#[test]
fn first_address_answers_when_the_second_is_tried() {
    let outcome = connect([Path::LosesFirst(2), Path::Open]);

    outcome.result.as_ref().unwrap();
    assert!(
        outcome.took < std::time::Duration::from_secs(3),
        "{:?}",
        outcome.took
    );
    outcome.assert_one_session_each();
}

/// Neither address answers. That takes as long as it did when one address was
/// tried after the other, and each one gets all of its transmissions.
#[test]
fn neither_address_answers() {
    let outcome = connect([Path::Silent, Path::Silent]);

    assert_eq!(outcome.result.unwrap_err().code(), ErrorCode::TxTimeout);
    // Two attempts, of 9.2 to 11.6 seconds each
    assert!(
        outcome.took < std::time::Duration::from_secs(24),
        "{:?}",
        outcome.took
    );
    assert_eq!(outcome.sent[0], TRANSMISSIONS);
    assert!(outcome.sent[1] >= TRANSMISSIONS, "{:?}", outcome.sent);

    for sessions in &outcome.sessions {
        assert!(sessions.is_empty(), "{sessions:?}");
    }
}

/// Open an exchange with a device that announces two addresses, with the given
/// paths to the one that the controller tries first and to the other one.
fn connect(paths: [Path; 2]) -> Outcome {
    init_env_logger();

    let crypto = test_only_crypto();

    let device = Matter::new(&DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);
    let controller = Matter::new(&DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);
    let fab_idx = join_fabric(&crypto, &device, &controller);

    let (device_socket, controller_socket) = create_localhost_socket_pair();
    let link = Link::new(paths);
    let controller_net = || ControllerSocket {
        socket: &controller_socket,
        device: device_socket.get_ref().local_addr().unwrap(),
        link: &link,
    };

    let to_device = MdnsQueue::new(CONTROLLER_LINK_LOCAL);
    let to_controller = MdnsQueue::new(DEVICE_LINK_LOCAL);

    let (result, took) = futures_lite::future::block_on(async {
        let device_host = Host {
            hostname: "DEVICE",
            ip: Ipv4Addr::UNSPECIFIED,
            ipv6: &DEVICE_ADDRS,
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
        let late = controller_net();
        let late = pin!(late.deliver_late());

        let test = pin!(async {
            let started = Instant::now();

            let result = with_timeout(
                Duration::from_secs(40),
                Exchange::initiate(&controller, &crypto, fab_idx, DEVICE_NODE_ID),
            )
            .await
            .expect("Neither connected nor given up")
            .map(|_| ());

            let took = started.elapsed();

            // Until both nodes have removed what the handshake needed, or
            // long enough for a handshake to be given up
            let left = if result.is_ok() { 1 } else { 0 };
            let settled = || {
                link.state.lock().unwrap().late.is_empty()
                    && [&controller, &device].iter().all(|matter| {
                        matter.with_state(|state| state.sessions.iter().count()) == left
                    })
            };

            // ... for a while, as a packet may still be under way
            let mut settled_since = None;

            while started.elapsed() < took + SETTLE {
                if !settled() {
                    settled_since = None;
                } else if settled_since
                    .get_or_insert_with(Instant::now)
                    .elapsed()
                    .as_millis()
                    >= 1000
                {
                    break;
                }

                Timer::after(Duration::from_millis(50)).await;
            }

            (result, took)
        });

        match select(select4(device_run, transport, mdns, late), test).await {
            Either::First(_) => panic!("A node quit"),
            Either::Second(outcome) => outcome,
        }
    });

    let sessions = [&controller, &device].map(|matter| {
        matter.with_state(|state| {
            state
                .sessions
                .iter()
                .map(|session| session.get_session_mode().clone())
                .collect::<Vec<_>>()
        })
    });

    println!("{paths:?}: {took:?}, sent {:?}", link.sent());

    Outcome {
        result,
        took,
        sent: link.sent(),
        sessions,
    }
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
