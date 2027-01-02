/*
 *
 *    Copyright (c) 2027 Project CHIP Authors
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

//! A commissioner whose BLE link is lost during the PASE handshake.

#![cfg(all(feature = "std", feature = "async-io"))]

#[allow(dead_code)]
mod common;

use core::future::Future;

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

use futures_lite::future::{block_on, zip};

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::respond::Responder;
use rs_matter::sc::pase::{CommWindowState, MAX_COMM_WINDOW_TIMEOUT_SECS};
use rs_matter::sc::{ExchangeInitiator as _, OpCode, SecureChannel};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{
    Address, BtAddr, Ipv4Addr, NetworkReceive, NetworkSend, NoNetwork, SocketAddr, SocketAddrV4,
};
use rs_matter::utils::futures::{select, select3, Coalesce, Either, Either3};
use rs_matter::utils::timers::{Duration, Instant, Timer};
use rs_matter::Matter;

use crate::common::{init_env_logger, TEST_CTL_DET_MRP, TEST_DEV_DET_MRP};

const LINK: BtAddr = BtAddr([6, 0, 0, 0, 0, 1]);
const NEXT_LINK: BtAddr = BtAddr([6, 0, 0, 0, 0, 2]);
/// One whose commissioner is refused, and the network does not take the answer. Not at an
/// address of UDP: the commissioner would send its message again, and the node would hold up
/// all others until it got to acknowledge that.
const STALLED_LINK: Address = Address::Btp(BtAddr([6, 0, 0, 0, 0, 3]));

const PASSCODE: u32 = 20202021;
const WRONG_PASSCODE: u32 = 31415926;

/// How many failed attempts close the commissioning window.
const MAX_FAILURES: usize = 20;

/// The longest that something may take which happens at once. Less than the half a minute that
/// the node waits for the next message of a handshake, and as much as a busy machine may need:
/// a handshake is a lot of computing in a debug build.
const AT_ONCE: Duration = Duration::from_secs(20);

/// Where in the handshake a link is lost: the message of the commissioner that does not get
/// through any more, and the passcode the commissioner has.
const STAGES: [(OpCode, u32); 3] = [
    // The node waits for it after the PBKDFParamRequest
    (OpCode::PASEPake1, PASSCODE),
    // ... and for this one after the PASEPake1
    (OpCode::PASEPake3, PASSCODE),
    // The commissioner knows from the PASEPake2 that its passcode is wrong
    (OpCode::StatusReport, WRONG_PASSCODE),
];

fn on_network(port: u16) -> Address {
    Address::Udp(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)))
}

type Packets = VecDeque<(Address, Vec<u8>)>;

/// What the commissioners and the node send each other. Every address is a link of its own
/// between the two, named the same on both sides.
#[derive(Default)]
struct Wire {
    to_node: Mutex<Packets>,
    to_commissioners: Mutex<Packets>,
    /// The address whose packets to the node stay on the way, from the first one with the
    /// opcode on, and these packets.
    held: Mutex<Option<(Address, OpCode, Packets)>>,
    /// The address that the node does not get rid of its packets for.
    stalled: Mutex<Option<Address>>,
    /// Whether the node is at sending a packet to that address, and so can send no other.
    stuck: Mutex<bool>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap()
}

impl Wire {
    fn hold(&self, addr: Address, opcode: OpCode) {
        *lock(&self.held) = Some((addr, opcode, Packets::new()));
    }

    /// Wait until a packet is held.
    async fn holding(&self) {
        until(|| {
            lock(&self.held)
                .as_ref()
                .is_some_and(|(_, _, packets)| !packets.is_empty())
        })
        .await
    }

    /// Deliver what was held.
    fn release(&self) {
        if let Some((_, _, packets)) = lock(&self.held).take() {
            lock(&self.to_node).extend(packets);
        }
    }

    /// Drop what was held.
    fn discard(&self) {
        *lock(&self.held) = None;
    }

    /// Wait until the node cannot send, because of the address that is stalled.
    async fn stuck(&self) {
        until(|| *lock(&self.stuck)).await
    }

    fn stall(&self, addr: Option<Address>) {
        *lock(&self.stalled) = addr;
    }
}

/// The opcode of an unsecured message.
fn opcode(packet: &[u8]) -> u8 {
    let src = if packet[0] & 0x04 != 0 { 8 } else { 0 };
    let dst = [0, 8, 2, 0][usize::from(packet[0] & 0x03)];

    packet[8 + src + dst + 1]
}

/// Wait until `condition` holds, which it has to do at once.
async fn until(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + AT_ONCE;

    while !condition() {
        assert!(Instant::now() < deadline, "it takes too long");
        Timer::after(Duration::from_millis(1)).await;
    }
}

struct NodeEnd<'a>(&'a Wire);

struct CommissionerEnd<'a>(&'a Wire);

impl NetworkSend for NodeEnd<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        while *lock(&self.0.stalled) == Some(addr) {
            *lock(&self.0.stuck) = true;
            Timer::after(Duration::from_millis(1)).await;
        }
        *lock(&self.0.stuck) = false;

        lock(&self.0.to_commissioners).push_back((addr, data.to_vec()));

        Ok(())
    }
}

impl NetworkSend for CommissionerEnd<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        if let Some((held, from, packets)) = lock(&self.0.held).as_mut() {
            if *held == addr && (!packets.is_empty() || opcode(data) == *from as u8) {
                packets.push_back((addr, data.to_vec()));
                return Ok(());
            }
        }

        lock(&self.0.to_node).push_back((addr, data.to_vec()));

        Ok(())
    }
}

async fn available(packets: &Mutex<Packets>) {
    while lock(packets).is_empty() {
        Timer::after(Duration::from_millis(1)).await;
    }
}

async fn receive(packets: &Mutex<Packets>, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
    available(packets).await;

    let (addr, data) = lock(packets).pop_front().unwrap();
    buffer[..data.len()].copy_from_slice(&data);

    Ok((data.len(), addr))
}

impl NetworkReceive for NodeEnd<'_> {
    async fn wait_available(&mut self) -> Result<(), Error> {
        available(&self.0.to_node).await;
        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        receive(&self.0.to_node, buffer).await
    }
}

impl NetworkReceive for CommissionerEnd<'_> {
    async fn wait_available(&mut self) -> Result<(), Error> {
        available(&self.0.to_commissioners).await;
        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        receive(&self.0.to_commissioners, buffer).await
    }
}

/// A node with an open commissioning window, and its commissioners.
struct Setup<'a, C> {
    node: &'a Matter<'a>,
    /// All commissioners, each at an address of its own.
    commissioners: &'a Matter<'a>,
    wire: &'a Wire,
    crypto: C,
}

impl<C: Crypto> Setup<'_, C> {
    /// Set up a PASE session at `addr`.
    async fn establish(&self, addr: Address, passcode: u32) -> Result<(), Error> {
        Exchange::establish_pase(self.commissioners, &self.crypto, addr, passcode)
            .await
            .map(|_| ())
    }

    /// Begin a handshake on `link`, and lose the link when the node waits for `opcode`.
    async fn lose(&self, link: BtAddr, opcode: OpCode, passcode: u32) {
        self.wire.hold(Address::Btp(link), opcode);

        let mut handshake = core::pin::pin!(self.establish(Address::Btp(link), passcode));
        let mut holding = core::pin::pin!(self.wire.holding());

        match select(&mut handshake, &mut holding).await {
            // One that found out about its passcode has nothing to wait for
            Either::First(result) => {
                assert_eq!(result.unwrap_err().code(), ErrorCode::PasscodeMismatch);
                self.wire.holding().await;
            }
            Either::Second(()) => (),
        }

        assert!(self.in_progress());
        self.node.link_lost(link, false);
        self.wire.discard();
    }

    /// Whether the node is at a handshake, and refuses another one.
    fn in_progress(&self) -> bool {
        self.node
            .with_state(|state| state.pase.session_timeout.is_some())
    }

    fn window_is_open(&self) -> bool {
        matches!(self.node.comm_window_state(), CommWindowState::Open { .. })
    }

    /// All sessions of the node, also the one that a handshake has reserved.
    fn sessions(&self) -> usize {
        self.node.with_state(|state| state.sessions.iter().count())
    }

    /// Whether all sessions of the node with `addr` are secure ones.
    fn is_secured(&self, addr: Address) -> bool {
        self.node.with_state(|state| {
            state
                .sessions
                .iter()
                .filter(|sess| sess.get_peer_addr() == addr)
                .all(|sess| sess.is_encrypted())
        })
    }

    fn sessions_with(&self, addr: Address) -> usize {
        self.node.with_state(|state| {
            state
                .sessions
                .iter()
                .filter(|sess| sess.get_peer_addr() == addr)
                .count()
        })
    }
}

/// Play `scenario` with a node whose commissioning window is open.
macro_rules! play {
    ($scenario:expr) => {{
        init_env_logger();

        let node = Matter::new(&TEST_DEV_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
        let commissioners = Matter::new(&TEST_CTL_DET_MRP, TEST_DEV_COMM, &TEST_DEV_ATT, 0);
        let crypto = test_only_crypto();
        let wire = Wire::default();

        node.open_basic_comm_window(MAX_COMM_WINDOW_TIMEOUT_SECS, &crypto, &())
            .unwrap();

        let sc = SecureChannel::new(&node, &crypto, &());
        let responder = Responder::new("node", sc, &node, 0);

        let setup = Setup {
            node: &node,
            commissioners: &commissioners,
            wire: &wire,
            crypto: &crypto,
        };

        let mut nodes = core::pin::pin!(select(
            node.run(&crypto, NodeEnd(&wire), NodeEnd(&wire), NoNetwork),
            commissioners.run(
                &crypto,
                CommissionerEnd(&wire),
                CommissionerEnd(&wire),
                NoNetwork,
            ),
        )
        .coalesce());
        let mut responding = core::pin::pin!(responder.run::<4>());
        let mut scenario = core::pin::pin!($scenario(&setup));

        match block_on(select3(&mut nodes, &mut responding, &mut scenario)) {
            Either3::Third(()) => (),
            Either3::First(result) | Either3::Second(result) => {
                panic!("a node stopped before the end: {result:?}")
            }
        }
    }};
}

/// Fail if `future` does not complete at once.
async fn at_once<F: Future>(future: F) -> F::Output {
    let mut future = core::pin::pin!(future);
    let mut timeout = core::pin::pin!(Timer::after(AT_ONCE));

    match select(&mut future, &mut timeout).await {
        Either::First(output) => output,
        Either::Second(_) => panic!("it takes too long"),
    }
}

/// The next commissioner gets through, wherever in the handshake the link of the one before
/// was lost. It used to be told that the node is busy, for about half a minute.
#[test]
fn a_lost_handshake_makes_room_for_the_next_commissioner() {
    for (opcode, passcode) in STAGES {
        play!(async |setup: &Setup<'_, _>| {
            setup.lose(LINK, opcode, passcode).await;

            at_once(setup.establish(Address::Btp(NEXT_LINK), PASSCODE))
                .await
                .unwrap();

            // Nothing is left of the first one
            assert_eq!(setup.sessions_with(Address::Btp(LINK)), 0);
            until(|| setup.sessions() == 1).await;
        });
    }
}

/// Every handshake that loses its link is one failed attempt, no less and no more: the 20th of
/// them closes the commissioning window.
#[test]
fn every_lost_handshake_counts_once() {
    for (opcode, passcode) in STAGES {
        play!(async |setup: &Setup<'_, _>| {
            for attempt in 1..=MAX_FAILURES {
                let link = BtAddr([6, 0, 0, 0, 1, attempt as u8]);
                setup.lose(link, opcode, passcode).await;

                until(|| !setup.in_progress()).await;
                assert_eq!(
                    setup.window_is_open(),
                    attempt < MAX_FAILURES,
                    "attempt {attempt}, {opcode:?}"
                );
                until(|| setup.sessions() == 0).await;
            }
        });
    }
}

/// A handshake at another address goes on, over BLE and over the network.
#[test]
fn a_handshake_at_another_address_goes_on() {
    for addr in [Address::Btp(NEXT_LINK), on_network(5541)] {
        for opcode in [OpCode::PASEPake1, OpCode::PASEPake3] {
            play!(async |setup: &Setup<'_, _>| {
                setup.wire.hold(addr, opcode);

                let (established, ()) = zip(setup.establish(addr, PASSCODE), async {
                    setup.wire.holding().await;

                    // The link of one that was refused meanwhile, too
                    let refused = setup.establish(Address::Btp(LINK), PASSCODE).await;
                    assert_eq!(refused.unwrap_err().code(), ErrorCode::Busy);

                    setup.node.link_lost(LINK, false);
                    Timer::after(Duration::from_millis(100)).await;
                    assert!(setup.in_progress());

                    setup.wire.release();
                })
                .await;

                established.unwrap();
                until(|| !setup.in_progress()).await;

                // The transport removes the unsecured session a moment after the handler is
                // done with it, once its TX buffer is free
                until(|| setup.sessions_with(addr) == 1).await;
                assert!(setup.is_secured(addr));
            });
        }
    }
}

/// A commissioner that is refused because of another one, and whose link is lost before it is
/// told so, neither ends the handshake of the other one nor counts as a failed attempt.
#[test]
fn a_refused_handshake_does_not_end_the_one_in_progress() {
    play!(async |setup: &Setup<'_, _>| {
        let addr = on_network(5541);

        setup.wire.hold(addr, OpCode::PASEPake1);

        let (established, ()) = zip(setup.establish(addr, PASSCODE), async {
            setup.wire.holding().await;

            // The network takes the answer to this one, and then nothing else
            setup.wire.stall(Some(STALLED_LINK));

            let (refused, ()) = zip(setup.establish(STALLED_LINK, PASSCODE), async {
                setup.wire.stuck().await;

                for attempt in 1..=MAX_FAILURES {
                    let link = BtAddr([6, 0, 0, 0, 1, attempt as u8]);
                    let mut lost = core::pin::pin!(setup.establish(Address::Btp(link), PASSCODE));
                    let mut received = core::pin::pin!(async {
                        until(|| setup.sessions_with(Address::Btp(link)) == 1).await;
                        // Until a handler took it, and waits for the network
                        Timer::after(Duration::from_millis(20)).await;
                    });
                    select(&mut lost, &mut received).await;

                    setup.node.link_lost(link, false);
                    Timer::after(Duration::from_millis(20)).await;
                    assert!(setup.in_progress());
                }

                setup.wire.stall(None);
            })
            .await;
            assert_eq!(refused.unwrap_err().code(), ErrorCode::Busy);

            assert!(setup.window_is_open());
            setup.wire.release();
        })
        .await;

        established.unwrap();
    });
}

/// The link is lost when the node has verified the passcode, and before it gets to say so. The
/// session goes with the link, and so does the fail-safe that it armed; also when the network
/// keeps the node from sending.
#[test]
fn a_handshake_that_succeeds_as_its_link_is_lost_leaves_nothing() {
    play!(async |setup: &Setup<'_, _>| {
        let addr = Address::Btp(LINK);

        setup.wire.hold(addr, OpCode::PASEPake3);

        {
            let mut handshake = core::pin::pin!(setup.establish(addr, PASSCODE));
            let mut holding = core::pin::pin!(setup.wire.holding());
            select(&mut handshake, &mut holding).await;
        }

        setup.wire.stall(Some(STALLED_LINK));

        {
            let mut refused = core::pin::pin!(setup.establish(STALLED_LINK, PASSCODE));
            let mut lost = core::pin::pin!(async {
                setup.wire.stuck().await;

                setup.wire.release();
                until(|| setup.node.with_state(|state| state.failsafe.is_armed())).await;
                // The unsecured session and the one of the commissioner
                assert_eq!(setup.sessions_with(addr), 2);
                assert!(setup.in_progress());

                setup.node.link_lost(LINK, false);
                until(|| !setup.in_progress()).await;
            });
            assert!(matches!(
                select(&mut refused, &mut lost).await,
                Either::Second(())
            ));
        }

        assert_eq!(setup.sessions_with(addr), 0);
        // The Interaction Model, which takes an expired one back, does not run here
        let expires_at = setup.node.with_state(|state| state.failsafe.expires_at());
        assert!(expires_at.is_some_and(|at| at <= Instant::now()));

        setup.wire.stall(None);
        at_once(setup.establish(Address::Btp(NEXT_LINK), PASSCODE))
            .await
            .unwrap();
    });
}
