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

//! One node sends a command to a group, another one - a member of the group -
//! receives and executes it.
//!
//! The sender obfuscates the header of the message (header privacy, the `P`
//! flag) unless told otherwise, as the Matter SDK and matter.js do. The tests
//! look at the datagrams between the two nodes: at what the header shows, at
//! where they go, at what the member does with one it has seen before, and at
//! the message counter of a sender that was restarted.

#![cfg(all(feature = "std", feature = "groups"))]

#[allow(dead_code)]
mod common;

use core::cell::RefCell;
use core::future::pending;
use core::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use core::num::NonZeroU8;

use std::collections::VecDeque;

use rs_matter::acl::{AclEntry, AuthMode};
use rs_matter::cert::gen::VALID_FOREVER;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::{
    test_only_crypto, CanonAeadKey, CanonPkcSecretKey, Crypto, Rng, SecretKey, SigningSecretKey,
    AEAD_CANON_KEY_LEN,
};
use rs_matter::dm::clusters::app::on_off::{
    test::TestOnOffDeviceLogic, ClusterHandler as _, NoLevelControl, OnOffHandler,
};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::devices::{DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_ROOT_NODE};
use rs_matter::dm::{
    AsyncHandler, Cluster, DmError, DmErrorCode, Endpoint, InvokeContext, InvokeReply,
    MatchContext, Node, Privilege, ReadContext, ReadReply,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::fabric::GroupKeyMapping;
use rs_matter::group_keys::{GroupEpochKeyEntry, GroupKeySet};
use rs_matter::im::{
    CmdDataTag, CmdPath, ImStatusErrorCode, InteractionModel, InteractionModelState,
};
use rs_matter::onboard::cac::RcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::persist::{
    DummyKvBlobStore, KvBlobStore, MemKvBlobStore, PersistError, GROUP_DATA_COUNTER_KEY,
};
use rs_matter::respond::Responder;
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::network::{Address, NetworkReceive, NetworkSend, NoNetwork};
use rs_matter::transport::session::GROUP_DATA_CTR_EPOCH;
use rs_matter::transport::MatterBuffers;
use rs_matter::utils::futures::{block_on, select, select4, Coalesce};
use rs_matter::utils::ipv6::compute_group_multicast_addr;
use rs_matter::utils::storage::Vec;
use rs_matter::utils::sync::Notification;
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::{Matter, MATTER_PORT};

use crate::common::init_env_logger;

const FABRIC_ID: u64 = 0x0102_0304_0506_0708;
const ADMIN_NODE_ID: u64 = 1;
const SENDER_NODE_ID: u64 = 0x0000_0000_1234_5678;
const MEMBER_NODE_ID: u64 = 200;
const GROUP_ID: u16 = 0x0101;
const KEY_SET_ID: u16 = 42;
const EPOCH_KEY: [u8; AEAD_CANON_KEY_LEN] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

const LIGHT_ENDPOINT: u16 = 1;
const ON_OFF: Cluster<'static> = OnOffHandler::<'_, TestOnOffDeviceLogic, NoLevelControl>::CLUSTER;
const CMD_ON: u32 = 0x01;

const NODE: Node<'static> = Node {
    endpoints: &[
        Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], &[]),
        Endpoint::new(LIGHT_ENDPOINT, &[DEV_TYPE_ON_OFF_LIGHT], &[ON_OFF]),
    ],
};

/// The offsets in a group data message: the Security Flags, and the part of
/// the header that privacy covers, which for a group data message is the
/// Message Counter, the Source Node ID and the Group ID.
const SEC_FLAGS: usize = 3;
const CTR: core::ops::Range<usize> = 4..8;
const SRC_NODE_ID: core::ops::Range<usize> = 8..16;
const DST_GROUP_ID: core::ops::Range<usize> = 16..18;
const SEC_FLAG_PRIVACY: u8 = 0x80;
const SEC_FLAG_GROUP: u8 = 0x01;

/// The address the member sees the sender at.
const SENDER_ADDR: Address = Address::Udp(SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
    MATTER_PORT,
    0,
    0,
)));

/// Counts the commands it is invoked with.
struct Recorder(RefCell<usize>);

impl Recorder {
    fn invoked(&self) -> usize {
        *self.0.borrow()
    }
}

impl AsyncHandler for Recorder {
    async fn read(&self, _ctx: impl ReadContext, _reply: impl ReadReply) -> Result<(), DmError> {
        Err(DmErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute).into())
    }

    async fn invoke(
        &self,
        ctx: impl InvokeContext,
        _reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        assert_eq!(ctx.cmd().endpoint_id, LIGHT_ENDPOINT);
        assert_eq!(ctx.cmd().cmd_id, CMD_ON);

        *self.0.borrow_mut() += 1;

        Ok(())
    }

    fn bump_dataver(&self, _ctx: impl MatchContext) {}
}

/// The network between the sender and the member: what the sender sent, and
/// what is on its way to the member.
struct Wire {
    /// Every datagram the sender sent, with where it sent it.
    sent: RefCell<std::vec::Vec<(std::vec::Vec<u8>, Address)>>,
    /// The datagrams the member has not received yet.
    to_member: RefCell<VecDeque<std::vec::Vec<u8>>>,
    arrived: Notification,
}

impl Wire {
    fn new() -> Self {
        Self {
            sent: RefCell::new(std::vec::Vec::new()),
            to_member: RefCell::new(VecDeque::new()),
            arrived: Notification::new(),
        }
    }

    /// Hand `datagram` to the member, as if it had been sent (again).
    fn deliver(&self, datagram: &[u8]) {
        self.to_member.borrow_mut().push_back(datagram.to_vec());
        self.arrived.notify();
    }

    /// The `index`-th datagram of the sender.
    fn sent(&self, index: usize) -> std::vec::Vec<u8> {
        self.sent.borrow()[index].0.clone()
    }

    fn sent_count(&self) -> usize {
        self.sent.borrow().len()
    }
}

/// The sending end of the [`Wire`]: what a node sends goes to the member.
struct WireSend<'a>(&'a Wire);

impl NetworkSend for WireSend<'_> {
    async fn send_to(&mut self, data: &[u8], addr: Address) -> Result<(), Error> {
        self.0.sent.borrow_mut().push((data.to_vec(), addr));
        self.0.deliver(data);

        Ok(())
    }
}

/// The receiving end of the [`Wire`], at the member.
struct WireReceive<'a>(&'a Wire);

impl NetworkReceive for WireReceive<'_> {
    async fn wait_available(&mut self) -> Result<(), Error> {
        while self.0.to_member.borrow().is_empty() {
            self.0.arrived.wait().await;
        }

        Ok(())
    }

    async fn recv_from(&mut self, buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        self.wait_available().await?;

        let datagram = self.0.to_member.borrow_mut().pop_front().unwrap();
        buffer[..datagram.len()].copy_from_slice(&datagram);

        Ok((datagram.len(), SENDER_ADDR))
    }
}

/// A network on which nothing is sent that the test would look at.
struct NoSend;

impl NetworkSend for NoSend {
    async fn send_to(&mut self, _data: &[u8], _addr: Address) -> Result<(), Error> {
        Ok(())
    }
}

/// A network on which nothing arrives.
struct NoReceive;

impl NetworkReceive for NoReceive {
    async fn wait_available(&mut self) -> Result<(), Error> {
        pending().await
    }

    async fn recv_from(&mut self, _buffer: &mut [u8]) -> Result<(usize, Address), Error> {
        pending().await
    }
}

/// The root of a fabric, which gives its nodes their certificates.
struct TestFabric {
    rcac: std::vec::Vec<u8>,
    rcac_privkey: CanonPkcSecretKey,
    ipk: CanonAeadKey,
}

impl TestFabric {
    fn new() -> Self {
        let crypto = test_only_crypto();

        let mut rcac_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
        let (rcac_privkey, rcac) = rcac_gen
            .generate(&crypto, FABRIC_ID, VALID_FOREVER)
            .unwrap();

        let mut ipk = CanonAeadKey::new();
        let mut ipk_bytes = [0u8; AEAD_CANON_KEY_LEN];
        crypto.rand().unwrap().fill_bytes(&mut ipk_bytes);
        ipk.load_from_array(&ipk_bytes);

        Self {
            rcac: rcac.to_vec(),
            rcac_privkey,
            ipk,
        }
    }

    /// Make `matter` the node `node_id` of the fabric, with the key set of
    /// the group, and return the index of the fabric.
    fn join(&self, matter: &Matter<'_>, node_id: u64) -> NonZeroU8 {
        let crypto = test_only_crypto();

        let mut noc_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
        let mut noc_generator =
            NocGenerator::create(self.rcac_privkey.reference(), &self.rcac, &[], &mut noc_buf)
                .unwrap();

        let sk = crypto.generate_secret_key().unwrap();
        let mut csr_buf = [0u8; 256];
        let csr = sk.csr(&mut csr_buf).unwrap();
        let mut sk_canon = CanonPkcSecretKey::new();
        sk.write_canon(&mut sk_canon).unwrap();

        let noc = noc_generator
            .generate(&crypto, csr, node_id, &[], VALID_FOREVER)
            .unwrap();

        matter.with_state(|state| {
            let fab_idx = state
                .fabrics
                .add(
                    &crypto,
                    sk_canon.reference(),
                    &self.rcac,
                    noc,
                    &[],
                    Some(self.ipk.reference()),
                    0xFFF1,
                    ADMIN_NODE_ID,
                )
                .unwrap()
                .fab_idx();

            let fabric = state.fabrics.fabric_mut(fab_idx).unwrap();

            let mut epoch_key = CanonAeadKey::new();
            epoch_key.load_from_array(&EPOCH_KEY);
            let mut epoch_keys = Vec::new();
            epoch_keys
                .push(GroupEpochKeyEntry {
                    epoch_key,
                    epoch_start_time: 0,
                })
                .unwrap();

            fabric
                .groups_mut()
                .key_set_add(GroupKeySet {
                    group_key_set_id: KEY_SET_ID,
                    group_key_security_policy: 0, // TrustFirst
                    epoch_keys,
                })
                .unwrap();

            fabric
                .groups_mut()
                .key_map_add(GroupKeyMapping {
                    group_id: GROUP_ID,
                    group_key_set_id: KEY_SET_ID,
                })
                .unwrap();

            fab_idx
        })
    }

    /// A node of the fabric that sends to the group.
    fn sender(&self) -> (Matter<'static>, NonZeroU8) {
        let matter = new_matter();
        let fab_idx = self.join(&matter, SENDER_NODE_ID);

        (matter, fab_idx)
    }

    /// A node of the fabric whose light is a member of the group.
    fn member(&self) -> Matter<'static> {
        let matter = new_matter();
        let fab_idx = self.join(&matter, MEMBER_NODE_ID);

        matter.with_state(|state| {
            let fabric = state.fabrics.fabric_mut(fab_idx).unwrap();

            fabric
                .groups_mut()
                .add(LIGHT_ENDPOINT, GROUP_ID, "")
                .unwrap();

            let mut acl = AclEntry::new(None, Privilege::OPERATE, AuthMode::Group);
            acl.add_subject(GROUP_ID as u64).unwrap();
            fabric.acl_add(acl).unwrap();
        });

        matter
    }
}

fn new_matter() -> Matter<'static> {
    Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT)
}

/// Run `member` with its light at the receiving end of `wire`, and `sender`
/// at the sending end, until `test` is through.
fn run<F>(member: &Matter<'_>, recorder: &Recorder, sender: &Matter<'_>, wire: &Wire, test: F)
where
    F: core::future::Future<Output = Result<(), Error>>,
{
    let crypto = test_only_crypto();
    let buffers: MatterBuffers = MatterBuffers::new();
    let state = InteractionModelState::<3, 1024>::new();
    let kv = member.kv(DummyKvBlobStore);

    let dm = InteractionModel::new(member, &crypto, &buffers, (NODE, recorder), &kv, &state);
    let responder = Responder::new_default(&dm);

    block_on(
        select(
            select4(
                member.run(&crypto, NoSend, WireReceive(wire), NoNetwork),
                sender.run(&crypto, WireSend(wire), NoReceive, NoNetwork),
                responder.run::<4>(),
                dm.run(),
            )
            .coalesce(),
            test,
        )
        .coalesce(),
    )
    .unwrap();
}

/// Send the `On` command to the group from `sender`, the way an application
/// does, with header privacy or without.
async fn send_on<K: KvBlobStore>(
    sender: &Matter<'_>,
    fab_idx: NonZeroU8,
    kv_store: K,
    privacy: Option<bool>,
) -> Result<(), Error> {
    let crypto = test_only_crypto();
    let kv = sender.kv(kv_store);

    let exchange = match privacy {
        None => Exchange::initiate_group(sender, crypto, kv, fab_idx, GROUP_ID)?,
        Some(privacy) => {
            Exchange::initiate_group_with(sender, crypto, kv, fab_idx, GROUP_ID, privacy)?
        }
    };

    exchange
        .group_invoke_with(|b| {
            b.push()?
                .path_from(&CmdPath::new(None, Some(ON_OFF.id), Some(CMD_ON)))?
                .data(|w| {
                    w.start_struct(&TLVTag::Context(CmdDataTag::Data as u8))?;
                    w.end_container()
                })?
                .end()
        })
        .await
}

/// Wait until the member was invoked `count` times. Nothing comes back for
/// a group message, so this is all a test can wait for.
async fn invoked(recorder: &Recorder, count: usize) -> Result<(), Error> {
    for _ in 0..500 {
        if recorder.invoked() >= count {
            return Ok(());
        }

        Timer::after(Duration::from_millis(10)).await;
    }

    Err(ErrorCode::RxTimeout.into())
}

/// Wait until the member has taken everything off the wire, and then for
/// what it does with the last datagram.
async fn settled(wire: &Wire) {
    while !wire.to_member.borrow().is_empty() {
        Timer::after(Duration::from_millis(10)).await;
    }

    Timer::after(Duration::from_millis(200)).await;
}

fn ctr_of(datagram: &[u8]) -> u32 {
    u32::from_le_bytes(datagram[CTR].try_into().unwrap())
}

/// The message counter boundary a sender has stored.
fn stored_boundary(store: &mut MemKvBlobStore) -> Option<u32> {
    let mut buf = [0; 16];
    let stored: Result<_, PersistError> = store.load(GROUP_DATA_COUNTER_KEY, &mut buf);

    stored
        .unwrap()
        .map(|data| u32::from_le_bytes(data.try_into().unwrap()))
}

/// A group command goes to the multicast address of the group with its
/// header obfuscated, and the member executes it.
#[test]
fn a_group_command_is_sent_with_header_privacy_and_executed() {
    init_env_logger();

    let fabric = TestFabric::new();
    let (sender, fab_idx) = fabric.sender();
    let member = fabric.member();
    let recorder = Recorder(RefCell::new(0));
    let wire = Wire::new();

    run(&member, &recorder, &sender, &wire, async {
        send_on(&sender, fab_idx, DummyKvBlobStore, None).await?;

        invoked(&recorder, 1).await
    });

    assert_eq!(wire.sent_count(), 1);
    let (datagram, addr) = wire.sent.borrow()[0].clone();

    assert_eq!(
        addr,
        Address::Udp(SocketAddr::V6(SocketAddrV6::new(
            compute_group_multicast_addr(FABRIC_ID, GROUP_ID),
            MATTER_PORT,
            0,
            0
        )))
    );

    // A group message with a Source Node ID and a Group ID, and with privacy
    assert_eq!(datagram[0], 0x06);
    assert_eq!(
        datagram[SEC_FLAGS],
        SEC_FLAG_PRIVACY | SEC_FLAG_GROUP,
        "the Security Flags"
    );

    // Nobody without the group key reads who sent the message, or to which group
    assert_ne!(datagram[SRC_NODE_ID], SENDER_NODE_ID.to_le_bytes());
    assert_ne!(datagram[DST_GROUP_ID], GROUP_ID.to_le_bytes());
}

/// The same without header privacy, for members that do not read it: the
/// header says who sent the message and to which group.
#[test]
fn a_group_command_is_sent_in_the_clear_on_request() {
    init_env_logger();

    let fabric = TestFabric::new();
    let (sender, fab_idx) = fabric.sender();
    let member = fabric.member();
    let recorder = Recorder(RefCell::new(0));
    let wire = Wire::new();

    run(&member, &recorder, &sender, &wire, async {
        send_on(&sender, fab_idx, DummyKvBlobStore, Some(false)).await?;
        invoked(&recorder, 1).await?;

        // The choice is per message: the next one is private again
        send_on(&sender, fab_idx, DummyKvBlobStore, Some(true)).await?;
        invoked(&recorder, 2).await
    });

    let datagram = wire.sent(0);
    assert_eq!(datagram[SEC_FLAGS], SEC_FLAG_GROUP, "the Security Flags");
    assert_eq!(datagram[SRC_NODE_ID], SENDER_NODE_ID.to_le_bytes());
    assert_eq!(datagram[DST_GROUP_ID], GROUP_ID.to_le_bytes());

    assert_eq!(wire.sent(1)[SEC_FLAGS], SEC_FLAG_PRIVACY | SEC_FLAG_GROUP);
}

/// A private message that the member has seen is not executed a second time,
/// and neither is one that is older than what the member has seen. The
/// messages that follow are executed.
#[test]
fn a_replayed_and_an_old_private_message_are_refused() {
    init_env_logger();

    let fabric = TestFabric::new();
    let (sender, fab_idx) = fabric.sender();
    let member = fabric.member();
    let recorder = Recorder(RefCell::new(0));
    let wire = Wire::new();

    run(&member, &recorder, &sender, &wire, async {
        for count in 1..=3 {
            send_on(&sender, fab_idx, DummyKvBlobStore, None).await?;
            invoked(&recorder, count).await?;
        }

        // The last message once more, as it was on the wire
        wire.deliver(&wire.sent(2));
        settled(&wire).await;
        assert_eq!(recorder.invoked(), 3, "a replayed message was executed");

        // The first message, which is older than the last one the member saw
        wire.deliver(&wire.sent(0));
        settled(&wire).await;
        assert_eq!(recorder.invoked(), 3, "an old message was executed");

        // The member goes on with what is new
        send_on(&sender, fab_idx, DummyKvBlobStore, None).await?;
        invoked(&recorder, 4).await?;

        settled(&wire).await;
        assert_eq!(recorder.invoked(), 4);

        Ok(())
    });

    // What was replayed had its header obfuscated
    for index in 0..4 {
        assert_eq!(
            wire.sent(index)[SEC_FLAGS],
            SEC_FLAG_PRIVACY | SEC_FLAG_GROUP
        );
    }
}

/// A sender that is restarted goes on with a message counter beyond every
/// one it used before, so that the members, which remember the last one, take
/// its messages. Without what it stored, they would be taken for replays
/// whenever the new counter happens to be lower.
#[test]
fn the_message_counter_goes_on_after_a_restart() {
    init_env_logger();

    let fabric = TestFabric::new();
    let member = fabric.member();
    let recorder = Recorder(RefCell::new(0));
    let wire = Wire::new();
    let mut store = MemKvBlobStore::new();

    // The first life of the sender. Its messages are in the clear, so that
    // the test reads their counters.
    let (sender, fab_idx) = fabric.sender();

    run(&member, &recorder, &sender, &wire, async {
        send_on(&sender, fab_idx, store.clone(), Some(false)).await?;
        send_on(&sender, fab_idx, store.clone(), Some(false)).await?;

        invoked(&recorder, 2).await
    });

    let first = ctr_of(&wire.sent(0));
    assert_eq!(ctr_of(&wire.sent(1)), first.wrapping_add(1));

    // What it stored, before the first message left, is beyond both counters
    let boundary = stored_boundary(&mut store).unwrap();
    assert_eq!(boundary, first.wrapping_add(GROUP_DATA_CTR_EPOCH));

    drop(sender);

    // The second life: a new node that starts from the same storage
    let sender = new_matter();
    sender.startup(sender.kv(store.clone())).unwrap();
    let fab_idx = fabric.join(&sender, SENDER_NODE_ID);

    run(&member, &recorder, &sender, &wire, async {
        send_on(&sender, fab_idx, store.clone(), Some(false)).await?;
        invoked(&recorder, 3).await?;

        // And with header privacy, which hides the counter from the test
        // but not from the member
        send_on(&sender, fab_idx, store.clone(), None).await?;
        invoked(&recorder, 4).await
    });

    assert_eq!(ctr_of(&wire.sent(2)), boundary);
    assert_eq!(
        stored_boundary(&mut store).unwrap(),
        boundary.wrapping_add(GROUP_DATA_CTR_EPOCH)
    );

    // The member remembered the sender across its restart: a message of
    // its first life is still a replay
    run(&member, &recorder, &sender, &wire, async {
        wire.deliver(&wire.sent(1));
        settled(&wire).await;

        Ok(())
    });
    assert_eq!(
        recorder.invoked(),
        4,
        "a message of the first life was executed"
    );
}
