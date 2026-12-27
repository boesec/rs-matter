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

//! A command for a group reaches every member endpoint of the group, however
//! many there are.
//!
//! Nothing is sent back for a group message, so what the members would have
//! answered must not count against the size of one message: a group with more
//! members than statuses fit into one message used to stop in the middle,
//! with `NoSpace`.

#![cfg(all(feature = "std", feature = "groups"))]

#[allow(dead_code)]
mod common;

use core::cell::RefCell;
use core::num::NonZeroU8;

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
use rs_matter::dm::devices::{DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_ROOT_NODE};
use rs_matter::dm::{
    AsyncHandler, Cluster, DmError, DmErrorCode, Endpoint, InvokeContext, InvokeReply,
    MatchContext, Node, Privilege, ReadContext, ReadReply,
};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::fabric::{GroupKeyMapping, GROUP_ENDPOINTS_PER_FABRIC};
use rs_matter::group_keys::{GroupEpochKeyEntry, GroupKeySet};
use rs_matter::im::{CmdDataTag, CmdPath, ImStatusErrorCode};
use rs_matter::onboard::cac::RcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::persist::DummyKvBlobStore;
use rs_matter::tlv::{TLVTag, TLVWrite};
use rs_matter::transport::exchange::Exchange;
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::storage::Vec;
use rs_matter::utils::timers::{Duration, Timer};
use rs_matter::Matter;

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

const FABRIC_ID: u64 = 1;
const CONTROLLER_NODE_ID: u64 = 100;
const DEVICE_NODE_ID: u64 = 200;
const GROUP_ID: u16 = 0x0101;
const KEY_SET_ID: u16 = 42;
const EPOCH_KEY: [u8; AEAD_CANON_KEY_LEN] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];

const ON_OFF: Cluster<'static> = OnOffHandler::<'_, TestOnOffDeviceLogic, NoLevelControl>::CLUSTER;
const CMD_ON: u32 = 0x01;

const CLUSTERS_ROOT: &[Cluster<'static>] = &[];
const CLUSTERS_LIGHT: &[Cluster<'static>] = &[ON_OFF];

/// Records the endpoint of every command it is invoked with.
struct Recorder(RefCell<std::vec::Vec<u16>>);

impl AsyncHandler for Recorder {
    async fn read(&self, _ctx: impl ReadContext, _reply: impl ReadReply) -> Result<(), DmError> {
        Err(DmErrorCode::Status(ImStatusErrorCode::UnsupportedAttribute).into())
    }

    async fn invoke(
        &self,
        ctx: impl InvokeContext,
        _reply: impl InvokeReply,
    ) -> Result<(), DmError> {
        self.0.borrow_mut().push(ctx.cmd().endpoint_id);

        Ok(())
    }

    fn bump_dataver(&self, _ctx: impl MatchContext) {}
}

/// Give `controller` and `device` a fabric of the same root with the key set
/// of the group, and return its index, which is the same on both.
///
/// The fabric the runner starts with has no node ID, and a group message
/// names the node it comes from.
fn provision_fabric_and_group(controller: &Matter<'_>, device: &Matter<'_>) -> NonZeroU8 {
    let crypto = test_only_crypto();

    let mut rcac_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
    let (rcac_privkey, rcac) = rcac_gen
        .generate(&crypto, FABRIC_ID, VALID_FOREVER)
        .unwrap();

    let mut noc_buf = [0u8; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut noc_generator =
        NocGenerator::create(rcac_privkey.reference(), rcac, &[], &mut noc_buf).unwrap();

    let mut ipk = CanonAeadKey::new();
    let mut ipk_bytes = [0u8; AEAD_CANON_KEY_LEN];
    crypto.rand().unwrap().fill_bytes(&mut ipk_bytes);
    ipk.load_from_array(&ipk_bytes);

    let mut fab_idx = None;

    for (matter, node_id) in [(controller, CONTROLLER_NODE_ID), (device, DEVICE_NODE_ID)] {
        let sk = crypto.generate_secret_key().unwrap();
        let mut csr_buf = [0u8; 256];
        let csr = sk.csr(&mut csr_buf).unwrap();
        let mut sk_canon = CanonPkcSecretKey::new();
        sk.write_canon(&mut sk_canon).unwrap();

        let noc = noc_generator
            .generate(&crypto, csr, node_id, &[], VALID_FOREVER)
            .unwrap();

        let added = matter.with_state(|state| {
            let fab_idx = state
                .fabrics
                .add(
                    &crypto,
                    sk_canon.reference(),
                    rcac,
                    noc,
                    &[],
                    Some(ipk.reference()),
                    0xFFF1,
                    CONTROLLER_NODE_ID,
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
        });

        assert_eq!(*fab_idx.get_or_insert(added), added);
    }

    fab_idx.unwrap()
}

#[test]
fn a_group_command_reaches_every_member_of_a_full_group() {
    init_env_logger();

    // As many members as a group takes in this build: with
    // `max-group-endpoints-per-fabric-100`, more than there are statuses
    // in one message.
    let members = GROUP_ENDPOINTS_PER_FABRIC as u16;

    let mut endpoints = std::vec![Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], CLUSTERS_ROOT)];
    for id in 1..=members {
        endpoints.push(Endpoint::new(id, &[DEV_TYPE_ON_OFF_LIGHT], CLUSTERS_LIGHT));
    }
    let node = Node {
        endpoints: std::vec::Vec::leak(endpoints),
    };

    let im = new_default_runner();

    let fab_idx = provision_fabric_and_group(im.matter_client(), &im.matter);

    im.matter.with_state(|state| {
        let fabric = state.fabrics.fabric_mut(fab_idx).unwrap();

        for id in 1..=members {
            fabric.groups_mut().add(id, GROUP_ID, "").unwrap();
        }

        let mut acl = AclEntry::new(None, Privilege::OPERATE, AuthMode::Group);
        acl.add_subject(GROUP_ID as u64).unwrap();
        fabric.acl_add(acl).unwrap();
    });

    let recorder = Recorder(RefCell::new(std::vec::Vec::new()));

    block_on(
        select(im.run((node, &recorder)), async {
            let client = im.matter_client();

            let exchange = Exchange::initiate_group(
                client,
                test_only_crypto(),
                client.kv(DummyKvBlobStore),
                fab_idx,
                GROUP_ID,
            )?;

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
                .await?;

            // Nothing comes back for a group message: wait for what the
            // members were told
            for _ in 0..500 {
                if recorder.0.borrow().len() >= members as usize {
                    return Ok(());
                }

                Timer::after(Duration::from_millis(10)).await;
            }

            Err::<(), Error>(ErrorCode::RxTimeout.into())
        })
        .coalesce(),
    )
    .unwrap_or_else(|_| {
        panic!(
            "{} of {members} members were told",
            recorder.0.borrow().len()
        )
    });

    let mut told = recorder.0.borrow().clone();
    told.sort_unstable();
    assert_eq!(told, (1..=members).collect::<std::vec::Vec<_>>());
}
