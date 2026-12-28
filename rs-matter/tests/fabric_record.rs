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

//! A fabric is stored as one record, through the buffer of the key-value
//! store. A command that makes the fabric grow beyond that buffer is refused
//! and leaves the node as it was.
//!
//! It used to be answered with success while nothing was stored: the node
//! went on with a group that was gone after its next restart.

#![cfg(all(feature = "std", feature = "groups"))]

#[allow(dead_code)]
mod common;

use core::num::NonZeroU8;

use rs_matter::crypto::{CanonAeadKey, Crypto, AEAD_CANON_KEY_LEN};
use rs_matter::dm::clusters::decl::group_key_management::{
    GroupKeyManagementClient as _, GroupKeyMulticastPolicyEnum, GroupKeySecurityPolicyEnum,
};
use rs_matter::dm::clusters::decl::groups::GroupsClient as _;
use rs_matter::dm::clusters::groups::{ClusterHandler as _, GroupsHandler};
use rs_matter::dm::clusters::grp_key_mgmt::{ClusterHandler as _, GrpKeyMgmtHandler};
use rs_matter::dm::devices::{DEV_TYPE_ON_OFF_LIGHT, DEV_TYPE_ROOT_NODE};
use rs_matter::dm::{Async, ChainedHandler, Cluster, Dataver, EmptyHandler, Endpoint, Node};
use rs_matter::error::{Error, ErrorCode};
use rs_matter::fabric::{FabricPersist, Fabrics, GroupKeyMapping};
use rs_matter::group_keys::{GroupEpochKeyEntry, GroupKeySet};
use rs_matter::im::ImStatusErrorCode;
use rs_matter::persist::{KvBlobStoreAccess, MemKv, MemKvBlobStore, FABRIC_KEYS_START};
use rs_matter::tlv::{Nullable, OctetStr};
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::storage::Vec;

use crate::common::e2e::{new_default_runner, E2eRunner};
use crate::common::init_env_logger;

const FIRST_GROUP: u16 = 0x0101;
const SECOND_GROUP: u16 = 0x0102;
const KEY_SET_ID: u16 = 42;
const OTHER_KEY_SET_ID: u16 = 43;
const EPOCH_KEY: [u8; AEAD_CANON_KEY_LEN] = [0xa5; AEAD_CANON_KEY_LEN];

/// As long as the name of a group can be.
const LONG_NAME: &str = "0123456789abcdef";

const LIGHT_ENDPOINT: u16 = 1;

const CLUSTERS_EP0: &[Cluster<'static>] = &[GrpKeyMgmtHandler::CLUSTER];
const CLUSTERS_EP1: &[Cluster<'static>] = &[GroupsHandler::CLUSTER];

const NODE: Node<'static> = Node {
    endpoints: &[
        Endpoint::new(0, &[DEV_TYPE_ROOT_NODE], CLUSTERS_EP0),
        Endpoint::new(LIGHT_ENDPOINT, &[DEV_TYPE_ON_OFF_LIGHT], CLUSTERS_EP1),
    ],
};

fn fab_idx() -> NonZeroU8 {
    NonZeroU8::new(1).unwrap()
}

/// The record of the fabric in `store`.
fn record(store: &MemKvBlobStore) -> std::vec::Vec<u8> {
    store
        .get(FABRIC_KEYS_START + 1)
        .expect("the fabric has no record")
}

/// The groups of the light, as a node would have them after a restart from
/// `store`.
fn groups_after_restart(store: &MemKvBlobStore) -> std::vec::Vec<(u16, std::string::String)> {
    let mut fabrics = Fabrics::new();
    MemKv::new(store.clone())
        .access(|store, buf| fabrics.load_persist(store, buf))
        .unwrap();

    groups_of(&fabrics)
}

fn groups_of(fabrics: &Fabrics) -> std::vec::Vec<(u16, std::string::String)> {
    fabrics
        .get(fab_idx())
        .unwrap()
        .groups()
        .iter()
        .filter(|group| group.endpoints.contains(&LIGHT_ENDPOINT))
        .map(|group| (group.group_id, group.group_name.as_str().into()))
        .collect()
}

/// Send `AddGroup` for the light and return the status of its response.
async fn add_group<C: Crypto>(im: &E2eRunner<C>, group_id: u16, name: &str) -> Result<u8, Error> {
    let handle = im
        .initiate_exchange()
        .await?
        .groups()
        .add_group(LIGHT_ENDPOINT, |b| {
            b.group_id(group_id)?.group_name(name)?.end()
        })
        .await?;

    let status = handle.response()?.status()?;
    handle.complete().await?;

    Ok(status)
}

#[test]
fn a_group_the_fabric_record_has_no_room_for_is_refused() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    // The keys of the two groups, as an administrator has written them
    im.matter.with_state(|state| {
        let fabric = state.fabrics.fabric_mut(fab_idx()).unwrap();

        let mut epoch_key = CanonAeadKey::new();
        epoch_key.load_from_array(&EPOCH_KEY);
        let mut epoch_keys = Vec::new();
        epoch_keys
            .push(GroupEpochKeyEntry {
                epoch_key,
                epoch_start_time: 1,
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

        for group_id in [FIRST_GROUP, SECOND_GROUP] {
            fabric
                .groups_mut()
                .key_map_add(GroupKeyMapping {
                    group_id,
                    group_key_set_id: KEY_SET_ID,
                })
                .unwrap();
        }
    });

    // The fabric as it is stored when the test begins, and how large its
    // record is with the first group, and with both
    let store = MemKvBlobStore::new();
    let with_both = im.matter.with_state(|state| {
        FabricPersist::strict(&MemKv::new(store.clone()))
            .store(state.fabrics.fabric(fab_idx()).unwrap())
            .unwrap();
        let without = record(&store);

        let measure = MemKvBlobStore::new();
        let kv = MemKv::new(measure.clone());
        let mut persist = FabricPersist::strict(&kv);

        let fabric = state.fabrics.fabric_mut(fab_idx()).unwrap();
        fabric
            .groups_mut()
            .add(LIGHT_ENDPOINT, FIRST_GROUP, "")
            .unwrap();
        fabric
            .groups_mut()
            .add(LIGHT_ENDPOINT, SECOND_GROUP, LONG_NAME)
            .unwrap();
        persist.store(fabric).unwrap();
        let with_both = record(&measure).len();

        let fabric = state.fabrics.fabric_mut(fab_idx()).unwrap();
        assert!(fabric.groups_mut().remove(LIGHT_ENDPOINT, None));
        persist.store(fabric).unwrap();
        assert_eq!(record(&measure), without);

        with_both
    });

    // A buffer that is one byte short of the fabric with both groups
    let kv = MemKv::with_buf_len(store.clone(), with_both - 1);

    let handler = (
        NODE,
        ChainedHandler::new(
            |e, c| e == 0 && c == GrpKeyMgmtHandler::CLUSTER.id,
            Async(GrpKeyMgmtHandler::new(Dataver::new(1), &im.matter).adapt()),
            ChainedHandler::new(
                |e, c| e == LIGHT_ENDPOINT && c == GroupsHandler::CLUSTER.id,
                Async(GroupsHandler::new(Dataver::new(2), &im.matter).adapt()),
                EmptyHandler,
            ),
        ),
    );

    let in_memory = || im.matter.with_state(|state| groups_of(state.fabrics));

    block_on(
        select(
            im.run_with_kv_access(handler, &im.state, &kv, false, || Ok(())),
            async {
                // The first group fits, and is stored
                assert_eq!(add_group(&im, FIRST_GROUP, "").await?, 0);

                let first = [(FIRST_GROUP, "".into())];
                assert_eq!(in_memory(), first);
                assert_eq!(groups_after_restart(&store), first);
                let record_with_first = record(&store);

                // The second one does not: it is refused, the record stays
                // as it is, and so does the node
                assert_eq!(
                    add_group(&im, SECOND_GROUP, LONG_NAME).await?,
                    ImStatusErrorCode::ResourceExhausted as u8,
                    "a group that cannot be stored was not refused"
                );
                assert_eq!(record(&store), record_with_first);
                assert_eq!(in_memory(), first);

                // A key set of three keys has no room either: the command is
                // refused, and the fabric has the one key set it had
                let written = im
                    .initiate_exchange()
                    .await?
                    .group_key_management()
                    .key_set_write(0, |b| {
                        b.group_key_set()?
                            .group_key_set_id(OTHER_KEY_SET_ID)?
                            .group_key_security_policy(GroupKeySecurityPolicyEnum::TrustFirst)?
                            .epoch_key_0(Nullable::some(OctetStr::new(&EPOCH_KEY)))?
                            .epoch_start_time_0(Nullable::some(1))?
                            .epoch_key_1(Nullable::some(OctetStr::new(&EPOCH_KEY)))?
                            .epoch_start_time_1(Nullable::some(2))?
                            .epoch_key_2(Nullable::some(OctetStr::new(&EPOCH_KEY)))?
                            .epoch_start_time_2(Nullable::some(3))?
                            .group_key_multicast_policy(GroupKeyMulticastPolicyEnum::PerGroupID)?
                            .end()?
                            .end()
                    })
                    .await;
                assert_eq!(
                    written.map(|_| ()).unwrap_err().code(),
                    ErrorCode::ResourceExhausted,
                    "a key set that cannot be stored was not refused"
                );
                assert_eq!(record(&store), record_with_first);
                im.matter.with_state(|state| {
                    let groups = state.fabrics.fabric(fab_idx()).unwrap().groups();
                    assert!(groups.key_set_get(OTHER_KEY_SET_ID).is_none());
                    assert!(groups.key_set_get(KEY_SET_ID).is_some());
                });

                // Without the first group there is room for the second
                let handle = im
                    .initiate_exchange()
                    .await?
                    .groups()
                    .remove_group(LIGHT_ENDPOINT, |b| b.group_id(FIRST_GROUP)?.end())
                    .await?;
                assert_eq!(handle.response()?.status()?, 0);
                handle.complete().await?;

                assert_eq!(add_group(&im, SECOND_GROUP, LONG_NAME).await?, 0);

                let second = [(SECOND_GROUP, LONG_NAME.into())];
                assert_eq!(in_memory(), second);
                assert_eq!(groups_after_restart(&store), second);

                Ok(())
            },
        )
        .coalesce(),
    )
    .unwrap();
}
