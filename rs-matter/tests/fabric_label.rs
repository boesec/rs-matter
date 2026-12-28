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

//! What `UpdateFabricLabel` of the Operational Credentials cluster stores: the
//! label survives a (simulated) restart of the node.

#![cfg(all(feature = "std", feature = "async-io"))]

use core::num::NonZeroU8;

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::gen_comm::{CommissioningErrorEnum, GeneralCommissioningClient as _};
use rs_matter::dm::clusters::noc::{
    NodeOperationalCertStatusEnum, OperationalCredentialsClient as _,
};
use rs_matter::dm::devices::test::{TEST_DEV_ATT, TEST_DEV_COMM, TEST_DEV_DET};
use rs_matter::dm::endpoints::{self, ROOT_ENDPOINT_ID};
use rs_matter::dm::networks::SysNetifs;
use rs_matter::dm::Node;
use rs_matter::error::Error;
use rs_matter::fabric::FabricPersist;
use rs_matter::persist::{KvBlobStore, FABRIC_KEYS_START};
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::{root_endpoint, Matter, MATTER_PORT};

use crate::common::e2e::{new_default_runner, E2eRunner};
use crate::common::{init_env_logger, MemKvBlobStore};

#[allow(dead_code)]
mod common;

const NODE: Node<'static> = Node {
    endpoints: &[root_endpoint!(eth)],
};

/// The fabric of the runner, over which the commands are sent.
const FAB_IDX: NonZeroU8 = NonZeroU8::MIN;

#[test]
fn label_survives_a_restart() {
    let im = runner();
    let store = stored(&im);

    run(&im, &store, || Ok(()), async {
        assert_eq!(
            update_label(&im, "home").await?,
            NodeOperationalCertStatusEnum::OK
        );

        Ok(())
    });

    assert_eq!(label_after_restart(&store), "home");
}

#[test]
fn a_refused_label_leaves_the_stored_one() {
    let im = runner();
    im.matter.with_state(|state| {
        let other = state
            .fabrics
            .add_with_post_init(|_| Ok(()))
            .unwrap()
            .fab_idx();
        state.fabrics.update_label(other, "taken").unwrap();
    });
    let store = stored(&im);

    run(&im, &store, || Ok(()), async {
        assert_eq!(
            update_label(&im, "home").await?,
            NodeOperationalCertStatusEnum::OK
        );

        assert_eq!(
            update_label(&im, "taken").await?,
            NodeOperationalCertStatusEnum::LabelConflict
        );

        // Longer than the 32 bytes of a label
        assert!(update_label(&im, &"x".repeat(33)).await.is_err());

        Ok(())
    });

    assert_eq!(label_after_restart(&store), "home");
    im.matter.with_state(|state| {
        assert_eq!(state.fabrics.get(FAB_IDX).unwrap().label(), "home");
    });
}

#[test]
fn an_unchanged_label_is_not_stored_again() {
    let im = runner();
    let store = stored(&im);

    run(&im, &store, || Ok(()), async {
        update_label(&im, "home").await?;

        // Whatever writes the fabric again brings it back
        store.clone().remove(fabric_key(), &mut [])?;

        assert_eq!(
            update_label(&im, "home").await?,
            NodeOperationalCertStatusEnum::OK
        );

        Ok(())
    });

    assert!(!store.contains_key(fabric_key()));
}

/// The label of a fabric that is not committed yet is stored with the fabric, by
/// `CommissioningComplete`, and not before: a fail-safe expiry must not find the
/// fabric in storage.
#[test]
fn label_of_a_pending_fabric_is_stored_on_commissioning_complete() {
    let im = runner();
    let store = MemKvBlobStore::default();

    let arm = || {
        im.matter
            .with_state(|state| state.failsafe.arm_resumed(FAB_IDX, 60, 0))?;

        Ok(())
    };

    run(&im, &store, arm, async {
        assert_eq!(
            update_label(&im, "home").await?,
            NodeOperationalCertStatusEnum::OK
        );
        assert!(!store.contains_key(fabric_key()));

        let exchange = im.initiate_exchange().await?;
        let handle = exchange
            .general_commissioning()
            .commissioning_complete(ROOT_ENDPOINT_ID)
            .await?;
        assert_eq!(handle.response()?.error_code()?, CommissioningErrorEnum::OK);
        handle.complete().await?;

        Ok(())
    });

    assert_eq!(label_after_restart(&store), "home");
}

/// A label that makes the fabric too large for its record is refused and taken
/// back: the node would otherwise show a label that is gone after its restart.
#[test]
fn a_label_the_fabric_record_has_no_room_for_is_refused() {
    use rs_matter::persist::{KvBlobStoreAccess as _, MemKv, MemKvBlobStore as Stored};

    let im = runner();

    // The fabric as it is stored when the test begins, without a label
    let store = Stored::new();
    im.matter.with_state(|state| {
        FabricPersist::strict(&MemKv::new(store.clone()))
            .store(state.fabrics.get(FAB_IDX).unwrap())
            .unwrap();
    });
    let without = store.get(fabric_key()).unwrap().len();

    // Room for a short label, not for one of the 32 bytes a label may have
    let kv = MemKv::with_buf_len(store.clone(), without + 8);

    let stored_label = || -> String {
        let mut fabrics = rs_matter::fabric::Fabrics::new();
        MemKv::new(store.clone())
            .access(|store, buf| fabrics.load_persist(store, buf))
            .unwrap();
        fabrics.get(FAB_IDX).unwrap().label().into()
    };
    let label = || -> String {
        im.matter
            .with_state(|state| state.fabrics.get(FAB_IDX).unwrap().label().into())
    };

    let crypto = test_only_crypto();
    let mut rand = crypto.rand().unwrap();

    let handler = (
        NODE,
        endpoints::EthSysHandlerBuilder::new()
            .netif_diag(&SysNetifs)
            .build(&im.matter, &mut rand),
    );

    block_on(
        select(
            im.run_with_kv_access(handler, &im.state, &kv, false, || Ok(())),
            async {
                assert_eq!(
                    update_label(&im, "home").await?,
                    NodeOperationalCertStatusEnum::OK
                );
                assert_eq!(stored_label(), "home");

                assert!(
                    update_label(&im, &"x".repeat(32)).await.is_err(),
                    "a label that cannot be stored was not refused"
                );
                assert_eq!(label(), "home");
                assert_eq!(stored_label(), "home");

                // The node goes on storing what fits
                assert_eq!(
                    update_label(&im, "den").await?,
                    NodeOperationalCertStatusEnum::OK
                );
                assert_eq!(label(), "den");
                assert_eq!(stored_label(), "den");

                Ok(())
            },
        )
        .coalesce(),
    )
    .unwrap()
}

/// A runner whose fabric may administer the node.
fn runner() -> E2eRunner<impl Crypto> {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    im
}

/// A store that holds the fabric of the runner, with no label yet.
fn stored(im: &E2eRunner<impl Crypto>) -> MemKvBlobStore {
    let store = MemKvBlobStore::default();

    let kv = im.matter.kv(store.clone());
    let mut persist = FabricPersist::new(&kv);
    im.matter
        .with_state(|state| persist.store(state.fabrics.get(FAB_IDX).unwrap()))
        .unwrap();
    persist.run().unwrap();

    store
}

/// Serve the root endpoint of the runner over `store` while `flow` runs.
fn run(
    im: &E2eRunner<impl Crypto>,
    store: &MemKvBlobStore,
    setup: impl FnOnce() -> Result<(), Error>,
    flow: impl core::future::Future<Output = Result<(), Error>>,
) {
    let crypto = test_only_crypto();
    let mut rand = crypto.rand().unwrap();

    let handler = (
        NODE,
        endpoints::EthSysHandlerBuilder::new()
            .netif_diag(&SysNetifs)
            .build(&im.matter, &mut rand),
    );

    block_on(
        select(
            im.run_with_setup(handler, &im.state, store.clone(), false, setup),
            flow,
        )
        .coalesce(),
    )
    .unwrap()
}

/// Send `UpdateFabricLabel` and return the status of the response.
async fn update_label(
    im: &E2eRunner<impl Crypto>,
    label: &str,
) -> Result<NodeOperationalCertStatusEnum, Error> {
    let exchange = im.initiate_exchange().await?;
    let handle = exchange
        .operational_credentials()
        .update_fabric_label(ROOT_ENDPOINT_ID, |req| req.label(label)?.end())
        .await?;

    let status = handle.response()?.status_code()?;

    handle.complete().await?;

    Ok(status)
}

fn fabric_key() -> u16 {
    FABRIC_KEYS_START + FAB_IDX.get() as u16
}

/// The label of the fabric of a node that starts over `store`.
fn label_after_restart(store: &MemKvBlobStore) -> String {
    let matter = Matter::new(&TEST_DEV_DET, TEST_DEV_COMM, &TEST_DEV_ATT, MATTER_PORT);
    matter.startup(matter.kv(store.clone())).unwrap();

    matter.with_state(|state| state.fabrics.get(FAB_IDX).unwrap().label().into())
}
