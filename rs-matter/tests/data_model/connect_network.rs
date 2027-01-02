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

//! How often `ConnectNetwork` asks the network controller to connect.

use core::num::NonZeroU8;
use core::sync::atomic::{AtomicUsize, Ordering};

use rs_matter::crypto::{test_only_crypto, Crypto};
use rs_matter::dm::clusters::decl::network_commissioning::NetworkCommissioningClient as _;
use rs_matter::dm::clusters::net_comm::{
    self, NetCommHandler, NetCtl, NetCtlError, NetworkCommissioningStatusEnum, NetworkScanInfo,
    NetworkType, Networks, WirelessCreds,
};
use rs_matter::dm::clusters::wifi_diag::WirelessDiag;
use rs_matter::dm::devices::DEV_TYPE_ROOT_NODE;
use rs_matter::dm::networks::wireless::{NetCtlState, NetCtlWithStatusImpl, WifiNetworks};
use rs_matter::dm::networks::NetChangeNotif;
use rs_matter::dm::{Dataver, Endpoint, Node};
use rs_matter::error::Error;
use rs_matter::tlv::Octets;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::sync::MaybeSend;

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

const SSID: &[u8] = b"Home";

const NODE: Node<'static> = Node {
    endpoints: &[Endpoint::new(
        0,
        &[DEV_TYPE_ROOT_NODE],
        &[net_comm::cluster(NetworkType::Wifi)],
    )],
};

/// A controller whose first `failures` attempts are refused. It says nothing about whether a
/// failed attempt is to be repeated.
struct Silent {
    failures: usize,
    connects: AtomicUsize,
}

impl Silent {
    const fn new(failures: usize) -> Self {
        Self {
            failures,
            connects: AtomicUsize::new(0),
        }
    }

    fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }
}

impl NetCtl for Silent {
    fn net_type(&self) -> NetworkType {
        NetworkType::Wifi
    }

    async fn scan<F>(&self, _network: Option<&[u8]>, _f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&NetworkScanInfo) -> Result<(), Error> + MaybeSend,
    {
        Err(NetCtlError::OtherConnectionFailure)
    }

    async fn connect(&self, _creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        if self.connects.fetch_add(1, Ordering::SeqCst) < self.failures {
            Err(NetCtlError::AuthFailure)
        } else {
            Ok(())
        }
    }
}

/// [`Silent`], saying that a failed attempt is not to be repeated.
struct Final<'a>(&'a Silent);

impl NetCtl for Final<'_> {
    fn net_type(&self) -> NetworkType {
        self.0.net_type()
    }

    async fn scan<F>(&self, network: Option<&[u8]>, f: F) -> Result<(), NetCtlError>
    where
        F: FnMut(&NetworkScanInfo) -> Result<(), Error> + MaybeSend,
    {
        self.0.scan(network, f).await
    }

    async fn connect(&self, creds: &WirelessCreds<'_>) -> Result<(), NetCtlError> {
        self.0.connect(creds).await
    }

    fn should_retry_connect(&self) -> bool {
        false
    }
}

impl WirelessDiag for Silent {}

impl WirelessDiag for Final<'_> {}

impl NetChangeNotif for Silent {
    async fn wait_changed(&self) {
        core::future::pending().await
    }
}

impl NetChangeNotif for Final<'_> {
    async fn wait_changed(&self) {
        core::future::pending().await
    }
}

async fn connect_network(exchange: Exchange<'_>) -> Result<NetworkCommissioningStatusEnum, Error> {
    let handle = exchange
        .network_commissioning()
        .connect_network(0, |req| {
            req.network_id(Octets::new(SSID))?.breadcrumb(None)?.end()
        })
        .await?;

    let status = handle.response()?.networking_status()?;
    handle.complete().await?;

    Ok(status)
}

/// Serve `net_ctl` under an armed fail-safe, send `ConnectNetwork` as often as `expected` has
/// entries, and check the status of each and the number of attempts after it.
fn check<T>(net_ctl: T, ctl: &Silent, expected: &[(NetworkCommissioningStatusEnum, usize)])
where
    T: NetCtl + WirelessDiag + NetChangeNotif,
{
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();

    let mut wifi = WifiNetworks::<2>::new();
    Networks::add_or_update(
        &mut wifi,
        &WirelessCreds::Wifi {
            ssid: SSID,
            pass: b"password",
        },
    )
    .ok()
    .unwrap();

    let case = SessionMode::Case {
        fab_idx: NonZeroU8::new(1).unwrap(),
        cat_ids: Default::default(),
    };
    im.matter
        .with_state(|state| state.failsafe.arm(60, 1, &case, false).unwrap());

    let state = NetCtlState::new_with_mutex();
    let crypto = test_only_crypto();
    let mut rand = crypto.rand().unwrap();
    let handler = (
        NODE,
        NetCommHandler::new(
            Dataver::new_rand(&mut rand),
            &im.matter,
            &false,
            0,
            &mut wifi,
            0x100,
            NetCtlWithStatusImpl::new(&state, net_ctl),
            &(),
        )
        .adapt(),
    );

    block_on(
        select(im.run(handler), async {
            for (status, connects) in expected {
                assert_eq!(
                    connect_network(im.initiate_exchange().await?).await?,
                    *status
                );
                assert_eq!(ctl.connects(), *connects);
            }

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}

/// A controller that says a failure is final is asked once, and the commissioner can ask
/// again: that is a new attempt.
#[test]
// The borrow is what the test is about
#[allow(clippy::needless_borrows_for_generic_args)]
fn a_final_failure_is_answered_after_one_attempt() {
    let ctl = Silent::new(1);

    // Through `&T` and `NetCtlWithStatusImpl`, which pass the answer on
    check(
        &Final(&ctl),
        &ctl,
        &[
            (NetworkCommissioningStatusEnum::AuthFailure, 1),
            (NetworkCommissioningStatusEnum::Success, 2),
        ],
    );
}

/// A controller that says nothing is retried, through `&T` as well.
#[test]
fn a_controller_that_says_nothing_is_retried() {
    let ctl = Silent::new(1);

    check(&ctl, &ctl, &[(NetworkCommissioningStatusEnum::Success, 2)]);
}
