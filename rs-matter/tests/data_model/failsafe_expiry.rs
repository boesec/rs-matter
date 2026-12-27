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

//! What an administrator reads after a fail-safe has expired.

use rs_matter::dm::clusters::{gen_comm, noc};
use rs_matter::error::Error;
use rs_matter::im::{AttrPath, AttrResp, GenericPath, ImClient};
use rs_matter::tlv::FromTLV;
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};
use rs_matter::utils::timers::{Duration, Instant, Timer};

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

const BREADCRUMB: u64 = 7;

/// Read `Breadcrumb` and `CommissionedFabrics`, each with the data version of its cluster.
async fn read(exchange: Exchange<'_>) -> Result<[(u64, u32); 2], Error> {
    let paths = [
        (
            gen_comm::FULL_CLUSTER.id,
            gen_comm::AttributeId::Breadcrumb as u32,
        ),
        (
            noc::FULL_CLUSTER.id,
            noc::AttributeId::CommissionedFabrics as u32,
        ),
    ]
    .map(|(cluster, attr)| {
        AttrPath::from_gp(&GenericPath::new(Some(0), Some(cluster), Some(attr)))
    });

    let chunk = exchange
        .read_with(|req| {
            req.attr_requests_from(&paths)?
                .fabric_filtered(false)?
                .end()
        })
        .await?;

    let mut values = Vec::new();
    for report in chunk.response()?.attr_reports.unwrap().iter() {
        let data = match report? {
            AttrResp::Data(data) => data,
            AttrResp::Status(status) => panic!("{status:?}"),
        };
        values.push((u64::from_tlv(&data.data)?, data.data_ver.unwrap()));
    }

    assert!(chunk.complete().await?.is_none());

    Ok(values.try_into().unwrap())
}

/// The rollback resets `Breadcrumb` and takes back changes of the fabrics. Their clusters have a new
/// data version then: a client that reads by the version it knows would miss it otherwise.
#[test]
fn an_expiry_moves_the_data_versions() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    // Armed over PASE, so that the expiry leaves the fabric that reads alone
    im.matter.with_state(|state| {
        let pase = SessionMode::Pase { fab_idx: 0 };

        state.failsafe.arm(2, BREADCRUMB, &pase, false).unwrap();
    });

    block_on(
        select(im.run(handler), async {
            let armed = read(im.initiate_exchange().await?).await?;
            assert_eq!(armed.map(|(value, _)| value), [BREADCRUMB, 1]);

            let deadline = Instant::now() + Duration::from_secs(10);
            while im.matter.with_state(|state| state.failsafe.is_armed()) {
                assert!(Instant::now() < deadline, "the fail-safe did not expire");
                Timer::after(Duration::from_millis(50)).await;
            }

            let expired = read(im.initiate_exchange().await?).await?;
            assert_eq!(expired.map(|(value, _)| value), [0, 1]);

            for (armed, expired) in armed.iter().zip(&expired) {
                assert_ne!(armed.1, expired.1, "{armed:?} {expired:?}");
            }

            Ok(())
        })
        .coalesce(),
    )
    .unwrap()
}
