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

//! `AddNOC` over the CASE session of an administrator, which adds a second fabric.

use core::num::NonZeroU8;

use rs_matter::cert::gen::VALID_FOREVER;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::test_only_crypto;
use rs_matter::dm::clusters::acl;
use rs_matter::dm::clusters::noc::{
    NodeOperationalCertStatusEnum, OperationalCredentialsClient as _,
};
use rs_matter::error::Error;
use rs_matter::im::EventPath;
use rs_matter::onboard::cac::RcacGenerator;
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::tlv::{FromTLV, Nullable, Octets, TLVElement};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::{new_default_runner, TEST_PEER_ID};
use crate::common::init_env_logger;

/// The administrator of the new fabric.
const NEW_ADMIN: u64 = 0x1a;

/// Send `CSRRequest`, and return the DER of the request in the response.
async fn request_csr(exchange: Exchange<'_>) -> Result<Vec<u8>, Error> {
    let handle = exchange
        .operational_credentials()
        .csr_request(0, |req| {
            req.csr_nonce(Octets::new(&[1; 32]))?
                .is_for_update_noc(None)?
                .end()
        })
        .await?;

    let csr = {
        let resp = handle.response()?;
        let elements = TLVElement::new(resp.nocsr_elements()?.0).structure()?;

        elements.ctx(1)?.str()?.to_vec()
    };
    handle.complete().await?;

    Ok(csr)
}

/// Send `AddTrustedRootCertificate`.
async fn add_root(exchange: Exchange<'_>, rcac: &[u8]) -> Result<(), Error> {
    exchange
        .operational_credentials()
        .add_trusted_root_certificate(0, |req| req.root_ca_certificate(Octets::new(rcac))?.end())
        .await
}

/// Send `AddNOC`, and return the status and the fabric index of the response.
async fn add_noc(
    exchange: Exchange<'_>,
    noc: &[u8],
) -> Result<(NodeOperationalCertStatusEnum, Option<u8>), Error> {
    let handle = exchange
        .operational_credentials()
        .add_noc(0, |req| {
            req.noc_value(Octets::new(noc))?
                .icac_value(None)?
                .ipk_value(Octets::new(&[2; 16]))?
                .case_admin_subject(NEW_ADMIN)?
                .admin_vendor_id(0xfff1)?
                .end()
        })
        .await?;

    let result = {
        let resp = handle.response()?;
        (resp.status_code()?, resp.fabric_index()?)
    };
    handle.complete().await?;

    Ok(result)
}

/// The event for the ACL entry of the new fabric's administrator names the node
/// that sent `AddNOC`, and no passcode.
#[test]
fn acl_event_names_the_administrator() {
    init_env_logger();

    let im = new_default_runner();
    im.add_default_acl();
    let handler = im.handler();

    im.matter.with_state(|state| {
        let case = SessionMode::Case {
            fab_idx: NonZeroU8::new(1).unwrap(),
            cat_ids: Default::default(),
        };

        state.failsafe.arm(60, 0, &case, false).unwrap();
    });

    block_on(
        select(im.run(handler), async {
            let crypto = test_only_crypto();
            let mut rcac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
            let mut noc_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];

            let csr = request_csr(im.initiate_exchange().await?).await?;
            let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
            let (key, rcac) = rcac_gen.generate(&crypto, 0xfab, VALID_FOREVER)?;
            add_root(im.initiate_exchange().await?, rcac).await?;

            let mut noc_gen = NocGenerator::create(key.reference(), rcac, &[], &mut noc_buf)?;
            let noc = noc_gen.generate(&crypto, &csr, 0x1234, &[], VALID_FOREVER)?;
            assert_eq!(
                add_noc(im.initiate_exchange().await?, noc).await?,
                (NodeOperationalCertStatusEnum::OK, Some(2))
            );

            Ok(())
        })
        .coalesce(),
    )
    .unwrap();

    let path = EventPath {
        node: None,
        endpoint: Some(0),
        cluster: Some(acl::FULL_CLUSTER.id),
        event: Some(acl::EventId::AccessControlEntryChanged as _),
        is_urgent: None,
    };

    let admins = im.state.events().fetch(|events| {
        events
            .filter(|event| event.path == path)
            .map(|event| {
                let data = event.data.structure().unwrap();

                // `AdminNodeID` and `AdminPasscodeID`
                (
                    Nullable::<u64>::from_tlv(&data.ctx(1).unwrap()).unwrap(),
                    Nullable::<u16>::from_tlv(&data.ctx(2).unwrap()).unwrap(),
                )
            })
            .collect::<Vec<_>>()
    });

    assert_eq!(admins, [(Nullable::some(TEST_PEER_ID), Nullable::none())]);
}
