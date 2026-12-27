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

//! `AddTrustedRootCertificate` and `AddNOC` with certificates outside their validity
//! periods, on a node that knows the time.

use core::num::NonZeroU8;

use rs_matter::cert::gen::Validity;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::test_only_crypto;
use rs_matter::dm::clusters::noc::{
    NodeOperationalCertStatusEnum, OperationalCredentialsClient as _,
};
use rs_matter::error::Error;
use rs_matter::onboard::cac::{IcacGenerator, RcacGenerator};
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::rtc::{TimeGranularity, TimeSource};
use rs_matter::tlv::{Octets, TLVElement};
use rs_matter::transport::exchange::Exchange;
use rs_matter::transport::session::SessionMode;
use rs_matter::utils::futures::{block_on, select, Coalesce};

use crate::common::e2e::new_default_runner;
use crate::common::init_env_logger;

/// The administrator of the new fabric.
const NEW_ADMIN: u64 = 0x1a;

/// The time of the node, in seconds since the Matter epoch.
const NOW: u32 = 850_000_000;

const MINUTE: u32 = 60;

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
    icac: &[u8],
) -> Result<(NodeOperationalCertStatusEnum, Option<u8>), Error> {
    let handle = exchange
        .operational_credentials()
        .add_noc(0, |req| {
            req.noc_value(Octets::new(noc))?
                .icac_value(Some(Octets::new(icac)))?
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

/// Install a root and add a NOC under it, with an ICAC between them, each of the given
/// validity period. Returns the status of `AddNOC`.
fn join(root: Validity, icac: Validity, noc: Validity) -> NodeOperationalCertStatusEnum {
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
        state.rtc.set_utc_time(
            NOW as u64 * 1_000_000,
            TimeGranularity::Seconds,
            TimeSource::Admin,
            &(),
        );
        assert!(state.rtc.utc_time().reliable().is_some());
    });

    let mut status = None;

    block_on(
        select(im.run(handler), async {
            let crypto = test_only_crypto();
            let mut rcac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
            let mut icac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
            let mut noc_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];

            let csr = request_csr(im.initiate_exchange().await?).await?;
            let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
            let (key, rcac) = rcac_gen.generate(&crypto, 0xfab, root)?;
            add_root(im.initiate_exchange().await?, rcac).await?;

            let mut icac_gen = IcacGenerator::new(&mut icac_buf);
            let (key, icac) = icac_gen.generate(&crypto, key.reference(), rcac, icac)?;
            let mut noc_gen = NocGenerator::create(key.reference(), rcac, icac, &mut noc_buf)?;
            let noc = noc_gen.generate(&crypto, &csr, 0x1234, &[], noc)?;
            status = Some(add_noc(im.initiate_exchange().await?, noc, icac).await?.0);

            Ok(())
        })
        .coalesce(),
    )
    .unwrap();

    status.unwrap()
}

const CURRENT: Validity = Validity {
    not_before: NOW - MINUTE,
    not_after: NOW + MINUTE,
};

/// E.g. of a commissioner whose clock is a minute ahead.
const NOT_YET: Validity = Validity {
    not_before: NOW + MINUTE,
    not_after: 0,
};

const EXPIRED: Validity = Validity {
    not_before: NOW - 2 * MINUTE,
    not_after: NOW - MINUTE,
};

#[test]
fn a_chain_within_its_validity_periods_is_installed() {
    assert_eq!(
        join(CURRENT, CURRENT, CURRENT),
        NodeOperationalCertStatusEnum::OK
    );
}

/// The period counts in CASE only.
#[test]
fn a_chain_that_is_not_valid_yet_is_installed() {
    for (root, icac, noc) in [
        (NOT_YET, CURRENT, CURRENT),
        (CURRENT, NOT_YET, CURRENT),
        (CURRENT, CURRENT, NOT_YET),
        (NOT_YET, NOT_YET, NOT_YET),
    ] {
        assert_eq!(join(root, icac, noc), NodeOperationalCertStatusEnum::OK);
    }
}

#[test]
fn an_expired_chain_is_installed() {
    for (root, icac, noc) in [
        (EXPIRED, CURRENT, CURRENT),
        (CURRENT, EXPIRED, CURRENT),
        (CURRENT, CURRENT, EXPIRED),
    ] {
        assert_eq!(join(root, icac, noc), NodeOperationalCertStatusEnum::OK);
    }
}
