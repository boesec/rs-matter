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

//! The log says why the chain of a new NOC is refused, and how far off its validity
//! periods are when it is accepted.
//!
//! A test binary of its own, because it installs the logger of the process.

#![cfg(all(feature = "std", feature = "log"))]

use std::sync::Mutex;

use log::{Level, LevelFilter, Log, Metadata, Record};

use rs_matter::cert::gen::Validity;
use rs_matter::cert::MAX_CERT_TLV_AND_ASN1_LEN;
use rs_matter::crypto::{test_only_crypto, CanonPkcSecretKey, Crypto, SecretKey, SigningSecretKey};
use rs_matter::fabric::Fabrics;
use rs_matter::failsafe::{FailSafe, FailSafeErrorCode};
use rs_matter::onboard::cac::{IcacGenerator, RcacGenerator};
use rs_matter::onboard::noc::NocGenerator;
use rs_matter::utils::epoch::UtcTime;

/// The lines of level `info` and above.
struct Lines(Mutex<Vec<String>>);

impl Log for Lines {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= Level::Info
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            self.0.lock().unwrap().push(record.args().to_string());
        }
    }

    fn flush(&self) {}
}

static LINES: Lines = Lines(Mutex::new(Vec::new()));

#[test]
fn the_log_names_certificate_and_check() {
    log::set_logger(&LINES).unwrap();
    log::set_max_level(LevelFilter::Info);

    let crypto = test_only_crypto();
    let validity = |not_before, not_after| Validity {
        not_before,
        not_after,
    };

    let mut rcac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut icac_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut noc_buf = [0; MAX_CERT_TLV_AND_ASN1_LEN];
    let mut csr_buf = [0; 256];

    let mut rcac_gen = RcacGenerator::new(&mut rcac_buf);
    let (key, rcac) = rcac_gen
        .generate(&crypto, 0xfab, validity(1000, 0))
        .unwrap();
    let mut icac_gen = IcacGenerator::new(&mut icac_buf);
    let (key, icac) = icac_gen
        .generate(&crypto, key.reference(), rcac, validity(1010, 3000))
        .unwrap();

    let secret_key = crypto.generate_secret_key().unwrap();
    let csr = secret_key.csr(&mut csr_buf).unwrap();
    let mut noc_key = CanonPkcSecretKey::new();
    secret_key.write_canon(&mut noc_key).unwrap();
    let mut noc_gen = NocGenerator::create(key.reference(), rcac, icac, &mut noc_buf).unwrap();
    let noc = noc_gen
        .generate(&crypto, csr, 0x1234, &[], validity(1020, 2000))
        .unwrap();

    // The status and the lines of a check at the given time
    let check = |time, icac, noc: &[u8]| {
        LINES.0.lock().unwrap().clear();

        let result = FailSafe::check_new_noc(
            &crypto,
            time,
            &Fabrics::new(),
            rcac,
            icac,
            noc,
            noc_key.reference(),
            &mut [0; 1024],
        )
        .map_err(|err| err.code());

        (result, LINES.0.lock().unwrap().join("\n"))
    };
    let reliable = |secs: u64| UtcTime::Reliable(secs * 1_000_000);

    assert_eq!(check(reliable(1500), Some(icac), noc), (Ok(()), "".into()));

    assert_eq!(
        check(reliable(1005), Some(icac), noc),
        (
            Ok(()),
            "The NOC is accepted, but is not valid yet: NotBefore is 15s after our time\n\
             The ICAC is accepted, but is not valid yet: NotBefore is 5s after our time"
                .into()
        )
    );
    assert_eq!(
        check(reliable(999), Some(icac), noc).1.lines().last(),
        Some(
            "The root certificate is accepted, but is not valid yet: \
             NotBefore is 1s after our time"
        )
    );
    assert_eq!(
        check(reliable(2007), Some(icac), noc),
        (
            Ok(()),
            "The NOC is accepted, but has expired: NotAfter is 7s before our time".into()
        )
    );

    let refused = Err(FailSafeErrorCode::InvalidNoc);
    assert_eq!(
        check(reliable(1500), None, noc),
        (
            refused,
            "NOC chain refused: the NOC does not pass the check \"issuer\" (WrongIssuer)".into()
        )
    );
    assert_eq!(
        check(reliable(1500), Some(rcac), noc),
        (
            refused,
            "NOC chain refused: the ICAC does not pass the check \"type\" (InvalidFormat)".into()
        )
    );

    // The signature is right before the end of the certificate
    let mut tampered = noc.to_vec();
    let last = tampered.len() - 2;
    tampered[last] ^= 1;
    assert_eq!(
        check(reliable(1005), Some(icac), &tampered),
        (
            refused,
            "NOC chain refused: the NOC does not pass the check \"signature\" (InvalidSignature)"
                .into()
        )
    );
}
