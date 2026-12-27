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

use rand_core::Rng;

use crate::cert::{CertRef, ChainCert, ValidityBound};
use crate::crypto::{
    self, canon, Aead, AeadNonceRef, CanonAeadKey, CanonAeadKeyRef, CanonPkcPublicKey,
    CanonPkcPublicKeyRef, CanonPkcSharedSecret, CanonPkcSignature, CanonPkcSignatureRef, Crypto,
    CryptoSensitive, Digest, Hash, HashRef, Kdf, PublicKey, SecretKey, SigningSecretKey,
    AEAD_CANON_KEY_LEN, AEAD_KEY_ZEROED, AEAD_TAG_LEN, AEAD_TAG_ZEROED, HASH_LEN, HASH_ZEROED,
    PKC_CANON_PUBLIC_KEY_LEN, PKC_PUBLIC_KEY_ZEROED, PKC_SHARED_SECRET_ZEROED,
};
use crate::error::{Error, ErrorCode};
use crate::fabric::Fabric;
use crate::tlv::{Optional, TLVElement, TLVTag, TLVWrite};
use crate::utils::epoch::UtcTime;
use crate::utils::init::{init, Init};
use crate::utils::storage::WriteBuf;

pub const CASE_RESUMPTION_ID_LEN: usize = 16;
pub const CASE_RANDOM_LEN: usize = 32;

pub const CASE_SESSION_KEYS_LEN: usize = AEAD_CANON_KEY_LEN * 3;

// TBEData2_Nonce per spec: "NCASE_Sigma2N"
const SIGMA2_NONCE: AeadNonceRef = AeadNonceRef::new(&[
    0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x32, 0x4e,
]);

// TBEData3_Nonce per spec: "NCASE_Sigma3N"
const SIGMA3_NONCE: AeadNonceRef = AeadNonceRef::new(&[
    0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x33, 0x4e,
]);

canon!(
    CASE_RESUMPTION_ID_LEN,
    CASE_RESUMPTION_ID_ZEROED,
    CaseResumptionId,
    CaseResumptionIdRef
);

canon!(
    CASE_RANDOM_LEN,
    CASE_RANDOM_ZEROED,
    CaseRandom,
    CaseRandomRef
);
canon!(
    CASE_SESSION_KEYS_LEN,
    CASE_SESSION_KEYS_ZEROED,
    CaseSessionKeys,
    CaseSessionKeysRef
);

/// The CASE protocol handler type used during the CASE handshake
pub struct CaseP<'a, C: Crypto + 'a> {
    /// The peer's session ID
    peer_sessid: u16,
    /// The local session ID
    local_sessid: u16,
    /// The local fabric index for this session
    local_fabric_idx: u8,
    /// The ECDH Shared Secret
    shared_secret: CanonPkcSharedSecret,
    /// Our ephemeral public key
    our_pub_key: CanonPkcPublicKey,
    /// The peer's ephemeral public key
    peer_pub_key: CanonPkcPublicKey,
    /// The `ResumptionID` in effect for this session — minted by the
    /// responder in [`Self::start`] and left zeroed on the initiator
    /// side. Retained here (rather than passed through as a local
    /// argument) so that the responder can seed the resumption cache
    /// after `Sigma3` validates in `handle_casesigma3`, without having
    /// to plumb the value through as an extra parameter.
    resumption_id: CaseResumptionId,
    /// The Transcript Hash
    tt: Optional<C::Hash<'a>>,
}

impl<'a, C: Crypto + 'a> CaseP<'a, C> {
    /// Create a new `CaseSession` instance
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            peer_sessid: 0,
            local_sessid: 0,
            local_fabric_idx: 0,
            shared_secret: PKC_SHARED_SECRET_ZEROED,
            our_pub_key: PKC_PUBLIC_KEY_ZEROED,
            peer_pub_key: PKC_PUBLIC_KEY_ZEROED,
            resumption_id: CASE_RESUMPTION_ID_ZEROED,
            tt: Optional::none(),
        }
    }

    /// Return an in-place initializer for `CaseSession`
    pub fn init() -> impl Init<Self> {
        init!(Self {
            peer_sessid: 0,
            local_sessid: 0,
            local_fabric_idx: 0,
            shared_secret <- CanonPkcSharedSecret::init(),
            our_pub_key <- CanonPkcPublicKey::init(),
            peer_pub_key <- CanonPkcPublicKey::init(),
            resumption_id <- CaseResumptionId::init(),
            tt <- Optional::init_none(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        &mut self,
        crypto: &'a C,
        peer_sessid: u16,
        local_sessid: u16,
        local_fabric_idx: u8,
        peer_pub_key: CanonPkcPublicKeyRef<'_>,
        request: &[u8],
        our_random_out: &mut CaseRandom,
        resumption_id_out: &mut CaseResumptionId,
        tt_hash_out: &mut Hash,
    ) -> Result<(), Error> {
        self.peer_sessid = peer_sessid;
        self.local_sessid = local_sessid;
        self.local_fabric_idx = local_fabric_idx;

        self.peer_pub_key.load(peer_pub_key);

        let peer_pub_key = crypto.pub_key(peer_pub_key)?;

        // Create an ephemeral EC secret key
        let secret_key = crypto.generate_secret_key()?;

        secret_key.pub_key()?.write_canon(&mut self.our_pub_key)?;

        // Derive the Shared Secret
        secret_key.derive_shared_secret(&peer_pub_key, &mut self.shared_secret)?;
        //        println!("Derived secret: {:x?} len: {}", secret, len);

        let mut rand = crypto.rand()?;

        rand.fill_bytes(our_random_out.access_mut());
        rand.fill_bytes(resumption_id_out.access_mut());
        // Mirror onto `self.resumption_id` so `handle_casesigma3`
        // (which fires after this method returns) can seed the
        // resumption cache without having to smuggle the value through
        // its call graph.
        self.resumption_id.load(resumption_id_out.reference());

        self.tt = Optional::some(crypto.hash()?);
        self.update_tt(request)?;

        self.current_tt_hash(tt_hash_out)?;

        Ok(())
    }

    /// Initialize the CASE initiator state for Sigma1.
    ///
    /// Generates ephemeral keypair, initiator random, and destination ID.
    /// Returns the ephemeral secret key — caller (`CaseInitiator`) retains it
    /// for ECDH during `process_sigma2`, matching the PASE pattern where
    /// initiator-specific state lives on `PaseInitiator`, not on `Spake2P`.
    ///
    /// The transcript hash is initialized but left empty; the caller is responsible
    /// for feeding the serialized Sigma1 TLV bytes via `update_tt`.
    pub fn start_initiator(
        &mut self,
        crypto: &'a C,
        fabric: &Fabric,
        peer_node_id: u64,
        local_sessid: u16,
        initiator_random_out: &mut CaseRandom,
        destination_id_out: &mut Hash,
    ) -> Result<C::SecretKey<'a>, Error> {
        self.local_sessid = local_sessid;
        self.local_fabric_idx = fabric.fab_idx().get();

        // Create an ephemeral EC secret key
        let secret_key = crypto.generate_secret_key()?;
        secret_key.pub_key()?.write_canon(&mut self.our_pub_key)?;

        // Generate initiator random
        let mut rand = crypto.rand()?;
        rand.fill_bytes(initiator_random_out.access_mut());

        // Compute the destination ID for the peer node
        fabric.compute_dest_id(
            crypto,
            initiator_random_out.access(),
            peer_node_id,
            destination_id_out,
        )?;

        // Initialize transcript hash; caller feeds Sigma1 TLV bytes in via update_tt
        self.tt = Optional::some(crypto.hash()?);

        Ok(secret_key)
    }

    /// Decrypt the Sigma2 TBE payload.
    ///
    /// Performs ECDH, derives S2K, updates the transcript hash with raw Sigma2,
    /// and decrypts TBE2 in-place. Symmetric with `sigma3_decrypt`.
    #[allow(clippy::too_many_arguments)]
    pub fn sigma2_decrypt(
        &mut self,
        crypto: &'a C,
        fabric: &Fabric,
        secret_key: &C::SecretKey<'a>,
        raw_sigma2_payload: &[u8],
        peer_random: CaseRandomRef<'_>,
        peer_sessid: u16,
        peer_eph_pub_key: CanonPkcPublicKeyRef<'_>,
        encrypted2: &mut [u8],
    ) -> Result<usize, Error> {
        self.peer_sessid = peer_sessid;
        self.peer_pub_key.load(peer_eph_pub_key);

        // ECDH: derive shared secret using the initiator's retained secret key
        let peer_pub_key_obj = crypto.pub_key(peer_eph_pub_key)?;
        secret_key.derive_shared_secret(&peer_pub_key_obj, &mut self.shared_secret)?;

        // Get transcript hash (Sigma1 only at this point)
        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        // Derive S2K
        let mut sigma2_key = AEAD_KEY_ZEROED;
        self.compute_sigma2_key(
            crypto,
            fabric.ipk().op_key(),
            peer_random,
            peer_eph_pub_key,
            tt_hash.reference(),
            &mut sigma2_key,
        )?;

        // Add raw Sigma2 to transcript hash
        self.update_tt(raw_sigma2_payload)?;

        // Decrypt TBE2
        let encrypted_len = encrypted2.len();
        let mut cypher = crypto.aead()?;
        cypher.decrypt_in_place(sigma2_key.reference(), SIGMA2_NONCE, &[], encrypted2)?;

        Ok(encrypted_len - crypto::AEAD_TAG_LEN)
    }

    pub fn local_fabric_idx(&self) -> u8 {
        self.local_fabric_idx
    }

    pub fn peer_sessid(&self) -> u16 {
        self.peer_sessid
    }

    pub fn local_sessid(&self) -> u16 {
        self.local_sessid
    }

    /// The ECDH shared secret produced during Sigma1/2 by
    /// [`Self::sigma2_decrypt`] (initiator) or [`Self::sigma1_decrypt`]
    /// (responder). Preserved on the completed [`Session`](crate::transport::session::Session)
    /// so the CASE resumption cache can populate its
    /// [`ResumableSession::shared_secret`](crate::case::ResumableSession::shared_secret)
    /// field.
    pub fn shared_secret(&self) -> crate::crypto::CanonPkcSharedSecretRef<'_> {
        self.shared_secret.reference()
    }
    /// The `ResumptionID` minted by the responder in [`Self::start`].
    /// Meaningful only on the responder side; on the initiator side the
    /// resumption id is captured directly from `TBEData2` and never
    /// touches [`Self::start`], so this returns a zeroed value.
    ///
    /// Only consumed when seeding the resumption cache.
    #[cfg(feature = "case-resumption")]
    pub fn resumption_id(&self) -> CaseResumptionIdRef<'_> {
        self.resumption_id.reference()
    }
    pub fn our_pub_key(&self) -> CanonPkcPublicKeyRef<'_> {
        self.our_pub_key.reference()
    }

    pub fn update_tt(&mut self, data: &[u8]) -> Result<(), Error> {
        Ok(unwrap!(self.tt.as_opt_mut()).update(data)?)
    }

    pub fn current_tt_hash(&mut self, out: &mut Hash) -> Result<(), Error> {
        Ok(unwrap!(self.tt.as_opt_mut()).finish_current(out)?)
    }

    /// Get the Sigma2 encrypted data
    ///
    /// # Arguments
    /// - `fabric` - The local fabric
    /// - `our_random` - Our random value
    /// - `our_hash` - Our transcript hash
    /// - `signature` - Our signature
    /// - `resumption_id` - The resumption ID
    /// - `out` - The output buffer to write the encrypted data to
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the encrypted data written to `out`
    /// - `Err(Error)` - If an error occurred during the process
    #[allow(clippy::too_many_arguments)]
    pub fn sigma2_encrypt(
        &self,
        crypto: &C,
        fabric: &Fabric,
        our_random: CaseRandomRef<'_>,
        our_hash: HashRef<'_>,
        signature: CanonPkcSignatureRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut sigma2_key = AEAD_KEY_ZEROED;
        self.compute_sigma2_key(
            crypto,
            fabric.ipk().op_key(),
            our_random,
            self.our_pub_key.reference(),
            our_hash,
            &mut sigma2_key,
        )?;

        let mut tw = WriteBuf::new(out);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?
        };
        tw.str(&TLVTag::Context(3), signature.access())?;
        tw.str(&TLVTag::Context(4), resumption_id.access())?;
        tw.end_container()?;

        //println!("TBE is {:x?}", write_buf.as_borrow_slice());
        //        let nonce = GenericArray::from_slice(&nonce);
        //        type AesCcm = Ccm<Aes128, U16, U13>;
        //        let cipher = AesCcm::new(GenericArray::from_slice(key));

        tw.append(AEAD_TAG_ZEROED.access())?;
        let cipher_text = tw.as_mut_slice();

        let mut cypher = crypto.aead()?;

        cypher.encrypt_in_place(
            sigma2_key.reference(),
            SIGMA2_NONCE,
            &[],
            cipher_text,
            cipher_text.len() - AEAD_TAG_LEN,
        )?;

        Ok(tw.as_slice().len())
    }

    /// Get the Sigma2 signature
    ///
    /// # Arguments
    /// - `fabric` - The local fabric
    /// - `tmp_buf` - A temporary buffer for constructing the signature
    /// - `signature` - The output buffer to write the signature to
    ///
    /// # Returns
    /// - `Ok(())` - If the signature was successfully generated
    /// - `Err(Error)` - If an error occurred during the process
    pub fn compute_sigma2_signature(
        &self,
        crypto: &C,
        fabric: &Fabric,
        tmp_buf: &mut [u8],
        signature: &mut CanonPkcSignature,
    ) -> Result<(), Error> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), self.our_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.peer_pub_key.access())?;
        tw.end_container()?;
        //println!("TBS is {:x?}", write_buf.as_borrow_slice());

        let fabric_secret = crypto.secret_key(fabric.secret_key())?;
        fabric_secret.sign(tw.as_slice(), signature)?;

        Ok(())
    }

    /// Get the Sigma2 key
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `responder_random` - The responder's random value
    /// - `responder_eph_pub_key` - The responder's ephemeral public key
    /// - `tt_hash` - The transcript hash
    /// - `key` - The output buffer to write the Sigma2 key to
    ///
    /// # Returns
    /// - `Ok(())` - If the Sigma2 key was successfully derived
    /// - `Err(Error)` - If an error occurred during the process
    fn compute_sigma2_key(
        &self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        responder_random: CaseRandomRef<'_>,
        responder_eph_pub_key: CanonPkcPublicKeyRef<'_>,
        tt_hash: HashRef<'_>,
        key: &mut CanonAeadKey,
    ) -> Result<(), Error> {
        const S2K_INFO: [u8; 6] = [0x53, 0x69, 0x67, 0x6d, 0x61, 0x32];

        let mut salt = CryptoSensitive::<
            { AEAD_CANON_KEY_LEN + 32 + PKC_CANON_PUBLIC_KEY_LEN + HASH_LEN },
        >::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(ipk.access());
        salt_access[AEAD_CANON_KEY_LEN..][..32].copy_from_slice(responder_random.access());
        salt_access[AEAD_CANON_KEY_LEN..][32..][..PKC_CANON_PUBLIC_KEY_LEN]
            .copy_from_slice(responder_eph_pub_key.access());
        salt_access[AEAD_CANON_KEY_LEN..][32..][PKC_CANON_PUBLIC_KEY_LEN..]
            .copy_from_slice(tt_hash.access());

        crypto
            .kdf()?
            .expand(
                salt.access(),
                self.shared_secret.reference(),
                &S2K_INFO,
                key,
            )
            .map_err(|_x| ErrorCode::InvalidData)?;
        //        println!("Sigma2Key: key: {:x?}", key);

        Ok(())
    }

    /// Validate the certificate chain
    ///
    /// The validity periods are not checked, as with CHIP's default
    /// `IgnoreCertificateValidityPeriodPolicy`: the clock of a node is not reliable enough
    /// to lock a peer out, and a root that expires would end its fabric. A certificate of
    /// an accepted chain that is outside its period is logged.
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `time` - The current UTC time, to compare the validity periods with
    /// - `fabric` - The local fabric
    /// - `noc` - The Node Operational Certificate
    /// - `icac` - The Intermediate Certificate Authority Certificate (optional)
    /// - `tmp_buf` - A temporary buffer for certificate validation
    ///
    /// # Returns
    /// - `Ok(())` - If the certificate chain is valid
    /// - `Err(Error)` - If the certificate chain is invalid
    pub fn validate_certs(
        &self,
        crypto: &C,
        time: UtcTime,
        fabric: &Fabric,
        noc: &CertRef,
        icac: Option<&CertRef>,
        tmp_buf: &mut [u8],
    ) -> Result<(), Error> {
        let mut verifier = noc
            .verify_chain_start(crypto, time)
            .ignore_validity_period();

        if fabric.fabric_id() != noc.get_fabric_id()? {
            Err(ErrorCode::Invalid)?;
        }

        if let Some(icac) = icac {
            // If ICAC is present handle it
            if let Ok(fid) = icac.get_fabric_id() {
                if fid != fabric.fabric_id() {
                    Err(ErrorCode::Invalid)?;
                }
            }

            verifier = verifier.add_cert(icac, tmp_buf)?;
        }

        let root = CertRef::new(TLVElement::new(fabric.root_ca()));
        verifier.add_cert(&root, tmp_buf)?.finalise(tmp_buf)?;

        for (name, cert) in [
            (ChainCert::Noc, Some(noc)),
            (ChainCert::Icac, icac),
            (ChainCert::Root, Some(&root)),
        ] {
            let Some(cert) = cert else {
                continue;
            };

            match cert.outside_validity(time)? {
                Some((ValidityBound::NotBefore, secs)) => info!(
                    "CASE: the {} is accepted, but is not valid yet: \
                     NotBefore is {}s after our time",
                    name.as_str(),
                    secs
                ),
                Some((ValidityBound::NotAfter, secs)) => info!(
                    "CASE: the {} is accepted, but has expired: \
                     NotAfter is {}s before our time",
                    name.as_str(),
                    secs
                ),
                None => (),
            }
        }

        Ok(())
    }

    /// Validate the Sigma3 signature
    ///
    /// # Arguments
    /// - `noc` - The Node Operational Certificate as raw bytes
    /// - `icac` - The Intermediate Certificate Authority Certificate as raw bytes (optional)
    /// - `noc_cert` - The Node Operational Certificate reference
    /// - `signature` - The signature to validate
    /// - `tmp_buf` - A temporary buffer for signature validation
    ///
    /// # Returns
    /// - `Ok(())` - If the signature is valid
    /// - `Err(Error)` - If the signature is invalid
    pub fn validate_peer_tbs_signature(
        &self,
        crypto: &C,
        noc: &[u8],
        icac: Option<&[u8]>,
        noc_cert: &CertRef,
        signature: CanonPkcSignatureRef<'_>,
        tmp_buf: &mut [u8],
    ) -> Result<(), Error> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), noc)?;
        if let Some(icac) = icac {
            tw.str(&TLVTag::Context(2), icac)?;
        }
        tw.str(&TLVTag::Context(3), self.peer_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.our_pub_key.access())?;
        tw.end_container()?;

        let pub_key = crypto.pub_key(CanonPkcPublicKeyRef::try_new(noc_cert.pubkey()?)?)?;
        if !pub_key.verify(tw.as_slice(), signature)? {
            Err(ErrorCode::Invalid)?;
        }

        Ok(())
    }

    /// Get the session keys
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `key` - The output buffer to write the session keys to
    ///
    /// # Returns
    /// - `Ok(())` - If the session keys were successfully derived
    /// - `Err(Error)` - If an error occurred during the process
    pub fn compute_session_keys(
        &mut self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        keys: &mut CaseSessionKeys,
    ) -> Result<(), Error> {
        const SEKEYS_INFO: [u8; 11] = [
            0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e, 0x4b, 0x65, 0x79, 0x73,
        ];

        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        let mut salt = CryptoSensitive::<{ AEAD_CANON_KEY_LEN + HASH_LEN }>::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(ipk.access());
        salt_access[AEAD_CANON_KEY_LEN..].copy_from_slice(tt_hash.access());

        //        println!("Session Key: salt: {:x?}, len: {}", salt, salt.len());

        crypto
            .kdf()?
            .expand(
                salt.access(),
                self.shared_secret.reference(),
                &SEKEYS_INFO,
                keys,
            )
            .map_err(|_x| ErrorCode::InvalidData)?;
        //        println!("Session Key: key: {:x?}", key);

        Ok(())
    }

    /// Compute the Sigma3 TBSData3 and sign it with the fabric's operational secret key.
    ///
    /// TBSData3 structure (TLV):
    /// - Tag 1: initiator NOC
    /// - Tag 2: initiator ICAC (optional — omitted if empty)
    /// - Tag 3: initiator ephemeral public key (sender)
    /// - Tag 4: responder ephemeral public key (receiver)
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `fabric` - The local fabric
    /// - `tmp_buf` - A temporary buffer for constructing the TBS data
    /// - `signature` - The output buffer to write the signature to
    ///
    /// # Returns
    /// - `Ok(())` - If the signature was successfully generated
    /// - `Err(Error)` - If an error occurred during the process
    pub fn compute_sigma3_signature(
        &self,
        crypto: &C,
        fabric: &Fabric,
        tmp_buf: &mut [u8],
        signature: &mut CanonPkcSignature,
    ) -> Result<(), Error> {
        let mut tw = WriteBuf::new(tmp_buf);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), self.our_pub_key.access())?;
        tw.str(&TLVTag::Context(4), self.peer_pub_key.access())?;
        tw.end_container()?;

        let fabric_secret = crypto.secret_key(fabric.secret_key())?;
        fabric_secret.sign(tw.as_slice(), signature)?;

        Ok(())
    }

    /// Encrypt the Sigma3 TBE3 payload with S3K.
    ///
    /// Builds the TBE3 plaintext (NOC + ICAC + signature), appends an AEAD tag slot,
    /// and encrypts in-place. Returns the total ciphertext length (plaintext + tag).
    ///
    /// TBE3 plaintext structure (TLV):
    /// - Tag 1: initiator NOC
    /// - Tag 2: initiator ICAC (optional — omitted if empty)
    /// - Tag 3: signature
    ///
    /// # Arguments
    /// - `crypto` - The crypto provider
    /// - `fabric` - The local fabric
    /// - `signature` - The Sigma3 signature
    /// - `out` - The output buffer to write the encrypted data to
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the encrypted data written to `out`
    /// - `Err(Error)` - If an error occurred during the process
    pub fn sigma3_encrypt(
        &mut self,
        crypto: &C,
        fabric: &Fabric,
        signature: CanonPkcSignatureRef<'_>,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let mut sigma3_key = AEAD_KEY_ZEROED;
        self.compute_sigma3_key(crypto, fabric.ipk().op_key(), &mut sigma3_key)?;

        let mut tw = WriteBuf::new(out);

        tw.start_struct(&TLVTag::Anonymous)?;
        tw.str(&TLVTag::Context(1), fabric.noc())?;
        if !fabric.icac().is_empty() {
            tw.str(&TLVTag::Context(2), fabric.icac())?;
        }
        tw.str(&TLVTag::Context(3), signature.access())?;
        tw.end_container()?;

        tw.append(AEAD_TAG_ZEROED.access())?;
        let cipher_text = tw.as_mut_slice();

        let mut cypher = crypto.aead()?;

        cypher.encrypt_in_place(
            sigma3_key.reference(),
            SIGMA3_NONCE,
            &[],
            cipher_text,
            cipher_text.len() - AEAD_TAG_LEN,
        )?;

        Ok(tw.as_slice().len())
    }

    /// Get the Sigma3 decrypted data
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `encrypted` - The encrypted data to decrypt
    ///
    /// # Returns
    /// - `Ok(usize)` - The length of the decrypted data
    /// - `Err(Error)` - If an error occurred during the process
    pub fn sigma3_decrypt(
        &mut self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        encrypted: &mut [u8],
    ) -> Result<usize, Error> {
        let mut sigma3_key = AEAD_KEY_ZEROED;
        self.compute_sigma3_key(crypto, ipk, &mut sigma3_key)?;
        // println!("Sigma3 Key: {:x?}", sigma3_key);

        let encrypted_len = encrypted.len();

        let mut cypher = crypto.aead()?;

        cypher.decrypt_in_place(sigma3_key.reference(), SIGMA3_NONCE, &[], encrypted)?;
        Ok(encrypted_len - crypto::AEAD_TAG_LEN)
    }

    /// Get the Sigma3 key
    ///
    /// # Arguments
    /// - `ipk` - The IPK
    /// - `key` - The output buffer to write the Sigma3 key to
    ///
    /// # Returns
    /// - `Ok(())` - If the Sigma3 key was successfully derived
    /// - `Err(Error)` - If an error occurred during the process
    fn compute_sigma3_key(
        &mut self,
        crypto: &C,
        ipk: CanonAeadKeyRef<'_>,
        key: &mut CanonAeadKey,
    ) -> Result<(), Error> {
        const S3K_INFO: [u8; 6] = [0x53, 0x69, 0x67, 0x6d, 0x61, 0x33];

        let mut tt_hash = HASH_ZEROED;
        self.current_tt_hash(&mut tt_hash)?;

        let mut salt = CryptoSensitive::<{ AEAD_CANON_KEY_LEN + HASH_LEN }>::new();

        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..AEAD_CANON_KEY_LEN].copy_from_slice(ipk.access());
        salt_access[AEAD_CANON_KEY_LEN..].copy_from_slice(tt_hash.access());

        //        println!("Sigma3Key: salt: {:x?}, len: {}", salt, salt.len());

        crypto
            .kdf()?
            .expand(
                salt.access(),
                self.shared_secret.reference(),
                &S3K_INFO,
                key,
            )
            .map_err(|_x| ErrorCode::InvalidData)?;
        //        println!("Sigma3Key: key: {:x?}", key);

        Ok(())
    }
}

// ============================================================================
// CASE session resumption primitives.
//
// These are module-scoped helpers (not methods on `CaseP`) because the
// resumption path is stateless with respect to the transcript-hash /
// shared-secret / ephemeral-key state that `CaseP` carries during a full
// handshake — everything a resumption needs comes from the cached
// [`ResumableSession`](crate::case::ResumableSession) record and
// from the incoming `Sigma1.initiatorRandom`.
//
// The whole block lives behind `case-resumption` in an inner `mod resume`
// (re-exported into this module's namespace) so the feature can be gated
// once rather than per item.
// ============================================================================

#[cfg(feature = "case-resumption")]
pub(super) use resume::*;

#[cfg(feature = "case-resumption")]
mod resume {
    use super::*;

    /// Nonce `NCASE_SigmaS1` used for `InitiatorResume1MIC`.
    pub(in crate::case) const RESUME1_MIC_NONCE: AeadNonceRef = AeadNonceRef::new(&[
        0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x53, 0x31,
    ]);

    /// Nonce `NCASE_SigmaS2` used for `Sigma2ResumeMIC`.
    pub(in crate::case) const RESUME2_MIC_NONCE: AeadNonceRef = AeadNonceRef::new(&[
        0x4e, 0x43, 0x41, 0x53, 0x45, 0x5f, 0x53, 0x69, 0x67, 0x6d, 0x61, 0x53, 0x32,
    ]);

    /// KDF info string `"Sigma1_Resume"`.
    const S1RK_INFO: &[u8] = b"Sigma1_Resume";

    /// KDF info string `"Sigma2_Resume"`.
    const S2RK_INFO: &[u8] = b"Sigma2_Resume";

    /// KDF info string `"SessionResumptionKeys"` — distinct from the
    /// regular `"SessionKeys"` info used at the end of a full handshake.
    const RESUMPTION_SEKEYS_INFO: &[u8] = b"SessionResumptionKeys";

    /// Which resumption AEAD key to derive.
    #[derive(Copy, Clone)]
    pub(in crate::case) enum ResumeKeyKind {
        /// `S1RK` — protects `InitiatorResume1MIC` on Sigma1.
        S1rk,
        /// `S2RK` — protects `Sigma2ResumeMIC` on Sigma2_Resume.
        S2rk,
    }

    impl ResumeKeyKind {
        const fn info(self) -> &'static [u8] {
            match self {
                Self::S1rk => S1RK_INFO,
                Self::S2rk => S2RK_INFO,
            }
        }
    }

    /// Derive the 128-bit `S1RK`/`S2RK` resumption AEAD key from the
    /// long-lived `shared_secret`, `initiator_random` and the
    /// `resumption_id` in effect for that side (old ID for `S1RK`, new ID
    /// for `S2RK`). Salt = `initiator_random || resumption_id`.
    pub(in crate::case) fn derive_resume_key<C: Crypto>(
        crypto: &C,
        kind: ResumeKeyKind,
        shared_secret: crate::crypto::CanonPkcSharedSecretRef<'_>,
        initiator_random: CaseRandomRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        out: &mut CanonAeadKey,
    ) -> Result<(), Error> {
        let mut salt = CryptoSensitive::<{ CASE_RANDOM_LEN + CASE_RESUMPTION_ID_LEN }>::new();
        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..CASE_RANDOM_LEN].copy_from_slice(initiator_random.access());
        salt_access[CASE_RANDOM_LEN..].copy_from_slice(resumption_id.access());

        crypto
            .kdf()?
            .expand(salt.access(), shared_secret, kind.info(), out)
            .map_err(|_| ErrorCode::InvalidData)?;

        Ok(())
    }

    /// Compute a `Resume{1,2}MIC` — the 16-byte AES-CCM tag over empty
    /// plaintext and empty AAD. AES-CCM with a zero-length plaintext
    /// returns a ciphertext that is exactly the tag.
    pub(in crate::case) fn compute_resume_mic<C: Crypto>(
        crypto: &C,
        key: CanonAeadKeyRef<'_>,
        nonce: AeadNonceRef<'_>,
        out: &mut [u8; AEAD_TAG_LEN],
    ) -> Result<(), Error> {
        let mut buf = [0u8; AEAD_TAG_LEN];
        let mut cypher = crypto.aead()?;
        let ct = cypher.encrypt_in_place(key, nonce, &[], &mut buf, 0)?;

        // AES-CCM(plaintext="") produces `AEAD_TAG_LEN` bytes of tag and
        // nothing else. Guard the invariant defensively.
        if ct.len() != AEAD_TAG_LEN {
            return Err(ErrorCode::InvalidData.into());
        }
        out.copy_from_slice(ct);

        Ok(())
    }

    /// Verify a `Resume{1,2}MIC`. Returns `Ok(())` on success and an error
    /// (from the AEAD backend) on tag mismatch.
    pub(in crate::case) fn verify_resume_mic<C: Crypto>(
        crypto: &C,
        key: CanonAeadKeyRef<'_>,
        nonce: AeadNonceRef<'_>,
        mic: &[u8; AEAD_TAG_LEN],
    ) -> Result<(), Error> {
        let mut buf = [0u8; AEAD_TAG_LEN];
        buf.copy_from_slice(mic);
        let mut cypher = crypto.aead()?;
        let pt = cypher.decrypt_in_place(key, nonce, &[], &mut buf)?;

        // Empty plaintext expected.
        if !pt.is_empty() {
            return Err(ErrorCode::InvalidData.into());
        }

        Ok(())
    }

    /// Derive the three resumption session keys (`I2RKey || R2IKey ||
    /// AttestationChallenge`) from the long-lived `shared_secret`,
    /// `initiator_random` and the Sigma1 `resumption_id` (the current
    /// pre-rotation ID). Note the info string and salt differ from the
    /// regular `compute_session_keys` used at the end of a full
    /// handshake.
    pub(in crate::case) fn compute_resumption_session_keys<C: Crypto>(
        crypto: &C,
        shared_secret: crate::crypto::CanonPkcSharedSecretRef<'_>,
        initiator_random: CaseRandomRef<'_>,
        resumption_id: CaseResumptionIdRef<'_>,
        keys: &mut CaseSessionKeys,
    ) -> Result<(), Error> {
        let mut salt = CryptoSensitive::<{ CASE_RANDOM_LEN + CASE_RESUMPTION_ID_LEN }>::new();
        let salt_access: &mut [u8] = salt.access_mut();
        salt_access[..CASE_RANDOM_LEN].copy_from_slice(initiator_random.access());
        salt_access[CASE_RANDOM_LEN..].copy_from_slice(resumption_id.access());

        crypto
            .kdf()?
            .expand(salt.access(), shared_secret, RESUMPTION_SEKEYS_INFO, keys)
            .map_err(|_| ErrorCode::InvalidData)?;

        Ok(())
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use crate::cert::gen::{CertGenerator, CertType, IssuerDN, SubjectDN, Validity};
    use crate::cert::CertRef;
    use crate::crypto::{
        test_only_crypto, CanonAeadKeyRef, CanonPkcPublicKey, CanonPkcSecretKey, CanonPkcSignature,
        Crypto, PublicKey, SecretKey, SigningSecretKey,
    };
    use crate::error::ErrorCode;
    use crate::fabric::Fabrics;
    use crate::tlv::TLVElement;
    use crate::utils::epoch::UtcTime;
    use crate::utils::storage::Vec;

    use super::CaseP;

    /// The time of the node, in seconds of the Matter epoch
    const NOW: u32 = 800_000_000;

    const CURRENT: Validity = Validity {
        not_before: NOW - 100,
        not_after: NOW + 100,
    };
    const EXPIRED: Validity = Validity {
        not_before: NOW - 100,
        not_after: NOW - 7,
    };
    const NOT_YET: Validity = Validity {
        not_before: NOW + 5,
        not_after: 0,
    };

    const FABRIC_ID: u64 = 0xfab;
    const NODE_ID: u64 = 0x1234;

    /// The end of a certificate: the signature, and the end of the structure
    const SIGNATURE_LEN: usize = 64;
    const TAIL_LEN: usize = SIGNATURE_LEN + 1;

    /// The basic constraints of a root: a CA, without a path length
    const CA: &[u8] = &[0x35, 1, 0x29, 1, 0x18];
    const NOT_CA: &[u8] = &[0x35, 1, 0x28, 1, 0x18];
    const CA_WITH_PATH_LEN_0: &[u8] = &[0x35, 1, 0x29, 1, 0x24, 2, 0, 0x18];
    /// The key usages `keyCertSign` and `cRLSign`, and only the latter
    const CERT_AND_CRL_SIGN: &[u8] = &[0x24, 2, 0x60];
    const CRL_SIGN: &[u8] = &[0x24, 2, 0x40];
    /// The key usages `digitalSignature` and `nonRepudiation`
    const DIGITAL_SIGNATURE: &[u8] = &[0x24, 2, 1];
    const NON_REPUDIATION: &[u8] = &[0x24, 2, 2];
    /// The key purposes `serverAuth` and `clientAuth`, and the former twice
    const SERVER_AND_CLIENT_AUTH: &[u8] = &[0x36, 3, 0x04, 1, 0x04, 2, 0x18];
    const SERVER_AUTH: &[u8] = &[0x36, 3, 0x04, 1, 0x04, 1, 0x18];

    #[derive(Clone)]
    struct TestCert {
        key: CanonPkcSecretKey,
        cert: Vec<u8, 512>,
    }

    impl TestCert {
        /// A certificate with a new key, issued by `issuer`
        fn new<C: Crypto>(
            crypto: &C,
            cert_type: CertType,
            fabric_id: u64,
            validity: Validity,
            issuer: Option<&TestCert>,
        ) -> Self {
            let mut key = CanonPkcSecretKey::new();
            unwrap!(unwrap!(crypto.generate_secret_key()).write_canon(&mut key));

            let pubkey = |key: &CanonPkcSecretKey| {
                let mut pubkey = CanonPkcPublicKey::new();
                let key = unwrap!(crypto.secret_key(key.reference()));
                unwrap!(unwrap!(key.pub_key()).write_canon(&mut pubkey));
                pubkey
            };

            let is_noc = matches!(cert_type, CertType::Noc);
            let issuer_pubkey = issuer.map(|issuer| pubkey(&issuer.key));
            let signing_key = issuer.map_or(&key, |issuer| &issuer.key);

            let mut buf = [0; 1024];
            let len = unwrap!(CertGenerator::new(&mut buf).generate(
                crypto,
                cert_type,
                &[1],
                validity,
                SubjectDN {
                    node_id: is_noc.then_some(NODE_ID),
                    fabric_id: Some(fabric_id),
                    cat_ids: &[],
                    ca_id: (!is_noc).then_some(1),
                },
                IssuerDN {
                    ca_id: Some(1),
                    fabric_id: Some(fabric_id),
                    is_rcac: true,
                },
                pubkey(&key).reference(),
                issuer_pubkey.as_ref().map(|pubkey| pubkey.reference()),
                &unwrap!(crypto.secret_key(signing_key.reference())),
            ));

            Self {
                key,
                cert: unwrap!(Vec::from_slice(&buf[..len])),
            }
        }

        /// The certificate with `from` replaced by `to`, and signed again by `issuer`
        fn patched<C: Crypto>(
            &self,
            crypto: &C,
            from: &[u8],
            to: &[u8],
            issuer: &TestCert,
        ) -> Self {
            // The last one, as the signature algorithm looks like a key usage
            let body = &self.cert[..self.cert.len() - TAIL_LEN];
            let pos = unwrap!(body.windows(from.len()).rposition(|part| part == from));

            let mut cert = Vec::<u8, 512>::new();
            unwrap!(cert.extend_from_slice(&self.cert[..pos]));
            unwrap!(cert.extend_from_slice(to));
            unwrap!(cert.extend_from_slice(&self.cert[pos + from.len()..]));

            let mut buf = [0; 1024];
            let len = unwrap!(CertRef::new(TLVElement::new(&cert)).as_asn1(&mut buf));
            let mut signature = CanonPkcSignature::new();
            let key = unwrap!(crypto.secret_key(issuer.key.reference()));
            unwrap!(key.sign(&buf[..len], &mut signature));

            let start = cert.len() - TAIL_LEN;
            cert[start..start + SIGNATURE_LEN].copy_from_slice(signature.access());

            Self {
                key: self.key.clone(),
                cert,
            }
        }

        /// The certificate with another signature
        fn tampered(&self) -> Self {
            let mut tampered = self.clone();
            let last = tampered.cert.len() - 2;
            tampered.cert[last] ^= 1;
            tampered
        }
    }

    fn root<C: Crypto>(crypto: &C, validity: Validity) -> TestCert {
        TestCert::new(crypto, CertType::Rcac, FABRIC_ID, validity, None)
    }

    fn icac<C: Crypto>(crypto: &C, validity: Validity, root: &TestCert) -> TestCert {
        TestCert::new(crypto, CertType::Icac, FABRIC_ID, validity, Some(root))
    }

    fn noc<C: Crypto>(crypto: &C, validity: Validity, issuer: &TestCert) -> TestCert {
        TestCert::new(crypto, CertType::Noc, FABRIC_ID, validity, Some(issuer))
    }

    // Every certificate of a test needs the same `crypto`: another one of `test_only_crypto`
    // makes the same keys again.

    /// Check the chain of a peer, as a member of the fabric `FABRIC_ID` of `root`
    fn validate<C: Crypto>(
        crypto: &C,
        time: UtcTime,
        root: &TestCert,
        icac: Option<&TestCert>,
        noc: &TestCert,
    ) -> Result<(), ErrorCode> {
        let own = TestCert::new(crypto, CertType::Noc, FABRIC_ID, CURRENT, Some(root));

        let mut fabrics = Fabrics::new();
        let fabric = unwrap!(fabrics.add(
            crypto,
            own.key.reference(),
            &root.cert,
            &own.cert,
            &[],
            Some(CanonAeadKeyRef::new(&[2; 16])),
            0xfff1,
            NODE_ID,
        ));

        CaseP::new()
            .validate_certs(
                crypto,
                time,
                fabric,
                &CertRef::new(TLVElement::new(&noc.cert)),
                icac.map(|icac| CertRef::new(TLVElement::new(&icac.cert)))
                    .as_ref(),
                &mut [0; 1024],
            )
            .map_err(|err| err.code())
    }

    fn now() -> UtcTime {
        UtcTime::Reliable(NOW as u64 * 1_000_000)
    }

    /// Whatever the periods are, a chain without another fault is accepted.
    #[test]
    fn validity_periods_are_no_reason_to_refuse() {
        let crypto = &test_only_crypto();

        for time in [now(), UtcTime::LastKnown(NOW as u64 * 1_000_000)] {
            for (of_root, of_icac, of_noc) in [
                (CURRENT, CURRENT, CURRENT),
                (EXPIRED, CURRENT, CURRENT),
                (CURRENT, EXPIRED, CURRENT),
                (CURRENT, CURRENT, EXPIRED),
                (EXPIRED, EXPIRED, EXPIRED),
                (NOT_YET, CURRENT, CURRENT),
                (CURRENT, NOT_YET, CURRENT),
                (CURRENT, CURRENT, NOT_YET),
                (NOT_YET, NOT_YET, NOT_YET),
            ] {
                let root = root(crypto, of_root);
                let icac = icac(crypto, of_icac, &root);

                let by_icac = noc(crypto, of_noc, &icac);
                assert_eq!(validate(crypto, time, &root, Some(&icac), &by_icac), Ok(()));

                let by_root = noc(crypto, of_noc, &root);
                assert_eq!(validate(crypto, time, &root, None, &by_root), Ok(()));
            }
        }
    }

    /// All other checks stay, for a chain within its validity periods and for one outside.
    #[test]
    fn everything_else_is_refused() {
        use ErrorCode::*;

        let crypto = &test_only_crypto();

        for validity in [CURRENT, EXPIRED, NOT_YET] {
            let root = root(crypto, validity);
            let icac = icac(crypto, validity, &root);
            let noc = noc(crypto, validity, &icac);

            let check =
                |root: &_, icac: Option<&_>, noc: &_| validate(crypto, now(), root, icac, noc);

            // The signature
            assert_eq!(
                check(&root, Some(&icac), &noc.tampered()),
                Err(InvalidSignature)
            );
            assert_eq!(
                check(&root, Some(&icac.tampered()), &noc),
                Err(InvalidSignature)
            );
            assert_eq!(
                check(&root.tampered(), Some(&icac), &noc),
                Err(InvalidSignature)
            );

            // The issuer: the ICAC is missing, or root or ICAC are of somebody else
            let other_root = self::root(crypto, validity);
            let other_icac = self::icac(crypto, validity, &root);
            assert_eq!(check(&root, None, &noc), Err(InvalidAuthKey));
            assert_eq!(check(&root, Some(&other_icac), &noc), Err(InvalidAuthKey));
            assert_eq!(check(&other_root, Some(&icac), &noc), Err(InvalidAuthKey));

            // The fabric, in the NOC and in the ICAC
            let other = |cert_type, issuer| {
                TestCert::new(crypto, cert_type, FABRIC_ID + 1, validity, Some(issuer))
            };
            let other_noc = other(CertType::Noc, &icac);
            assert_eq!(check(&root, Some(&icac), &other_noc), Err(Invalid));
            let other_icac = other(CertType::Icac, &root);
            let noc_of_other = self::noc(crypto, validity, &other_icac);
            assert_eq!(check(&root, Some(&other_icac), &noc_of_other), Err(Invalid));

            // The type: a NOC as the ICAC
            let noc_of_root = self::noc(crypto, validity, &root);
            let noc_of_noc = self::noc(crypto, validity, &noc_of_root);
            assert_eq!(
                check(&root, Some(&noc_of_root), &noc_of_noc),
                Err(InvalidData)
            );

            // The usages of each
            for (from, to) in [
                (SERVER_AND_CLIENT_AUTH, SERVER_AUTH),
                (DIGITAL_SIGNATURE, NON_REPUDIATION),
            ] {
                let noc = noc.patched(crypto, from, to, &icac);
                assert_eq!(check(&root, Some(&icac), &noc), Err(InvalidData));
            }
            let bad_icac = icac.patched(crypto, CERT_AND_CRL_SIGN, CRL_SIGN, &root);
            assert_eq!(check(&root, Some(&bad_icac), &noc), Err(InvalidData));
            for (from, to) in [(CERT_AND_CRL_SIGN, CRL_SIGN), (CA, NOT_CA)] {
                let root = root.patched(crypto, from, to, &root);
                assert_eq!(check(&root, Some(&icac), &noc), Err(InvalidData));
            }

            // The path length: no ICAC may be under this root, but a NOC may
            let root = root.patched(crypto, CA, CA_WITH_PATH_LEN_0, &root);
            assert_eq!(check(&root, Some(&icac), &noc), Err(InvalidData));
            assert_eq!(validate(crypto, now(), &root, None, &noc_of_root), Ok(()));
        }
    }

    /// The lines of level `info` and above that the thread of a test has logged.
    #[cfg(all(feature = "std", feature = "log"))]
    mod lines {
        use std::cell::RefCell;
        use std::string::{String, ToString};
        use std::sync::Once;
        use std::vec::Vec;

        std::thread_local! {
            static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        }

        struct Lines;

        impl log::Log for Lines {
            fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
                metadata.level() <= log::Level::Info
            }

            fn log(&self, record: &log::Record<'_>) {
                if self.enabled(record.metadata()) {
                    LINES.with_borrow_mut(|lines| lines.push(record.args().to_string()));
                }
            }

            fn flush(&self) {}
        }

        /// Run `f`, and return what it has logged
        pub fn of(f: impl FnOnce()) -> Vec<String> {
            static INSTALL: Once = Once::new();
            INSTALL.call_once(|| {
                unwrap!(log::set_logger(&Lines).ok());
                log::set_max_level(log::LevelFilter::Info);
            });

            LINES.take();
            f();
            LINES.take()
        }
    }

    #[cfg(all(feature = "std", feature = "log"))]
    #[test]
    fn the_log_names_certificate_and_distance() {
        let crypto = &test_only_crypto();

        let log = |of_root, of_icac, of_noc| {
            let root = root(crypto, of_root);
            let icac = icac(crypto, of_icac, &root);
            let noc = noc(crypto, of_noc, &icac);

            lines::of(|| assert_eq!(validate(crypto, now(), &root, Some(&icac), &noc), Ok(())))
        };

        assert!(log(CURRENT, CURRENT, CURRENT).is_empty());
        assert_eq!(
            log(EXPIRED, CURRENT, CURRENT),
            ["CASE: the root certificate is accepted, but has expired: \
              NotAfter is 7s before our time"]
        );
        assert_eq!(
            log(CURRENT, EXPIRED, NOT_YET),
            [
                "CASE: the NOC is accepted, but is not valid yet: \
                 NotBefore is 5s after our time",
                "CASE: the ICAC is accepted, but has expired: \
                 NotAfter is 7s before our time",
            ]
        );

        // A chain that is refused is not called accepted
        let root = root(crypto, EXPIRED);
        let noc = noc(crypto, EXPIRED, &root).tampered();
        assert!(
            lines::of(|| assert!(validate(crypto, now(), &root, None, &noc).is_err())).is_empty()
        );
    }
}
