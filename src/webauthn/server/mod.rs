use p256::pkcs8::DecodePublicKey;
use rsa::{
    pkcs1::der::{asn1::AnyRef, Decode},
    pkcs8::spki::SubjectPublicKeyInfoRef,
    signature::Verifier,
    traits::PublicKeyParts,
    BigUint,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use x509_parser::certificate::X509Certificate;

use crate::{
    base64::*,
    webauthn::{
        error::{CredentialError, Error},
        proto::{
            constants::{
                ECDAA_CURVE_ED25519, ECDSA_CURVE_P256, ECDSA_CURVE_P384, WEBAUTHN_REQUEST_TYPE_CREATE, WEBAUTHN_REQUEST_TYPE_GET,
                WEBAUTHN_USER_PRESENT_FLAG, WEBAUTHN_USER_VERIFIED_FLAG, WEBAUTH_PUBLIC_KEY_TYPE_EC2, WEBAUTH_PUBLIC_KEY_TYPE_OKP,
                WEBAUTH_PUBLIC_KEY_TYPE_RSA,
            },
            raw_message::{
                AttestationObject, AttestationStatement, AuthenticatorData, Coordinates, CoseAlgorithmIdentifier, CoseKeyInfo,
                CredentialPublicKey, Message,
            },
            tpm::TpmAlgId,
            web_message::{
                get_default_rp_id, AttestationConveyancePreference, AuthenticationExtensionsPRFValues, AuthenticatorSelectionCriteria,
                CollectedClientData, Extensions, PrfExtension, PublicKeyCredential, PublicKeyCredentialCreationOptions,
                PublicKeyCredentialDescriptor, PublicKeyCredentialParameters, PublicKeyCredentialRequestOptions,
                PublicKeyCredentialRpEntity, PublicKeyCredentialType, PublicKeyCredentialUserEntity, UserVerificationRequirement,
            },
        },
    },
};

#[derive(Default)]
pub struct CredentialCreationBuilder {
    challenge: Option<String>,
    user: Option<User>,
    rp: Option<Rp>,
    user_verification_requirement: Option<UserVerificationRequirement>,
    exclude_credentials: Vec<PublicKeyCredentialDescriptor>,
    supported_algorithms: Vec<CoseAlgorithmIdentifier>,
    attestation_conveyance_preference: Option<AttestationConveyancePreference>,
    prf: Option<PrfExtension>,
}

impl CredentialCreationBuilder {
    pub fn new() -> Self {
        CredentialCreationBuilder::default()
    }

    pub fn challenge(mut self, challenge: String) -> Self {
        self.challenge = Some(challenge);
        self
    }

    pub fn user(mut self, id: String, name: String, display_name: String, icon: Option<String>) -> Self {
        self.user = Some(User {
            id,
            name,
            display_name,
            icon,
        });
        self
    }

    pub fn rp(mut self, name: String, icon: Option<String>, id: Option<String>) -> Self {
        self.rp = Some(Rp { name, icon, id });
        self
    }

    pub fn user_verification_requirement<T: Into<Option<UserVerificationRequirement>>>(mut self, uvr: T) -> Self {
        self.user_verification_requirement = uvr.into();
        self
    }

    pub fn exclude_credentials(mut self, exclude_credentials: Vec<PublicKeyCredentialDescriptor>) -> Self {
        self.exclude_credentials = exclude_credentials;
        self
    }

    pub fn add_public_key_credential_param(mut self, cose_alg_ids: Vec<CoseAlgorithmIdentifier>) -> Self {
        self.supported_algorithms.extend(cose_alg_ids);
        self
    }

    pub fn attestation_conveyance_preference<T: Into<Option<AttestationConveyancePreference>>>(mut self, acp: T) -> Self {
        self.attestation_conveyance_preference = acp.into();
        self
    }

    pub fn prf<T: Into<Option<Vec<u8>>>>(mut self, first: Vec<u8>, second: T) -> Self {
        self.prf = Some(PrfExtension {
            eval: Some(AuthenticationExtensionsPRFValues {
                first,
                second: second.into(),
            }),
            eval_by_credential: HashMap::default(),
        });
        self
    }

    pub fn build(self) -> Result<PublicKeyCredentialCreationOptions, Error> {
        let challenge = self
            .challenge
            .ok_or_else(|| Error::Other("Unable to build a WebAuthn request without a challenge".to_string()))?;

        let user = self
            .user
            .map(|user| PublicKeyCredentialUserEntity {
                id: user.id,
                name: user.name,
                display_name: user.display_name,
                icon: user.icon,
            })
            .ok_or_else(|| Error::Other("Unable to build a WebAuthn request without a user".to_string()))?;

        let rp = self
            .rp
            .map(|rp| PublicKeyCredentialRpEntity {
                id: rp.id,
                name: rp.name,
                icon: rp.icon,
            })
            .ok_or_else(|| Error::Other("Unable to build a WebAuthn request without a relying party".to_string()))?;

        let pub_key_cred_params = self
            .supported_algorithms
            .into_iter()
            .map(|alg| PublicKeyCredentialParameters {
                alg: alg.into(),
                auth_type: PublicKeyCredentialType::PublicKey,
            })
            .collect::<Vec<PublicKeyCredentialParameters>>();

        Ok(PublicKeyCredentialCreationOptions {
            rp,
            user,
            challenge,
            pub_key_cred_params,
            timeout: None,
            exclude_credentials: self.exclude_credentials,
            authenticator_selection: Some(AuthenticatorSelectionCriteria {
                authenticator_attachment: None,
                require_resident_key: None,
                user_verification: self.user_verification_requirement,
            }),
            attestation: self.attestation_conveyance_preference,
            extensions: Extensions { prf: self.prf },
        })
    }
}

struct User {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub icon: Option<String>,
}

struct Rp {
    pub name: String,
    pub icon: Option<String>,
    pub id: Option<String>,
}

#[derive(Debug)]
pub struct CredentialCreationResult {
    pub public_key: CredentialPublicKey,
    pub sign_count: u32,
    pub has_user_verification: bool,
    pub aaguid: Option<String>,
}

pub struct CredentialCreationVerifier {
    pub credential: PublicKeyCredential,
    pub context: PublicKeyCredentialCreationOptions,
    origin: String,
    cert: Option<Vec<u8>>,
}

impl CredentialCreationVerifier {
    pub fn new(credential: PublicKeyCredential, context: PublicKeyCredentialCreationOptions, origin: &str) -> Self {
        CredentialCreationVerifier {
            credential,
            context,
            cert: None,
            origin: origin.to_string(),
        }
    }

    /// The certificate whose public key verified the attestation signature of a packed, fido-u2f or
    /// android-key statement. It is set only after `verify` has checked that signature, and the
    /// certificate chain is not validated against any trusted root.
    pub fn get_cert(&self) -> Result<X509Certificate<'_>, Error> {
        if let Some(cert) = &self.cert {
            crate::x509::parse_certificate(cert.as_slice()).map_err(Error::CertificateError)
        } else {
            Err(Error::Other("certificate is missing or has not been verified yet".to_string()))
        }
    }

    pub fn verify(&mut self) -> Result<CredentialCreationResult, Error> {
        let response = self
            .credential
            .response
            .as_ref()
            .ok_or_else(|| Error::Other("Client data must be present for verification".to_string()))?;

        let client_data_json = BASE64.decode(&response.client_data_json)?;
        let client_data = serde_json::from_slice::<CollectedClientData>(client_data_json.as_slice())?;

        let raw_attestation = response
            .attestation_object
            .as_ref()
            .ok_or_else(|| Error::Other("attestation object must be present for verification".to_string()))?;
        let attestation = AttestationObject::from_base64(raw_attestation)?;

        if client_data.request_type != WEBAUTHN_REQUEST_TYPE_CREATE {
            return Err(Error::CredentialError(CredentialError::RequestType));
        }

        if client_data.challenge != self.context.challenge {
            return Err(Error::CredentialError(CredentialError::Challenge));
        }

        if client_data.origin != self.origin {
            return Err(Error::CredentialError(CredentialError::Origin));
        }

        let mut hasher = Sha256::new();
        hasher.update(client_data_json);
        let mut client_data_hash = hasher.finalize_reset().to_vec();

        if let Some(rp_id) = self.context.rp.id.as_ref() {
            hasher.update(rp_id);
        } else {
            hasher.update(get_default_rp_id(&self.origin));
        }

        //Allow deprecated pending rust crypto generic_array removal
        #[allow(deprecated)]
        if attestation.auth_data.rp_id_hash != hasher.finalize().as_slice() {
            return Err(Error::CredentialError(CredentialError::Rp));
        }

        if (attestation.auth_data.flags & WEBAUTHN_USER_PRESENT_FLAG) == 0 {
            return Err(Error::CredentialError(CredentialError::UserPresentFlag));
        }

        let has_user_verification = (attestation.auth_data.flags & WEBAUTHN_USER_VERIFIED_FLAG) != 0;
        if let Some(Some(UserVerificationRequirement::Required)) = self
            .context
            .authenticator_selection
            .as_ref()
            .map(|auth_select| auth_select.user_verification.as_ref())
        {
            if !has_user_verification {
                return Err(Error::CredentialError(CredentialError::UserVerifiedFlag));
            }
        }

        let attested_credential_data = attestation
            .auth_data
            .attested_credential_data
            .ok_or(Error::CredentialError(CredentialError::AttestationMissing))?;

        if !matches!(
            attested_credential_data.credential_public_key.key_type,
            WEBAUTH_PUBLIC_KEY_TYPE_EC2 | WEBAUTH_PUBLIC_KEY_TYPE_RSA | WEBAUTH_PUBLIC_KEY_TYPE_OKP
        ) {
            return Err(Error::CredentialError(CredentialError::KeyType));
        }

        match attestation.att_stmt {
            Some(AttestationStatement::Packed(packed)) => match packed.x5c {
                Some(serde_cbor::Value::Array(mut cert_arr)) => match cert_arr.pop() {
                    Some(serde_cbor::Value::Bytes(cert)) => {
                        let mut msg = attestation.raw_auth_data.clone();
                        msg.append(&mut client_data_hash);

                        verify_attestation_signature(&cert, packed.alg.into(), msg.as_slice(), packed.sig.as_slice())?;
                        self.cert = Some(cert);
                    }

                    _ => {
                        return Err(Error::CredentialError(CredentialError::CertificateNotSupported));
                    }
                },
                _ => {
                    return Err(Error::CredentialError(CredentialError::CertificateNotSupported));
                }
            },

            Some(AttestationStatement::FidoU2F(fido_u2f)) => {
                if let Some(serde_cbor::Value::Array(mut cert_arr)) = fido_u2f.x5c {
                    match cert_arr.pop() {
                        Some(serde_cbor::Value::Bytes(cert)) => {
                            // FIDO U2F only defines uncompressed P-256 credential keys (65-byte point).
                            let credential_key = &attested_credential_data.credential_public_key;
                            let mut public_key_u2f = match &credential_key.key_info {
                                CoseKeyInfo::EC2(ec2)
                                    if CoseAlgorithmIdentifier::from(credential_key.alg) == CoseAlgorithmIdentifier::ES256
                                        && ec2.curve == ECDSA_CURVE_P256
                                        && matches!(&ec2.coords, Coordinates::Uncompressed { x, y } if x.len() == 32 && y.len() == 32) =>
                                {
                                    ec2.coords.to_vec()
                                }
                                _ => {
                                    return Err(Error::Other("Invalid key type".to_owned()));
                                }
                            };
                            let mut msg = vec![0x00];
                            msg.append(&mut attestation.auth_data.rp_id_hash.to_vec());
                            msg.append(&mut client_data_hash);
                            msg.append(&mut attested_credential_data.credential_id.clone());
                            msg.append(&mut public_key_u2f);

                            verify_attestation_signature(&cert, CoseAlgorithmIdentifier::ES256, msg.as_slice(), fido_u2f.sig.as_slice())?;
                            self.cert = Some(cert);
                        }

                        _ => {
                            return Err(Error::CredentialError(CredentialError::CertificateMissing));
                        }
                    }
                }
            }

            Some(AttestationStatement::AndroidKey(android_key)) => {
                if let Some(serde_cbor::Value::Array(mut cert_arr)) = android_key.x5c {
                    match cert_arr.pop() {
                        Some(serde_cbor::Value::Bytes(cert)) => {
                            let mut msg = attestation.raw_auth_data.clone();
                            msg.append(&mut client_data_hash);

                            verify_attestation_signature(&cert, android_key.alg.into(), msg.as_slice(), android_key.sig.as_slice())?;
                            self.cert = Some(cert);
                        }

                        _ => {
                            return Err(Error::CredentialError(CredentialError::CertificateMissing));
                        }
                    }
                }
            }

            Some(AttestationStatement::TPM(tpm)) => {
                let cert_info = tpm.verify_structure()?;
                tpm.verify_attest(&cert_info, TpmAlgId::from_u16(cert_info.alg))?;
                let cert = tpm.verify_cert()?;
                tpm.verify_public_key(&attested_credential_data.credential_public_key)?;
                tpm.verify_extra_data(
                    attestation.raw_auth_data.as_slice(),
                    client_data_hash.as_slice(),
                    cert_info.extra_data.data,
                )?;
                tpm.verify_signature(cert.as_slice())?;
            }

            Some(AttestationStatement::None) => {}

            _ => {
                return Err(Error::CredentialError(CredentialError::AttestationNotSupported));
            }
        }

        let aaguid = guid_bytes_to_string(&attested_credential_data.aaguid);

        Ok(CredentialCreationResult {
            public_key: attested_credential_data.credential_public_key,
            sign_count: attestation.auth_data.sign_count,
            has_user_verification,
            aaguid,
        })
    }
}

#[derive(Debug)]
pub struct CredentialRequestResult {
    pub sign_count: u32,
    pub has_user_verification: bool,
    pub aaguid: Option<String>,
}

#[derive(Default)]
pub struct CredentialRequestBuilder {
    challenge: Option<String>,
    rp: Option<String>,
    allow_credentials: Vec<String>,
    user_verification_requirement: Option<UserVerificationRequirement>,
    prf: Option<PrfExtension>,
}

impl CredentialRequestBuilder {
    pub fn new() -> Self {
        CredentialRequestBuilder::default()
    }

    pub fn challenge(mut self, challenge: String) -> Self {
        self.challenge = Some(challenge);
        self
    }

    pub fn rp(mut self, rp_id: String) -> Self {
        self.rp = Some(rp_id);
        self
    }

    pub fn allow_credential(mut self, id: String) -> Self {
        self.allow_credentials.push(id);
        self
    }

    pub fn user_verification_requirement<T: Into<Option<UserVerificationRequirement>>>(mut self, uvr: T) -> Self {
        self.user_verification_requirement = uvr.into();
        self
    }

    pub fn prf<T: Into<Option<Vec<u8>>>>(mut self, first: Vec<u8>, second: T) -> Self {
        if let Some(prf) = self.prf.as_mut() {
            prf.eval = Some(AuthenticationExtensionsPRFValues {
                first,
                second: second.into(),
            });
        } else {
            self.prf = Some(PrfExtension {
                eval: Some(AuthenticationExtensionsPRFValues {
                    first,
                    second: second.into(),
                }),
                eval_by_credential: HashMap::default(),
            });
        }

        self
    }

    pub fn prf_credential<T: Into<Option<Vec<u8>>>>(mut self, credential_id: Vec<u8>, first: Vec<u8>, second: T) -> Self {
        if let Some(prf) = self.prf.as_mut() {
            let encoded_credential_id = BASE64_URLSAFE_NOPAD.encode(credential_id);
            prf.eval_by_credential.insert(
                encoded_credential_id,
                AuthenticationExtensionsPRFValues {
                    first,
                    second: second.into(),
                },
            );
        } else {
            self.prf = Some(PrfExtension {
                eval: None,
                eval_by_credential: HashMap::default(),
            });
        }

        self
    }

    /// Fill prf credentials from an iterator of `(credential_id, first, second)`
    pub fn prf_credentials<T>(mut self, credentials: T) -> Self
    where
        T: Iterator<Item = (Vec<u8>, Vec<u8>, Option<Vec<u8>>)>,
    {
        if self.prf.is_none() {
            self.prf = Some(PrfExtension {
                eval: None,
                eval_by_credential: HashMap::default(),
            });
        }
        let prf = self.prf.as_mut().expect("initialized above");

        for (credential_id, first, second) in credentials {
            let encoded_credential_id = BASE64_URLSAFE_NOPAD.encode(&credential_id);
            prf.eval_by_credential
                .insert(encoded_credential_id, AuthenticationExtensionsPRFValues { first, second });
        }

        self
    }

    pub fn build(self) -> Result<PublicKeyCredentialRequestOptions, Error> {
        let challenge = self
            .challenge
            .ok_or_else(|| Error::Other("Unable to build a WebAuthn request without a challenge".to_string()))?;
        let mut allow_credentials = Vec::new();
        self.allow_credentials.into_iter().for_each(|id| {
            allow_credentials.push(PublicKeyCredentialDescriptor {
                cred_type: PublicKeyCredentialType::PublicKey,
                id,
                transports: None,
            })
        });

        Ok(PublicKeyCredentialRequestOptions {
            challenge,
            timeout: None,
            rp_id: self.rp,
            allow_credentials,
            user_verification: self.user_verification_requirement,
            extensions: Extensions { prf: self.prf },
        })
    }
}

/// Verifies an attestation statement signature with the public key of the given attestation
/// certificate. `alg` is the COSE algorithm the attestation statement declares.
fn verify_attestation_signature(cert_der: &[u8], alg: CoseAlgorithmIdentifier, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let cert = crate::x509::parse_certificate(cert_der).map_err(Error::CertificateError)?;
    let spki = cert.public_key().raw;
    let key_error = |e: &dyn std::fmt::Display| Error::CertificateError(format!("Unusable certificate public key: {e}"));
    let invalid = || Error::CredentialError(CredentialError::AttestationSignature);

    match alg {
        CoseAlgorithmIdentifier::ES256 => {
            let key = p256::ecdsa::VerifyingKey::from_public_key_der(spki).map_err(|e| key_error(&e))?;
            let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        CoseAlgorithmIdentifier::ES384 => {
            let key = p384::ecdsa::VerifyingKey::from_public_key_der(spki).map_err(|e| key_error(&e))?;
            let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        CoseAlgorithmIdentifier::RSA => {
            let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(rsa_public_key_from_spki(spki).map_err(Error::CertificateError)?);
            let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        _ => Err(Error::CredentialError(CredentialError::Other(format!(
            "Unsupported attestation algorithm {}",
            i64::from(alg)
        )))),
    }
}

/// Builds an RSA public key with the limits ring's `RSA_PKCS1_2048_8192_SHA256` enforced:
/// a modulus of 2048 to 8192 bits.
fn rsa_public_key(n: &[u8], e: &[u8]) -> Result<rsa::RsaPublicKey, String> {
    let key = rsa::RsaPublicKey::new_with_max_size(BigUint::from_bytes_be(n), BigUint::from_bytes_be(e), 8192)
        .map_err(|e| format!("Invalid RSA public key: {e}"))?;
    if key.n().bits() < 2048 {
        return Err("RSA public key is smaller than 2048 bits".to_owned());
    }
    Ok(key)
}

/// Strictly decodes an RSA SubjectPublicKeyInfo: `rsaEncryption` with NULL parameters, a byte-aligned
/// BIT STRING, and a DER `RSAPublicKey` with no trailing data.
fn rsa_public_key_from_spki(spki_der: &[u8]) -> Result<rsa::RsaPublicKey, String> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|e| format!("Invalid SubjectPublicKeyInfo: {e}"))?;
    spki.algorithm
        .assert_algorithm_oid(rsa::pkcs1::ALGORITHM_OID)
        .map_err(|_| "Certificate public key is not an RSA key".to_owned())?;
    if spki.algorithm.parameters != Some(AnyRef::NULL) {
        return Err("RSA public key parameters must be NULL".to_owned());
    }
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "RSA public key BIT STRING is not byte aligned".to_owned())?;
    let key = rsa::pkcs1::RsaPublicKey::from_der(key_bytes).map_err(|e| format!("Invalid RSA public key: {e}"))?;
    rsa_public_key(key.modulus.as_bytes(), key.public_exponent.as_bytes())
}

pub struct CredentialRequestVerifier {
    pub credential: PublicKeyCredential,
    pub credential_pub: CredentialPublicKey,
    pub context: PublicKeyCredentialRequestOptions,
    origin: String,
    user_handle: Vec<u8>,
    sign_count: u32,
}

impl CredentialRequestVerifier {
    pub fn new(
        credential: PublicKeyCredential,
        credential_pub: CredentialPublicKey,
        context: PublicKeyCredentialRequestOptions,
        origin: &str,
        user_handle: &[u8],
        sign_count: u32,
    ) -> Self {
        CredentialRequestVerifier {
            credential,
            credential_pub,
            context,
            origin: origin.to_string(),
            user_handle: user_handle.to_vec(),
            sign_count,
        }
    }

    pub fn verify(&mut self) -> Result<CredentialRequestResult, Error> {
        let response = self
            .credential
            .response
            .as_ref()
            .ok_or_else(|| Error::Other("Client data must be present for verification".to_string()))?;

        let signature = BASE64.decode(
            response
                .signature
                .as_ref()
                .ok_or_else(|| Error::Other("Client data must be present for verification".to_string()))?,
        )?;

        let client_data_json = BASE64.decode(&response.client_data_json)?;
        let client_data = serde_json::from_slice::<CollectedClientData>(client_data_json.as_slice())?;

        let raw_auth_data = BASE64.decode(
            response
                .authenticator_data
                .as_ref()
                .ok_or_else(|| Error::Other("Attestation object must be present for verification".to_string()))?,
        )?;
        let (auth_data, raw_auth_data) = AuthenticatorData::from_vec(raw_auth_data)?;

        let credential_id = self.credential.id.clone();
        let descriptor = PublicKeyCredentialDescriptor {
            cred_type: PublicKeyCredentialType::PublicKey,
            id: credential_id,
            transports: None,
        };

        if !self.context.allow_credentials.contains(&descriptor) {
            return Err(Error::CredentialError(CredentialError::Other(String::from(
                "Specified credential is not allowed",
            ))));
        }

        if let Some(Ok(user_handle)) = response.user_handle.as_ref().map(|uh| BASE64.decode(uh)) {
            if user_handle != self.user_handle {
                return Err(Error::CredentialError(CredentialError::Other(String::from(
                    "User handles do not match",
                ))));
            }
        }

        if client_data.request_type != WEBAUTHN_REQUEST_TYPE_GET {
            return Err(Error::CredentialError(CredentialError::Other(String::from(
                "Request type must be webauthn.get",
            ))));
        }

        if client_data.challenge != self.context.challenge {
            return Err(Error::CredentialError(CredentialError::Challenge));
        }

        if client_data.origin != self.origin {
            return Err(Error::CredentialError(CredentialError::Origin));
        }

        let mut hasher = Sha256::new();
        if let Some(rp_id) = self.context.rp_id.as_ref() {
            hasher.update(rp_id);
        } else {
            hasher.update(get_default_rp_id(&self.origin));
        }
        //Allow deprecated pending rust crypto generic_array removal
        #[allow(deprecated)]
        if auth_data.rp_id_hash != hasher.finalize_reset().as_slice() {
            return Err(Error::CredentialError(CredentialError::Rp));
        }

        if (auth_data.flags & WEBAUTHN_USER_PRESENT_FLAG) == 0 {
            return Err(Error::CredentialError(CredentialError::UserPresentFlag));
        }

        let has_user_verification = (auth_data.flags & WEBAUTHN_USER_VERIFIED_FLAG) != 0;
        if let Some(UserVerificationRequirement::Required) = self.context.user_verification.as_ref() {
            if !has_user_verification {
                return Err(Error::CredentialError(CredentialError::UserVerifiedFlag));
            }
        }

        hasher.update(client_data_json);
        let mut client_data_hash = hasher.finalize().to_vec();

        let mut msg = raw_auth_data;
        msg.append(&mut client_data_hash);

        verify_assertion_signature(&self.credential_pub, msg.as_slice(), signature.as_slice())?;

        if auth_data.sign_count < self.sign_count {
            return Err(Error::CredentialError(CredentialError::Other(String::from(
                "Sign count is inconsistent, might be a cloned key",
            ))));
        }

        let aaguid = auth_data.attested_credential_data.and_then(|acd| guid_bytes_to_string(&acd.aaguid));

        Ok(CredentialRequestResult {
            sign_count: auth_data.sign_count,
            aaguid,
            has_user_verification,
        })
    }
}

/// Verifies an assertion signature over `authenticatorData || SHA-256(clientDataJSON)` with the
/// credential's public key. The COSE algorithm must match the key type and curve.
fn verify_assertion_signature(credential_pub: &CredentialPublicKey, msg: &[u8], signature: &[u8]) -> Result<(), Error> {
    let unsupported = || Error::CredentialError(CredentialError::Other(String::from("Unsupported algorithm")));
    let invalid = || Error::CredentialError(CredentialError::Other(String::from("Invalid public key or signature")));

    match (CoseAlgorithmIdentifier::from(credential_pub.alg), &credential_pub.key_info) {
        (CoseAlgorithmIdentifier::Ed25519, CoseKeyInfo::OKP(okp)) => {
            if okp.curve != ECDAA_CURVE_ED25519 {
                return Err(unsupported());
            }
            let x = match &okp.coords {
                Coordinates::Compressed { x, .. } | Coordinates::Uncompressed { x, .. } => x,
                Coordinates::None => return Err(Error::Other("Expected coordinates found nothing".to_owned())),
            };
            let key_bytes: &[u8; 32] = x.as_slice().try_into().map_err(|_| invalid())?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(key_bytes).map_err(|_| invalid())?;
            let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| invalid())?;
            // Strict verification also rejects small-order public keys and non-canonical signatures.
            key.verify_strict(msg, &sig).map_err(|_| invalid())
        }

        (CoseAlgorithmIdentifier::ES256, CoseKeyInfo::EC2(ec2)) if ec2.curve == ECDSA_CURVE_P256 => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_point(&ec2.coords)?).map_err(|_| invalid())?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        (CoseAlgorithmIdentifier::ES384, CoseKeyInfo::EC2(ec2)) if ec2.curve == ECDSA_CURVE_P384 => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_point(&ec2.coords)?).map_err(|_| invalid())?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        (CoseAlgorithmIdentifier::RSA, CoseKeyInfo::RSA(rsa_key)) => {
            let public_key = rsa_public_key(&rsa_key.n, &rsa_key.e).map_err(Error::Other)?;
            let key = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(public_key);
            let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| invalid())?;
            key.verify(msg, &sig).map_err(|_| invalid())
        }

        _ => Err(unsupported()),
    }
}

fn sec1_point(coords: &Coordinates) -> Result<Vec<u8>, Error> {
    match coords {
        Coordinates::None => Err(Error::Other("Expected coordinates found nothing".to_owned())),
        _ => Ok(coords.to_vec()),
    }
}

fn guid_bytes_to_string(guid: &[u8; 16]) -> Option<String> {
    let uuid = uuid::Uuid::from_slice(guid).ok()?;
    Some(uuid.hyphenated().to_string())
}

#[cfg(test)]
mod attestation_signature_tests {
    use super::*;
    use rsa::{
        pkcs8::DecodePrivateKey,
        signature::{SignatureEncoding, Signer},
    };

    // Self-signed test certificates and their PKCS#8 keys, generated with openssl.
    const P256_CERT: &[u8] = include_bytes!("testdata/p256.crt.der");
    const P256_KEY: &[u8] = include_bytes!("testdata/p256.key.der");
    const P384_CERT: &[u8] = include_bytes!("testdata/p384.crt.der");
    const P384_KEY: &[u8] = include_bytes!("testdata/p384.key.der");
    const RSA_CERT: &[u8] = include_bytes!("testdata/rsa.crt.der");
    const RSA_KEY: &[u8] = include_bytes!("testdata/rsa.key.der");

    const MSG: &[u8] = b"authenticatorData || clientDataHash";

    fn sign(alg: CoseAlgorithmIdentifier, msg: &[u8]) -> Vec<u8> {
        match alg {
            CoseAlgorithmIdentifier::ES256 => {
                let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from_pkcs8_der(P256_KEY).unwrap().sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
            CoseAlgorithmIdentifier::ES384 => {
                let sig: p384::ecdsa::Signature = p384::ecdsa::SigningKey::from_pkcs8_der(P384_KEY).unwrap().sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
            CoseAlgorithmIdentifier::RSA => {
                let key = rsa::RsaPrivateKey::from_pkcs8_der(RSA_KEY).unwrap();
                rsa::pkcs1v15::SigningKey::<Sha256>::new(key).sign(msg).to_vec()
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn verifies_each_supported_algorithm() {
        for (alg, cert) in [
            (CoseAlgorithmIdentifier::ES256, P256_CERT),
            (CoseAlgorithmIdentifier::ES384, P384_CERT),
            (CoseAlgorithmIdentifier::RSA, RSA_CERT),
        ] {
            let sig = sign(alg, MSG);
            verify_attestation_signature(cert, alg, MSG, &sig).unwrap_or_else(|e| panic!("{alg:?}: {e}"));

            // A different message must not verify with the same signature.
            assert!(
                matches!(
                    verify_attestation_signature(cert, alg, b"tampered", &sig),
                    Err(Error::CredentialError(CredentialError::AttestationSignature))
                ),
                "{alg:?} accepted a signature over another message"
            );
        }
    }

    #[test]
    fn rejects_algorithm_that_does_not_match_the_certificate_key() {
        let sig = sign(CoseAlgorithmIdentifier::ES256, MSG);
        assert!(verify_attestation_signature(P256_CERT, CoseAlgorithmIdentifier::ES384, MSG, &sig).is_err());
        assert!(verify_attestation_signature(P256_CERT, CoseAlgorithmIdentifier::RSA, MSG, &sig).is_err());
        assert!(verify_attestation_signature(RSA_CERT, CoseAlgorithmIdentifier::ES256, MSG, &sig).is_err());
    }

    #[test]
    fn rejects_malformed_certificate() {
        let sig = sign(CoseAlgorithmIdentifier::ES256, MSG);
        assert!(matches!(
            verify_attestation_signature(&P256_CERT[..P256_CERT.len() / 2], CoseAlgorithmIdentifier::ES256, MSG, &sig),
            Err(Error::CertificateError(_))
        ));
    }

    #[test]
    fn rejects_unsupported_attestation_algorithm() {
        // A valid ES256 signature must not pass when the statement declares another algorithm.
        let sig = sign(CoseAlgorithmIdentifier::ES256, MSG);
        for alg in [
            CoseAlgorithmIdentifier::Ed25519,
            CoseAlgorithmIdentifier::RS1,
            CoseAlgorithmIdentifier::NotSupported,
        ] {
            assert!(verify_attestation_signature(P256_CERT, alg, MSG, &sig).is_err(), "{alg:?} accepted");
        }
    }

    #[test]
    fn rejects_certificate_with_trailing_data() {
        let mut cert = P256_CERT.to_vec();
        cert.push(0);
        let sig = sign(CoseAlgorithmIdentifier::ES256, MSG);
        assert!(matches!(
            verify_attestation_signature(&cert, CoseAlgorithmIdentifier::ES256, MSG, &sig),
            Err(Error::CertificateError(_))
        ));
    }

    #[test]
    fn rejects_certificate_with_mismatched_signature_algorithms() {
        // Rewrite the outer signatureAlgorithm (the last ecdsa-with-SHA256 OID) to ecdsa-with-SHA384,
        // leaving the TBSCertificate's copy untouched.
        const ECDSA_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let mut cert = P256_CERT.to_vec();
        let last = cert.windows(ECDSA_SHA256.len()).rposition(|w| w == ECDSA_SHA256).unwrap();
        cert[last + 7] = 0x03;
        assert!(crate::x509::parse_certificate(P256_CERT).is_ok());
        assert!(crate::x509::parse_certificate(&cert).is_err());
    }

    #[test]
    fn rsa_public_key_enforces_2048_to_8192_bits() {
        let e = [0x01, 0x00, 0x01];
        // A 1024-bit modulus left-padded to 256 bytes, the length the COSE parser requires.
        let padded_1024 = [vec![0u8; 128], vec![0xff; 128]].concat();
        assert!(rsa_public_key(&padded_1024, &e).is_err());
        assert!(rsa_public_key(&[0xff; 256], &e).is_ok());
        assert!(rsa_public_key(&[0xff; 1024], &e).is_ok());
        assert!(rsa_public_key(&[0xff; 1025], &e).is_err());
    }

    /// Registers a credential with slauth's authenticator, then swaps its `none` attestation for a
    /// packed statement over the same authenticatorData, signed with `sign_alg`'s test key and
    /// declaring `declared_alg` with `cert` as `x5c`.
    fn verify_packed_registration(
        declared_alg: CoseAlgorithmIdentifier,
        sign_alg: CoseAlgorithmIdentifier,
        cert: &[u8],
    ) -> (Result<CredentialCreationResult, Error>, CredentialCreationVerifier) {
        use crate::webauthn::{
            authenticator::WebauthnAuthenticator,
            proto::raw_message::{AttestationFlags, Packed},
        };

        let options = CredentialCreationBuilder::new()
            .challenge("Y2hhbGxlbmdl".to_owned())
            .user("dXNlcg".to_owned(), "user".to_owned(), "user".to_owned(), None)
            .rp("localhost".to_owned(), None, Some("localhost".to_owned()))
            .add_public_key_credential_param(vec![CoseAlgorithmIdentifier::ES256])
            .build()
            .unwrap();

        let created = WebauthnAuthenticator::generate_credential_creation_response(
            options.clone(),
            uuid::Uuid::nil(),
            vec![1, 2, 3, 4],
            Some("http://localhost".to_owned()),
            AttestationFlags::UserPresent as u8 | AttestationFlags::AttestedCredentialDataIncluded as u8,
        )
        .unwrap();

        let mut credential = created.credential_response;
        let response = credential.response.as_mut().unwrap();
        let mut attestation = AttestationObject::from_bytes(response.attestation_object.as_ref().unwrap()).unwrap();

        let client_data_hash = Sha256::digest(&response.client_data_json).to_vec();
        let msg = [attestation.raw_auth_data.as_slice(), client_data_hash.as_slice()].concat();
        attestation.fmt = "packed".to_owned();
        attestation.att_stmt = Some(AttestationStatement::Packed(Packed {
            alg: declared_alg.into(),
            sig: sign(sign_alg, &msg),
            x5c: Some(serde_cbor::Value::Array(vec![serde_cbor::Value::Bytes(cert.to_vec())])),
            ecdaa_key_id: None,
        }));
        response.attestation_object = Some(attestation.to_bytes().unwrap());

        let mut verifier = CredentialCreationVerifier::new(credential.into(), options, "http://localhost");
        (verifier.verify(), verifier)
    }

    #[test]
    fn packed_es384_attestation_verifies_end_to_end() {
        let (result, verifier) = verify_packed_registration(CoseAlgorithmIdentifier::ES384, CoseAlgorithmIdentifier::ES384, P384_CERT);
        result.expect("packed ES384 attestation with the P-384 certificate");

        let expected = crate::x509::parse_certificate(P384_CERT).unwrap();
        assert_eq!(verifier.get_cert().unwrap().public_key().raw, expected.public_key().raw);
    }

    #[test]
    fn packed_es384_attestation_rejects_mismatches() {
        let cases = [
            // Declared ES256, but the certificate holds a P-384 key.
            (
                "declared ES256",
                CoseAlgorithmIdentifier::ES256,
                CoseAlgorithmIdentifier::ES384,
                P384_CERT,
            ),
            // Signed by the P-256 test key, verified against the P-384 certificate.
            (
                "signed with another key",
                CoseAlgorithmIdentifier::ES384,
                CoseAlgorithmIdentifier::ES256,
                P384_CERT,
            ),
            // Declared ES384, but the certificate holds a P-256 key.
            (
                "P-256 certificate",
                CoseAlgorithmIdentifier::ES384,
                CoseAlgorithmIdentifier::ES384,
                P256_CERT,
            ),
        ];

        for (name, declared, signer, cert) in cases {
            let (result, verifier) = verify_packed_registration(declared, signer, cert);
            assert!(result.is_err(), "{name}: accepted");
            // A failed attestation must not leave a certificate behind.
            assert!(verifier.get_cert().is_err(), "{name}: kept the certificate");
        }
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=0x7f => out.push(len as u8),
            len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
            len => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn rsa_spki_decoding_is_strict() {
        const RSA_ENCRYPTION_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        const NULL: &[u8] = &[0x05, 0x00];

        let cert = crate::x509::parse_certificate(RSA_CERT).unwrap();
        let rsa_public_key_der = SubjectPublicKeyInfoRef::from_der(cert.public_key().raw)
            .unwrap()
            .subject_public_key
            .raw_bytes()
            .to_vec();
        let spki = |params: &[u8], unused_bits: u8, key: &[u8]| {
            let algorithm = der(0x30, &[RSA_ENCRYPTION_OID, params].concat());
            let bit_string = der(0x03, &[&[unused_bits][..], key].concat());
            der(0x30, &[algorithm, bit_string].concat())
        };

        assert!(rsa_public_key_from_spki(&spki(NULL, 0, &rsa_public_key_der)).is_ok());
        // Parameters must be present and NULL.
        assert!(rsa_public_key_from_spki(&spki(&[], 0, &rsa_public_key_der)).is_err());
        assert!(rsa_public_key_from_spki(&spki(RSA_ENCRYPTION_OID, 0, &rsa_public_key_der)).is_err());
        // The BIT STRING must be byte aligned.
        assert!(rsa_public_key_from_spki(&spki(NULL, 1, &rsa_public_key_der)).is_err());
        // No trailing data after the RSAPublicKey.
        assert!(rsa_public_key_from_spki(&spki(NULL, 0, &[rsa_public_key_der.as_slice(), &[0]].concat())).is_err());
    }

    #[test]
    fn rejects_small_order_ed25519_key() {
        // Identity point as both public key and R, with S = 0: a non-strict verifier accepts this
        // "signature" over any message without anyone holding a private key.
        let mut identity = vec![0u8; 32];
        identity[0] = 1;
        let credential_pub = CredentialPublicKey {
            key_type: 1,
            alg: CoseAlgorithmIdentifier::Ed25519.into(),
            key_info: CoseKeyInfo::OKP(crate::webauthn::proto::raw_message::OKP {
                curve: ECDAA_CURVE_ED25519,
                coords: Coordinates::Compressed { x: identity.clone(), y: 2 },
            }),
        };
        let signature = [identity, vec![0u8; 32]].concat();
        assert!(verify_assertion_signature(&credential_pub, MSG, &signature).is_err());
    }
}
