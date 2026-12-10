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
use x509_parser::{
    asn1_rs::{Any, Class, FromDer, Tag},
    certificate::X509Certificate,
};

use crate::{
    base64::*,
    webauthn::{
        error::{CredentialError, Error},
        proto::{
            constants::{
                ECDAA_CURVE_ED25519, ECDSA_CURVE_P256, ECDSA_CURVE_P384, WEBAUTHN_REQUEST_TYPE_CREATE, WEBAUTHN_REQUEST_TYPE_GET,
                WEBAUTHN_USER_PRESENT_FLAG, WEBAUTHN_USER_VERIFIED_FLAG, WEBAUTH_PUBLIC_KEY_TYPE_AKP, WEBAUTH_PUBLIC_KEY_TYPE_EC2,
                WEBAUTH_PUBLIC_KEY_TYPE_OKP, WEBAUTH_PUBLIC_KEY_TYPE_RSA,
            },
            raw_message::{
                AndroidKey, AttestationObject, AttestationStatement, AuthenticatorData, Coordinates, CoseAlgorithmIdentifier, CoseKeyInfo,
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
            WEBAUTH_PUBLIC_KEY_TYPE_EC2 | WEBAUTH_PUBLIC_KEY_TYPE_RSA | WEBAUTH_PUBLIC_KEY_TYPE_OKP | WEBAUTH_PUBLIC_KEY_TYPE_AKP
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
                let cert = verify_android_key_attestation(
                    &android_key,
                    &attestation.raw_auth_data,
                    &client_data_hash,
                    &attested_credential_data.credential_public_key,
                )?;
                self.cert = Some(cert);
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

/// OID of the Android key attestation certificate extension, whose value is a `KeyDescription`.
const ANDROID_KEY_ATTESTATION_OID: &str = "1.3.6.1.4.1.11129.2.1.17";
/// `AuthorizationList` tags (<https://source.android.com/docs/security/features/keystore/attestation#schema>).
const KM_TAG_PURPOSE: u32 = 1;
const KM_TAG_ALL_APPLICATIONS: u32 = 600;
const KM_TAG_ORIGIN: u32 = 702;
const KM_ORIGIN_GENERATED: i64 = 0;
const KM_PURPOSE_SIGN: i64 = 2;

/// Verifies an `android-key` attestation statement following the verification procedure of
/// WebAuthn Level 3 §8.4 (<https://www.w3.org/TR/webauthn-3/#sctn-android-key-attestation>), in its order,
/// and returns the attestation certificate (`x5c[0]`).
///
/// Validating the rest of `x5c` up to a trusted Android attestation root is left to the caller.
fn verify_android_key_attestation(
    android_key: &AndroidKey,
    auth_data: &[u8],
    client_data_hash: &[u8],
    credential_public_key: &CredentialPublicKey,
) -> Result<Vec<u8>, Error> {
    let cert_der = match &android_key.x5c {
        Some(serde_cbor::Value::Array(certs)) => match certs.first() {
            Some(serde_cbor::Value::Bytes(cert)) => cert,
            _ => return Err(Error::CredentialError(CredentialError::CertificateMissing)),
        },
        _ => return Err(Error::CredentialError(CredentialError::CertificateMissing)),
    };

    // `sig` is a valid signature over authenticatorData || clientDataHash with the public key of the
    // first certificate in x5c and the algorithm in `alg`.
    let msg = [auth_data, client_data_hash].concat();
    verify_attestation_signature(cert_der, android_key.alg.into(), &msg, &android_key.sig)?;

    // The public key in the first certificate in x5c matches the credentialPublicKey.
    let cert = crate::x509::parse_certificate(cert_der).map_err(Error::CertificateError)?;
    verify_certificate_public_key(cert.public_key().raw, credential_public_key)?;

    // The attestationChallenge field of the attestation certificate extension is clientDataHash.
    let key_description = android_key_description(&cert)?;
    if key_description.attestation_challenge != client_data_hash {
        return Err(Error::CredentialError(CredentialError::AndroidKeyChallenge));
    }

    // allApplications is absent from both authorization lists: the credential must be scoped to the RP ID.
    let (software, tee) = (&key_description.software_enforced, &key_description.tee_enforced);
    if software.all_applications || tee.all_applications {
        return Err(Error::CredentialError(CredentialError::AndroidKeyAllApplications));
    }

    // origin and purpose: the spec allows the union of teeEnforced and softwareEnforced unless the RP only
    // accepts TEE-backed keys. Each field is read from teeEnforced when it is there, and from softwareEnforced
    // otherwise, so softwareEnforced can never override what the TEE enforces.
    if tee.origin.or(software.origin) != Some(KM_ORIGIN_GENERATED) {
        return Err(Error::CredentialError(CredentialError::AndroidKeyOrigin));
    }
    let purposes = tee.purpose.as_ref().or(software.purpose.as_ref());
    if !purposes.is_some_and(|purposes| purposes.contains(&KM_PURPOSE_SIGN)) {
        return Err(Error::CredentialError(CredentialError::AndroidKeyPurpose));
    }

    Ok(cert_der.clone())
}

/// Checks that a certificate SubjectPublicKeyInfo holds the credential public key: the same curve and
/// point for EC2 (named curve, uncompressed point), the same modulus and exponent for RSA.
fn verify_certificate_public_key(spki_der: &[u8], credential_public_key: &CredentialPublicKey) -> Result<(), Error> {
    use p256::elliptic_curve::sec1::ToEncodedPoint;

    let mismatch = || Error::CredentialError(CredentialError::CertificatePublicKeyMismatch);
    let matches = match &credential_public_key.key_info {
        CoseKeyInfo::EC2(ec2) => {
            let spki = SubjectPublicKeyInfoRef::from_der(spki_der)
                .map_err(|e| Error::CertificateError(format!("Invalid SubjectPublicKeyInfo: {e}")))?;
            let cert_point = spki.subject_public_key.as_bytes().ok_or_else(mismatch)?;
            let credential_point = sec1_point(&ec2.coords)?;
            // `from_public_key_der` requires id-ecPublicKey with the named curve; comparing the raw SPKI
            // point with the uncompressed credential point then also requires an uncompressed point.
            let credential_point = match ec2.curve {
                ECDSA_CURVE_P256 => {
                    p256::PublicKey::from_public_key_der(spki_der).map_err(|_| mismatch())?;
                    p256::PublicKey::from_sec1_bytes(&credential_point)
                        .map_err(|_| mismatch())?
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec()
                }
                ECDSA_CURVE_P384 => {
                    p384::PublicKey::from_public_key_der(spki_der).map_err(|_| mismatch())?;
                    p384::PublicKey::from_sec1_bytes(&credential_point)
                        .map_err(|_| mismatch())?
                        .to_encoded_point(false)
                        .as_bytes()
                        .to_vec()
                }
                _ => return Err(mismatch()),
            };
            cert_point == credential_point.as_slice()
        }

        CoseKeyInfo::RSA(rsa_key) => {
            let cert_key = rsa_public_key_from_spki(spki_der).map_err(|_| mismatch())?;
            *cert_key.n() == BigUint::from_bytes_be(&rsa_key.n) && *cert_key.e() == BigUint::from_bytes_be(&rsa_key.e)
        }

        CoseKeyInfo::OKP(_) => false,
    };

    if matches {
        Ok(())
    } else {
        Err(mismatch())
    }
}

/// The parts of an Android `KeyDescription` that WebAuthn verifies.
struct KeyDescription<'a> {
    attestation_challenge: &'a [u8],
    software_enforced: AuthorizationList,
    tee_enforced: AuthorizationList,
}

/// The `AuthorizationList` fields that WebAuthn verifies; other fields are skipped.
#[derive(Default)]
struct AuthorizationList {
    purpose: Option<Vec<i64>>,
    all_applications: bool,
    origin: Option<i64>,
}

/// Parses the Android key attestation extension of a certificate, which must be present exactly once.
fn android_key_description<'a>(cert: &'a X509Certificate<'a>) -> Result<KeyDescription<'a>, Error> {
    let invalid = |reason: String| Error::CredentialError(CredentialError::AndroidKeyExtension(reason));
    let mut extensions = cert
        .extensions()
        .iter()
        .filter(|ext| ext.oid.to_id_string() == ANDROID_KEY_ATTESTATION_OID);
    let extension = extensions.next().ok_or_else(|| invalid("the extension is missing".to_owned()))?;
    if extensions.next().is_some() {
        return Err(invalid("the extension is present more than once".to_owned()));
    }
    parse_key_description(extension.value).map_err(invalid)
}

/// Parses a DER `KeyDescription`:
///
/// ```text
/// KeyDescription ::= SEQUENCE {
///     attestationVersion, attestationSecurityLevel, keyMintVersion, keyMintSecurityLevel,
///     attestationChallenge OCTET STRING, uniqueId OCTET STRING,
///     softwareEnforced AuthorizationList, hardwareEnforced AuthorizationList }
/// ```
fn parse_key_description(der: &[u8]) -> Result<KeyDescription<'_>, String> {
    let fields = der_elements(universal(&der_single(der)?, Tag::Sequence)?)?;
    if fields.len() < 8 {
        return Err(format!("KeyDescription has {} fields, expected at least 8", fields.len()));
    }
    Ok(KeyDescription {
        attestation_challenge: universal(&fields[4], Tag::OctetString)?,
        software_enforced: parse_authorization_list(&fields[6])?,
        tee_enforced: parse_authorization_list(&fields[7])?,
    })
}

/// Parses an `AuthorizationList`: a SEQUENCE of optional fields, each EXPLICIT [tag] tagged.
fn parse_authorization_list(list: &Any<'_>) -> Result<AuthorizationList, String> {
    let integer = |any: &Any<'_>| -> Result<i64, String> {
        universal(any, Tag::Integer)?;
        any.clone().i64().map_err(|e| format!("invalid INTEGER: {e}"))
    };

    let mut parsed = AuthorizationList::default();
    let mut seen = Vec::new();
    for field in der_elements(universal(list, Tag::Sequence)?)? {
        if field.class() != Class::ContextSpecific || !field.header.is_constructed() {
            return Err("AuthorizationList field is not EXPLICIT context-specific tagged".to_owned());
        }
        let tag = field.tag().0;
        if seen.contains(&tag) {
            return Err(format!("AuthorizationList field [{tag}] is repeated"));
        }
        seen.push(tag);

        let value = der_single(field.data)?;
        match tag {
            KM_TAG_PURPOSE => {
                let purposes = der_elements(universal(&value, Tag::Set)?)?;
                parsed.purpose = Some(purposes.iter().map(integer).collect::<Result<_, _>>()?);
            }
            KM_TAG_ALL_APPLICATIONS => {
                universal(&value, Tag::Null)?;
                parsed.all_applications = true;
            }
            KM_TAG_ORIGIN => parsed.origin = Some(integer(&value)?),
            _ => {}
        }
    }
    Ok(parsed)
}

/// Parses exactly one DER element, with no trailing data.
fn der_single(der: &[u8]) -> Result<Any<'_>, String> {
    let (rest, any) = Any::from_der(der).map_err(|e| format!("invalid DER: {e}"))?;
    if !rest.is_empty() {
        return Err("trailing data after DER element".to_owned());
    }
    Ok(any)
}

/// Parses the concatenated DER elements of a SEQUENCE or SET content.
fn der_elements(mut der: &[u8]) -> Result<Vec<Any<'_>>, String> {
    let mut elements = Vec::new();
    while !der.is_empty() {
        let (rest, any) = Any::from_der(der).map_err(|e| format!("invalid DER: {e}"))?;
        elements.push(any);
        der = rest;
    }
    Ok(elements)
}

/// Returns the content of a universal-class element after checking its tag and encoding form.
fn universal<'a>(any: &Any<'a>, tag: Tag) -> Result<&'a [u8], String> {
    let constructed = matches!(tag, Tag::Sequence | Tag::Set);
    if any.class() != Class::Universal || any.tag() != tag || any.header.is_constructed() != constructed {
        return Err(format!("expected {tag}, found {} {}", any.class(), any.tag()));
    }
    Ok(any.data)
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

        (CoseAlgorithmIdentifier::MlDsa44, CoseKeyInfo::AKP(akp)) => {
            verify_ml_dsa::<ml_dsa::MlDsa44>(&akp.public, msg, signature).ok_or_else(invalid)
        }
        (CoseAlgorithmIdentifier::MlDsa65, CoseKeyInfo::AKP(akp)) => {
            verify_ml_dsa::<ml_dsa::MlDsa65>(&akp.public, msg, signature).ok_or_else(invalid)
        }

        _ => Err(unsupported()),
    }
}

fn verify_ml_dsa<P: ml_dsa::MlDsaParams>(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Option<()> {
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(public_key).ok()?;
    let key = ml_dsa::VerifyingKey::<P>::decode(&encoded);
    let sig = ml_dsa::Signature::<P>::try_from(signature).ok()?;
    ml_dsa::signature::Verifier::verify(&key, msg, &sig).ok()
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
    fn failed_packed_attestation_keeps_no_certificate() {
        // Declared ES256 with a P-384 certificate: verification fails, and get_cert() must not
        // return the certificate whose signature check failed.
        let (result, verifier) = verify_packed_registration(CoseAlgorithmIdentifier::ES256, CoseAlgorithmIdentifier::ES384, P384_CERT);
        assert!(result.is_err());
        assert!(verifier.get_cert().is_err());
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

#[cfg(test)]
mod android_key_attestation_tests {
    use super::*;
    use crate::webauthn::proto::{
        raw_message::{AttestedCredentialData, Rsa, EC2},
        web_message::AuthenticatorAttestationResponse,
    };
    use rsa::{
        pkcs8::DecodePrivateKey,
        signature::{SignatureEncoding, Signer},
    };
    use serde_cbor::Value;
    use std::collections::BTreeMap;

    // Fixtures generated by testdata/gen_android_key.sh: android_*.crt.der are certificates for the
    // android_ec / android_rsa credential keys, issued by android_ca, whose KeyDescription extension
    // varies per file. Their attestationChallenge is SHA-256(CLIENT_DATA_JSON).
    const CLIENT_DATA_JSON: &str = r#"{"type":"webauthn.create","challenge":"YW5kcm9pZC1rZXktdGVzdA","origin":"https://example.com"}"#;
    const CHALLENGE: &str = "YW5kcm9pZC1rZXktdGVzdA";
    const ORIGIN: &str = "https://example.com";
    const RP_ID: &str = "example.com";

    const CA_CERT: &[u8] = include_bytes!("testdata/android_ca.crt.der");
    const EC_KEY: &[u8] = include_bytes!("testdata/android_ec.key.der");
    const RSA_KEY: &[u8] = include_bytes!("testdata/android_rsa.key.der");
    /// Valid: origin and purpose in teeEnforced.
    const EC_CERT: &[u8] = include_bytes!("testdata/android_ec.crt.der");
    /// Valid: origin and purpose only in softwareEnforced.
    const EC_SOFTWARE_CERT: &[u8] = include_bytes!("testdata/android_ec_software.crt.der");
    /// Valid, for the RSA credential key.
    const RSA_CERT: &[u8] = include_bytes!("testdata/android_rsa.crt.der");
    const WRONG_CHALLENGE_CERT: &[u8] = include_bytes!("testdata/android_wrong_challenge.crt.der");
    const ALL_APPS_SOFTWARE_CERT: &[u8] = include_bytes!("testdata/android_all_apps_software.crt.der");
    const ALL_APPS_TEE_CERT: &[u8] = include_bytes!("testdata/android_all_apps_tee.crt.der");
    /// teeEnforced origin is KM_ORIGIN_IMPORTED.
    const ORIGIN_IMPORTED_CERT: &[u8] = include_bytes!("testdata/android_origin_imported.crt.der");
    /// teeEnforced purpose is only KM_PURPOSE_VERIFY.
    const PURPOSE_VERIFY_CERT: &[u8] = include_bytes!("testdata/android_purpose_verify.crt.der");
    /// teeEnforced purpose is KM_PURPOSE_VERIFY, softwareEnforced purpose is KM_PURPOSE_SIGN.
    const TEE_PURPOSE_WINS_CERT: &[u8] = include_bytes!("testdata/android_tee_purpose_wins.crt.der");
    const NO_EXTENSION_CERT: &[u8] = include_bytes!("testdata/android_no_extension.crt.der");

    #[derive(Clone, Copy)]
    /// The credential key that signs the attestation.
    enum Key {
        Ec,
        Rsa,
    }

    fn ec_public_key(point: p256::EncodedPoint, curve: i64, alg: CoseAlgorithmIdentifier) -> CredentialPublicKey {
        CredentialPublicKey {
            key_type: WEBAUTH_PUBLIC_KEY_TYPE_EC2,
            alg: alg.into(),
            key_info: CoseKeyInfo::EC2(EC2 {
                curve,
                coords: Coordinates::Uncompressed {
                    x: point.x().unwrap().to_vec(),
                    y: point.y().unwrap().to_vec(),
                },
            }),
        }
    }

    fn credential_public_key(signer: Key) -> CredentialPublicKey {
        match signer {
            Key::Ec => {
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(EC_KEY).unwrap();
                ec_public_key(
                    key.verifying_key().to_encoded_point(false),
                    ECDSA_CURVE_P256,
                    CoseAlgorithmIdentifier::ES256,
                )
            }
            Key::Rsa => {
                let key = rsa::RsaPrivateKey::from_pkcs8_der(RSA_KEY).unwrap();
                CredentialPublicKey {
                    key_type: WEBAUTH_PUBLIC_KEY_TYPE_RSA,
                    alg: CoseAlgorithmIdentifier::RSA.into(),
                    key_info: CoseKeyInfo::RSA(Rsa {
                        n: key.n().to_bytes_be(),
                        e: key.e().to_bytes_be(),
                    }),
                }
            }
        }
    }

    /// Runs `CredentialCreationVerifier::verify` on an android-key attestation of `credential`, signed by
    /// `signer` and carrying `x5c`.
    fn verify(signer: Key, credential: CredentialPublicKey, x5c: &[&[u8]]) -> Result<CredentialCreationVerifier, Error> {
        let auth_data = AuthenticatorData {
            rp_id_hash: Sha256::digest(RP_ID).into(),
            flags: WEBAUTHN_USER_PRESENT_FLAG | 0x40,
            sign_count: 0,
            attested_credential_data: Some(AttestedCredentialData {
                aaguid: [0; 16],
                credential_id: vec![1; 16],
                credential_public_key: credential,
            }),
            extensions: Value::Null,
        }
        .to_vec()?;
        let msg = [auth_data.as_slice(), &Sha256::digest(CLIENT_DATA_JSON)[..]].concat();
        let (alg, sig) = match signer {
            Key::Ec => {
                let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from_pkcs8_der(EC_KEY).unwrap().sign(&msg);
                (CoseAlgorithmIdentifier::ES256, sig.to_der().as_bytes().to_vec())
            }
            Key::Rsa => {
                let key = rsa::RsaPrivateKey::from_pkcs8_der(RSA_KEY).unwrap();
                (
                    CoseAlgorithmIdentifier::RSA,
                    rsa::pkcs1v15::SigningKey::<Sha256>::new(key).sign(&msg).to_vec(),
                )
            }
        };

        let text = |s: &str| Value::Text(s.to_owned());
        let att_stmt = BTreeMap::from([
            (text("alg"), Value::Integer(i64::from(alg).into())),
            (text("sig"), Value::Bytes(sig)),
            (
                text("x5c"),
                Value::Array(x5c.iter().map(|cert| Value::Bytes(cert.to_vec())).collect()),
            ),
        ]);
        let attestation_object = BTreeMap::from([
            (text("fmt"), text("android-key")),
            (text("attStmt"), Value::Map(att_stmt)),
            (text("authData"), Value::Bytes(auth_data)),
        ]);

        let credential = PublicKeyCredential {
            id: "android-key".to_owned(),
            response: Some(AuthenticatorAttestationResponse {
                attestation_object: Some(BASE64.encode(serde_cbor::to_vec(&Value::Map(attestation_object))?)),
                client_data_json: BASE64.encode(CLIENT_DATA_JSON),
                authenticator_data: None,
                signature: None,
                user_handle: None,
            }),
        };
        let context = CredentialCreationBuilder::new()
            .challenge(CHALLENGE.to_owned())
            .user("id".to_owned(), "name".to_owned(), "Name".to_owned(), None)
            .rp("Example".to_owned(), None, Some(RP_ID.to_owned()))
            .build()?;

        let mut verifier = CredentialCreationVerifier::new(credential, context, ORIGIN);
        verifier.verify()?;
        Ok(verifier)
    }

    fn verify_ec(x5c: &[&[u8]]) -> Result<CredentialCreationVerifier, Error> {
        verify(Key::Ec, credential_public_key(Key::Ec), x5c)
    }

    fn credential_error(result: Result<CredentialCreationVerifier, Error>) -> CredentialError {
        match result {
            Err(Error::CredentialError(e)) => e,
            Err(e) => panic!("expected a credential error, got {e:?}"),
            Ok(_) => panic!("expected a credential error, verification passed"),
        }
    }

    #[test]
    fn accepts_valid_attestation() {
        let verifier = verify_ec(&[EC_CERT]).unwrap();
        assert_eq!(verifier.cert.as_deref(), Some(EC_CERT));
        verify(Key::Rsa, credential_public_key(Key::Rsa), &[RSA_CERT]).unwrap();
    }

    #[test]
    fn accepts_origin_and_purpose_from_software_enforced() {
        verify_ec(&[EC_SOFTWARE_CERT]).unwrap();
    }

    #[test]
    fn uses_the_first_certificate_of_x5c() {
        let verifier = verify_ec(&[EC_CERT, CA_CERT]).unwrap();
        assert_eq!(verifier.cert.as_deref(), Some(EC_CERT));
        // The CA key did not sign the attestation.
        assert!(matches!(
            credential_error(verify_ec(&[CA_CERT, EC_CERT])),
            CredentialError::AttestationSignature
        ));
    }

    #[test]
    fn rejects_missing_certificate() {
        assert!(matches!(credential_error(verify_ec(&[])), CredentialError::CertificateMissing));
    }

    #[test]
    fn rejects_certificate_key_that_is_not_the_credential_key() {
        let other_p256 = p256::ecdsa::SigningKey::from_pkcs8_der(include_bytes!("testdata/p256.key.der")).unwrap();
        let other_p384 = p384::ecdsa::SigningKey::from_pkcs8_der(include_bytes!("testdata/p384.key.der")).unwrap();
        let p384_point = other_p384.verifying_key().to_encoded_point(false);
        let p384_credential = CredentialPublicKey {
            key_type: WEBAUTH_PUBLIC_KEY_TYPE_EC2,
            alg: CoseAlgorithmIdentifier::ES384.into(),
            key_info: CoseKeyInfo::EC2(EC2 {
                curve: ECDSA_CURVE_P384,
                coords: Coordinates::Uncompressed {
                    x: p384_point.x().unwrap().to_vec(),
                    y: p384_point.y().unwrap().to_vec(),
                },
            }),
        };

        for credential in [
            // Another P-256 key.
            ec_public_key(
                other_p256.verifying_key().to_encoded_point(false),
                ECDSA_CURVE_P256,
                CoseAlgorithmIdentifier::ES256,
            ),
            // Another curve.
            p384_credential,
            // Another key type.
            credential_public_key(Key::Rsa),
        ] {
            assert!(matches!(
                credential_error(verify(Key::Ec, credential, &[EC_CERT])),
                CredentialError::CertificatePublicKeyMismatch
            ));
        }

        // An RSA certificate for an EC credential key.
        assert!(matches!(
            credential_error(verify(Key::Rsa, credential_public_key(Key::Ec), &[RSA_CERT])),
            CredentialError::CertificatePublicKeyMismatch
        ));
    }

    #[test]
    fn rejects_wrong_challenge() {
        assert!(matches!(
            credential_error(verify_ec(&[WRONG_CHALLENGE_CERT])),
            CredentialError::AndroidKeyChallenge
        ));
    }

    #[test]
    fn rejects_all_applications() {
        for cert in [ALL_APPS_SOFTWARE_CERT, ALL_APPS_TEE_CERT] {
            assert!(matches!(
                credential_error(verify_ec(&[cert])),
                CredentialError::AndroidKeyAllApplications
            ));
        }
    }

    #[test]
    fn rejects_origin_other_than_generated() {
        assert!(matches!(
            credential_error(verify_ec(&[ORIGIN_IMPORTED_CERT])),
            CredentialError::AndroidKeyOrigin
        ));
    }

    #[test]
    fn rejects_purpose_without_sign() {
        assert!(matches!(
            credential_error(verify_ec(&[PURPOSE_VERIFY_CERT])),
            CredentialError::AndroidKeyPurpose
        ));
        // softwareEnforced does not override teeEnforced.
        assert!(matches!(
            credential_error(verify_ec(&[TEE_PURPOSE_WINS_CERT])),
            CredentialError::AndroidKeyPurpose
        ));
    }

    #[test]
    fn rejects_missing_extension() {
        assert!(matches!(
            credential_error(verify_ec(&[NO_EXTENSION_CERT])),
            CredentialError::AndroidKeyExtension(_)
        ));
    }

    #[test]
    fn authorization_list_parsing_is_strict() {
        let parse = |content: &[u8]| {
            let list = [&[0x30, content.len() as u8][..], content].concat();
            parse_authorization_list(&der_single(&list).unwrap()).map(|list| (list.purpose, list.all_applications, list.origin))
        };
        // [1] { SET { 2 } }, [600] NULL, [702] 0, with an unknown [2] field skipped.
        let purpose = [0xa1, 0x05, 0x31, 0x03, 0x02, 0x01, 0x02];
        let algorithm = [0xa2, 0x03, 0x02, 0x01, 0x03];
        let all_applications = [0xbf, 0x84, 0x58, 0x02, 0x05, 0x00];
        let origin = [0xbf, 0x85, 0x3e, 0x03, 0x02, 0x01, 0x00];
        assert_eq!(
            parse(&[&purpose[..], &algorithm, &all_applications, &origin].concat()).unwrap(),
            (Some(vec![2]), true, Some(0))
        );
        assert_eq!(parse(&[]).unwrap(), (None, false, None));

        // A repeated field.
        assert!(parse(&[&origin[..], &origin].concat()).is_err());
        // IMPLICIT instead of EXPLICIT tagging.
        assert!(parse(&[0x9f, 0x85, 0x3e, 0x01, 0x00]).is_err());
        // purpose is not a SET.
        assert!(parse(&[0xa1, 0x03, 0x02, 0x01, 0x02]).is_err());
        // Trailing data inside an EXPLICIT field.
        assert!(parse(&[0xbf, 0x85, 0x3e, 0x05, 0x02, 0x01, 0x00, 0x05, 0x00]).is_err());
    }
}
