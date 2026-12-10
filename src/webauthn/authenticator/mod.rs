pub(crate) mod responses;

#[cfg(feature = "native-bindings")]
pub(crate) mod native;

use crate::{
    base64::*,
    webauthn::{
        authenticator::responses::AuthenticatorCredentialCreationResponse,
        error::Error,
        proto::{
            constants::{ECDAA_CURVE_ED25519, ECDSA_CURVE_P256, ECDSA_CURVE_P384, WEBAUTHN_FORMAT_NONE, WEBAUTHN_REQUEST_TYPE_CREATE},
            raw_message::{
                AttestationFlags, AttestationObject, AttestedCredentialData, AuthenticatorData, Coordinates, CoseAlgorithmIdentifier,
                CoseKeyInfo, CredentialPublicKey, Message, Rsa, AKP, EC2, OKP,
            },
            web_message::{CollectedClientData, PublicKeyCredentialCreationOptions, UserVerificationRequirement},
        },
    },
};
use ed25519_dalek::{pkcs8::EncodePublicKey, SignatureError, Signer};
use hmac::digest::Digest;
use p256::pkcs8::ObjectIdentifier;
use rand_core::OsRng;
use rsa::{
    pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, PrivateKeyInfo},
    signature::SignatureEncoding,
    traits::PublicKeyParts,
};
use serde_cbor::Value;
use sha2::Sha256;
use uuid::Uuid;

use crate::webauthn::{
    authenticator::responses::{AuthenticatorCredentialCreationResponseAdditionalData, PrivateKeyResponse},
    proto::{
        constants::WEBAUTHN_REQUEST_TYPE_GET,
        raw_message::AttestationStatement,
        web_message::{
            get_default_rp_id, AuthenticatorAttestationResponseRaw, PublicKeyCredentialRaw, PublicKeyCredentialRequestOptions, Transport,
        },
    },
};
#[cfg(test)]
use crate::webauthn::{
    proto::web_message::{
        Extensions, PublicKeyCredentialDescriptor, PublicKeyCredentialRpEntity, PublicKeyCredentialType, PublicKeyCredentialUserEntity,
    },
    server::{CredentialCreationVerifier, CredentialRequestVerifier},
};

const OID_RSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");

#[derive(Debug)]
pub enum WebauthnCredentialRequestError {
    UserVerificationRequired,
    AlgorithmNotSupported,
    CouldNotGenerateKey,
    RpIdOrOriginRequired,
    RpIdHashInvalidLength(usize),
    SerdeJsonError(serde_json::Error),
    SerdeCborError(serde_cbor::Error),
    WebauthnError(Error),
    RsaError(rsa::pkcs1::Error),
    Base64Error(base64::DecodeError),
    Ed25519Error(ed25519_dalek::SignatureError),
    Ed25519SPKIError(ed25519_dalek::pkcs8::spki::Error),
    Ed25519PKCS8Error(ed25519_dalek::pkcs8::Error),
    MlDsaKeyError(String),
    ClientDataHashInvalidLength(usize),
}

/// A clientDataHash is a SHA-256 digest.
const CLIENT_DATA_HASH_LEN: usize = 32;

impl From<serde_json::Error> for WebauthnCredentialRequestError {
    fn from(e: serde_json::Error) -> Self {
        WebauthnCredentialRequestError::SerdeJsonError(e)
    }
}

impl From<serde_cbor::Error> for WebauthnCredentialRequestError {
    fn from(e: serde_cbor::Error) -> Self {
        WebauthnCredentialRequestError::SerdeCborError(e)
    }
}

impl From<Error> for WebauthnCredentialRequestError {
    fn from(e: Error) -> Self {
        WebauthnCredentialRequestError::WebauthnError(e)
    }
}

impl From<rsa::pkcs1::Error> for WebauthnCredentialRequestError {
    fn from(value: rsa::pkcs1::Error) -> Self {
        WebauthnCredentialRequestError::RsaError(value)
    }
}

impl From<base64::DecodeError> for WebauthnCredentialRequestError {
    fn from(value: base64::DecodeError) -> Self {
        WebauthnCredentialRequestError::Base64Error(value)
    }
}

impl From<SignatureError> for WebauthnCredentialRequestError {
    fn from(value: SignatureError) -> Self {
        WebauthnCredentialRequestError::Ed25519Error(value)
    }
}

impl From<ed25519_dalek::pkcs8::spki::Error> for WebauthnCredentialRequestError {
    fn from(e: ed25519_dalek::pkcs8::spki::Error) -> Self {
        WebauthnCredentialRequestError::Ed25519SPKIError(e)
    }
}

impl From<ed25519_dalek::pkcs8::Error> for WebauthnCredentialRequestError {
    fn from(e: ed25519_dalek::pkcs8::Error) -> Self {
        WebauthnCredentialRequestError::Ed25519PKCS8Error(e)
    }
}

pub struct WebauthnAuthenticator;

impl WebauthnAuthenticator {
    pub fn generate_credential_creation_response(
        credential_creation_options: PublicKeyCredentialCreationOptions,
        aaguid: Uuid,
        credential_id: Vec<u8>,
        origin: Option<String>,
        attestation_flags: u8,
    ) -> Result<AuthenticatorCredentialCreationResponse, WebauthnCredentialRequestError> {
        if credential_creation_options
            .authenticator_selection
            .as_ref()
            .and_then(|auth_selection| auth_selection.user_verification.as_ref())
            .filter(|user_verif| **user_verif == UserVerificationRequirement::Required)
            .is_some()
            && (attestation_flags & AttestationFlags::UserVerified as u8 == 0)
        {
            return Err(WebauthnCredentialRequestError::UserVerificationRequired);
        }

        let binding = origin.as_ref().map(|o| get_default_rp_id(o.as_str()));
        let rp_id = credential_creation_options
            .rp
            .id
            .as_ref()
            .or(binding.as_ref())
            .ok_or(WebauthnCredentialRequestError::RpIdOrOriginRequired)?;

        let algs: Vec<CoseAlgorithmIdentifier> = credential_creation_options
            .pub_key_cred_params
            .into_iter()
            .map(|x| x.alg.into())
            .collect();
        let alg = Self::find_first_supported_algorithm(algs.as_slice())?;

        let (attestation_object, private_key_response, der) =
            Self::generate_attestation_object(alg, aaguid, &credential_id, rp_id, attestation_flags)?;

        let challenge = match BASE64.decode(credential_creation_options.challenge.as_str()) {
            Ok(challenge) => challenge,
            Err(_) => BASE64_URLSAFE_NOPAD.decode(credential_creation_options.challenge)?,
        };

        let collected_client_data = CollectedClientData {
            request_type: WEBAUTHN_REQUEST_TYPE_CREATE.to_owned(),
            challenge: BASE64_URLSAFE_NOPAD.encode(challenge),
            origin: origin.as_ref().unwrap_or(rp_id).clone(),
            cross_origin: false,
            token_binding: None,
        };

        let auth_data = attestation_object.auth_data.clone();
        let credential = PublicKeyCredentialRaw {
            id: BASE64_URLSAFE_NOPAD.encode(credential_id.clone()),
            raw_id: credential_id,
            response: Some(AuthenticatorAttestationResponseRaw {
                attestation_object: Some(attestation_object.to_bytes()?),
                client_data_json: serde_json::to_string(&collected_client_data)?.into_bytes(),
                authenticator_data: auth_data.to_vec().ok(),
                signature: None,
                user_handle: None,
                transports: vec![Transport::Internal],
            }),
        };

        Ok(AuthenticatorCredentialCreationResponse {
            credential_response: credential,
            private_key_response,
            additional_data: AuthenticatorCredentialCreationResponseAdditionalData {
                public_key_der: der,
                public_key_alg: alg.into(),
            },
        })
    }

    pub fn generate_attestation_object(
        alg: CoseAlgorithmIdentifier,
        aaguid: Uuid,
        credential_id: &[u8],
        rp_id: &str,
        attestation_flags: u8,
    ) -> Result<(AttestationObject, String, Vec<u8>), WebauthnCredentialRequestError> {
        let (key_info, private_key_response, der) = match alg {
            CoseAlgorithmIdentifier::Ed25519 => {
                let keypair = ed25519_dalek::SigningKey::generate(&mut OsRng);
                let bytes = keypair.verifying_key().to_bytes();
                let private_key = PrivateKeyResponse {
                    private_key: keypair.to_bytes().to_vec(),
                    key_alg: alg,
                };
                (
                    CoseKeyInfo::OKP(OKP {
                        curve: ECDAA_CURVE_ED25519,
                        coords: Coordinates::Compressed {
                            y: if bytes[31] & 1 == 0 { 0x02 } else { 0x03 },
                            x: bytes.to_vec(),
                        },
                    }),
                    BASE64.encode(serde_cbor::to_vec(&private_key)?),
                    keypair.verifying_key().to_public_key_der()?.to_vec(),
                )
            }

            CoseAlgorithmIdentifier::ES256 => {
                let secret_key = p256::ecdsa::SigningKey::random(&mut OsRng);
                let verifying_key = p256::ecdsa::VerifyingKey::from(&secret_key);
                let points = verifying_key.to_encoded_point(false);
                let y = points.y().ok_or(WebauthnCredentialRequestError::CouldNotGenerateKey)?;
                let x = points.x().ok_or(WebauthnCredentialRequestError::CouldNotGenerateKey)?;
                let private_key = PrivateKeyResponse {
                    private_key: secret_key.to_bytes().to_vec(),
                    key_alg: alg,
                };
                (
                    CoseKeyInfo::EC2(EC2 {
                        curve: ECDSA_CURVE_P256,
                        coords: Coordinates::Uncompressed {
                            x: x.to_vec(),
                            y: y.to_vec(),
                        },
                    }),
                    BASE64.encode(serde_cbor::to_vec(&private_key)?),
                    verifying_key.to_public_key_der()?.to_vec(),
                )
            }

            CoseAlgorithmIdentifier::ES384 => {
                let secret_key = p384::ecdsa::SigningKey::random(&mut OsRng);
                let verifying_key = p384::ecdsa::VerifyingKey::from(&secret_key);
                let points = verifying_key.to_encoded_point(false);
                let y = points.y().ok_or(WebauthnCredentialRequestError::CouldNotGenerateKey)?;
                let x = points.x().ok_or(WebauthnCredentialRequestError::CouldNotGenerateKey)?;
                let private_key = PrivateKeyResponse {
                    private_key: secret_key.to_bytes().to_vec(),
                    key_alg: alg,
                };
                (
                    CoseKeyInfo::EC2(EC2 {
                        curve: ECDSA_CURVE_P384,
                        coords: Coordinates::Uncompressed {
                            x: x.to_vec(),
                            y: y.to_vec(),
                        },
                    }),
                    BASE64.encode(serde_cbor::to_vec(&private_key)?),
                    verifying_key.to_public_key_der()?.to_vec(),
                )
            }

            CoseAlgorithmIdentifier::RSA => {
                let key = rsa::RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| WebauthnCredentialRequestError::CouldNotGenerateKey)?;
                let private_key = PrivateKeyResponse {
                    private_key: key.to_pkcs1_der()?.to_bytes().to_vec(),
                    key_alg: alg,
                };
                (
                    CoseKeyInfo::RSA(Rsa {
                        n: key.n().to_bytes_be(),
                        e: key.e().to_bytes_be(),
                    }),
                    BASE64.encode(serde_cbor::to_vec(&private_key)?),
                    key.to_public_key().to_public_key_der()?.to_vec(),
                )
            }

            CoseAlgorithmIdentifier::MlDsa44 => generate_ml_dsa_key::<ml_dsa::MlDsa44>(alg)?,
            CoseAlgorithmIdentifier::MlDsa65 => generate_ml_dsa_key::<ml_dsa::MlDsa65>(alg)?,

            _ => return Err(WebauthnCredentialRequestError::AlgorithmNotSupported),
        };

        let attested_credential_data = if attestation_flags & AttestationFlags::AttestedCredentialDataIncluded as u8 != 0 {
            Some(AttestedCredentialData {
                aaguid: aaguid.into_bytes(),
                credential_id: credential_id.to_owned(),
                credential_public_key: CredentialPublicKey {
                    key_type: key_info.key_type(),
                    alg: alg.into(),
                    key_info,
                },
            })
        } else {
            None
        };

        let auth_data = Self::generate_authenticator_data(rp_id, attestation_flags, attested_credential_data)?;

        Ok((
            AttestationObject {
                auth_data: auth_data.clone(),
                raw_auth_data: vec![],
                fmt: WEBAUTHN_FORMAT_NONE.to_owned(),
                att_stmt: Some(AttestationStatement::None),
            },
            private_key_response,
            der,
        ))
    }

    pub fn generate_credential_request_response(
        credential_id: Vec<u8>,
        attestation_flags: u8,
        credential_request_options: PublicKeyCredentialRequestOptions,
        origin: Option<String>,
        user_handle: Option<Vec<u8>>,
        private_key: String,
    ) -> Result<PublicKeyCredentialRaw, WebauthnCredentialRequestError> {
        Self::generate_credential_request_response_with_client_data_hash(
            credential_id,
            attestation_flags,
            credential_request_options,
            origin,
            user_handle,
            private_key,
            None,
        )
    }

    /// Like [`Self::generate_credential_request_response`], but signs over `client_data_hash` when one is given
    /// instead of the hash of the clientDataJSON slauth builds.
    ///
    /// A browser acting for a website (Chrome through Android's Credential Manager, for one) builds the
    /// clientDataJSON itself and hands the authenticator only its SHA-256. That JSON is what the relying party
    /// receives, so the signature has to cover its hash. In that case the returned `client_data_json` is NOT what
    /// was signed: the caller has to replace it with its own.
    pub fn generate_credential_request_response_with_client_data_hash(
        credential_id: Vec<u8>,
        attestation_flags: u8,
        credential_request_options: PublicKeyCredentialRequestOptions,
        origin: Option<String>,
        user_handle: Option<Vec<u8>>,
        private_key: String,
        client_data_hash: Option<Vec<u8>>,
    ) -> Result<PublicKeyCredentialRaw, WebauthnCredentialRequestError> {
        if let Some(hash) = client_data_hash.as_ref().filter(|hash| hash.len() != CLIENT_DATA_HASH_LEN) {
            return Err(WebauthnCredentialRequestError::ClientDataHashInvalidLength(hash.len()));
        }

        if credential_request_options
            .user_verification
            .as_ref()
            .filter(|user_verif| **user_verif == UserVerificationRequirement::Required)
            .is_some()
            && (attestation_flags & AttestationFlags::UserVerified as u8 == 0)
        {
            return Err(WebauthnCredentialRequestError::UserVerificationRequired);
        }

        let binding = origin.as_ref().map(|o| get_default_rp_id(o.as_str()));
        let rp_id = credential_request_options
            .rp_id
            .as_ref()
            .or(binding.as_ref())
            .ok_or(WebauthnCredentialRequestError::RpIdOrOriginRequired)?;

        let auth_data_bytes = Self::generate_authenticator_data(rp_id, attestation_flags, None)?.to_vec()?;

        let challenge = BASE64
            .decode(credential_request_options.challenge.as_str())
            .or(BASE64_URLSAFE_NOPAD.decode(credential_request_options.challenge))?;
        let collected_client_data = CollectedClientData {
            request_type: WEBAUTHN_REQUEST_TYPE_GET.to_owned(),
            challenge: BASE64_URLSAFE_NOPAD.encode(challenge),
            origin: origin.as_ref().unwrap_or(rp_id).clone(),
            cross_origin: false,
            token_binding: None,
        };
        let client_data_bytes = serde_json::to_string(&collected_client_data)?.into_bytes();
        let hash = match client_data_hash {
            Some(hash) => hash,
            None => Sha256::digest(client_data_bytes.as_slice()).to_vec(),
        };

        let signature = Self::generate_signature(auth_data_bytes.as_slice(), hash.as_slice(), private_key)?;

        Ok(PublicKeyCredentialRaw {
            id: BASE64_URLSAFE_NOPAD.encode(credential_id.clone()),
            raw_id: credential_id,
            response: Some(AuthenticatorAttestationResponseRaw {
                attestation_object: None,
                client_data_json: client_data_bytes,
                authenticator_data: Some(auth_data_bytes),
                signature: Some(signature),
                user_handle,
                transports: vec![Transport::Internal],
            }),
        })
    }

    pub fn generate_authenticator_data(
        rp_id: &str,
        attestation_flags: u8,
        attested_credential_data: Option<AttestedCredentialData>,
    ) -> Result<AuthenticatorData, WebauthnCredentialRequestError> {
        let mut hasher = Sha256::new();
        hasher.update(rp_id);

        Ok(AuthenticatorData {
            rp_id_hash: hasher
                .finalize_reset()
                .to_vec()
                .try_into()
                .map_err(|e: Vec<u8>| WebauthnCredentialRequestError::RpIdHashInvalidLength(e.len()))?,
            flags: attestation_flags,
            sign_count: 0,
            attested_credential_data,
            extensions: Value::Null,
        })
    }

    pub fn generate_signature(
        auth_data_bytes: &[u8],
        client_data_hash: &[u8],
        private_key: String,
    ) -> Result<Vec<u8>, WebauthnCredentialRequestError> {
        let private_key_response: PrivateKeyResponse = serde_cbor::from_slice(
            &BASE64
                .decode(private_key.as_str())
                .or(BASE64_URLSAFE_NOPAD.decode(private_key.as_str()))?,
        )?;

        match private_key_response.key_alg {
            CoseAlgorithmIdentifier::Ed25519 => {
                let key = ed25519_dalek::SigningKey::try_from(private_key_response.private_key.as_slice()).or(
                    ed25519_dalek::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice()),
                )?;
                Ok(key.sign([auth_data_bytes, client_data_hash].concat().as_slice()).to_vec())
            }
            CoseAlgorithmIdentifier::ES256 => {
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice())
                    .or(p256::ecdsa::SigningKey::try_from(private_key_response.private_key.as_slice()))?;
                let (sig, _) = key.sign([auth_data_bytes, client_data_hash].concat().as_slice());
                Ok(sig.to_der().to_vec())
            }
            CoseAlgorithmIdentifier::ES384 => {
                // ES384 signs with SHA-384, which is p384's default digest for `Signer`.
                let key = p384::ecdsa::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice())
                    .or(p384::ecdsa::SigningKey::try_from(private_key_response.private_key.as_slice()))?;
                let sig: p384::ecdsa::Signature = key.sign([auth_data_bytes, client_data_hash].concat().as_slice());
                Ok(sig.to_der().to_vec())
            }
            CoseAlgorithmIdentifier::RSA => {
                let key = rsa::RsaPrivateKey::from_pkcs1_der(&private_key_response.private_key)
                    .or(rsa::RsaPrivateKey::from_pkcs8_der(&private_key_response.private_key))?;
                let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(key);
                Ok(signing_key.sign([auth_data_bytes, client_data_hash].concat().as_slice()).to_vec())
            }
            CoseAlgorithmIdentifier::MlDsa44 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa44>(&private_key_response.private_key)?;
                Ok(ml_dsa_sign(&key, &[auth_data_bytes, client_data_hash].concat()))
            }
            CoseAlgorithmIdentifier::MlDsa65 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa65>(&private_key_response.private_key)?;
                Ok(ml_dsa_sign(&key, &[auth_data_bytes, client_data_hash].concat()))
            }
            _ => Err(WebauthnCredentialRequestError::AlgorithmNotSupported),
        }
    }

    pub fn convert_private_key_to_pkcs8_der(private_key: String) -> Result<String, WebauthnCredentialRequestError> {
        let private_key_response: PrivateKeyResponse = serde_cbor::from_slice(
            &BASE64
                .decode(private_key.as_str())
                .or(BASE64_URLSAFE_NOPAD.decode(private_key.as_str()))?,
        )?;

        match private_key_response.key_alg {
            CoseAlgorithmIdentifier::Ed25519 => {
                let key = ed25519_dalek::SigningKey::try_from(private_key_response.private_key.as_slice()).or(
                    ed25519_dalek::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice()),
                )?;
                Ok(BASE64_URLSAFE_NOPAD.encode(key.to_pkcs8_der()?.as_bytes()))
            }
            CoseAlgorithmIdentifier::ES256 => {
                let key = p256::ecdsa::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice())
                    .or(p256::ecdsa::SigningKey::try_from(private_key_response.private_key.as_slice()))?;
                Ok(BASE64_URLSAFE_NOPAD.encode(key.to_pkcs8_der()?.as_bytes()))
            }
            CoseAlgorithmIdentifier::ES384 => {
                let key = p384::ecdsa::SigningKey::from_pkcs8_der(private_key_response.private_key.as_slice())
                    .or(p384::ecdsa::SigningKey::try_from(private_key_response.private_key.as_slice()))?;
                Ok(BASE64_URLSAFE_NOPAD.encode(key.to_pkcs8_der()?.as_bytes()))
            }
            CoseAlgorithmIdentifier::RSA => {
                let key = rsa::RsaPrivateKey::from_pkcs1_der(&private_key_response.private_key)
                    .or(rsa::RsaPrivateKey::from_pkcs8_der(&private_key_response.private_key))?;
                let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(key);
                Ok(BASE64_URLSAFE_NOPAD.encode(signing_key.to_pkcs8_der()?.as_bytes()))
            }
            CoseAlgorithmIdentifier::MlDsa44 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa44>(&private_key_response.private_key)?;
                Ok(BASE64_URLSAFE_NOPAD.encode(ml_dsa_pkcs8_der(&key)?))
            }
            CoseAlgorithmIdentifier::MlDsa65 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa65>(&private_key_response.private_key)?;
                Ok(BASE64_URLSAFE_NOPAD.encode(ml_dsa_pkcs8_der(&key)?))
            }
            _ => Err(WebauthnCredentialRequestError::AlgorithmNotSupported),
        }
    }

    pub fn convert_pkcs8_der_to_custom_private_key(private_key: String) -> Result<String, WebauthnCredentialRequestError> {
        let private_key_bytes = BASE64
            .decode(private_key.as_str())
            .or(BASE64_URLSAFE_NOPAD.decode(private_key.as_str()))?;

        let algorithm = PrivateKeyInfo::try_from(private_key_bytes.as_slice())?.algorithm;
        match algorithm.oid {
            OID_ED25519 => {
                let key = ed25519_dalek::SigningKey::try_from(private_key_bytes.as_slice())
                    .or(ed25519_dalek::SigningKey::from_pkcs8_der(private_key_bytes.as_slice()))?;
                let private_key = PrivateKeyResponse {
                    private_key: key.to_bytes().to_vec(),
                    key_alg: CoseAlgorithmIdentifier::Ed25519,
                };
                Ok(BASE64.encode(serde_cbor::to_vec(&private_key)?))
            }

            OID_RSA => {
                let key =
                    rsa::RsaPrivateKey::from_pkcs1_der(&private_key_bytes).or(rsa::RsaPrivateKey::from_pkcs8_der(&private_key_bytes))?;
                let private_key = PrivateKeyResponse {
                    private_key: key.to_pkcs1_der()?.to_bytes().to_vec(),
                    key_alg: CoseAlgorithmIdentifier::RSA,
                };
                Ok(BASE64.encode(serde_cbor::to_vec(&private_key)?))
            }

            OID_EC => match algorithm.parameters_oid()? {
                OID_SECP256R1 => {
                    let key = p256::ecdsa::SigningKey::from_pkcs8_der(private_key_bytes.as_slice())?;
                    let private_key = PrivateKeyResponse {
                        private_key: key.to_bytes().to_vec(),
                        key_alg: CoseAlgorithmIdentifier::ES256,
                    };
                    Ok(BASE64.encode(serde_cbor::to_vec(&private_key)?))
                }
                OID_SECP384R1 => {
                    let key = p384::ecdsa::SigningKey::from_pkcs8_der(private_key_bytes.as_slice())?;
                    let private_key = PrivateKeyResponse {
                        private_key: key.to_bytes().to_vec(),
                        key_alg: CoseAlgorithmIdentifier::ES384,
                    };
                    Ok(BASE64.encode(serde_cbor::to_vec(&private_key)?))
                }
                _ => Err(WebauthnCredentialRequestError::AlgorithmNotSupported),
            },

            OID_ML_DSA_44 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa44>(&private_key_bytes)?;
                ml_dsa_private_key_response(&key, CoseAlgorithmIdentifier::MlDsa44)
            }

            OID_ML_DSA_65 => {
                let key = ml_dsa_signing_key::<ml_dsa::MlDsa65>(&private_key_bytes)?;
                ml_dsa_private_key_response(&key, CoseAlgorithmIdentifier::MlDsa65)
            }

            _ => Err(WebauthnCredentialRequestError::AlgorithmNotSupported),
        }
    }

    /// Picks the algorithm for a new credential: the RP's first algorithm that we support, except that
    /// ES384 replaces ES256 or Ed25519 when the RP also accepts it. Any other first choice, such as
    /// ML-DSA, is kept so a post-quantum key is never traded for ES384.
    fn find_first_supported_algorithm(
        pub_key_cred_params: &[CoseAlgorithmIdentifier],
    ) -> Result<CoseAlgorithmIdentifier, WebauthnCredentialRequestError> {
        let possible_credential_types = [
            CoseAlgorithmIdentifier::Ed25519,
            CoseAlgorithmIdentifier::ES256,
            CoseAlgorithmIdentifier::ES384,
            CoseAlgorithmIdentifier::RSA,
            CoseAlgorithmIdentifier::MlDsa44,
            CoseAlgorithmIdentifier::MlDsa65,
        ];

        let first = pub_key_cred_params
            .iter()
            .find(|param| possible_credential_types.contains(param))
            .copied()
            .ok_or(WebauthnCredentialRequestError::AlgorithmNotSupported)?;

        match first {
            CoseAlgorithmIdentifier::ES256 | CoseAlgorithmIdentifier::Ed25519
                if pub_key_cred_params.contains(&CoseAlgorithmIdentifier::ES384) =>
            {
                Ok(CoseAlgorithmIdentifier::ES384)
            }
            _ => Ok(first),
        }
    }
}

/// The ML-DSA parameter sets slauth can create credentials with.
trait MlDsaParamSet:
    ml_dsa::MlDsaParams + ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier<Params = ml_dsa::pkcs8::der::AnyRef<'static>>
{
}

impl MlDsaParamSet for ml_dsa::MlDsa44 {}
impl MlDsaParamSet for ml_dsa::MlDsa65 {}

/// Generates an ML-DSA credential. The private key is kept as its 32-byte FIPS 204 seed.
fn generate_ml_dsa_key<P: MlDsaParamSet>(
    alg: CoseAlgorithmIdentifier,
) -> Result<(CoseKeyInfo, String, Vec<u8>), WebauthnCredentialRequestError> {
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let key = ml_dsa::SigningKey::<P>::from_seed(&seed.into());

    let verifying_key: &ml_dsa::VerifyingKey<P> = key.as_ref();
    let der = ml_dsa::pkcs8::EncodePublicKey::to_public_key_der(verifying_key)
        .map_err(|e| WebauthnCredentialRequestError::MlDsaKeyError(e.to_string()))?
        .to_vec();
    let private_key = PrivateKeyResponse {
        private_key: key.to_seed().to_vec(),
        key_alg: alg,
    };

    Ok((
        CoseKeyInfo::AKP(AKP {
            public: verifying_key.encode().to_vec(),
        }),
        BASE64.encode(serde_cbor::to_vec(&private_key)?),
        der,
    ))
}

/// Reads an ML-DSA private key stored either as its 32-byte seed or as seed-only PKCS#8.
fn ml_dsa_signing_key<P: MlDsaParamSet>(private_key: &[u8]) -> Result<ml_dsa::SigningKey<P>, WebauthnCredentialRequestError> {
    if let Ok(seed) = <[u8; 32]>::try_from(private_key) {
        return Ok(ml_dsa::SigningKey::<P>::from_seed(&seed.into()));
    }

    ml_dsa::pkcs8::DecodePrivateKey::from_pkcs8_der(private_key).map_err(|e| WebauthnCredentialRequestError::MlDsaKeyError(e.to_string()))
}

/// Signs with pure ML-DSA and an empty context, as WebAuthn requires.
fn ml_dsa_sign<P: MlDsaParamSet>(key: &ml_dsa::SigningKey<P>, msg: &[u8]) -> Vec<u8> {
    let signature: ml_dsa::Signature<P> = ml_dsa::signature::Signer::sign(key, msg);
    signature.encode().to_vec()
}

fn ml_dsa_pkcs8_der<P: MlDsaParamSet>(key: &ml_dsa::SigningKey<P>) -> Result<Vec<u8>, WebauthnCredentialRequestError> {
    let der =
        ml_dsa::pkcs8::EncodePrivateKey::to_pkcs8_der(key).map_err(|e| WebauthnCredentialRequestError::MlDsaKeyError(e.to_string()))?;
    Ok(der.as_bytes().to_vec())
}

fn ml_dsa_private_key_response<P: MlDsaParamSet>(
    key: &ml_dsa::SigningKey<P>,
    key_alg: CoseAlgorithmIdentifier,
) -> Result<String, WebauthnCredentialRequestError> {
    let private_key = PrivateKeyResponse {
        private_key: key.to_seed().to_vec(),
        key_alg,
    };
    Ok(BASE64.encode(serde_cbor::to_vec(&private_key)?))
}

#[test]
fn test_first_alg() {
    let params = [
        CoseAlgorithmIdentifier::RS1,
        CoseAlgorithmIdentifier::NotSupported,
        CoseAlgorithmIdentifier::Ed25519,
        CoseAlgorithmIdentifier::ES256,
        CoseAlgorithmIdentifier::RSA,
    ];

    let alg = WebauthnAuthenticator::find_first_supported_algorithm(&params).unwrap();
    assert_eq!(alg, CoseAlgorithmIdentifier::Ed25519);

    let params2 = [
        CoseAlgorithmIdentifier::ES256,
        CoseAlgorithmIdentifier::RS1,
        CoseAlgorithmIdentifier::RSA,
    ];

    let alg = WebauthnAuthenticator::find_first_supported_algorithm(&params2).unwrap();
    assert_eq!(alg, CoseAlgorithmIdentifier::ES256);

    use CoseAlgorithmIdentifier::*;
    let cases: [(&[CoseAlgorithmIdentifier], CoseAlgorithmIdentifier); 6] = [
        // ES384 replaces an ES256 or Ed25519 first choice, wherever the RP lists it.
        (&[ES256, Ed25519, RSA, ES384], ES384),
        (&[Ed25519, MlDsa65, ES384], ES384),
        // Any other first choice stands, so ML-DSA is never downgraded to ES384.
        (&[MlDsa65, ES256, ES384], MlDsa65),
        (&[MlDsa44, ES384], MlDsa44),
        (&[RSA, ES384], RSA),
        (&[RS1, MlDsa44, ES256], MlDsa44),
    ];
    for (params, expected) in cases {
        assert_eq!(
            WebauthnAuthenticator::find_first_supported_algorithm(params).unwrap(),
            expected,
            "{params:?}"
        );
    }
}

#[test]
fn test_private_key_pkcs8_round_trip() {
    for alg in [
        CoseAlgorithmIdentifier::ES384,
        CoseAlgorithmIdentifier::MlDsa44,
        CoseAlgorithmIdentifier::MlDsa65,
    ] {
        let (_, private_key, _) = WebauthnAuthenticator::generate_attestation_object(
            alg,
            Uuid::nil(),
            &[1, 2, 3, 4],
            "localhost",
            AttestationFlags::UserPresent as u8,
        )
        .unwrap();

        let pkcs8 = WebauthnAuthenticator::convert_private_key_to_pkcs8_der(private_key.clone()).unwrap();
        let round_tripped = WebauthnAuthenticator::convert_pkcs8_der_to_custom_private_key(pkcs8).unwrap();

        let original: PrivateKeyResponse = serde_cbor::from_slice(&BASE64.decode(private_key).unwrap()).unwrap();
        let converted: PrivateKeyResponse = serde_cbor::from_slice(&BASE64.decode(round_tripped).unwrap()).unwrap();
        assert_eq!(converted.key_alg, alg);
        assert_eq!(converted.private_key, original.private_key);
    }
}

#[test]
fn test_credential_generation() {
    for alg in [
        CoseAlgorithmIdentifier::Ed25519,
        CoseAlgorithmIdentifier::ES256,
        CoseAlgorithmIdentifier::ES384,
        CoseAlgorithmIdentifier::RSA,
        CoseAlgorithmIdentifier::MlDsa44,
        CoseAlgorithmIdentifier::MlDsa65,
    ] {
        let user_uuid = Uuid::new_v4();
        let option = PublicKeyCredentialCreationOptions {
            challenge: "test".to_owned(),
            rp: PublicKeyCredentialRpEntity {
                id: Some("localhost".to_owned()),
                name: "localhost".to_owned(),
                icon: None,
            },
            user: PublicKeyCredentialUserEntity {
                id: user_uuid.to_string(),
                name: "test".to_owned(),
                display_name: "test".to_owned(),
                icon: None,
            },
            pub_key_cred_params: vec![crate::webauthn::proto::web_message::PublicKeyCredentialParameters {
                auth_type: PublicKeyCredentialType::PublicKey,
                alg: alg.into(),
            }],
            timeout: None,
            exclude_credentials: vec![],
            authenticator_selection: None,
            attestation: None,
            extensions: Extensions::default(),
        };

        let cred_uuid = Uuid::new_v4().into_bytes().to_vec();
        let credential = WebauthnAuthenticator::generate_credential_creation_response(
            option.clone(),
            Uuid::from_u128(0xde503f9c_21a4_4f76_b4b7_558eb55c6f89),
            cred_uuid.clone(),
            Some("http://localhost".to_owned()),
            AttestationFlags::AttestedCredentialDataIncluded as u8 + AttestationFlags::UserPresent as u8,
        );

        match credential {
            Ok(cred) => {
                let mut verifier = CredentialCreationVerifier::new(cred.credential_response.into(), option, "http://localhost");
                let verif_res = verifier.verify();
                assert!(verif_res.is_ok());

                let req_option = PublicKeyCredentialRequestOptions {
                    challenge: "test".to_owned(),
                    timeout: None,
                    rp_id: Some("localhost".to_owned()),
                    allow_credentials: vec![PublicKeyCredentialDescriptor {
                        cred_type: PublicKeyCredentialType::PublicKey,
                        id: BASE64_URLSAFE_NOPAD.encode(&cred_uuid),
                        transports: None,
                    }],
                    extensions: Extensions::default(),
                    user_verification: None,
                };

                let private_key = cred.private_key_response.clone();
                let req_credential = WebauthnAuthenticator::generate_credential_request_response(
                    cred_uuid.clone(),
                    AttestationFlags::UserVerified as u8 + AttestationFlags::UserPresent as u8,
                    req_option.clone(),
                    Some("http://localhost".to_owned()),
                    Some(user_uuid.into_bytes().to_vec()),
                    cred.private_key_response,
                )
                .unwrap();

                let public_key = verif_res.unwrap().public_key;

                // A tampered signature must be rejected, so the check below cannot pass vacuously.
                let mut tampered = req_credential.clone();
                if let Some(sig) = tampered.response.as_mut().and_then(|r| r.signature.as_mut()) {
                    let last = sig.len() - 1;
                    sig[last] ^= 0x01;
                }
                let mut tampered_verifier = CredentialRequestVerifier::new(
                    tampered.into(),
                    public_key.clone(),
                    req_option.clone(),
                    "http://localhost",
                    user_uuid.as_bytes().as_slice(),
                    0,
                );
                assert!(tampered_verifier.verify().is_err(), "{alg:?} accepted a tampered signature");

                let mut req_verifier = CredentialRequestVerifier::new(
                    req_credential.into(),
                    public_key.clone(),
                    req_option.clone(),
                    "http://localhost",
                    user_uuid.as_bytes().as_slice(),
                    0,
                );
                assert!(req_verifier.verify().is_ok(), "{alg:?} assertion did not verify");

                // A browser that builds its own clientDataJSON hands over only its hash; the signature must cover
                // that, and the browser's JSON is what the relying party then checks.
                let browser_client_data =
                    br#"{"type":"webauthn.get","challenge":"test","origin":"http://localhost","crossOrigin":false,"other_keys_can_be_added_here":"x"}"#;
                let mut browser_credential = WebauthnAuthenticator::generate_credential_request_response_with_client_data_hash(
                    cred_uuid.clone(),
                    AttestationFlags::UserVerified as u8 + AttestationFlags::UserPresent as u8,
                    req_option.clone(),
                    Some("http://localhost".to_owned()),
                    Some(user_uuid.into_bytes().to_vec()),
                    private_key.clone(),
                    Some(Sha256::digest(browser_client_data).to_vec()),
                )
                .unwrap();
                browser_credential.response.as_mut().unwrap().client_data_json = browser_client_data.to_vec();
                let mut browser_verifier = CredentialRequestVerifier::new(
                    browser_credential.into(),
                    public_key.clone(),
                    req_option.clone(),
                    "http://localhost",
                    user_uuid.as_bytes().as_slice(),
                    0,
                );
                assert!(
                    browser_verifier.verify().is_ok(),
                    "{alg:?} assertion over a supplied clientDataHash did not verify"
                );

                assert!(matches!(
                    WebauthnAuthenticator::generate_credential_request_response_with_client_data_hash(
                        cred_uuid.clone(),
                        AttestationFlags::UserVerified as u8 + AttestationFlags::UserPresent as u8,
                        req_option,
                        Some("http://localhost".to_owned()),
                        None,
                        private_key,
                        Some(vec![0; 31]),
                    ),
                    Err(WebauthnCredentialRequestError::ClientDataHashInvalidLength(31))
                ));
            }
            Err(e) => {
                panic!("{e:?}")
            }
        }
    }
}
