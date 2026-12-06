use crate::{
    base64::*,
    webauthn::{
        error::Error,
        proto::{
            constants::{
                ECDSA_CURVE_P256, ECDSA_CURVE_P384, ECDSA_Y_PREFIX_NEGATIVE, ECDSA_Y_PREFIX_POSITIVE, ECDSA_Y_PREFIX_UNCOMPRESSED,
                WEBAUTHN_FORMAT_ANDROID_KEY, WEBAUTHN_FORMAT_ANDROID_SAFETYNET, WEBAUTHN_FORMAT_FIDO_U2F, WEBAUTHN_FORMAT_NONE,
                WEBAUTHN_FORMAT_PACKED, WEBAUTHN_FORMAT_TPM, WEBAUTH_PUBLIC_KEY_TYPE_EC2, WEBAUTH_PUBLIC_KEY_TYPE_OKP,
                WEBAUTH_PUBLIC_KEY_TYPE_RSA,
            },
            tpm::TPM,
        },
    },
};
use byteorder::{BigEndian, ReadBytesExt};
use bytes::Buf;
use indexmap::IndexMap;
use serde_cbor::{to_vec, Value};
use serde_derive::*;
use std::{
    collections::BTreeMap,
    fmt::Display,
    io::{Cursor, Read, Write},
    str::FromStr,
};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RawAttestationObject {
    auth_data: serde_cbor::Value,
    fmt: String,
    att_stmt: serde_cbor::Value,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AttestationObject {
    pub auth_data: AuthenticatorData,
    pub raw_auth_data: Vec<u8>,
    pub fmt: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub att_stmt: Option<AttestationStatement>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Packed {
    pub alg: i64,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<serde_cbor::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecdaa_key_id: Option<serde_cbor::Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FidoU2F {
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<serde_cbor::Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AndroidKey {
    pub alg: i64,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5c: Option<serde_cbor::Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AndroidSafetynet {
    pub ver: String,
    #[serde(with = "serde_bytes")]
    pub response: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(untagged, rename_all = "camelCase")]
pub enum AttestationStatement {
    Packed(Packed),
    TPM(TPM),
    FidoU2F(FidoU2F),
    AndroidKey(AndroidKey),
    AndroidSafetynet(AndroidSafetynet),
    None,
}

impl AttestationStatement {
    pub fn to_cbor(self) -> Result<Value, Error> {
        match self {
            AttestationStatement::Packed(value) => serde_cbor::value::to_value(&value).map_err(Error::CborError),
            AttestationStatement::TPM(value) => serde_cbor::value::to_value(&value).map_err(Error::CborError),
            AttestationStatement::FidoU2F(value) => serde_cbor::value::to_value(&value).map_err(Error::CborError),
            AttestationStatement::AndroidKey(value) => serde_cbor::value::to_value(&value).map_err(Error::CborError),
            AttestationStatement::AndroidSafetynet(value) => serde_cbor::value::to_value(value).map_err(Error::CborError),
            AttestationStatement::None => Ok(Value::Map(BTreeMap::new())),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested_credential_data: Option<AttestedCredentialData>,
    pub extensions: serde_cbor::Value,
}

impl AuthenticatorData {
    pub fn from_vec(data: Vec<u8>) -> Result<(Self, Vec<u8>), Error> {
        let mut cursor = Cursor::new(data);

        let mut rp_id_hash = [0u8; 32];
        cursor.read_exact(&mut rp_id_hash)?;

        let flags = cursor.read_u8()?;
        let has_attested_credential_data = flags & (1 << 6) > 0;
        let has_extensions = flags & (1 << 7) > 0;

        let sign_count = cursor.read_u32::<BigEndian>()?;

        let mut remaining_cbor = Value::Null;
        let attested_credential_data = if has_attested_credential_data {
            let mut aaguid = [0u8; 16];
            cursor.read_exact(&mut aaguid)?;

            let length = cursor.read_u16::<BigEndian>()?;

            let mut credential_id = vec![0u8; length as usize];
            cursor.read_exact(&mut credential_id[..])?;

            let mut remaining = vec![0u8; cursor.remaining()];
            cursor.read_exact(&mut remaining[..])?;
            let public_key_cbor = match serde_cbor::from_slice::<serde_cbor::Value>(remaining.as_slice()) {
                Ok(cred) => cred,
                Err(e) if has_extensions && e.is_syntax() => {
                    // serde_cbor will send a `ErrorImpl` with code: `ErrorCode::TrailingData` and offset: offset of
                    // first extra byte if we have Extensions blob afterward.
                    // Since `ErrorImpl` is not public, the best we can do is catch the syntax category and retry
                    // the slice before the first offset error.

                    // The offset is incorectly reported as of serde_cbor 0.11.2;
                    // If, for example, a buffer of 93 bytes contain a valid CBOR payload from [0..77] (77 bytes,
                    // bytes from 0 to 76 as the 77 bound is exclusive), the reported offset in the error will be 78.
                    let offset = (e.offset() - 1) as usize;

                    remaining_cbor = serde_cbor::from_slice::<serde_cbor::Value>(&remaining[offset..])?;
                    serde_cbor::from_slice::<serde_cbor::Value>(&remaining[..offset])?
                }
                Err(e) => return Err(Error::CborError(e)),
            };

            let credential_public_key = CredentialPublicKey::from_value(&public_key_cbor)?;

            Some(AttestedCredentialData {
                aaguid,
                credential_id,
                credential_public_key,
            })
        } else {
            if has_extensions {
                let mut remaining = vec![0u8; cursor.remaining()];
                cursor.read_exact(&mut remaining[..])?;
                remaining_cbor = serde_cbor::from_slice::<serde_cbor::Value>(remaining.as_slice()).map_err(Error::CborError)?;
            }

            None
        };

        let extensions = if has_extensions { remaining_cbor } else { Value::Null };

        Ok((
            AuthenticatorData {
                rp_id_hash,
                flags,
                sign_count,
                attested_credential_data,
                extensions,
            },
            cursor.into_inner(),
        ))
    }

    pub fn to_vec(self) -> Result<Vec<u8>, Error> {
        let mut vec = vec![];
        let _ = vec.write(&self.rp_id_hash)?;
        vec.push(self.flags);
        let _ = vec.write(&self.sign_count.to_be_bytes())?;

        if let Some(att_cred_data) = self.attested_credential_data {
            let _ = vec.write(&att_cred_data.aaguid)?;
            let _ = vec.write(&(att_cred_data.credential_id.len() as u16).to_be_bytes())?;
            let _ = vec.write(&att_cred_data.credential_id)?;
            let _ = vec.write(&att_cred_data.credential_public_key.to_bytes()?)?;
        }

        Ok(vec)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub credential_public_key: CredentialPublicKey,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CredentialPublicKey {
    pub key_type: i64,
    pub alg: i64,
    pub key_info: CoseKeyInfo,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rsa {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct EC2 {
    pub curve: i64,
    pub coords: Coordinates,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct OKP {
    pub curve: i64,
    pub coords: Coordinates,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum CoseKeyInfo {
    OKP(OKP),
    EC2(EC2),
    RSA(Rsa),
}

impl CoseKeyInfo {
    pub fn key_type(&self) -> i64 {
        match self {
            CoseKeyInfo::OKP(_) => 1,
            CoseKeyInfo::EC2(_) => 2,
            CoseKeyInfo::RSA(_) => 3,
        }
    }
}

impl CredentialPublicKey {
    pub fn from_value(value: &serde_cbor::Value) -> Result<Self, Error> {
        let map = match value {
            Value::Map(m) => m,
            _ => return Err(Error::Other("Invalid Cbor for CredentialPublicKey".to_string())),
        };

        let key_type = map
            .get(&Value::Integer(1))
            .map(|val| match val {
                Value::Integer(i) => *i as i64,
                _ => 0i64,
            })
            .ok_or_else(|| Error::Other("Key type missing".to_string()))?;

        let alg = map
            .get(&Value::Integer(3))
            .map(|val| match val {
                Value::Integer(i) => *i as i64,
                _ => 0i64,
            })
            .ok_or_else(|| Error::Other("algorithm missing".to_string()))?;

        match (key_type, CoseAlgorithmIdentifier::from(alg)) {
            (WEBAUTH_PUBLIC_KEY_TYPE_EC2, cose_alg @ (CoseAlgorithmIdentifier::ES256 | CoseAlgorithmIdentifier::ES384)) => {
                let curve = map
                    .get(&Value::Integer(-1))
                    .map(|val| match val {
                        Value::Integer(i) => *i as i64,
                        _ => 0i64,
                    })
                    .ok_or_else(|| Error::Other("curve missing".to_string()))?;

                // Each ECDSA algorithm is bound to a single curve (RFC 9053 §2.1).
                let coordinate_len = match (cose_alg, curve) {
                    (CoseAlgorithmIdentifier::ES256, ECDSA_CURVE_P256) => 32,
                    (CoseAlgorithmIdentifier::ES384, ECDSA_CURVE_P384) => 48,
                    _ => return Err(Error::Other("Curve does not match the ECDSA algorithm".to_owned())),
                };

                let coords = parse_coordinates(map, coordinate_len)?;

                Ok(CredentialPublicKey {
                    key_type,
                    alg,
                    key_info: CoseKeyInfo::EC2(EC2 { curve, coords }),
                })
            }
            (WEBAUTH_PUBLIC_KEY_TYPE_OKP, CoseAlgorithmIdentifier::Ed25519) => {
                let curve = map
                    .get(&Value::Integer(-1))
                    .map(|val| match val {
                        Value::Integer(i) => *i as i64,
                        _ => 0i64,
                    })
                    .ok_or_else(|| Error::Other("curve missing".to_string()))?;

                let coords = parse_coordinates(map, 32)?;

                Ok(CredentialPublicKey {
                    key_type,
                    alg,
                    key_info: CoseKeyInfo::OKP(OKP { curve, coords }),
                })
            }
            (WEBAUTH_PUBLIC_KEY_TYPE_RSA, CoseAlgorithmIdentifier::RSA) => {
                let n = map
                    .get(&Value::Integer(-1))
                    .and_then(|val| match val {
                        Value::Bytes(i) => {
                            let mut n = Vec::with_capacity(256);
                            n.extend_from_slice(i);
                            Some(n)
                        }
                        _ => None,
                    })
                    .ok_or_else(|| Error::Other("Invalid modulus for RSA key type".to_owned()))?;

                let e = map
                    .get(&Value::Integer(-2))
                    .and_then(|val| match val {
                        Value::Bytes(i) => {
                            let mut e = Vec::with_capacity(3);
                            e.extend_from_slice(i);
                            Some(e)
                        }
                        _ => None,
                    })
                    .ok_or_else(|| Error::Other("Invalid exponent for RSA key type".to_owned()))?;

                if n.len() != 256 || e.len() != 3 {
                    return Err(Error::Other("Invalid RSA".to_owned()));
                }

                Ok(CredentialPublicKey {
                    key_type,
                    alg,
                    key_info: CoseKeyInfo::RSA(Rsa { n, e }),
                })
            }
            _ => Err(Error::Other("Cose key type not supported".to_owned())),
        }
    }

    pub fn to_bytes(self) -> Result<Vec<u8>, Error> {
        let mut map = IndexMap::new();
        match self.key_info {
            CoseKeyInfo::EC2(value) => {
                map.insert(1, Value::Integer(WEBAUTH_PUBLIC_KEY_TYPE_EC2 as i128));
                map.insert(3, Value::Integer(self.alg as i128));
                map.insert(-1, Value::Integer(value.curve as i128));
                match value.coords {
                    Coordinates::Compressed { x, y } => {
                        map.insert(-2, Value::Bytes(x));
                        map.insert(-3, Value::Bool(y == ECDSA_Y_PREFIX_NEGATIVE));
                    }

                    Coordinates::Uncompressed { x, y } => {
                        map.insert(-2, Value::Bytes(x));
                        map.insert(-3, Value::Bytes(y));
                    }

                    Coordinates::None => {
                        return Err(Error::Other("Invalid coordinates".to_string()));
                    }
                }
            }

            CoseKeyInfo::OKP(value) => {
                map.insert(1, Value::Integer(WEBAUTH_PUBLIC_KEY_TYPE_OKP as i128));
                map.insert(3, Value::Integer(self.alg as i128));
                map.insert(-1, Value::Integer(value.curve as i128));
                match value.coords {
                    Coordinates::Compressed { x, y } => {
                        map.insert(-2, Value::Bytes(x));
                        map.insert(-3, Value::Bool(y == ECDSA_Y_PREFIX_NEGATIVE));
                    }

                    Coordinates::Uncompressed { x, y } => {
                        map.insert(-2, Value::Bytes(x));
                        map.insert(-3, Value::Bytes(y));
                    }

                    Coordinates::None => {
                        return Err(Error::Other("Invalid coordinates".to_string()));
                    }
                }
            }

            CoseKeyInfo::RSA(value) => {
                map.insert(1, Value::Integer(WEBAUTH_PUBLIC_KEY_TYPE_RSA as i128));
                map.insert(3, Value::Integer(self.alg as i128));
                map.insert(-1, Value::Bytes(value.n));
                map.insert(-2, Value::Bytes(value.e));
            }
        };
        to_vec(&map).map_err(Error::CborError)
    }
}

/// Reads the `x` (-2) and `y` (-3) parameters of an EC2/OKP COSE key, each `x`/`y` being
/// exactly `coordinate_len` bytes long. `y` may also be the boolean sign bit of a compressed point.
fn parse_coordinates(map: &BTreeMap<Value, Value>, coordinate_len: usize) -> Result<Coordinates, Error> {
    let x = match map.get(&Value::Integer(-2)) {
        Some(Value::Bytes(x)) if x.len() == coordinate_len => x.clone(),
        _ => return Err(Error::Other("x coordinate missing or invalid".to_string())),
    };

    match map.get(&Value::Integer(-3)) {
        Some(Value::Bytes(y)) if y.len() == coordinate_len => Ok(Coordinates::Uncompressed { x, y: y.clone() }),
        Some(Value::Bool(b)) => Ok(Coordinates::Compressed {
            x,
            y: if *b { ECDSA_Y_PREFIX_NEGATIVE } else { ECDSA_Y_PREFIX_POSITIVE },
        }),
        _ => Err(Error::Other("y coordinate missing or invalid".to_string())),
    }
}

pub trait Message {
    fn from_base64(string: &str) -> Result<Self, Error>
    where
        Self: Sized;
    fn from_bytes(raw_values: &[u8]) -> Result<Self, Error>
    where
        Self: Sized;

    fn to_bytes(self) -> Result<Vec<u8>, Error>
    where
        Self: Sized;

    fn to_base64(self) -> Result<String, Error>
    where
        Self: Sized;
}

impl Message for AttestationObject {
    fn from_base64(string: &str) -> Result<Self, Error>
    where
        Self: Sized,
    {
        let raw_values = BASE64.decode(string)?;
        Self::from_bytes(raw_values.as_slice())
    }

    fn from_bytes(raw_values: &[u8]) -> Result<Self, Error>
    where
        Self: Sized,
    {
        let value = serde_cbor::from_slice::<RawAttestationObject>(raw_values).map_err(Error::CborError)?;

        let data = match value.auth_data {
            Value::Bytes(vec) => Ok(vec),
            _ => Err(Error::Other("Cannot proceed without auth data".to_string())),
        }?;

        let att_stmt = match value.fmt.as_str() {
            WEBAUTHN_FORMAT_PACKED => serde_cbor::value::from_value::<Packed>(value.att_stmt)
                .ok()
                .map(AttestationStatement::Packed),

            WEBAUTHN_FORMAT_FIDO_U2F => serde_cbor::value::from_value::<FidoU2F>(value.att_stmt)
                .ok()
                .map(AttestationStatement::FidoU2F),

            WEBAUTHN_FORMAT_TPM => serde_cbor::value::from_value::<TPM>(value.att_stmt)
                .ok()
                .map(AttestationStatement::TPM),

            WEBAUTHN_FORMAT_ANDROID_KEY => serde_cbor::value::from_value::<AndroidKey>(value.att_stmt)
                .ok()
                .map(AttestationStatement::AndroidKey),

            WEBAUTHN_FORMAT_ANDROID_SAFETYNET => serde_cbor::value::from_value::<AndroidSafetynet>(value.att_stmt)
                .ok()
                .map(AttestationStatement::AndroidSafetynet),

            WEBAUTHN_FORMAT_NONE => Some(AttestationStatement::None),

            _ => None,
        };

        let (auth_data, raw_auth_data) = AuthenticatorData::from_vec(data)?;

        Ok(AttestationObject {
            auth_data,
            raw_auth_data,
            fmt: value.fmt,
            att_stmt,
        })
    }

    fn to_bytes(self) -> Result<Vec<u8>, Error>
    where
        Self: Sized,
    {
        let att_stmt = match self.att_stmt {
            Some(v) => v.to_cbor()?,
            None => Value::Null,
        };

        //Using an index map here because we must preserve ordering
        let mut att_obj = IndexMap::new();
        att_obj.insert("fmt".to_string(), Value::Text(self.fmt));
        att_obj.insert("attStmt".to_string(), att_stmt);
        att_obj.insert("authData".to_string(), Value::Bytes(self.auth_data.to_vec()?));
        to_vec(&att_obj).map_err(Error::CborError)
    }

    fn to_base64(self) -> Result<String, Error>
    where
        Self: Sized,
    {
        Ok(BASE64.encode(Self::to_bytes(self)?))
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Coordinates {
    /// `x` is 32 bytes for P-256/Ed25519 and 48 bytes for P-384; `y` is the SEC1 sign prefix.
    Compressed {
        x: Vec<u8>,
        y: u8,
    },
    /// `x` and `y` are 32 bytes each for P-256 and 48 bytes each for P-384.
    Uncompressed {
        x: Vec<u8>,
        y: Vec<u8>,
    },
    None,
}

impl Coordinates {
    pub fn to_vec(&self) -> Vec<u8> {
        let mut key = Vec::new();
        match self {
            Coordinates::Compressed { x, y } => {
                key.push(*y);
                key.extend_from_slice(x);
            }

            Coordinates::Uncompressed { x, y } => {
                key.push(ECDSA_Y_PREFIX_UNCOMPRESSED);
                key.extend_from_slice(x);
                key.extend_from_slice(y);
            }

            _ => {}
        }

        key
    }
}

impl Display for Coordinates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", BASE64_URLSAFE_NOPAD.encode(self.to_vec()))
    }
}

impl FromStr for Coordinates {
    type Err = Error;

    /// Parses a base64url SEC1 point: 65/97 bytes uncompressed (P-256/P-384), 33/49 bytes compressed.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let key = BASE64_URLSAFE_NOPAD.decode(s).map_err(Error::Base64Error)?;

        let (prefix, point) = key.split_first().ok_or_else(|| Error::Other("Key prefix missing".to_string()))?;
        match *prefix {
            ECDSA_Y_PREFIX_UNCOMPRESSED => {
                if point.len() == 64 || point.len() == 96 {
                    let (x, y) = point.split_at(point.len() / 2);
                    Ok(Coordinates::Uncompressed {
                        x: x.to_vec(),
                        y: y.to_vec(),
                    })
                } else {
                    Err(Error::Other("Key is wrong length".to_string()))
                }
            }

            ECDSA_Y_PREFIX_POSITIVE | ECDSA_Y_PREFIX_NEGATIVE => {
                if point.len() == 32 || point.len() == 48 {
                    Ok(Coordinates::Compressed {
                        x: point.to_vec(),
                        y: *prefix,
                    })
                } else {
                    Err(Error::Other("Key is wrong length".to_string()))
                }
            }

            _ => Err(Error::Other("Key prefix missing".to_string())),
        }
    }
}

#[derive(PartialEq, Debug, Default, Serialize, Deserialize, Clone, Copy)]
pub enum CoseAlgorithmIdentifier {
    Ed25519 = -8,
    #[serde(alias = "EC2")]
    ES256 = -7,
    RSA = -257,
    RS1 = -65535,
    #[default]
    NotSupported,
    ES384 = -35,
}

impl From<i64> for CoseAlgorithmIdentifier {
    fn from(value: i64) -> Self {
        match value {
            -65535 => CoseAlgorithmIdentifier::RS1,
            -257 => CoseAlgorithmIdentifier::RSA,
            -7 => CoseAlgorithmIdentifier::ES256,
            -35 => CoseAlgorithmIdentifier::ES384,
            -8 => CoseAlgorithmIdentifier::Ed25519,
            _ => CoseAlgorithmIdentifier::NotSupported,
        }
    }
}

impl From<i32> for CoseAlgorithmIdentifier {
    fn from(value: i32) -> Self {
        match value {
            -65535 => CoseAlgorithmIdentifier::RS1,
            -257 => CoseAlgorithmIdentifier::RSA,
            -7 => CoseAlgorithmIdentifier::ES256,
            -35 => CoseAlgorithmIdentifier::ES384,
            -8 => CoseAlgorithmIdentifier::Ed25519,
            _ => CoseAlgorithmIdentifier::NotSupported,
        }
    }
}

impl From<CoseAlgorithmIdentifier> for i64 {
    fn from(value: CoseAlgorithmIdentifier) -> Self {
        match value {
            CoseAlgorithmIdentifier::RS1 => -65535,
            CoseAlgorithmIdentifier::RSA => -257,
            CoseAlgorithmIdentifier::ES256 => -7,
            CoseAlgorithmIdentifier::ES384 => -35,
            CoseAlgorithmIdentifier::Ed25519 => -8,
            _ => -65536, //Unassigned
        }
    }
}

#[derive(PartialEq, Debug, Copy, Clone)]
pub enum AttestationFlags {
    UserPresent = 1,
    //Reserved for future = 2
    UserVerified = 4,
    BackupEligible = 8,
    BackedUp = 16,
    //Reserved for future = 32
    AttestedCredentialDataIncluded = 64,
    ExtensionDataIncluded = 128,
}

#[test]
fn test_coordinates_string_round_trip() {
    for len in [32usize, 48] {
        let uncompressed = Coordinates::Uncompressed {
            x: vec![1; len],
            y: vec![2; len],
        };
        match uncompressed.to_string().parse::<Coordinates>().unwrap() {
            Coordinates::Uncompressed { x, y } => assert_eq!((x, y), (vec![1; len], vec![2; len])),
            other => panic!("unexpected {other:?}"),
        }

        let compressed = Coordinates::Compressed {
            x: vec![3; len],
            y: ECDSA_Y_PREFIX_NEGATIVE,
        };
        match compressed.to_string().parse::<Coordinates>().unwrap() {
            Coordinates::Compressed { x, y } => assert_eq!((x, y), (vec![3; len], ECDSA_Y_PREFIX_NEGATIVE)),
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn test_cose_algorithm_serde_indices_are_stable() {
    // Packed CBOR serializes enum variants by index; adding ES384 must not shift existing ones.
    for alg in [
        CoseAlgorithmIdentifier::Ed25519,
        CoseAlgorithmIdentifier::ES256,
        CoseAlgorithmIdentifier::RSA,
        CoseAlgorithmIdentifier::RS1,
        CoseAlgorithmIdentifier::NotSupported,
        CoseAlgorithmIdentifier::ES384,
    ] {
        let packed = serde_cbor::ser::to_vec_packed(&alg).unwrap();
        assert_eq!(serde_cbor::from_slice::<CoseAlgorithmIdentifier>(&packed).unwrap(), alg);
    }
    // RSA was variant index 2 before ES384 existed.
    assert_eq!(
        serde_cbor::from_slice::<CoseAlgorithmIdentifier>(&serde_cbor::to_vec(&2u32).unwrap()).unwrap(),
        CoseAlgorithmIdentifier::RSA
    );
}

#[cfg(test)]
mod credential_public_key_parse_tests {
    use super::*;

    const ES256: i128 = -7;
    const ES384: i128 = -35;
    const EDDSA: i128 = -8;
    const RS256: i128 = -257;

    /// Builds a COSE key map from `(label, value)` pairs.
    fn cose(entries: &[(i128, Value)]) -> Value {
        Value::Map(entries.iter().map(|(k, v)| (Value::Integer(*k), v.clone())).collect())
    }

    fn bytes(len: usize) -> Value {
        Value::Bytes(vec![7; len])
    }

    fn ec2(alg: i128, crv: i128, x: Value, y: Value) -> Value {
        cose(&[
            (1, Value::Integer(2)),
            (3, Value::Integer(alg)),
            (-1, Value::Integer(crv)),
            (-2, x),
            (-3, y),
        ])
    }

    #[test]
    fn accepts_well_formed_keys() {
        let cases = [
            ("ES256 uncompressed", ec2(ES256, 1, bytes(32), bytes(32))),
            ("ES256 compressed", ec2(ES256, 1, bytes(32), Value::Bool(true))),
            ("ES384 uncompressed", ec2(ES384, 2, bytes(48), bytes(48))),
            ("ES384 compressed", ec2(ES384, 2, bytes(48), Value::Bool(false))),
            (
                "Ed25519",
                cose(&[
                    (1, Value::Integer(1)),
                    (3, Value::Integer(EDDSA)),
                    (-1, Value::Integer(6)),
                    (-2, bytes(32)),
                    (-3, Value::Bool(false)),
                ]),
            ),
            (
                "RS256",
                cose(&[(1, Value::Integer(3)), (3, Value::Integer(RS256)), (-1, bytes(256)), (-2, bytes(3))]),
            ),
        ];

        for (name, value) in cases {
            if let Err(e) = CredentialPublicKey::from_value(&value) {
                panic!("{name}: rejected a well-formed key: {e}");
            }
        }
    }

    #[test]
    fn rejects_malformed_keys() {
        let cases = [
            ("not a map", Value::Array(vec![])),
            (
                "missing kty",
                cose(&[
                    (3, Value::Integer(ES256)),
                    (-1, Value::Integer(1)),
                    (-2, bytes(32)),
                    (-3, bytes(32)),
                ]),
            ),
            (
                "missing alg",
                cose(&[(1, Value::Integer(2)), (-1, Value::Integer(1)), (-2, bytes(32)), (-3, bytes(32))]),
            ),
            ("unsupported alg (ES512)", ec2(-36, 3, bytes(66), bytes(66))),
            (
                "kty does not match alg",
                cose(&[
                    (1, Value::Integer(1)),
                    (3, Value::Integer(ES256)),
                    (-1, Value::Integer(1)),
                    (-2, bytes(32)),
                    (-3, bytes(32)),
                ]),
            ),
            (
                "missing curve",
                cose(&[(1, Value::Integer(2)), (3, Value::Integer(ES256)), (-2, bytes(32)), (-3, bytes(32))]),
            ),
            ("ES256 on P-384", ec2(ES256, 2, bytes(48), bytes(48))),
            ("ES384 on P-256", ec2(ES384, 1, bytes(32), bytes(32))),
            ("ES384 on P-521", ec2(ES384, 3, bytes(66), bytes(66))),
            (
                "missing x",
                cose(&[
                    (1, Value::Integer(2)),
                    (3, Value::Integer(ES256)),
                    (-1, Value::Integer(1)),
                    (-3, bytes(32)),
                ]),
            ),
            (
                "missing y",
                cose(&[
                    (1, Value::Integer(2)),
                    (3, Value::Integer(ES256)),
                    (-1, Value::Integer(1)),
                    (-2, bytes(32)),
                ]),
            ),
            ("ES256 x too short", ec2(ES256, 1, bytes(31), bytes(32))),
            ("ES256 x too long", ec2(ES256, 1, bytes(33), bytes(32))),
            ("ES256 y too long", ec2(ES256, 1, bytes(32), bytes(48))),
            ("ES384 with 32-byte coordinates", ec2(ES384, 2, bytes(32), bytes(32))),
            ("ES384 y too short", ec2(ES384, 2, bytes(48), bytes(47))),
            ("x is not bytes", ec2(ES256, 1, Value::Integer(1), bytes(32))),
            ("y is neither bytes nor bool", ec2(ES256, 1, bytes(32), Value::Integer(1))),
            (
                "Ed25519 x too short",
                cose(&[
                    (1, Value::Integer(1)),
                    (3, Value::Integer(EDDSA)),
                    (-1, Value::Integer(6)),
                    (-2, bytes(31)),
                    (-3, Value::Bool(false)),
                ]),
            ),
            (
                "RSA modulus not 256 bytes",
                cose(&[(1, Value::Integer(3)), (3, Value::Integer(RS256)), (-1, bytes(255)), (-2, bytes(3))]),
            ),
            (
                "RSA exponent not 3 bytes",
                cose(&[(1, Value::Integer(3)), (3, Value::Integer(RS256)), (-1, bytes(256)), (-2, bytes(4))]),
            ),
            (
                "RSA missing exponent",
                cose(&[(1, Value::Integer(3)), (3, Value::Integer(RS256)), (-1, bytes(256))]),
            ),
        ];

        for (name, value) in cases {
            assert!(CredentialPublicKey::from_value(&value).is_err(), "{name}: accepted a malformed key");
        }
    }
}
