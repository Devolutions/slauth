#[cfg(feature = "u2f-server")]
use serde_json::error::Error as SJsonError;
use std::{
    error::Error as StdError,
    fmt::{Display, Formatter},
    io::Error as IoError,
};

#[derive(Debug)]
pub enum Error {
    IoError(IoError),
    U2FErrorCode(u16),
    UnexpectedApdu(String),
    AsnFormatError(String),
    MalformedApdu,
    Version,
    /// A key could not be decoded or encoded.
    Key(String),
    Registration(String),
    Sign(String),
    Other(String),
    #[cfg(feature = "u2f-server")]
    Certificate(String),
    #[cfg(feature = "u2f-server")]
    SerdeJsonError(SJsonError),
}

impl StdError for Error {}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter) -> Result<(), std::fmt::Error> {
        use Error::*;
        match self {
            IoError(io_e) => io_e.fmt(f),
            U2FErrorCode(code) => write!(f, "U2f Error Code: {}", code),
            UnexpectedApdu(s) => write!(f, "{}", s),
            AsnFormatError(s) => write!(f, "{}", s),
            MalformedApdu => write!(f, "Unsupported version"),
            Version => write!(f, "Unsupported version"),
            Key(s) => write!(f, "{}", s),
            Registration(s) => write!(f, "{}", s),
            Sign(s) => write!(f, "{}", s),
            Other(s) => write!(f, "{}", s),
            #[cfg(feature = "u2f-server")]
            Certificate(s) => write!(f, "Invalid certificate: {}", s),
            #[cfg(feature = "u2f-server")]
            SerdeJsonError(s_j_e) => s_j_e.fmt(f),
        }
    }
}

impl From<IoError> for Error {
    fn from(e: IoError) -> Self {
        Error::IoError(e)
    }
}

impl From<u16> for Error {
    fn from(sw: u16) -> Self {
        Error::U2FErrorCode(sw)
    }
}

impl From<p256::pkcs8::Error> for Error {
    fn from(e: p256::pkcs8::Error) -> Self {
        Error::Key(e.to_string())
    }
}

#[cfg(feature = "u2f-server")]
impl From<SJsonError> for Error {
    fn from(e: SJsonError) -> Self {
        Error::SerdeJsonError(e)
    }
}

pub trait ResultExt<T, E> {
    fn then<U, N, F>(self, op: F) -> Result<U, N>
    where
        F: FnOnce(Result<T, E>) -> Result<U, N>;
}

impl<T, E> ResultExt<T, E> for Result<T, E> {
    fn then<U, N, F>(self, op: F) -> Result<U, N>
    where
        F: FnOnce(Result<T, E>) -> Result<U, N>,
    {
        op(self)
    }
}
