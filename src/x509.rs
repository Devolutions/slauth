//! Strict X.509 parsing shared by the U2F and WebAuthn servers.

use x509_parser::{certificate::X509Certificate, parse_x509_certificate};

/// Parses a DER certificate, rejecting trailing bytes and certificates whose outer signature
/// algorithm disagrees with the one inside the TBSCertificate (RFC 5280 §4.1.1.2).
pub(crate) fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    let (rest, cert) = parse_x509_certificate(der).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err("Trailing data after certificate".to_owned());
    }
    if cert.signature_algorithm != cert.tbs_certificate.signature {
        return Err("Certificate signature algorithm does not match the TBSCertificate algorithm".to_owned());
    }
    Ok(cert)
}
