// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

use crate::args::TlsConfig;
use boring::pkey::PKey;
use boring::ssl::{
    CertificateType, SslAlert, SslContextBuilder, SslFiletype, SslMethod, SslVerifyError,
    SslVerifyMode,
};
use boring::x509::X509;
use boring::x509::store::{X509StoreBuilder, X509StoreBuilderRef};
use color_eyre::eyre::{Result, WrapErr, eyre};
use foundations::telemetry::log;
use tokio_quiche::quic::ConnectionHook;

/// [`ConnectionHook`] that configures X.509 or Raw Public Key (RFC 7250) TLS for a QUIC connection.
pub struct TlsConnectionHook {
    pub tls_config: TlsConfig,
}

impl ConnectionHook for TlsConnectionHook {
    fn create_custom_ssl_context_builder(
        &self,
        _settings: tokio_quiche::settings::TlsCertificatePaths,
    ) -> Option<SslContextBuilder> {
        let mut builder = SslContextBuilder::new(SslMethod::tls()).ok()?;
        build_ssl_context_builder(&mut builder, &self.tls_config)
            .wrap_err("failed to build ssl context")
            .ok()?;

        log::debug!("Built SSL context");
        Some(builder)
    }
}

/// Loads an expected server Raw Public Key (SubjectPublicKeyInfo) from a PEM or DER file
/// and returns its canonical DER-encoded SubjectPublicKeyInfo bytes.
pub fn load_rpk_spki(path: &str) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path)
        .wrap_err_with(|| format!("Failed to read Raw Public Key file '{path}'"))?;
    let pkey = PKey::public_key_from_pem(&bytes)
        .or_else(|_| PKey::public_key_from_der(&bytes))
        .wrap_err_with(|| {
            format!("Failed to parse Raw Public Key '{path}' as PEM or DER SubjectPublicKeyInfo")
        })?;
    pkey.public_key_to_der()
        .wrap_err("Failed to encode Raw Public Key as DER SubjectPublicKeyInfo")
}

pub fn build_ssl_context_builder(
    builder: &mut SslContextBuilder,
    tls_config: &TlsConfig,
) -> Result<()> {
    if tls_config.cacert.is_some() && tls_config.rpk.is_some() {
        return Err(eyre!(
            "Cannot configure both a CA certificate (--cacert) and a Raw Public Key (--rpk)"
        ));
    }

    log::debug!(
        "Building SSL context with cacert: {:?}, rpk: {:?}, client: {:?}, key: {:?}",
        tls_config.cacert,
        tls_config.rpk,
        tls_config.client,
        tls_config.key
    );

    if let Some(rpk_path) = &tls_config.rpk {
        log::info!("[TLS CONFIG] Using server Raw Public Key: {}", rpk_path);
        let expected_spki = load_rpk_spki(rpk_path)?;

        builder
            .set_server_certificate_types(&[CertificateType::RAW_PUBLIC_KEY])
            .wrap_err("Failed to configure TLS server_certificate_type for Raw Public Key")?;

        builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
            let selected = ssl.selected_server_certificate_type();
            if selected != Some(CertificateType::RAW_PUBLIC_KEY) {
                log::error!(
                    "[TLS RPK] Peer did not negotiate Raw Public Key certificate type (got {:?})",
                    selected
                );
                return Err(SslVerifyError::Invalid(SslAlert::UNSUPPORTED_CERTIFICATE));
            }

            let Some(peer_pubkey) = ssl.peer_pubkey() else {
                log::error!("[TLS RPK] Peer did not present a public key");
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };

            let Ok(peer_spki) = peer_pubkey.public_key_to_der() else {
                log::error!("[TLS RPK] Failed to serialize peer public key to DER SPKI");
                return Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE));
            };

            if peer_spki == expected_spki {
                log::debug!("[TLS RPK] Peer Raw Public Key verified");
                Ok(())
            } else {
                log::error!("[TLS RPK] Peer Raw Public Key does not match expected key");
                Err(SslVerifyError::Invalid(SslAlert::BAD_CERTIFICATE))
            }
        });
    } else if let Some(path) = &tls_config.cacert {
        builder.set_verify(SslVerifyMode::PEER);
        log::info!("[TLS CONFIG] Using custom CA certificate: {}", path);
        let mut store_builder = X509StoreBuilder::new()?;
        let pem = &std::fs::read(path).wrap_err("Failed to read CA cert")?;
        let ca =
            X509::from_pem(pem).wrap_err("Failed to deserialize to PEM-encoded X509 structure")?;
        store_builder
            .add_cert(ca)
            .wrap_err("Failed to add CA cert to store")?;
        builder
            .set_verify_cert_store(store_builder.build())
            .wrap_err("Failed to set custom cert store")?;
    } else {
        builder.set_verify(SslVerifyMode::PEER);
        log::debug!("No custom CA certificate provided, using default system trust store");
        builder.set_default_verify_paths()?;
        load_native_certs(builder.cert_store_mut());
    }

    match (&tls_config.client, &tls_config.key) {
        (Some(_), None) | (None, Some(_)) => {
            return Err(eyre!(
                "Both client certificate and key must be provided for mTLS"
            ));
        }
        (Some(client), Some(key)) => {
            log::info!("[mTLS] Using cert/key: {}, {}", client, key);
            builder.set_certificate_file(client, SslFiletype::PEM)?;
            builder.set_private_key_file(key, SslFiletype::PEM)?;
        }
        (None, None) => {
            log::debug!("No client certificate or key provided, skipping mTLS configuration");
        }
    }
    Ok(())
}

fn load_native_certs(store: &mut X509StoreBuilderRef) {
    let native = rustls_native_certs::load_native_certs();

    for err in &native.errors {
        log::debug!("Failed to load a native CA certificate: {}", err);
    }

    let added = native
        .certs
        .iter()
        .filter_map(|cert| X509::from_der(cert.as_ref()).ok())
        .filter(|cert| store.add_cert(cert.clone()).is_ok())
        .count();

    log::debug!("Loaded {} native CA certificate(s) into trust store", added);
}
